#!/usr/bin/env python3
"""zurc_audit.py - Zero-dependency Git repository audit for AI agent risk.

Scans a local Git repository for:
  1. Git contention hotspots (AI coding/SRE agent collision risk)
  2. Unprotected blast-radius paths (missing CODEOWNERS / PR gate coverage)
  3. Runaway token spend risk (repo scale, test suite size, agent configs)

Generates a starter ./zurc.yaml policy file configured for Shadow Mode.
Learn more about the 14-day Shadow Mode pilot: https://zurc.lovable.app
"""

import argparse
import collections
import datetime
import os
import subprocess
import sys
from pathlib import Path

PILOT_URL = "https://zurc.lovable.app"
DEFAULT_OUTPUT = "zurc.yaml"
LOG_WINDOW_LABEL = "30 days"
GIT_SINCE_ARG = "30 days ago"
TOP_HOTSPOTS_LIMIT = 5
GIT_TIMEOUT_SECONDS = 30

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "venv",
        ".venv",
        "__pycache__",
        "dist",
    }
)

CODEOWNERS_LOCATIONS = (
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
    "CODEOWNERS",
)

SENSITIVE_KEYWORDS = (
    "auth",
    "billing",
    "payment",
    "terraform",
    "infra",
    "k8s",
    "migrations",
    "docker",
)

WORKFLOWS_PATH = ".github/workflows"

# Risk thresholds for Git contention hotspots
HIGH_RACE_MIN_CHANGES = 5
HIGH_RACE_MIN_AUTHORS = 2
MODERATE_RACE_MIN_CHANGES = 3

# Report layout
REPORT_WIDTH = 78


class Palette:
    """Minimal ANSI color helper with clean plain-text fallback."""

    def __init__(self, enabled):
        self.enabled = enabled

    def _wrap(self, code, text):
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text):
        return self._wrap("1", text)

    def dim(self, text):
        return self._wrap("2", text)

    def red(self, text):
        return self._wrap("31", text)

    def green(self, text):
        return self._wrap("32", text)

    def yellow(self, text):
        return self._wrap("33", text)

    def cyan(self, text):
        return self._wrap("36", text)

    def magenta(self, text):
        return self._wrap("35", text)

    def bold_red(self, text):
        return self._wrap("1;31", text)

    def bold_yellow(self, text):
        return self._wrap("1;33", text)

    def bold_green(self, text):
        return self._wrap("1;32", text)

    def bold_cyan(self, text):
        return self._wrap("1;36", text)


def run_git(args, cwd):
    """Run a git command safely without raising subprocess tracebacks.

    Returns (status, stdout, stderr) where status is one of:
      "ok", "error", "missing_git", "timeout"
    """
    try:
        proc = subprocess.run(
            ["git"] + args,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        return "missing_git", "", "git executable was not found on PATH."
    except subprocess.TimeoutExpired:
        return "timeout", "", f"git command timed out after {GIT_TIMEOUT_SECONDS}s."
    except OSError as exc:
        return "error", "", str(exc)

    if proc.returncode != 0:
        return "error", proc.stdout.strip(), proc.stderr.strip()
    return "ok", proc.stdout, proc.stderr


def check_git_repo(target_path):
    """Inspect target_path and determine Git repository metadata.

    Returns a dict with keys:
      status: "ok" | "not_repo" | "missing_git" | "bad_path" | "error"
      message: friendly message when status != "ok"
      root: Path to repo top-level directory (when ok)
      has_commits: bool
      is_shallow: bool
      branch: str
      commit_count_hint: str
    """
    if not target_path.exists():
        return {
            "status": "bad_path",
            "message": f"Target path does not exist: {target_path}",
        }
    if not target_path.is_dir():
        return {
            "status": "bad_path",
            "message": f"Target path is not a directory: {target_path}",
        }

    state, out, err = run_git(["rev-parse", "--is-inside-work-tree"], target_path)
    if state == "missing_git":
        return {
            "status": "missing_git",
            "message": (
                "Git is not installed or not available on PATH. "
                "Install Git and re-run zurc_audit.py inside a repository."
            ),
        }
    if state == "timeout":
        return {
            "status": "error",
            "message": f"Unable to inspect Git repository: {err}",
        }
    if state != "ok" or out.strip().lower() != "true":
        if "dubious ownership" in err.lower():
            return {
                "status": "error",
                "message": (
                    f"Git refused to inspect '{target_path}' due to repository ownership.\n"
                    f"To trust it, run: git config --global --add safe.directory '{target_path}'"
                ),
            }
        return {
            "status": "not_repo",
            "message": (
                f"'{target_path}' is not inside a Git work tree.\n"
                "Run this command from inside a Git repository, or pass a repo path:\n"
                "  python3 zurc_audit.py /path/to/your-repo"
            ),
        }

    # Resolve top-level repo root so CODEOWNERS and relative paths stay accurate.
    root_state, root_out, _ = run_git(["rev-parse", "--show-toplevel"], target_path)
    repo_root = Path(root_out.strip()).resolve() if root_state == "ok" and root_out.strip() else target_path.resolve()

    head_state, _, _ = run_git(["rev-parse", "--verify", "HEAD"], repo_root)
    has_commits = head_state == "ok"

    shallow_state, shallow_out, _ = run_git(["rev-parse", "--is-shallow-repository"], repo_root)
    is_shallow = shallow_state == "ok" and shallow_out.strip().lower() == "true"

    branch = "(unborn)"
    if has_commits:
        br_state, br_out, _ = run_git(["rev-parse", "--abbrev-ref", "HEAD"], repo_root)
        if br_state == "ok" and br_out.strip():
            branch = br_out.strip()
    else:
        br_state, br_out, _ = run_git(["symbolic-ref", "--short", "HEAD"], repo_root)
        if br_state == "ok" and br_out.strip():
            branch = f"{br_out.strip()} (no commits yet)"

    total_commits = None
    if has_commits:
        cnt_state, cnt_out, _ = run_git(["rev-list", "--count", "HEAD"], repo_root)
        if cnt_state == "ok":
            try:
                total_commits = int(cnt_out.strip())
            except ValueError:
                total_commits = None

    return {
        "status": "ok",
        "message": "",
        "root": repo_root,
        "has_commits": has_commits,
        "is_shallow": is_shallow,
        "branch": branch,
        "total_commits": total_commits,
    }


def _normalize_posix(rel_path):
    """Normalize a relative path to forward slashes without leading './'."""
    text = rel_path.replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text


def _contains_skipped_dir(rel_path):
    """Return True if any directory segment in rel_path is in SKIP_DIRS."""
    parts = _normalize_posix(rel_path).split("/")
    for part in parts[:-1]:
        if part in SKIP_DIRS:
            return True
    return False


def analyze_hotspots(repo_root, has_commits, is_shallow):
    """Parse 30-day git log to rank top file contention hotspots."""
    result = {
        "hotspots": [],
        "commits_in_window": 0,
        "unique_authors": 0,
        "note": "",
        "warning": "",
    }

    if not has_commits:
        result["note"] = "Repository has zero commits yet. No churn history to analyze."
        return result

    if is_shallow:
        result["warning"] = (
            "Shallow clone detected; 30-day commit history may be incomplete. "
            "Run 'git fetch --unshallow' for full contention visibility."
        )

    state, out, err = run_git(
        [
            "log",
            f"--since={GIT_SINCE_ARG}",
            "--name-only",
            "--pretty=format:AUTHOR:%an",
        ],
        repo_root,
    )

    if state != "ok":
        result["warning"] = f"Could not read git log ({err or 'unknown error'}). Skipping hotspot ranking."
        return result

    if not out.strip():
        result["note"] = f"No commits recorded in the last {LOG_WINDOW_LABEL}."
        return result

    file_changes = collections.Counter()
    file_authors = collections.defaultdict(set)
    all_authors = set()
    commits_seen = 0
    current_author = None
    seen_in_commit = set()

    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("AUTHOR:"):
            commits_seen += 1
            author_name = line[len("AUTHOR:") :].strip()
            current_author = author_name if author_name else "Unknown"
            all_authors.add(current_author)
            seen_in_commit = set()
            continue

        rel_path = _normalize_posix(line)
        if not rel_path or _contains_skipped_dir(rel_path):
            continue
        if rel_path in seen_in_commit:
            continue
        seen_in_commit.add(rel_path)

        file_changes[rel_path] += 1
        if current_author is not None:
            file_authors[rel_path].add(current_author)

    result["commits_in_window"] = commits_seen
    result["unique_authors"] = len(all_authors)

    if not file_changes:
        result["note"] = "Commits found in window, but no eligible source files were modified."
        return result

    ranked = sorted(
        file_changes.items(),
        key=lambda item: (-item[1], -len(file_authors[item[0]]), item[0]),
    )

    hotspots = []
    for path, count in ranked[:TOP_HOTSPOTS_LIMIT]:
        authors = sorted(file_authors[path])
        author_count = len(authors)
        if count >= HIGH_RACE_MIN_CHANGES or author_count >= HIGH_RACE_MIN_AUTHORS:
            risk = "HIGH RACE RISK"
            control = "A2A mutex lock"
            reasons = []
            if author_count >= HIGH_RACE_MIN_AUTHORS:
                reasons.append(f"{author_count} authors")
            if count >= HIGH_RACE_MIN_CHANGES:
                reasons.append(f"{count} commits/30d")
            reason = ", ".join(reasons)
        elif count >= MODERATE_RACE_MIN_CHANGES:
            risk = "MODERATE RISK"
            control = "Watch / soft lock"
            reason = f"{count} commits/30d"
        else:
            risk = "LOW RISK"
            control = "Monitor only"
            reason = f"{count} commit(s)/30d"

        hotspots.append(
            {
                "path": path,
                "changes": count,
                "author_count": author_count,
                "authors": authors,
                "risk": risk,
                "control": control,
                "reason": reason,
            }
        )

    result["hotspots"] = hotspots
    return result


def scan_repository_files(repo_root):
    """Walk the repo once, skipping ignored directories and handling errors."""
    files = []
    walk_errors = 0

    def _on_error(_err):
        nonlocal walk_errors
        walk_errors += 1

    for dirpath, dirnames, filenames in os.walk(str(repo_root), onerror=_on_error, followlinks=False):
        # Prune ignored directories in-place for fast traversal.
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        rel_dir = os.path.relpath(dirpath, str(repo_root))
        if rel_dir == ".":
            rel_dir = ""

        for name in sorted(filenames):
            rel_path = _normalize_posix(os.path.join(rel_dir, name) if rel_dir else name)
            files.append(rel_path)

    return files, walk_errors


def _glob_match(pattern, text):
    """Simple zero-dependency glob matcher supporting '*' and '?'."""
    p_idx = 0
    t_idx = 0
    star_idx = -1
    match_idx = 0
    p_len = len(pattern)
    t_len = len(text)

    while t_idx < t_len:
        if p_idx < p_len and (pattern[p_idx] == "?" or pattern[p_idx] == text[t_idx]):
            p_idx += 1
            t_idx += 1
        elif p_idx < p_len and pattern[p_idx] == "*":
            star_idx = p_idx
            match_idx = t_idx
            p_idx += 1
        elif star_idx != -1:
            p_idx = star_idx + 1
            match_idx += 1
            t_idx = match_idx
        else:
            return False

    while p_idx < p_len and pattern[p_idx] == "*":
        p_idx += 1

    return p_idx == p_len


def load_codeowners(repo_root):
    """Locate and lightly parse CODEOWNERS if present in standard paths."""
    for rel_loc in CODEOWNERS_LOCATIONS:
        candidate = repo_root / rel_loc
        if candidate.is_file():
            rules = []
            try:
                content = candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return {"exists": True, "path": rel_loc, "rules": [], "readable": False}
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if not parts:
                    continue
                pattern = parts[0]
                owners = parts[1:]
                # Only treat rules that assign at least one owner as active protection.
                if owners:
                    rules.append((pattern, owners))
            return {"exists": True, "path": rel_loc, "rules": rules, "readable": True}

    return {"exists": False, "path": None, "rules": [], "readable": True}


def _path_covered_by_rule(target_path, is_dir, pattern):
    """Best-effort check of whether a CODEOWNERS pattern covers target_path."""
    target = _normalize_posix(target_path).rstrip("/")
    pat = pattern.strip()

    if pat == "*":
        return True

    anchored = pat.startswith("/")
    dir_only = pat.endswith("/")
    clean_pat = pat.strip("/")

    if not clean_pat:
        return False

    if dir_only:
        if anchored:
            return target == clean_pat or target.startswith(clean_pat + "/")
        parts = target.split("/")
        if clean_pat in parts:
            return True
        return target.startswith(clean_pat + "/") or ("/" + clean_pat + "/") in ("/" + target + "/")

    if anchored:
        if _glob_match(clean_pat, target):
            return True
        if not is_dir and target.startswith(clean_pat + "/"):
            return True
        if is_dir and target.startswith(clean_pat + "/"):
            return True
        # Match directory prefix pattern like /terraform against terraform/
        if is_dir and target == clean_pat:
            return True
        return False

    # Unanchored pattern
    if "/" in clean_pat:
        return _glob_match(clean_pat, target) or target.startswith(clean_pat + "/")

    basename = target.split("/")[-1]
    if _glob_match(clean_pat, basename) or _glob_match(clean_pat, target):
        return True
    parts = target.split("/")
    for part in parts:
        if _glob_match(clean_pat, part):
            return True
    return False


def _find_codeowners_match(target_path, is_dir, codeowners_info):
    """Return the last matching CODEOWNERS pattern (last rule wins), or None."""
    if not codeowners_info["exists"] or not codeowners_info["rules"]:
        return None
    matched = None
    for pattern, owners in codeowners_info["rules"]:
        if _path_covered_by_rule(target_path, is_dir, pattern):
            matched = (pattern, owners)
    return matched


def _match_sensitive_group(rel_path):
    """Classify a file path into a grouped blast-radius entry, if sensitive.

    Returns (group_path, is_dir, keyword) or None.
    """
    norm = _normalize_posix(rel_path)
    lower = norm.lower()
    parts = norm.split("/")
    lower_parts = lower.split("/")

    # Check .github/workflows specifically first.
    for idx in range(len(lower_parts) - 2):
        if lower_parts[idx] == ".github" and lower_parts[idx + 1] == "workflows":
            group = "/".join(parts[: idx + 2]) + "/"
            return group, True, ".github/workflows"

    # Check directory segments for sensitive keywords.
    for idx, seg in enumerate(lower_parts[:-1]):
        for kw in SENSITIVE_KEYWORDS:
            if kw in seg:
                group = "/".join(parts[: idx + 1]) + "/"
                return group, True, kw

    # Check filename for sensitive keywords (e.g., Dockerfile, auth.py, billing_service.ts).
    filename_lower = lower_parts[-1]
    for kw in SENSITIVE_KEYWORDS:
        if kw in filename_lower:
            return norm, False, kw

    return None


def analyze_blast_radius(repo_root, files):
    """Detect sensitive paths and check CODEOWNERS protection status."""
    codeowners = load_codeowners(repo_root)
    groups = collections.OrderedDict()

    for rel_path in files:
        if _is_test_file(rel_path):
            continue
        match = _match_sensitive_group(rel_path)
        if not match:
            continue
        group_path, is_dir, keyword = match
        if group_path not in groups:
            groups[group_path] = {
                "path": group_path,
                "is_dir": is_dir,
                "keyword": keyword,
                "file_count": 0,
            }
        groups[group_path]["file_count"] += 1

    entries = []
    unprotected_count = 0
    for info in groups.values():
        co_match = _find_codeowners_match(info["path"], info["is_dir"], codeowners)
        if co_match is not None:
            pattern, _owners = co_match
            status = "CODEOWNERS COVERED"
            protected = True
            detail = f"matched '{pattern}'"
        else:
            status = "PR GATE RECOMMENDED"
            protected = False
            unprotected_count += 1
            detail = "no CODEOWNERS file" if not codeowners["exists"] else "uncovered by CODEOWNERS"

        entries.append(
            {
                "path": info["path"],
                "is_dir": info["is_dir"],
                "keyword": info["keyword"],
                "file_count": info["file_count"],
                "protected": protected,
                "status": status,
                "detail": detail,
            }
        )

    entries.sort(key=lambda e: (e["protected"], -e["file_count"], e["path"]))

    return {
        "codeowners": codeowners,
        "entries": entries,
        "unprotected_count": unprotected_count,
        "total_sensitive": len(entries),
    }


def _is_test_file(rel_path):
    """Heuristic check for unit/integration/e2e test files."""
    norm = _normalize_posix(rel_path).lower()
    parts = norm.split("/")
    dir_parts = parts[:-1]
    name = parts[-1]

    test_dir_names = {"test", "tests", "__tests__", "spec", "specs", "e2e"}
    if any(d in test_dir_names for d in dir_parts):
        return True

    if name.startswith("test_"):
        return True

    stem = name
    for suffix in (".test.", ".spec.", "_test.", "_spec."):
        if suffix in name:
            return True

    if "." in name:
        stem = name.rsplit(".", 1)[0]
    if stem.endswith("test") or stem.endswith("tests") or stem.endswith("spec"):
        if len(stem) > 4:
            return True

    return False


def _detect_agent_configs(repo_root, files):
    """Detect AI coding/orchestration agent config files and directories."""
    found = []
    seen = set()

    def _record(path_str, label):
        if path_str not in seen:
            seen.add(path_str)
            found.append({"path": path_str, "label": label})

    # Inspect files discovered during repo walk.
    for rel_path in files:
        parts = _normalize_posix(rel_path).split("/")
        # Check directories along the path for .antigravity, aider*, langgraph*
        for idx, seg in enumerate(parts[:-1]):
            seg_lower = seg.lower()
            dir_rel = "/".join(parts[: idx + 1]) + "/"
            if seg_lower == ".antigravity":
                _record(dir_rel, "Antigravity config dir")
            elif seg_lower.startswith("aider") or seg_lower.startswith(".aider"):
                _record(dir_rel, "Aider config dir")
            elif seg_lower.startswith("langgraph") or seg_lower.startswith(".langgraph"):
                _record(dir_rel, "LangGraph config dir")

        name = parts[-1]
        name_lower = name.lower()
        if name_lower == ".cursorrules":
            _record(rel_path, "Cursor rules")
        elif name_lower == "claude.md":
            _record(rel_path, "Claude Code instructions")
        elif name_lower == "agents.md":
            _record(rel_path, "AGENTS.md manifest")
        elif name_lower == ".antigravity":
            _record(rel_path, "Antigravity config")
        elif name_lower.startswith("aider") or name_lower.startswith(".aider"):
            _record(rel_path, "Aider config")
        elif name_lower.startswith("langgraph") or name_lower.startswith(".langgraph"):
            _record(rel_path, "LangGraph config")

    # Also detect empty top-level .antigravity / aider* / langgraph* directories.
    try:
        for entry in sorted(os.listdir(str(repo_root))):
            if entry in SKIP_DIRS:
                continue
            full = repo_root / entry
            if not full.is_dir():
                continue
            low = entry.lower()
            if low == ".antigravity":
                _record(f"{entry}/", "Antigravity config dir")
            elif low.startswith("aider") or low.startswith(".aider"):
                _record(f"{entry}/", "Aider config dir")
            elif low.startswith("langgraph") or low.startswith(".langgraph"):
                _record(f"{entry}/", "LangGraph config dir")
    except OSError:
        pass

    return found


def analyze_spend_risk(repo_root, files, hotspot_info, blast_info):
    """Estimate runaway loop token spend risk and recommend guardrails."""
    total_files = len(files)
    test_files = sum(1 for f in files if _is_test_file(f))
    agent_configs = _detect_agent_configs(repo_root, files)
    agent_count = len(agent_configs)

    high_race_count = sum(1 for h in hotspot_info["hotspots"] if h["risk"] == "HIGH RACE RISK")
    unprotected_count = blast_info["unprotected_count"]

    # Deterministic scoring (0-100 scale)
    score = 10
    if total_files >= 500:
        score += 30
    elif total_files >= 150:
        score += 20
    elif total_files >= 40:
        score += 12
    else:
        score += 5

    if test_files >= 100:
        score += 25
    elif test_files >= 25:
        score += 16
    elif test_files >= 5:
        score += 10
    elif test_files >= 1:
        score += 4

    if agent_count >= 4:
        score += 25
    elif agent_count >= 2:
        score += 18
    elif agent_count == 1:
        score += 10

    score += min(10, high_race_count * 3 + (1 if unprotected_count > 0 else 0))
    score = min(100, score)

    if score >= 75:
        tier = "CRITICAL"
        per_task_cap = 8.00
        assumed_runs_per_week = 120
        retry_multiplier = 2.4
    elif score >= 55:
        tier = "HIGH"
        per_task_cap = 5.00
        assumed_runs_per_week = 75
        retry_multiplier = 2.0
    elif score >= 35:
        tier = "MODERATE"
        per_task_cap = 5.00
        assumed_runs_per_week = 40
        retry_multiplier = 1.6
    else:
        tier = "LOW"
        per_task_cap = 2.50
        assumed_runs_per_week = 20
        retry_multiplier = 1.3

    # Multi-agent concurrency factor based on detected agent configs + race hotspots.
    concurrency_factor = 1.0 + (0.25 * min(agent_count, 6)) + (0.15 * min(high_race_count, 4))
    # Baseline avg token spend per task scales gently with repo/test context size.
    base_task_cost = min(3.75, 0.85 + (total_files / 250.0) + (test_files / 120.0))
    weekly_low = round(assumed_runs_per_week * base_task_cost * 0.75, 2)
    weekly_high = round(assumed_runs_per_week * base_task_cost * retry_multiplier * concurrency_factor, 2)
    weekly_cap = round(max(25.0, per_task_cap * assumed_runs_per_week * 0.45), 2)

    return {
        "total_files": total_files,
        "test_files": test_files,
        "agent_configs": agent_configs,
        "score": score,
        "tier": tier,
        "per_task_cap_usd": per_task_cap,
        "weekly_cap_usd": weekly_cap,
        "weekly_exposure_low_usd": weekly_low,
        "weekly_exposure_high_usd": weekly_high,
        "assumed_runs_per_week": assumed_runs_per_week,
        "concurrency_factor": round(concurrency_factor, 2),
    }


def _yaml_quote(value):
    """Safely double-quote a string for valid YAML output."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return f'"{escaped}"'


def generate_zurc_yaml(repo_info, hotspot_info, blast_info, spend_info):
    """Build a well-commented starter zurc.yaml using standard string formatting."""
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    repo_name = repo_info["root"].name or "repository"

    lines = [
        "# =============================================================================",
        "# zurc.yaml — Starter AI Agent Governance Policy",
        f"# Generated by zurc_audit.py on {timestamp}",
        f"# Repository: {repo_name} (branch: {repo_info['branch']})",
        "#",
        "# Start in Shadow Mode to observe collisions, PR gates, and spend alerts",
        "# with zero developer disruption:",
        f"#   14-day Shadow Mode pilot -> {PILOT_URL}",
        "# =============================================================================",
        "",
        "version: 1",
        f"repository: {_yaml_quote(repo_name)}",
        "mode: shadow  # Options: shadow | warn | enforce",
        "",
        "# -----------------------------------------------------------------------------",
        "# 1. A2A Mutex Locks — Prevent concurrent agent edits on high-churn files",
        "# -----------------------------------------------------------------------------",
        "mutex_locks:",
        "  enabled: true",
        "  lease_ttl_seconds: 300",
        "  on_contention: queue  # Options: queue | fail_fast | notify",
    ]

    hotspots = hotspot_info["hotspots"]
    if hotspots:
        lines.append("  paths:")
        for item in hotspots:
            comment = (
                f"{item['risk']} | {item['changes']} commit(s), "
                f"{item['author_count']} author(s) in last {LOG_WINDOW_LABEL}"
            )
            lines.append(f"    # {comment}")
            lines.append(f"    - path: {_yaml_quote(item['path'])}")
            lines.append(f"      risk: {_yaml_quote(item['risk'])}")
            lock_mode = "exclusive" if item["risk"] == "HIGH RACE RISK" else "advisory"
            lines.append(f"      lock_mode: {lock_mode}")
    else:
        lines.extend(
            [
                "  # No 30-day contention hotspots detected yet. Add shared entrypoints:",
                '  # paths:',
                '  #   - path: "src/app.py"',
                '  #     risk: "MODERATE RISK"',
                "  #     lock_mode: advisory",
                "  paths: []",
            ]
        )

    lines.extend(
        [
            "",
            "# -----------------------------------------------------------------------------",
            "# 2. Blast-Radius PR Gates — Require human approval on sensitive paths",
            "# -----------------------------------------------------------------------------",
            "pr_gates:",
            "  enabled: true",
            "  require_human_approval: true",
            "  min_approvers: 1",
        ]
    )

    unprotected = [e for e in blast_info["entries"] if not e["protected"]]
    if unprotected:
        lines.append("  unprotected_paths:")
        for entry in unprotected:
            pattern = entry["path"] + "**" if entry["is_dir"] else entry["path"]
            lines.append(
                f"    # {entry['keyword']} ({entry['file_count']} file(s)) — {entry['detail']}"
            )
            lines.append(f"    - pattern: {_yaml_quote(pattern)}")
            lines.append('      action: "pr_gate_recommended"')
    else:
        lines.extend(
            [
                "  # No unprotected sensitive paths detected.",
                '  # unprotected_paths:',
                '  #   - pattern: ".github/workflows/**"',
                '  #     action: "pr_gate_recommended"',
                "  unprotected_paths: []",
            ]
        )

    lines.extend(
        [
            "",
            "# -----------------------------------------------------------------------------",
            "# 3. Token Spend & Runaway Loop Circuit Breakers",
            "# -----------------------------------------------------------------------------",
            "spend_controls:",
            "  enabled: true",
            f"  risk_tier: {_yaml_quote(spend_info['tier'])}",
            f"  risk_score: {spend_info['score']}",
            f"  per_task_cap_usd: {spend_info['per_task_cap_usd']:.2f}",
            f"  weekly_budget_alert_usd: {spend_info['weekly_cap_usd']:.2f}",
            "  max_consecutive_test_retries: 3",
            "  on_cap_exceeded: pause_and_notify  # Options: pause_and_notify | abort | warn",
            "  # Estimated weekly multi-agent exposure before caps:",
            (
                f"  #   ${spend_info['weekly_exposure_low_usd']:,.2f} - "
                f"${spend_info['weekly_exposure_high_usd']:,.2f}/week"
            ),
            "",
            "# -----------------------------------------------------------------------------",
            "# 4. Detected AI Agent Configurations",
            "# -----------------------------------------------------------------------------",
        ]
    )

    if spend_info["agent_configs"]:
        lines.append("detected_agents:")
        for cfg in spend_info["agent_configs"]:
            lines.append(f"  - path: {_yaml_quote(cfg['path'])}")
            lines.append(f"    type: {_yaml_quote(cfg['label'])}")
    else:
        lines.append("detected_agents: []  # No AI agent config files detected in repository")

    lines.extend(
        [
            "",
            "# Telemetry / Pilot Configuration",
            "pilot:",
            "  shadow_mode_days: 14",
            f"  dashboard_url: {_yaml_quote(PILOT_URL)}",
            "",
        ]
    )

    return "\n".join(lines)


def _truncate(text, max_len):
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return "..." + text[-(max_len - 3) :]


def _risk_badge(label, pal):
    if label in ("HIGH RACE RISK", "PR GATE RECOMMENDED", "CRITICAL"):
        return pal.bold_red(f"[{label}]")
    if label in ("MODERATE RISK", "HIGH", "MODERATE"):
        return pal.bold_yellow(f"[{label}]")
    return pal.bold_green(f"[{label}]")


def render_report(repo_info, hotspot_info, blast_info, spend_info, output_status, pal):
    """Render a clean, scannable ASCII/ANSI terminal audit report."""
    rule = "=" * REPORT_WIDTH
    thin_rule = "-" * REPORT_WIDTH
    out = []

    out.append(pal.bold_cyan(rule))
    out.append(pal.bold("  ZURC AI AGENT RISK & CONTENTION AUDIT"))
    out.append(pal.dim("  Zero-Dependency Repository Scanner | Shadow Mode Policy Generator"))
    out.append(pal.bold_cyan(rule))

    commit_summary = (
        f"{repo_info['total_commits']} total commit(s)"
        if repo_info["total_commits"] is not None
        else ("no commits yet" if not repo_info["has_commits"] else "commits present")
    )
    out.append(f"  Repository : {pal.bold(str(repo_info['root']))}")
    out.append(f"  Branch     : {repo_info['branch']} ({commit_summary})")
    out.append(f"  Window     : Last {LOG_WINDOW_LABEL} | Skipped dirs: {', '.join(sorted(SKIP_DIRS))}")
    if repo_info["is_shallow"]:
        out.append(f"  Clone Type : {pal.yellow('Shallow clone (history may be truncated)')}")
    out.append("")

    # Section 1: Git Contention Hotspots
    out.append(pal.bold("[1/3] GIT CONTENTION HOTSPOTS (Agent Collision Risk)"))
    out.append(pal.dim(thin_rule))
    if hotspot_info["warning"]:
        out.append(f"  {pal.yellow('NOTE:')} {hotspot_info['warning']}")

    if not hotspot_info["hotspots"]:
        out.append(f"  {pal.dim(hotspot_info['note'] or 'No hotspot data available.')}")
    else:
        out.append(
            f"  Found {hotspot_info['commits_in_window']} commit(s) by "
            f"{hotspot_info['unique_authors']} author(s) in the last {LOG_WINDOW_LABEL}."
        )
        out.append("")
        header = f"  {'#':<3} {'PATH':<36} {'CHG':>4} {'AUTH':>4}  {'STATUS'}"
        out.append(pal.dim(header))
        for idx, item in enumerate(hotspot_info["hotspots"], start=1):
            short_path = _truncate(item["path"], 36)
            badge = _risk_badge(item["risk"], pal)
            out.append(
                f"  {idx:<3} {short_path:<36} {item['changes']:>4} {item['author_count']:>4}  {badge}"
            )
            out.append(
                f"      {pal.dim('Action:')} {item['control']} ({item['reason']})"
            )
    out.append("")

    # Section 2: Unprotected Blast-Radius Paths
    out.append(pal.bold("[2/3] UNPROTECTED BLAST-RADIUS PATHS"))
    out.append(pal.dim(thin_rule))
    co = blast_info["codeowners"]
    if co["exists"]:
        rule_count = len(co["rules"])
        if co["readable"]:
            out.append(f"  CODEOWNERS : {pal.green('Found')} at {co['path']} ({rule_count} active rule(s))")
        else:
            out.append(f"  CODEOWNERS : {pal.yellow('Found but unreadable')} at {co['path']}")
    else:
        out.append(
            f"  CODEOWNERS : {pal.yellow('Missing')} (checked .github/, docs/, and repo root)"
        )

    if not blast_info["entries"]:
        out.append(f"  {pal.green('No sensitive blast-radius paths detected.')}")
    else:
        out.append(
            f"  Detected {blast_info['total_sensitive']} sensitive path(s); "
            f"{blast_info['unprotected_count']} unprotected."
        )
        out.append("")
        header = f"  {'PATH':<38} {'FILES':>5}  {'STATUS'}"
        out.append(pal.dim(header))
        for entry in blast_info["entries"]:
            short_path = _truncate(entry["path"], 38)
            if entry["protected"]:
                badge = pal.green("[CODEOWNERS COVERED]")
            else:
                badge = _risk_badge(entry["status"], pal)
            out.append(f"  {short_path:<38} {entry['file_count']:>5}  {badge}")
            out.append(f"      {pal.dim('Match:')} {entry['keyword']} ({entry['detail']})")
    out.append("")

    # Section 3: Runaway Loop Spend Risk
    out.append(pal.bold("[3/3] RUNAWAY LOOP SPEND RISK"))
    out.append(pal.dim(thin_rule))
    tier_badge = _risk_badge(spend_info["tier"], pal)
    out.append(
        f"  Risk Tier              : {tier_badge}  (score: {spend_info['score']}/100)"
    )
    out.append(f"  Total Repository Files : {spend_info['total_files']}")
    out.append(f"  Test Suite Files       : {spend_info['test_files']}")
    out.append(f"  AI Agent Config Files  : {len(spend_info['agent_configs'])}")
    if spend_info["agent_configs"]:
        for cfg in spend_info["agent_configs"][:8]:
            out.append(f"    - {cfg['path']} ({cfg['label']})")
        if len(spend_info["agent_configs"]) > 8:
            extra = len(spend_info["agent_configs"]) - 8
            out.append(f"    - ... and {extra} more")
    else:
        out.append(f"    {pal.dim('(none found: .cursorrules, CLAUDE.md, AGENTS.md, .antigravity, aider*, langgraph*)')}")

    out.append("")
    per_task_str = f"${spend_info['per_task_cap_usd']:.2f}"
    weekly_cap_str = f"${spend_info['weekly_cap_usd']:,.2f}/week"
    low_str = f"${spend_info['weekly_exposure_low_usd']:,.2f}"
    high_str = f"${spend_info['weekly_exposure_high_usd']:,.2f}"
    out.append(f"  Recommended Per-Task Cap       : {pal.bold_cyan(per_task_str)}")
    out.append(f"  Recommended Weekly Budget Alert: {pal.cyan(weekly_cap_str)}")
    out.append(
        f"  Est. Weekly Multi-Agent Spend  : {pal.bold_yellow(f'{low_str} - {high_str}/week')}"
    )
    out.append(
        pal.dim(
            f"  (Model: ~{spend_info['assumed_runs_per_week']} runs/wk, "
            f"{spend_info['concurrency_factor']}x multi-agent concurrency factor)"
        )
    )
    out.append("")

    # Footer / Policy Output & Pilot CTA
    out.append(pal.bold_cyan(rule))
    out.append(f"  Policy File : {output_status}")
    out.append(f"  Next Step   : Launch a 14-day Shadow Mode pilot with zero repo friction:")
    out.append(f"                {pal.bold_cyan(PILOT_URL)}")
    out.append(pal.bold_cyan(rule))

    return "\n".join(out)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="zurc_audit.py",
        description=(
            "Zero-dependency Git scanner for AI coding/SRE agent collision hotspots, "
            "unprotected blast-radius paths, and runaway token spend risk."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Path to the local Git repository to scan (default: current directory).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the audit report and policy preview without writing zurc.yaml.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT,
        help=f"Output path for the starter policy file (default: ./{DEFAULT_OUTPUT}).",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    use_color = (
        not args.no_color
        and os.environ.get("NO_COLOR") is None
        and sys.stdout.isatty()
    )
    pal = Palette(enabled=use_color)

    target_path = Path(args.path).expanduser()
    try:
        target_path = target_path.resolve()
    except OSError:
        pass

    repo_info = check_git_repo(target_path)
    if repo_info["status"] != "ok":
        print(pal.bold_yellow("zurc_audit: Unable to run repository scan."))
        print(repo_info["message"])
        return 0

    repo_root = repo_info["root"]
    hotspot_info = analyze_hotspots(
        repo_root,
        has_commits=repo_info["has_commits"],
        is_shallow=repo_info["is_shallow"],
    )
    files, walk_errors = scan_repository_files(repo_root)
    blast_info = analyze_blast_radius(repo_root, files)
    spend_info = analyze_spend_risk(repo_root, files, hotspot_info, blast_info)
    yaml_content = generate_zurc_yaml(repo_info, hotspot_info, blast_info, spend_info)

    output_path = Path(args.output)
    if args.dry_run:
        output_status = f"[DRY RUN] Would write {output_path} (no files modified)"
    else:
        try:
            output_path.write_text(yaml_content, encoding="utf-8")
            output_status = pal.bold_green(f"Wrote starter policy to {output_path}")
        except OSError as exc:
            output_status = pal.yellow(f"Could not write {output_path} ({exc})")

    report = render_report(repo_info, hotspot_info, blast_info, spend_info, output_status, pal)
    print(report)

    if walk_errors:
        print(pal.dim(f"Note: skipped {walk_errors} unreadable directory/directories during scan."))

    if args.dry_run:
        print("")
        print(pal.bold("PREVIEW: " + str(output_path)))
        print(pal.dim("-" * REPORT_WIDTH))
        print(yaml_content.rstrip("\n"))

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nzurc_audit: Scan cancelled by user.")
        sys.exit(0)
