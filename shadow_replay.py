#!/usr/bin/env python3
"""Replay recent Git history against ZURC policy and create audit receipts."""

import argparse
import fnmatch
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_COMMITS = 30
COLLISION_WINDOW_SECONDS = 10 * 60
REWORK_HOURS_PER_EVENT = 0.75
TOKEN_WASTE_USD_PER_EVENT = 2.00
ZERO_HASH = "0" * 64
DEFAULT_PROTECTED_PATTERNS = ("auth/**", ".github/**", "terraform/**")


def run_git(args, cwd, env=None):
    """Run Git without a shell and raise a concise error on failure."""
    try:
        result = subprocess.run(
            ["git"] + args,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"git {' '.join(args)} failed: {error}") from error
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {detail}")
    return result.stdout


def _unquote_policy_value(value):
    value = value.strip().split(" #", 1)[0].strip()
    if value.startswith('"'):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value.strip('"')
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    return value


def load_policy(repo_path):
    """Read supported path rules from zurc.yaml without a YAML dependency."""
    policy_path = repo_path / "zurc.yaml"
    if not policy_path.is_file():
        return {
            "mutex_enabled": True,
            "mutex_patterns": (),
            "protected_patterns": DEFAULT_PROTECTED_PATTERNS,
            "policy_source": "built-in sensitive-path defaults (zurc.yaml not found)",
        }

    section = ""
    subsection = ""
    mutex_enabled = True
    pr_gates_enabled = True
    mutex_patterns = []
    protected_patterns = []
    for raw_line in policy_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip())
        if indent == 0 and stripped.endswith(":"):
            section = stripped[:-1]
            subsection = ""
            continue
        if indent == 2 and stripped.endswith(":"):
            subsection = stripped[:-1]
            continue
        if section == "mutex_locks" and stripped.startswith("enabled:"):
            mutex_enabled = stripped.split(":", 1)[1].strip().lower() != "false"
            continue
        if section == "pr_gates" and stripped.startswith("enabled:"):
            pr_gates_enabled = stripped.split(":", 1)[1].strip().lower() != "false"
            continue
        if stripped.startswith("- ") and section == "protected_paths":
            protected_patterns.append(_unquote_policy_value(stripped[2:]))
            continue
        if not stripped.startswith("- ") and not stripped.startswith("path:") and not stripped.startswith("pattern:"):
            continue

        if stripped.startswith("- "):
            stripped = stripped[2:].strip()
        key, separator, value = stripped.partition(":")
        if not separator:
            continue
        pattern = _unquote_policy_value(value)
        if section == "mutex_locks" and subsection == "paths" and key == "path":
            mutex_patterns.append(pattern)
        elif section == "pr_gates" and subsection == "unprotected_paths" and key == "pattern":
            protected_patterns.append(pattern)

    return {
        "mutex_enabled": mutex_enabled,
        "mutex_patterns": tuple(pattern for pattern in mutex_patterns if pattern),
        "protected_patterns": (
            tuple(pattern for pattern in protected_patterns if pattern)
            if pr_gates_enabled
            else ()
        ),
        "policy_source": "zurc.yaml",
    }


def parse_git_history(repo_path, commit_limit):
    """Parse commit metadata and changed paths from recent Git history."""
    output = run_git(
        [
            "log",
            f"-n{commit_limit}",
            "--name-only",
            "--pretty=format:COMMIT:%H%x00%an%x00%at",
        ],
        repo_path,
    )
    commits = []
    current = None
    for line in output.splitlines():
        if line.startswith("COMMIT:"):
            fields = line[len("COMMIT:") :].split("\x00", 2)
            if len(fields) != 3:
                raise RuntimeError("Git returned malformed commit metadata.")
            try:
                timestamp = int(fields[2])
            except ValueError as error:
                raise RuntimeError("Git returned an invalid commit timestamp.") from error
            current = {
                "commit_hash": fields[0],
                "author": fields[1] or "Unknown",
                "timestamp": timestamp,
                "paths": [],
            }
            commits.append(current)
        elif current is not None and line.strip():
            current["paths"].append(line.replace("\\", "/"))
    return commits


def _matches_any(path, patterns):
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)


def evaluate_history(commits, policy):
    """Produce one deterministic decision event for each commit."""
    prior_path_edits = {}
    events = []
    for commit in reversed(commits):
        changed_paths = sorted(set(commit["paths"]))
        protected = [
            path
            for path in changed_paths
            if _matches_any(path, policy["protected_patterns"])
        ]
        collision_paths = []
        for path in changed_paths:
            if policy["mutex_patterns"] and not _matches_any(path, policy["mutex_patterns"]):
                continue
            if not policy["mutex_enabled"]:
                continue
            for earlier_timestamp, earlier_author in prior_path_edits.get(path, ()):
                if (
                    earlier_author != commit["author"]
                    and abs(commit["timestamp"] - earlier_timestamp) <= COLLISION_WINDOW_SECONDS
                ):
                    collision_paths.append(path)
                    break

        if protected:
            action = "PR_GATE_BLOCKED"
        elif collision_paths:
            action = "LOCK_QUEUED"
        else:
            action = "ALLOW"

        prevented = action != "ALLOW"
        events.append(
            {
                "event_id": f"{commit['commit_hash']}:replay",
                "commit_hash": commit["commit_hash"],
                "author": commit["author"],
                "timestamp": commit["timestamp"],
                "changed_paths": changed_paths,
                "collision_paths": sorted(set(collision_paths)),
                "protected_paths": protected,
                "policy_action": action,
                "estimated_rework_hours_prevented": (
                    REWORK_HOURS_PER_EVENT if prevented else 0.0
                ),
                "estimated_token_waste_prevented_usd": (
                    TOKEN_WASTE_USD_PER_EVENT if prevented else 0.0
                ),
                "prev_hash": "",
                "sha256_hash": "",
            }
        )
        for path in changed_paths:
            prior_path_edits.setdefault(path, []).append(
                (commit["timestamp"], commit["author"])
            )
    return events


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def seal_events(events):
    """Attach a SHA-256 chain to event records in replay order."""
    previous_hash = ZERO_HASH
    for event in events:
        event["prev_hash"] = previous_hash
        unhashed = {key: value for key, value in event.items() if key != "sha256_hash"}
        event["sha256_hash"] = hashlib.sha256(_canonical_json(unhashed).encode("utf-8")).hexdigest()
        previous_hash = event["sha256_hash"]
    return events


def write_receipt(path, events):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_canonical_json(events) + "\n", encoding="utf-8")
    return path


def verify_receipt(path):
    """Validate canonical receipt encoding, each event digest, and chain links."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
        events = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    if not isinstance(events, list) or raw != _canonical_json(events) + "\n":
        return False

    previous_hash = ZERO_HASH
    required = {
        "event_id",
        "commit_hash",
        "policy_action",
        "prev_hash",
        "sha256_hash",
    }
    for event in events:
        if not isinstance(event, dict) or not required.issubset(event):
            return False
        if event["prev_hash"] != previous_hash:
            return False
        claimed_hash = event["sha256_hash"]
        unhashed = {key: value for key, value in event.items() if key != "sha256_hash"}
        actual_hash = hashlib.sha256(_canonical_json(unhashed).encode("utf-8")).hexdigest()
        if claimed_hash != actual_hash:
            return False
        previous_hash = claimed_hash
    return True


def scorecard(events, policy_source, receipt_path=None):
    prevented = [event for event in events if event["policy_action"] != "ALLOW"]
    collisions = sum(event["policy_action"] == "LOCK_QUEUED" for event in events)
    blocked = sum(event["policy_action"] == "PR_GATE_BLOCKED" for event in events)
    rework_hours = sum(event["estimated_rework_hours_prevented"] for event in events)
    token_waste = sum(event["estimated_token_waste_prevented_usd"] for event in events)
    print("Historical ROI & Audit scorecard")
    print(f"  Commits evaluated : {len(events)}")
    print(f"  Policy source     : {policy_source}")
    print(f"  Lock queued       : {collisions}")
    print(f"  PR gate blocked   : {blocked}")
    print(f"  Estimated rework  : {rework_hours:.2f} hours prevented")
    print(f"  Estimated tokens  : ${token_waste:.2f} waste prevented")
    print(
        "  Estimate basis   : each prevented event assumes "
        f"{REWORK_HOURS_PER_EVENT:.2f}h rework and ${TOKEN_WASTE_USD_PER_EVENT:.2f} token spend"
    )
    print(f"  Audit coverage    : {len(prevented)}/{len(events)} commits flagged")
    if receipt_path is not None:
        print(f"  Receipt           : {receipt_path}")


def replay(repo_path, commit_limit):
    repo_path = Path(repo_path).expanduser().resolve()
    if commit_limit < 1:
        raise ValueError("--commits must be at least 1")
    commits = parse_git_history(repo_path, commit_limit)
    policy = load_policy(repo_path)
    events = seal_events(evaluate_history(commits, policy))
    return events, policy["policy_source"]


def _write_fixture_file(repo_path, relative_path, content):
    path = repo_path / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _fixture_commit(repo_path, message, author, timestamp, paths):
    environment = os.environ.copy()
    date = f"{timestamp} +0000"
    environment.update(
        {
            "GIT_AUTHOR_NAME": author,
            "GIT_AUTHOR_EMAIL": f"{author.lower().replace(' ', '.')}@example.invalid",
            "GIT_COMMITTER_NAME": author,
            "GIT_COMMITTER_EMAIL": f"{author.lower().replace(' ', '.')}@example.invalid",
            "GIT_AUTHOR_DATE": date,
            "GIT_COMMITTER_DATE": date,
        }
    )
    run_git(["add", *paths], repo_path, env=environment)
    run_git(["commit", "-m", message], repo_path, env=environment)


def dry_run():
    temporary = None
    tamper_detected = False
    try:
        with tempfile.TemporaryDirectory(prefix="zurc-shadow-replay-") as temporary:
            root = Path(temporary)
            repo_path = root / "repo"
            repo_path.mkdir()
            run_git(["init", "--initial-branch=main"], repo_path)
            run_git(["config", "user.name", "Replay Fixture"], repo_path)
            run_git(["config", "user.email", "replay@example.invalid"], repo_path)
            _write_fixture_file(
                repo_path,
                "zurc.yaml",
                "mutex_locks:\n"
                "  enabled: true\n"
                "  paths:\n"
                '    - path: "src/shared/**"\n'
                "pr_gates:\n"
                "  unprotected_paths:\n"
                '    - pattern: "auth/**"\n'
                '    - pattern: ".github/**"\n'
                '    - pattern: "terraform/**"\n',
            )
            _write_fixture_file(repo_path, "README.md", "Deterministic replay fixture.\n")
            _fixture_commit(repo_path, "Create fixture policy", "Fixture Maintainer", 1800000000, ["zurc.yaml", "README.md"])

            _write_fixture_file(repo_path, "src/shared/config.py", "VALUE = 1\n")
            _fixture_commit(repo_path, "Update shared config", "Agent Alpha", 1800000060, ["src/shared/config.py"])
            _write_fixture_file(repo_path, "src/shared/config.py", "VALUE = 2\n")
            _fixture_commit(repo_path, "Colliding shared config edit", "Agent Beta", 1800000240, ["src/shared/config.py"])
            _write_fixture_file(repo_path, ".github/workflows/deploy.yml", "name: deploy\n")
            _fixture_commit(repo_path, "Edit deployment workflow", "Release Agent", 1800000300, [".github/workflows/deploy.yml"])

            events, policy_source = replay(repo_path, DEFAULT_COMMITS)
            actions = [event["policy_action"] for event in events]
            if actions.count("LOCK_QUEUED") != 1 or actions.count("PR_GATE_BLOCKED") != 1:
                raise AssertionError(f"unexpected fixture policy decisions: {actions}")

            receipt_path = write_receipt(root / "receipt.json", events)
            if not verify_receipt(receipt_path):
                raise AssertionError("untampered receipt did not verify")

            tampered_path = root / "receipt-tampered.json"
            tampered = receipt_path.read_text(encoding="utf-8")
            marker = '"event_id":"'
            marker_position = tampered.find(marker)
            if marker_position < 0:
                raise AssertionError("receipt has no event_id to tamper with")
            character_position = marker_position + len(marker)
            replacement = "0" if tampered[character_position] != "0" else "1"
            tampered_path.write_text(
                tampered[:character_position] + replacement + tampered[character_position + 1 :],
                encoding="utf-8",
            )
            tamper_detected = not verify_receipt(tampered_path)
            if not tamper_detected:
                raise AssertionError("one-character receipt tampering was not detected")

            scorecard(events, policy_source)
            print("[PASS] Cryptographic receipt verified")
            print("[PASS] Tamper detection confirmed: [FAIL] Hash chain broken")
    except (AssertionError, OSError, RuntimeError, ValueError) as error:
        print(f"[FAIL] Shadow replay dry run: {error}", file=sys.stderr)
        return 1

    if temporary is not None and Path(temporary).exists():
        print("[FAIL] Temporary fixture files were not cleaned up", file=sys.stderr)
        return 1
    if not tamper_detected:
        print("[FAIL] Tamper detection was not confirmed", file=sys.stderr)
        return 1
    print("[PASS] Temporary Git repository cleaned up")
    print("[PASS] All shadow replay checks passed")
    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--dry-run",
        action="store_true",
        help="create, replay, verify, and tamper-test a temporary Git repository",
    )
    modes.add_argument(
        "--verify-receipt",
        metavar="FILE",
        help="verify a SHA-256 hash-chained receipt ledger",
    )
    parser.add_argument("--repo-path", default=".", help="Git repository to replay (default: .)")
    parser.add_argument("--commits", type=int, default=DEFAULT_COMMITS, help="maximum history commits (default: 30)")
    parser.add_argument("--receipt-out", help="write the JSON audit receipt to this path")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.verify_receipt:
        if verify_receipt(args.verify_receipt):
            print("[PASS] Cryptographic receipt verified")
            return 0
        print("[FAIL] Hash chain broken")
        return 1
    if args.dry_run:
        return dry_run()
    try:
        events, policy_source = replay(args.repo_path, args.commits)
        if args.receipt_out:
            receipt_path = write_receipt(args.receipt_out, events)
            receipt_label = str(receipt_path)
        else:
            receipt_label = None
        scorecard(events, policy_source, receipt_label)
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        print(f"[FAIL] Shadow replay: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
