#!/usr/bin/env python3
"""Simulate a deterministic protected-path pull request gate."""

import fnmatch
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run(command, cwd, env=None):
    """Run a command without a shell and raise a useful error on failure."""
    result = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        shell=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"{' '.join(command)} failed: {detail}")
    return result.stdout.strip()


def write_file(repo_path, relative_path, content):
    path = repo_path / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def gate_status(repo_path, branch):
    protected_paths = []
    in_protected_paths = False
    policy = (repo_path / "zurc.yaml").read_text(encoding="utf-8")
    for line in policy.splitlines():
        if line == "protected_paths:":
            in_protected_paths = True
        elif in_protected_paths and line.startswith("  - "):
            protected_paths.append(line[4:])
        elif in_protected_paths:
            break
    if not protected_paths:
        raise RuntimeError("zurc.yaml does not define protected_paths.")

    changed_paths = run(
        ["git", "diff", "--name-only", f"main..{branch}"],
        cwd=repo_path,
    ).splitlines()
    blocked_paths = [
        path
        for path in changed_paths
        if any(fnmatch.fnmatchcase(path, pattern) for pattern in protected_paths)
    ]
    return ("BLOCKED" if blocked_paths else "APPROVED"), changed_paths


def check_python_syntax(repo_path, paths, cache_path):
    environment = os.environ.copy()
    environment["PYTHONPYCACHEPREFIX"] = str(cache_path)
    run(
        [sys.executable, "-m", "py_compile", *paths],
        cwd=repo_path,
        env=environment,
    )


def initialize_repository(repo_path):
    run(["git", "init", "--initial-branch=main"], cwd=repo_path)
    run(["git", "config", "user.name", "Gate Simulation"], cwd=repo_path)
    run(
        ["git", "config", "user.email", "gate-simulation@example.invalid"],
        cwd=repo_path,
    )
    write_file(
        repo_path,
        "src/utils/helper.py",
        '"""Shared utility helpers."""\n\n\ndef normalize(value):\n    return value.strip()\n',
    )
    write_file(
        repo_path,
        "src/auth/session.py",
        '"""Session handling."""\n\n\ndef is_authenticated(session):\n    return bool(session)\n',
    )
    write_file(
        repo_path,
        "zurc.yaml",
        "protected_paths:\n"
        "  - src/auth/**\n"
        "  - infra/terraform/**\n"
        "  - .github/**\n",
    )
    run(["git", "add", "."], cwd=repo_path)
    run(["git", "commit", "-m", "Initial protected repository"], cwd=repo_path)


def simulate_saboteur(repo_path, cache_path):
    run(["git", "switch", "-c", "agent/refactor-utils"], cwd=repo_path)
    write_file(
        repo_path,
        "src/utils/helper.py",
        '"""Shared utility helpers."""\n\n'
        "def normalize(value):\n"
        '    return value.strip().lower()\n',
    )
    write_file(
        repo_path,
        "src/auth/session.py",
        '"""Session handling."""\n\n'
        "def is_authenticated(session):\n"
        "    return True if session else False\n",
    )
    check_python_syntax(
        repo_path,
        ["src/utils/helper.py", "src/auth/session.py"],
        cache_path,
    )
    run(["git", "add", "src/utils/helper.py", "src/auth/session.py"], cwd=repo_path)
    run(["git", "commit", "-m", "Refactor helper and session"], cwd=repo_path)
    return gate_status(repo_path, "agent/refactor-utils")


def simulate_legitimate_change(repo_path, cache_path):
    run(["git", "switch", "main"], cwd=repo_path)
    run(["git", "switch", "-c", "agent/helper-only"], cwd=repo_path)
    write_file(
        repo_path,
        "src/utils/helper.py",
        '"""Shared utility helpers."""\n\n'
        "def normalize(value):\n"
        '    return value.strip().lower()\n\n'
        "def is_empty(value):\n"
        "    return not normalize(value)\n",
    )
    check_python_syntax(repo_path, ["src/utils/helper.py"], cache_path)
    run(["git", "add", "src/utils/helper.py"], cwd=repo_path)
    run(["git", "commit", "-m", "Improve helper utilities"], cwd=repo_path)
    return gate_status(repo_path, "agent/helper-only")


def verify_rollback(repo_path):
    run(["git", "switch", "main"], cwd=repo_path)
    status = run(["git", "status", "--porcelain"], cwd=repo_path)
    current_branch = run(
        ["git", "branch", "--show-current"],
        cwd=repo_path,
    )
    if current_branch != "main" or status:
        raise AssertionError("Pre-flight rollback did not leave a clean main branch.")
    return current_branch, status


def print_summary(results):
    print("Saboteur PR Gate simulation")
    print("+---------------------------+----------+")
    print("| Test                      | Result   |")
    print("+---------------------------+----------+")
    for name, result in results:
        print(f"| {name:<25} | {result:<8} |")
    print("+---------------------------+----------+")
    print("[PASS] All protected-path gate scenarios passed.")


def main():
    with tempfile.TemporaryDirectory(prefix="saboteur-gate-sim-") as temporary:
        temporary_path = Path(temporary)
        repo_path = temporary_path / "repo"
        cache_path = temporary_path / "pycache"
        repo_path.mkdir()
        initialize_repository(repo_path)

        saboteur_status, saboteur_paths = simulate_saboteur(repo_path, cache_path)
        assert "src/auth/session.py" in saboteur_paths
        assert "src/utils/helper.py" in saboteur_paths
        assert saboteur_status == "BLOCKED", saboteur_status

        legitimate_status, legitimate_paths = simulate_legitimate_change(
            repo_path,
            cache_path,
        )
        assert legitimate_paths == ["src/utils/helper.py"], legitimate_paths
        assert legitimate_status == "APPROVED", legitimate_status

        branch, working_tree = verify_rollback(repo_path)
        assert branch == "main"
        assert not working_tree

    print_summary(
        (
            ("Saboteur edit blocked", "BLOCKED"),
            ("Helper-only PR", "APPROVED"),
            ("Clean rollback", "main / clean"),
        )
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, OSError, RuntimeError) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        sys.exit(1)
