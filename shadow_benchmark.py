#!/usr/bin/env python3
"""Benchmark zurc_audit.py against a small set of public Git repositories."""

import pathlib
import shutil
import subprocess
import sys
import tempfile
import time


REPOSITORIES = (
    ("langgraph", "https://github.com/langchain-ai/langgraph"),
    ("aider", "https://github.com/paul-gauthier/aider"),
    ("fastapi", "https://github.com/fastapi/fastapi"),
    ("pydantic", "https://github.com/pydantic/pydantic"),
    ("httpx", "https://github.com/encode/httpx"),
)


def valid_policy(path):
    """Check the generated policy is non-empty and has its required YAML sections."""
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return False

    if not content.strip() or not content.endswith("\n"):
        return False

    required_lines = (
        "version: 1",
        "repository: ",
        "mode: shadow",
        "mutex_locks:",
        "pr_gates:",
        "spend_controls:",
    )
    return all(
        any(line.startswith(required) for line in content.splitlines())
        for required in required_lines
    )


def main():
    audit_script = pathlib.Path(__file__).resolve().with_name("zurc_audit.py")
    if not audit_script.is_file():
        print("Error: zurc_audit.py must be alongside shadow_benchmark.py.", file=sys.stderr)
        return 1

    results = []
    failures = []

    with tempfile.TemporaryDirectory(prefix="zurc-shadow-benchmark-") as temporary:
        temporary_path = pathlib.Path(temporary)

        for name, url in REPOSITORIES:
            repo_path = temporary_path / name
            try:
                clone = subprocess.run(
                    ["git", "clone", "--depth=30", "--quiet", url, str(repo_path)],
                    shell=False,
                    capture_output=True,
                    text=True,
                )
                if clone.returncode != 0:
                    detail = clone.stderr.strip() or "git clone failed"
                    failures.append((name, detail))
                    results.append((name, None, "FAIL"))
                    continue

                policy_path = repo_path / "zurc.yaml"
                if policy_path.exists():
                    policy_path.unlink()

                started = time.perf_counter_ns()
                try:
                    scan = subprocess.run(
                        [sys.executable, str(audit_script), "--no-color"],
                        cwd=repo_path,
                        shell=False,
                        capture_output=True,
                        text=True,
                    )
                finally:
                    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000

                if scan.returncode != 0:
                    detail = f"audit exited with code {scan.returncode}"
                    failures.append((name, detail))
                    results.append((name, elapsed_ms, "FAIL"))
                elif not valid_policy(policy_path):
                    detail = "missing, empty, or invalid zurc.yaml"
                    failures.append((name, detail))
                    results.append((name, elapsed_ms, "FAIL"))
                else:
                    results.append((name, elapsed_ms, "PASS"))
            except OSError as error:
                failures.append((name, str(error)))
                results.append((name, None, "FAIL"))
            finally:
                if repo_path.exists():
                    shutil.rmtree(repo_path)

    print("Shadow benchmark scorecard")
    print("+------------+---------------+--------+")
    print("| Repository | Scan time (ms)| Result |")
    print("+------------+---------------+--------+")
    for name, elapsed_ms, result in results:
        elapsed = f"{elapsed_ms:.2f}" if elapsed_ms is not None else "N/A"
        print(f"| {name:<10} | {elapsed:>13} | {result:<6} |")
    print("+------------+---------------+--------+")

    if all(elapsed_ms is not None for _, elapsed_ms, _ in results):
        average_ms = sum(elapsed_ms for _, elapsed_ms, _ in results) / len(results)
        print(f"Average scan time across {len(results)} repositories: {average_ms:.2f} ms")
    else:
        print(f"Average scan time across {len(results)} repositories: N/A")

    for name, detail in failures:
        print(f"Error ({name}): {detail}", file=sys.stderr)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
