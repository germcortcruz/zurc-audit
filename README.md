# zurc_audit.py

A zero-dependency Python 3 CLI that scans any local Git repository for AI coding/SRE agent collision hotspots, unprotected blast-radius paths, and runaway token spend risk — then generates a starter `zurc.yaml` policy file configured for Shadow Mode.

Start a **14-day Shadow Mode pilot** with zero repo friction at **[https://zurc.lovable.app](https://zurc.lovable.app)**.

## Features

- **Zero external dependencies:** Uses only Python 3 standard library modules (`argparse`, `collections`, `datetime`, `os`, `pathlib`, `subprocess`, `sys`). No `pip install` required.
- **Git Contention Hotspots:** Analyzes the last 30 days of Git history (`git log --since="30 days ago" --name-only --pretty=format:"AUTHOR:%an"`) to rank the top 5 high-churn/multi-author files and flag `HIGH RACE RISK` targets for A2A mutex locks.
- **Unprotected Blast-Radius Paths:** Flags sensitive folders/files (`auth`, `billing`, `payment`, `terraform`, `infra`, `k8s`, `migrations`, `docker`, and `.github/workflows`) missing `CODEOWNERS` coverage (`.github/`, `docs/`, or root) as `PR GATE RECOMMENDED`.
- **Runaway Loop Spend Risk:** Scores risk from repository size, test suite size, and detected AI agent configs (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.antigravity`, `aider*`, `langgraph*`), then recommends a per-task dollar cap and estimated weekly multi-agent spend exposure.
- **Crash-proof scanning:** Gracefully handles non-Git directories (exits `0`), zero-commit repos, stale history, shallow clones, missing `git`, and unreadable paths while skipping `.git/`, `node_modules/`, `venv/`, `.venv/`, `__pycache__/`, and `dist/`.

## Usage

```bash
# Scan the current Git repository and write ./zurc.yaml
python3 zurc_audit.py

# Preview the audit report and starter zurc.yaml without writing any file
python3 zurc_audit.py /path/to/repo --dry-run

# Disable ANSI color escape codes
python3 zurc_audit.py /path/to/repo --no-color

# Write the starter policy to a custom path
python3 zurc_audit.py /path/to/repo --output policy/zurc.yaml
```

### Flags

| Flag | Description |
| :--- | :--- |
| `path` | Optional path to a local Git repository (default: `.`). |
| `--dry-run` | Print the report and `zurc.yaml` preview without modifying files. |
| `--no-color` | Disable ANSI color codes in terminal output (also respects `NO_COLOR` and non-TTY stdout). |
| `--output PATH` | Output location for the generated policy file (default: `./zurc.yaml`). |

## Sample Output

Output from running `python3 zurc_audit.py /tmp/acme-core-api --dry-run` against the sample `acme-core-api` repository:

```text
==============================================================================
  ZURC AI AGENT RISK & CONTENTION AUDIT
  Zero-Dependency Repository Scanner | Shadow Mode Policy Generator
==============================================================================
  Repository : /tmp/acme-core-api
  Branch     : main (17 total commit(s))
  Window     : Last 30 days | Skipped dirs: .git, .venv, __pycache__, dist, node_modules, venv

[1/3] GIT CONTENTION HOTSPOTS (Agent Collision Risk)
------------------------------------------------------------------------------
  Found 17 commit(s) by 4 author(s) in the last 30 days.

  #   PATH                                  CHG AUTH  STATUS
  1   src/auth/session.py                     7    4  [HIGH RACE RISK]
      Action: A2A mutex lock (4 authors, 7 commits/30d)
  2   infra/terraform/main.tf                 5    4  [HIGH RACE RISK]
      Action: A2A mutex lock (4 authors, 5 commits/30d)
  3   .github/workflows/deploy.yml            4    3  [HIGH RACE RISK]
      Action: A2A mutex lock (3 authors)
  4   .cursorrules                            3    2  [HIGH RACE RISK]
      Action: A2A mutex lock (2 authors)
  5   src/billing/invoices.py                 2    1  [LOW RISK]
      Action: Monitor only (2 commit(s)/30d)

[2/3] UNPROTECTED BLAST-RADIUS PATHS
------------------------------------------------------------------------------
  CODEOWNERS : Missing (checked .github/, docs/, and repo root)
  Detected 8 sensitive path(s); 8 unprotected.

  PATH                                   FILES  STATUS
  .github/workflows/                         1  [PR GATE RECOMMENDED]
      Match: .github/workflows (no CODEOWNERS file)
  Dockerfile                                 1  [PR GATE RECOMMENDED]
      Match: docker (no CODEOWNERS file)
  db/migrations/                             1  [PR GATE RECOMMENDED]
      Match: migrations (no CODEOWNERS file)
  infra/                                     1  [PR GATE RECOMMENDED]
      Match: infra (no CODEOWNERS file)
  k8s/                                       1  [PR GATE RECOMMENDED]
      Match: k8s (no CODEOWNERS file)
  src/auth/                                  1  [PR GATE RECOMMENDED]
      Match: auth (no CODEOWNERS file)
  src/billing/                               1  [PR GATE RECOMMENDED]
      Match: billing (no CODEOWNERS file)
  src/payments/                              1  [PR GATE RECOMMENDED]
      Match: payment (no CODEOWNERS file)

[3/3] RUNAWAY LOOP SPEND RISK
------------------------------------------------------------------------------
  Risk Tier              : [MODERATE]  (score: 53/100)
  Total Repository Files : 17
  Test Suite Files       : 5
  AI Agent Config Files  : 2
    - .cursorrules (Cursor rules)
    - CLAUDE.md (Claude Code instructions)

  Recommended Per-Task Cap       : $5.00
  Recommended Weekly Budget Alert: $90.00/week
  Est. Weekly Multi-Agent Spend  : $28.79 - $128.98/week
  (Model: ~40 runs/wk, 2.1x multi-agent concurrency factor)

==============================================================================
  Policy File : [DRY RUN] Would write zurc.yaml (no files modified)
  Next Step   : Launch a 14-day Shadow Mode pilot with zero repo friction:
                https://zurc.lovable.app
==============================================================================

PREVIEW: zurc.yaml
------------------------------------------------------------------------------
# =============================================================================
# zurc.yaml — Starter AI Agent Governance Policy
# Generated by zurc_audit.py on 2026-12-30T02:26:27Z
# Repository: acme-core-api (branch: main)
#
# Start in Shadow Mode to observe collisions, PR gates, and spend alerts
# with zero developer disruption:
#   14-day Shadow Mode pilot -> https://zurc.lovable.app
# =============================================================================

version: 1
repository: "acme-core-api"
mode: shadow  # Options: shadow | warn | enforce

# -----------------------------------------------------------------------------
# 1. A2A Mutex Locks — Prevent concurrent agent edits on high-churn files
# -----------------------------------------------------------------------------
mutex_locks:
  enabled: true
  lease_ttl_seconds: 300
  on_contention: queue  # Options: queue | fail_fast | notify
  paths:
    # HIGH RACE RISK | 7 commit(s), 4 author(s) in last 30 days
    - path: "src/auth/session.py"
      risk: "HIGH RACE RISK"
      lock_mode: exclusive
    # HIGH RACE RISK | 5 commit(s), 4 author(s) in last 30 days
    - path: "infra/terraform/main.tf"
      risk: "HIGH RACE RISK"
      lock_mode: exclusive
    # HIGH RACE RISK | 4 commit(s), 3 author(s) in last 30 days
    - path: ".github/workflows/deploy.yml"
      risk: "HIGH RACE RISK"
      lock_mode: exclusive
    # HIGH RACE RISK | 3 commit(s), 2 author(s) in last 30 days
    - path: ".cursorrules"
      risk: "HIGH RACE RISK"
      lock_mode: exclusive
    # LOW RISK | 2 commit(s), 1 author(s) in last 30 days
    - path: "src/billing/invoices.py"
      risk: "LOW RISK"
      lock_mode: advisory

# -----------------------------------------------------------------------------
# 2. Blast-Radius PR Gates — Require human approval on sensitive paths
# -----------------------------------------------------------------------------
pr_gates:
  enabled: true
  require_human_approval: true
  min_approvers: 1
  unprotected_paths:
    # .github/workflows (1 file(s)) — no CODEOWNERS file
    - pattern: ".github/workflows/**"
      action: "pr_gate_recommended"
    # docker (1 file(s)) — no CODEOWNERS file
    - pattern: "Dockerfile"
      action: "pr_gate_recommended"
    # migrations (1 file(s)) — no CODEOWNERS file
    - pattern: "db/migrations/**"
      action: "pr_gate_recommended"
    # infra (1 file(s)) — no CODEOWNERS file
    - pattern: "infra/**"
      action: "pr_gate_recommended"
    # k8s (1 file(s)) — no CODEOWNERS file
    - pattern: "k8s/**"
      action: "pr_gate_recommended"
    # auth (1 file(s)) — no CODEOWNERS file
    - pattern: "src/auth/**"
      action: "pr_gate_recommended"
    # billing (1 file(s)) — no CODEOWNERS file
    - pattern: "src/billing/**"
      action: "pr_gate_recommended"
    # payment (1 file(s)) — no CODEOWNERS file
    - pattern: "src/payments/**"
      action: "pr_gate_recommended"

# -----------------------------------------------------------------------------
# 3. Token Spend & Runaway Loop Circuit Breakers
# -----------------------------------------------------------------------------
spend_controls:
  enabled: true
  risk_tier: "MODERATE"
  risk_score: 53
  per_task_cap_usd: 5.00
  weekly_budget_alert_usd: 90.00
  max_consecutive_test_retries: 3
  on_cap_exceeded: pause_and_notify  # Options: pause_and_notify | abort | warn
  # Estimated weekly multi-agent exposure before caps:
  #   $28.79 - $128.98/week

# -----------------------------------------------------------------------------
# 4. Detected AI Agent Configurations
# -----------------------------------------------------------------------------
detected_agents:
  - path: ".cursorrules"
    type: "Cursor rules"
  - path: "CLAUDE.md"
    type: "Claude Code instructions"

# Telemetry / Pilot Configuration
pilot:
  shadow_mode_days: 14
  dashboard_url: "https://zurc.lovable.app"
```

## Development

Run the verification checklist below for regression checks, and follow `AGENTS.md` for engineering guardrails:

```bash
python3 fleet_sim.py --dry-run
python3 shadow_replay.py --dry-run
python3 shadow_benchmark.py
python3 saboteur_gate_sim.py
```

`fleet_sim.py` uses a deterministic local HTTP mock by default. To test a compatible engine, pass `--proxy-url https://your-engine.example`; the proxy must provide `POST /v1/locks/claim`, `POST /v1/spend/step`, and `GET /health`. Lock claims send `path` and `agent_id`; spend requests send `run_id`, `step`, `cost_usd`, and `cap_usd`. The engine should return HTTP 200 for a grant/accepted spend, HTTP 409 for lock contention, and HTTP 402 or 429 when the spend cap blocks a step.

`shadow_replay.py` replays recent commits against `zurc.yaml` mutex and protected-path rules, checks different-author edits to the same mutex path within a 10-minute window, estimates prevented rework/token waste, and can write a verifiable SHA-256 chained JSON ledger with `--receipt-out PATH`. Verify a ledger with `python3 shadow_replay.py --verify-receipt PATH`. When `zurc.yaml` is absent, it uses the built-in `auth/**`, `.github/**`, and `terraform/**` sensitive-path defaults. Its dry run creates and removes a deterministic temporary Git repository while checking both valid and tampered receipts.

## Next Steps

Ready to enforce A2A mutex locks, blast-radius PR gates, and spend circuit breakers in **Shadow Mode** before switching to enforcement? Visit **[https://zurc.lovable.app](https://zurc.lovable.app)** to start the 14-day pilot.
