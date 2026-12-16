# Architecture

## Components

```
React dashboard ──HTTP──> Flask blueprint /api (backend/mscan/api)
                                  │
CLI (mscan.cli) ──────────────────┤
                                  ▼
   core: registry, orchestrator, session, config
     │            │                   │
 checks (35)   remediation        drift (poller → trigger)
 scoring       planner → approvals → executor → verifier
     │         fixers (11), tag_guard, snapshot
     └────────────┬───────────────────┘
                  ▼
   db (SQLAlchemy) + audit (hash chain) + reports
```

Code is under `backend/mscan/`. `simulate/` seeds demo resources, `eval/` scores them,
`demo/` runs everything offline against moto.

## Identities and trust boundaries

- **Scanner session** (`get_scanner_session`): read-only. Used by checks, the verifier,
  the drift poller and the tag guard.
- **Remediator session** (`get_remediator_session`): assumes `REMEDIATOR_ROLE_ARN`
  with MFA (`MFA_SERIAL_NUMBER` + a 6-digit code from the operator) and caches the temporary credentials in memory until 5 minutes before expiry. Used only by planning, fixers and rollback. Scanner code never imports it.
- All clients are built through `core/session.py`. In moto mode it points every client at
  a loopback endpoint and uses dummy credentials.

## Data flow

1. **Scan**: the orchestrator runs registered checks per region in parallel. Each check
   yields PASS, FAIL, ERROR or NA per resource. Results and the posture score are stored.
2. **Remediate**: `planner` creates a dry-run plan (before/after, blast radius, risk tier,
   Terraform) after checking the live `mscan:ignore` tag. `approvals` records a named
   approval (30-minute expiry). `executor` re-checks safety conditions, snapshots, applies.
   `verifier` reruns the check on that resource and looks for new failures on it.
3. **Drift**: the poller reads CloudTrail write events, `trigger` maps each event to a
   resource and the checks to rerun, and records new failures with the actor and detection
   latency. Each CloudTrail `eventID` is processed once.

Plan states: PLANNED, PENDING_APPROVAL, APPROVED or REJECTED, EXECUTING, EXECUTED,
VERIFIED or FAILED_VERIFY, ROLLED_BACK (the executor also writes FAILED). Every transition
appends an audit entry.

## Storage

Tables: `scans`, `check_results`, `remediation_plans`, `approvals`, `audit_logs`,
`score_history`, `drift_events` (unique `event_id`), `drift_state` (poller cursor).
Snapshots are JSON files in `snapshots/`; the plan row stores the path. Reports go to
`reports/`.

## Audit chain

Each entry's hash is SHA-256 of the previous hash plus a canonical JSON of the entry, with
timestamps in UTC ISO format. Verification follows the `previous_hash` links from the
genesis hash and returns the first entry that does not match.

## Design decisions

- **Fail closed.** If tags cannot be read, the resource is refused.
- **Checks are data.** A check is a function registered with an id, service, severity and
  scope. Control ids live in `checks/cis_map.json`.
