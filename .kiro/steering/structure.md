---
inclusion: always
---
# Structure
- `backend/app.py`: Flask app mounting the mscan blueprint.
- `backend/mscan/`: `core` (registry, orchestrator, session, config), `checks` (35 checks, cis_map.json),
  `scoring`, `remediation` (planner, approvals, executor, verifier, fixers, tag_guard, snapshot),
  `drift` (mapping, trigger, poller), `audit` (hash chain), `reports`, `db`, `api`, `cli.py`.
- `simulate/seed_misconfigs.py`: demo resource seeder. `eval/`: evaluation, benchmark, Prowler comparison, doc generator.
- `demo/`: offline moto demo. `iam/`: IAM policies. `docs/`: architecture, security, evaluation.
- `frontend/src/pages`: Posture, Audit, Drift, Reports, Evaluation. `tests/`: pytest suite.
