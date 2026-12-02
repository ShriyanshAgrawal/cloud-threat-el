# Project rules (follow strictly)
- Flask backend in backend/, React+TS+Vite frontend in frontend/, MySQL via SQLAlchemy.
- Existing files to extend, NOT rewrite: backend/app.py, backend/detection/aws_detection.py,
  backend/mitre/attack_mapper.py, backend/utils/risk_scoring.py, backend/database/db.py,
  backend/correlation/threat_correlator.py, backend/threat_intelligence/ioc_collector.py, migrate_incidents.py.
- Put new code in NEW small files. Make minimal edits to existing files.
- Do not explore the repo beyond files I name. Do not refactor, rename or reformat existing code.
- Do not run servers, npm install, or tests unless I ask. Do not call real AWS or the internet.
- No README, docs, or summaries unless asked. Keep replies to 3 lines max after finishing.
- Bundle any reference data as small local JSON (no downloading STIX or large datasets).
- Schema changes go in migrate_incidents.py as idempotent CREATE TABLE IF NOT EXISTS / ADD COLUMN checks.
- Frontend: one new page/component per feature, reuse existing Axios setup and Recharts. No new UI libraries.