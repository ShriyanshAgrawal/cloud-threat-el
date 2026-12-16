# Project rules (follow strictly)
- Flask API in backend/ (blueprint in backend/mscan/api), React+TS+Vite frontend in frontend/, SQLite via SQLAlchemy.
- Put new code in new small files; make minimal edits to existing files. No unrequested refactors.
- Do not run servers, npm install, or tests unless asked. Never call real AWS or the internet; use moto.
- No docs or summaries unless asked. Keep replies short.
- Schema changes are SQLAlchemy models in backend/mscan/db/models.py (tables are created on first use).
- Frontend: one page or component per feature, reuse the Axios setup in services/api.ts and Recharts. No new UI libraries.
