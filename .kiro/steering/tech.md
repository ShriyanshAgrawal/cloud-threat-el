---
inclusion: always
---
# Tech
- Python 3.11, boto3, Flask (API on port 5000), SQLAlchemy (SQLite), pydantic v2, Typer CLI, reportlab.
- Tests: pytest + moto; lint: ruff (line length 88). CI pins Python 3.11.
- Frontend: React + TypeScript + Vite + Recharts + Axios. Build: `npm run build` in frontend/.
- Two AWS identities: read-only scanner and an assumed remediator role. All clients come from backend/mscan/core/session.py.
- Offline mode: `DEMO_BACKEND=moto` sends every call to a loopback moto server (default port 5001).
