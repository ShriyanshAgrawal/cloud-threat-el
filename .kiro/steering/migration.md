---
inclusion: always
---
# Migration status
The conversion from the threat-intelligence platform to mscan (AWS misconfiguration scanner
with auto-remediation) is complete. All threat-intel code, the MySQL layer and the old
dashboard pages were removed (rollback point: git tag `pre-m7`; the original platform is at tag `ti-final`).

- Never read, print, edit or commit `.env`. Use `.env.example`.
- Ask before: adding a dependency, changing the DB engine, deleting more than 3 files at once,
  or running any command that talks to a real AWS account.
- Do not invent CIS control IDs. Use "N/A" with a note in `cis_map.json` when CIS v5.0.0 has no matching requirement.
- Scanner code must never import the remediator session (`mscan/core/session.py`).
- Windows PowerShell and Linux must both work.
