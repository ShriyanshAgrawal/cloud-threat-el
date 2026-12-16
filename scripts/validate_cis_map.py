"""Fail if a registered check has no cis_map.json entry; warn on TBD (requirement R5)."""
import importlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

for m in ("s3", "iam", "ec2", "vpc", "rds", "cloudtrail"):
    importlib.import_module(f"mscan.checks.{m}")

from mscan.core.registry import registry  # noqa: E402

mapping = json.loads((Path(__file__).resolve().parents[1]
                      / "backend/mscan/checks/cis_map.json").read_text())["checks"]
ids = {m.check_id for m in registry.list_checks()}
missing = sorted(ids - mapping.keys())
stale = sorted(mapping.keys() - ids)
meta = json.loads((Path(__file__).resolve().parents[1]
                   / "backend/mscan/checks/cis_map.json").read_text())
tbd = sorted(k for k, v in mapping.items() if v.get("cis") in ("TBD", "", None))
no_note = sorted(k for k, v in mapping.items() if v.get("cis") == "N/A" and not v.get("note"))
na = sorted(k for k, v in mapping.items() if v.get("cis") == "N/A")
print(f"{len(ids)} checks registered, {len(mapping)} mapped "
      f"(benchmark version {meta.get('version')}, {len(na)} with no CIS counterpart)")
errors = []
if str(meta.get("version", "TBD")).startswith("TBD"):
    errors.append("benchmark version is not set")
if stale:
    errors.append("map entries with no check: " + ", ".join(stale))
if missing:
    errors.append("checks missing from cis_map.json: " + ", ".join(missing))
if tbd:
    errors.append("TBD control IDs: " + ", ".join(tbd))
if no_note:
    errors.append("N/A entries need a note explaining why: " + ", ".join(no_note))
for e in errors:
    print("FAIL ", e)
if errors:
    sys.exit(1)
print("OK")