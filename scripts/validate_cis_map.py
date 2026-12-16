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
tbd = sorted(k for k, v in mapping.items() if v.get("cis") == "TBD")

print(f"{len(ids)} checks registered, {len(mapping)} mapped")
if stale:
    print("WARN  map entries with no check:", ", ".join(stale))
if tbd:
    print(f"WARN  {len(tbd)} TBD control IDs (fill from the official CIS PDF):", ", ".join(tbd))
if missing:
    print("FAIL  checks missing from cis_map.json:", ", ".join(missing))
    sys.exit(1)
print("OK")
