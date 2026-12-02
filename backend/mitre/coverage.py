"""
Detection Coverage Module
--------------------------
Builds a tactic × technique coverage matrix using:
  - The technique catalogue from attack_mapper.MITRE_MAPPING
  - Incident counts per technique from the incidents table
  - Optionally, a threat-group's technique list from groups.json

The matrix is the foundation of the heat-map page.  Every cell reports:
  technique_id    — the canonical MITRE ID (sub-technique if present)
  technique_name  — human-readable name
  tactic          — ATT&CK tactic
  reference       — MITRE ATT&CK URL
  detection_count — how many stored incidents map to this technique
  covered         — True when detection_count > 0

When a group is requested via the optional `group` parameter the response
adds two extra fields:
  in_group_scope  — True when this technique is in the group's TTP list
  group_gap       — True when in_group_scope AND NOT covered
                    (i.e. a blind spot for that adversary)
"""
import json
import os
from collections import defaultdict

from backend.database.db import engine
from backend.mitre.attack_mapper import MITRE_MAPPING
from sqlalchemy import text

_GROUPS_FILE = os.path.join(
    os.path.dirname(__file__), "..", "attribution", "groups.json"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_group_techniques(group_id: str) -> tuple[set, dict] | tuple[None, None]:
    """
    Load a group's technique set and metadata from groups.json.
    Returns (technique_set, group_meta) or (None, None) if not found.
    """
    with open(_GROUPS_FILE, "r", encoding="utf-8") as fh:
        groups = json.load(fh)["groups"]

    for g in groups:
        if g["id"].lower() == group_id.lower():
            return set(g.get("techniques", [])), g
    return None, None


def _get_all_group_ids() -> list[str]:
    with open(_GROUPS_FILE, "r", encoding="utf-8") as fh:
        groups = json.load(fh)["groups"]
    return [g["id"] for g in groups]


def _incident_counts_by_technique() -> dict[str, int]:
    """
    Query the incidents table and return a mapping of
    { technique_id: count } for every technique with at least one incident.
    """
    with engine.connect() as conn:
        rows = conn.execute(
            text("""
                SELECT mitre_technique_id, COUNT(*) AS cnt
                FROM incidents
                WHERE mitre_technique_id IS NOT NULL
                  AND mitre_technique_id != ''
                GROUP BY mitre_technique_id
            """)
        ).mappings().all()

    return {row["mitre_technique_id"]: int(row["cnt"]) for row in rows}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_coverage(group_id: str | None = None) -> dict:
    """
    Build and return the coverage matrix.

    Parameters
    ----------
    group_id : optional group ID string (e.g. 'APT29').
               When provided, adds per-group scope and gap fields.

    Returns
    -------
    dict with keys:
      techniques     : list of technique cells (the matrix rows)
      by_tactic      : { tactic: [technique_cells] }
      tactic_order   : ordered list of tactics present
      covered_count  : total techniques with detection_count > 0
      total_count    : total techniques in catalogue
      coverage_pct   : percentage of catalogue techniques covered
      group          : (present when group_id given) group metadata
      group_coverage : (present when group_id given) coverage stats vs group
      gaps           : (present when group_id given) uncovered group techniques
      available_groups : list of group IDs from groups.json
    """
    incident_counts = _incident_counts_by_technique()

    # Build the unique technique catalogue from MITRE_MAPPING.
    # Key on the effective ID (sub-technique if present, else parent).
    seen: dict[str, dict] = {}
    for _event, m in MITRE_MAPPING.items():
        effective_id = m.get("sub") or m["technique"]
        if effective_id == "Unknown" or effective_id in seen:
            continue
        seen[effective_id] = {
            "technique_id":    effective_id,
            "technique_name":  m["name"],
            "tactic":          m["tactic"],
            "reference":       m.get("reference", ""),
        }

    group_techs: set | None = None
    group_meta:  dict | None = None

    if group_id:
        group_techs, group_meta = _load_group_techniques(group_id)
        # group_techs may be None if the group_id was not found — handled below

    techniques = []
    for effective_id, base in seen.items():
        count   = incident_counts.get(effective_id, 0)
        covered = count > 0

        cell = {
            **base,
            "detection_count": count,
            "covered":         covered,
        }

        if group_techs is not None:
            in_scope      = effective_id in group_techs
            cell["in_group_scope"] = in_scope
            cell["group_gap"]      = in_scope and not covered
        else:
            cell["in_group_scope"] = None
            cell["group_gap"]      = None

        techniques.append(cell)

    # Canonical tactic order (ATT&CK kill-chain sequence for cloud)
    TACTIC_ORDER = [
        "Reconnaissance",
        "Resource Development",
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Exfiltration",
        "Impact",
    ]

    # Sort techniques: by tactic kill-chain position, then technique_id
    tactic_rank = {t: i for i, t in enumerate(TACTIC_ORDER)}
    techniques.sort(
        key=lambda x: (
            tactic_rank.get(x["tactic"], 99),
            x["technique_id"],
        )
    )

    # Group by tactic
    by_tactic: dict[str, list] = defaultdict(list)
    tactic_order_seen: list[str] = []
    for cell in techniques:
        tac = cell["tactic"]
        if tac not in tactic_order_seen:
            tactic_order_seen.append(tac)
        by_tactic[tac].append(cell)

    covered_count = sum(1 for t in techniques if t["covered"])
    total_count   = len(techniques)
    coverage_pct  = round(covered_count / total_count * 100, 1) if total_count else 0.0

    result: dict = {
        "techniques":     techniques,
        "by_tactic":      dict(by_tactic),
        "tactic_order":   tactic_order_seen,
        "covered_count":  covered_count,
        "total_count":    total_count,
        "coverage_pct":   coverage_pct,
        "available_groups": _get_all_group_ids(),
    }

    if group_id and group_meta:
        group_scope_techs = [
            t for t in techniques if t.get("in_group_scope")
        ]
        group_covered = [t for t in group_scope_techs if t["covered"]]
        group_gaps    = [t for t in group_scope_techs if t.get("group_gap")]
        g_total       = len(group_scope_techs)
        g_pct         = round(len(group_covered) / g_total * 100, 1) if g_total else 0.0

        result["group"] = {
            "id":          group_meta["id"],
            "aliases":     group_meta.get("aliases", []),
            "origin":      group_meta.get("origin", ""),
            "description": group_meta.get("description", ""),
        }
        result["group_coverage"] = {
            "group_total_techniques": g_total,
            "group_covered":          len(group_covered),
            "group_gaps_count":       len(group_gaps),
            "group_coverage_pct":     g_pct,
        }
        result["gaps"] = group_gaps

    elif group_id and group_meta is None:
        # Unknown group ID — return a helpful error field without raising
        result["group_error"] = (
            f"Group '{group_id}' not found. "
            f"Available: {result['available_groups']}"
        )

    return result
