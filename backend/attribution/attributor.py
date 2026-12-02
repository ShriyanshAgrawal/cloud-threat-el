"""
Adversary Attribution Module
-----------------------------
Given a set of observed MITRE ATT&CK technique IDs, rank threat groups
by their behavioral similarity using the Jaccard index.

Jaccard similarity:
    score = |observed ∩ group_techniques| / |observed ∪ group_techniques|

This score measures overlap relative to the combined technique surface.

IMPORTANT DISCLAIMER
--------------------
Attribution is based on behavioral similarity to known group TTPs only.
It is NOT definitive attribution.  Many groups share techniques.
This output should be treated as investigative context, not a verdict.
"""
import json
import os

_GROUPS_FILE = os.path.join(os.path.dirname(__file__), "groups.json")

# Cache the loaded groups so the file is only read once per process.
_GROUPS_CACHE: list | None = None


def _load_groups() -> list:
    global _GROUPS_CACHE
    if _GROUPS_CACHE is None:
        with open(_GROUPS_FILE, "r", encoding="utf-8") as fh:
            _GROUPS_CACHE = json.load(fh)["groups"]
    return _GROUPS_CACHE


def attribute(observed_technique_ids: list[str]) -> dict:
    """
    Rank threat groups by overlap with the observed technique set.

    Parameters
    ----------
    observed_technique_ids : list of MITRE technique ID strings
        e.g. ["T1078", "T1098.001", "T1562.008"]

    Returns
    -------
    dict with keys:
      observed_techniques : deduplicated input list
      ranked_groups       : list of group attribution objects, highest score first
      disclaimer          : attribution disclaimer text
    """
    observed = set(str(t).strip() for t in observed_technique_ids if t)
    if not observed:
        return {
            "observed_techniques": [],
            "ranked_groups": [],
            "disclaimer": _DISCLAIMER,
        }

    groups   = _load_groups()
    results  = []

    for group in groups:
        group_techs = set(group.get("techniques", []))
        if not group_techs:
            continue

        matched  = observed & group_techs
        union    = observed | group_techs
        score    = len(matched) / len(union) if union else 0.0
        missing  = group_techs - observed   # group techniques not yet observed

        results.append({
            "group_id":           group["id"],
            "aliases":            group.get("aliases", []),
            "origin":             group.get("origin", "Unknown"),
            "description":        group.get("description", ""),
            "jaccard_score":      round(score, 4),
            "overlap_pct":        round(score * 100, 1),
            "matched_techniques": sorted(matched),
            "matched_count":      len(matched),
            "total_group_techniques": len(group_techs),
            "missing_techniques": sorted(missing),
        })

    # Sort descending by score, then alphabetically for ties
    results.sort(key=lambda x: (-x["jaccard_score"], x["group_id"]))

    return {
        "observed_techniques": sorted(observed),
        "ranked_groups":       results,
        "disclaimer":          _DISCLAIMER,
    }


def get_group(group_id: str) -> dict | None:
    """Return the raw group definition for a given group ID, or None."""
    for g in _load_groups():
        if g["id"].lower() == group_id.lower():
            return g
    return None


_DISCLAIMER = (
    "Attribution is based on behavioral similarity between observed MITRE "
    "ATT&CK techniques and known threat-group TTPs. "
    "Shared techniques are common across unrelated actors. "
    "This score reflects overlap only — it is NOT definitive attribution "
    "and must not be used as a sole basis for attribution claims."
)
