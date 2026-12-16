"""Boundary cases that cannot be created in a real or moto account.

AWS does not let you backdate an access key's last-used time, so "unused for 44 days"
versus "46 days" cannot be seeded. These cases run the real check functions against a
hand-built IAM credential report instead. They are ground-truth entries marked
``"source": "synthetic"`` and are reported separately from seeded resources.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from mscan.core.registry import CheckContext, registry

THRESHOLD_DAYS = 45  # CIS: credentials unused for 45 days or more


def _stamp(days: int) -> str:
    # One hour of slack keeps "N days" from flipping to N-1 at the boundary.
    when = datetime.now(UTC) - timedelta(days=days, hours=1)
    return when.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _row(user: str, last_used_days: int | None, created_days: int) -> dict:
    return {
        "user": user,
        "password_enabled": "false",
        "mfa_active": "false",
        "access_key_1_active": "true",
        "access_key_1_last_rotated": _stamp(created_days),
        "access_key_1_last_used_date": (
            _stamp(last_used_days) if last_used_days is not None else "N/A"
        ),
        "access_key_2_active": "false",
    }


# (user, last used N days ago or None, created N days ago, expected, note)
CASES = [
    ("synthetic-key-44d", 44, 200, "PASS", "key last used 44 days ago, just inside"),
    ("synthetic-key-46d", 46, 200, "FAIL", "key last used 46 days ago, just outside"),
    ("synthetic-key-never-46d", None, 46, "FAIL", "never used, created 46 days ago"),
    ("synthetic-key-never-44d", None, 44, "PASS", "never used, created 44 days ago"),
]


def truth_entries() -> list[dict]:
    """Ground-truth entries for the synthetic cases."""
    return [
        {
            "name": user,
            "resource_id": f"{user}/key1",
            "check_id": "iam.unused_credentials",
            "expected_status": expected,
            "category": "near_miss",
            "source": "synthetic",
            "note": note,
        }
        for user, _used, _created, expected, note in CASES
    ]


def run() -> dict[tuple[str, str], str]:
    """Run the real check on the crafted report. Returns {(resource, check): status}."""
    import mscan.checks.iam as iam_checks

    rows = [_row(user, used, created) for user, used, created, _e, _n in CASES]
    meta = next(
        m for m in registry.list_checks() if m.check_id == "iam.unused_credentials"
    )
    ctx = CheckContext(session=None, region="us-east-1")
    ctx.cache["cred_report"] = rows  # the check reads the report through ctx.cached
    assert iam_checks._cred_report(ctx) is rows
    results = registry.run_check(meta, ctx, scan_id="synthetic")
    return {(r.resource_id, r.check_id): r.status.value for r in results}
