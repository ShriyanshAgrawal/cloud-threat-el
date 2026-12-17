"""Regression: executor imports and runs the planner's AWS scope guard.

A long-running API once imported a new executor next to an old in-memory planner and
failed with "cannot import name 'ensure_fixer_enabled'". The API now loads both
modules at startup.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

import mscan.core.session as sess
from mscan.core.errors import FixerNotEnabledError

ROOT = Path(__file__).resolve().parents[1]


def test_executor_uses_the_same_guard_as_the_planner() -> None:
    from mscan.remediation import executor, planner

    assert callable(planner.ensure_fixer_enabled)
    assert executor.ensure_fixer_enabled is planner.ensure_fixer_enabled


@pytest.mark.parametrize("action", ["execute", "rollback"])
def test_executor_runs_the_guard_before_anything_else(monkeypatch, action) -> None:
    """On AWS a non-S3 plan stops at the guard: no safety checks, no AWS calls."""
    import mscan.remediation.executor as ex

    monkeypatch.setattr(sess.settings, "demo_backend", "aws")
    plan = NS(
        id="p1",
        fixer_id="sg_revoke_open_admin_ports",
        snapshot_ref="x.json",
        finding_id="f1",
        risk_tier=2,
        state="APPROVED",
    )
    monkeypatch.setattr(ex, "get_plan", lambda plan_id: plan)
    monkeypatch.setattr(ex, "get_result_by_id", lambda fid: NS(id="f1"))

    def must_not_run(*args, **kwargs):
        raise AssertionError("ran past the AWS scope guard")

    for name in (
        "_check_safety",
        "assert_not_ignored",
        "_require_remediator_session",
        "_load_fixer",
    ):
        monkeypatch.setattr(ex, name, must_not_run)

    run = ex.execute_plan if action == "execute" else ex.rollback_plan
    with pytest.raises(FixerNotEnabledError, match="S3 only"):
        run("p1")


def test_moto_mode_passes_the_guard_for_all_fixers(monkeypatch) -> None:
    from mscan.remediation.executor import ensure_fixer_enabled
    from mscan.remediation.fixers import FIXER_REGISTRY

    monkeypatch.setattr(sess.settings, "demo_backend", "moto")
    assert len(FIXER_REGISTRY) == 11
    for fixer_id in FIXER_REGISTRY:
        ensure_fixer_enabled(fixer_id, "RemediationPlan", "p", "BLOCKED", "t")


def test_api_loads_planner_and_executor_at_startup(tmp_path) -> None:
    """A fresh interpreter importing the app has both modules loaded up front."""
    code = (
        "import sys, backend.app; "
        "print('mscan.remediation.executor' in sys.modules, "
        "'mscan.remediation.planner' in sys.modules)"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        cwd=tmp_path,  # no .env here; nothing touches AWS or the real database
        env={
            "PYTHONPATH": f"{ROOT}{';' if sys.platform == 'win32' else ':'}{ROOT / 'backend'}",
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "DB_URL": f"sqlite:///{(tmp_path / 'x.db').as_posix()}",
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "True True"
