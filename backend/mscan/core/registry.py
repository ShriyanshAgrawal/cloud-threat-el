"""Check registry — decorator-based registration of security checks."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from mscan.core.models import CheckResult, Severity, Status


@dataclass
class CheckMeta:
    check_id: str
    service: str
    severity: Severity
    scope: str  # "regional" or "global"
    fixer_id: str | None
    fn: Callable


@dataclass
class CheckContext:
    """Passed to every check: holds the session and a shared inventory cache."""

    session: Any
    region: str
    cache: dict[str, Any] = field(default_factory=dict)

    def cached(self, key: str, loader: Callable[[], Any]) -> Any:
        if key not in self.cache:
            self.cache[key] = loader()
        return self.cache[key]


class CheckRegistry:
    def __init__(self) -> None:
        self._checks: dict[str, CheckMeta] = {}

    def register(
        self,
        check_id: str,
        service: str,
        severity: Severity,
        scope: str = "regional",
        fixer_id: str | None = None,
    ) -> Callable:
        def decorator(fn: Callable) -> Callable:
            self._checks[check_id] = CheckMeta(
                check_id=check_id,
                service=service,
                severity=severity,
                scope=scope,
                fixer_id=fixer_id,
                fn=fn,
            )
            return fn

        return decorator

    def list_checks(
        self, services: list[str] | None = None, scope: str | None = None
    ) -> list[CheckMeta]:
        metas = list(self._checks.values())
        if services:
            metas = [m for m in metas if m.service in services]
        if scope:
            metas = [m for m in metas if m.scope == scope]
        return metas

    def run_check(
        self, meta: CheckMeta, ctx: CheckContext, scan_id: str
    ) -> list[CheckResult]:
        results: list[CheckResult] = []
        t0 = time.perf_counter()
        try:
            for result in meta.fn(ctx):
                result.check_id = meta.check_id
                result.service = meta.service
                result.region = ctx.region
                result.scan_id = scan_id
                result.check_duration_ms = round((time.perf_counter() - t0) * 1000, 1)
                if result.auto_fixable and not result.fixer_id and meta.fixer_id:
                    result.fixer_id = meta.fixer_id
                results.append(result)
        except Exception as exc:  # noqa: BLE001
            results.append(
                CheckResult(
                    check_id=meta.check_id,
                    service=meta.service,
                    region=ctx.region,
                    resource_id="unknown",
                    status=Status.ERROR,
                    severity=meta.severity,
                    title=f"{meta.check_id} raised an exception",
                    evidence={"exception": str(exc), "type": type(exc).__name__},
                    explanation=f"Check failed with: {exc}",
                    scan_id=scan_id,
                    error_code=type(exc).__name__,
                    check_duration_ms=round((time.perf_counter() - t0) * 1000, 1),
                )
            )
        return results


# Module-level singleton — imported by all check modules
registry = CheckRegistry()


def check(
    check_id: str,
    service: str,
    severity: Severity,
    scope: str = "regional",
    fixer_id: str | None = None,
) -> Callable:
    return registry.register(
        check_id=check_id,
        service=service,
        severity=severity,
        scope=scope,
        fixer_id=fixer_id,
    )
