"""Base class for all fixers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from mscan.core.session import get_remediator_session


class BaseFixer(ABC):
    def __init__(self, finding) -> None:
        self.finding = finding
        self.resource_id = finding.resource_id

    def _client(self, service: str, region: str = "us-east-1"):
        """Return a boto3 client using the REMEDIATOR session."""
        sess = get_remediator_session()
        return sess.client(service, region_name=region)

    @abstractmethod
    def plan_diff(self) -> tuple[dict, dict, list[str]]:
        """Return (before, after, blast_radius). No AWS writes."""

    @abstractmethod
    def snapshot_current(self) -> dict[str, Any]:
        """Return the current resource config for snapshotting."""

    @abstractmethod
    def apply(self) -> None:
        """Apply the fix using the remediator session."""

    @abstractmethod
    def verify(self) -> bool:
        """Return True if the resource now passes the check."""

    @abstractmethod
    def rollback(self, snapshot: dict[str, Any]) -> None:
        """Restore the resource to the snapshotted state."""

    @abstractmethod
    def to_terraform(self) -> str:
        """Return a Terraform HCL snippet for this fix."""
