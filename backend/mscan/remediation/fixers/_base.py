"""Base class for all fixers, plus fail-closed AWS reads."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any, TypeVar

from botocore.exceptions import BotoCoreError, ClientError

from mscan.core.errors import MfaRequiredError, RemediationError
from mscan.core.session import end_remediator_session, get_remediator_session

T = TypeVar("T")

# AWS error codes meaning the (temporary) credentials are no longer valid.
EXPIRED_CODES = frozenset(
    {"ExpiredToken", "ExpiredTokenException", "RequestExpired", "TokenRefreshRequired"}
)


class AwsReadError(RemediationError):
    """Reading the current configuration failed for a reason other than "absent"."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


def error_code(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", "Unknown"))
    return type(exc).__name__


def is_expired(exc: BaseException) -> bool:
    return isinstance(exc, ClientError) and error_code(exc) in EXPIRED_CODES


def read_or_absent(call: Callable[[], T], absent_codes: frozenset[str]) -> T | None:
    """Run one AWS read. Return None only if AWS says the setting does not exist.

    Fail closed: AccessDenied, throttling, network errors and anything unexpected
    raise AwsReadError, so no caller can mistake "could not read" for "not set".
    Expired credentials are dropped and raise MfaRequiredError.
    """
    try:
        return call()
    except ClientError as exc:
        code = error_code(exc)
        if code in absent_codes:
            return None
        if code in EXPIRED_CODES:
            end_remediator_session()
            raise MfaRequiredError(
                "AWS reports the remediator credentials expired. Enter a new MFA code."
            ) from None
        raise AwsReadError(
            f"Could not read the current configuration ({code}); nothing was changed.",
            code,
        ) from None
    except BotoCoreError as exc:
        raise AwsReadError(
            f"Could not reach AWS ({type(exc).__name__}); nothing was changed.",
            type(exc).__name__,
        ) from None


class BaseFixer(ABC):
    def __init__(self, finding) -> None:
        self.finding = finding
        self.resource_id = finding.resource_id

    def _client(self, service: str, region: str = "us-east-1"):
        """Return a boto3 client using the REMEDIATOR session."""
        sess = get_remediator_session()
        return sess.client(service, region_name=region)

    def snapshot_problem(self, snapshot: Any) -> str | None:
        """Why a snapshot cannot be trusted for rollback, or None if it is complete.

        Fixers that override this are checked before apply and before rollback.
        """
        return None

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
