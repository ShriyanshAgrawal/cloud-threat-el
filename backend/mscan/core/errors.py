"""Typed exceptions for mscan."""


class MscanError(Exception):
    """Base exception."""


class RemediationError(MscanError):
    """Error in the remediation pipeline."""


class ApprovalError(RemediationError):
    """Action requires an approved, unexpired plan."""


class SafetyError(RemediationError):
    """Safety pre-condition not met (prefix, protected, ignore tag, tier 3)."""
