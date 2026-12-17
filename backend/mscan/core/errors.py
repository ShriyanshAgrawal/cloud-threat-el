"""Typed exceptions for mscan."""


class MscanError(Exception):
    """Base exception."""


class RemediationError(MscanError):
    """Error in the remediation pipeline."""


class ApprovalError(RemediationError):
    """Action requires an approved, unexpired plan."""


class SafetyError(RemediationError):
    """Safety pre-condition not met (prefix, protected, ignore tag, tier 3)."""


class RemediatorCredentialError(RemediationError):
    """The remediator role could not be assumed (config, MFA or STS failure)."""


class MfaRequiredError(RemediatorCredentialError):
    """No valid remediator session: a (new) MFA code is needed."""


class ScannerIdentityError(MscanError):
    """The scanner session is not the read-only scanner identity."""


class FixerNotEnabledError(SafetyError):
    """The fixer is outside the remediation scope enabled for real AWS."""
