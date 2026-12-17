"""Environment-backed application settings."""

from typing import Literal
from urllib.parse import urlparse

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _comma_separated(value: str) -> tuple[str, ...]:
    """Split a comma-separated environment value and discard blank entries."""
    return tuple(part.strip() for part in value.split(",") if part.strip())


class Settings(BaseSettings):
    """Validated configuration loaded from environment variables and ``.env``."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        case_sensitive=False,
        extra="ignore",
    )

    aws_profile: str | None = None
    regions: str = "all"
    allowed_resource_prefixes: str = "mscan-demo-"
    protected_resources: str = ""
    remediator_role_arn: str | None = None
    mfa_serial_number: str | None = None  # MFA device ARN of the AWS_PROFILE user
    remediator_session_seconds: int = 3600  # must not exceed the role's max session
    # Fixers allowed to run against real AWS. Moto mode always allows all of them.
    aws_enabled_fixers: str = (
        "s3_block_public_access,s3_enable_versioning,"
        "s3_enable_default_encryption,s3_enforce_tls_policy,"
        "sg_revoke_open_admin_ports,ebs_enable_default_encryption"
    )
    db_url: str = "sqlite:///mscan.db"
    demo_backend: Literal["aws", "moto"] = "aws"
    moto_endpoint_url: str = "http://127.0.0.1:5001"
    results_dir: str = "eval/results"
    fixture_dir: str | None = None

    @field_validator("moto_endpoint_url")
    @classmethod
    def validate_moto_endpoint(cls, value: str) -> str:
        """Only allow a loopback URL so moto mode can never reach a remote host."""
        host = urlparse(value.strip()).hostname
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("MOTO_ENDPOINT_URL must point at localhost (127.0.0.1)")
        return value.strip().rstrip("/")

    @field_validator("remediator_session_seconds")
    @classmethod
    def validate_session_seconds(cls, value: int) -> int:
        """STS accepts 900 seconds to 12 hours for AssumeRole."""
        if not 900 <= value <= 43200:
            raise ValueError("REMEDIATOR_SESSION_SECONDS must be 900-43200")
        return value

    @field_validator("regions")
    @classmethod
    def validate_regions(cls, value: str) -> str:
        """Accept ``all`` or a non-empty comma-separated region list."""
        normalized = value.strip()
        if normalized.lower() == "all":
            return "all"
        regions = _comma_separated(normalized)
        if not regions:
            raise ValueError("REGIONS must be 'all' or a comma-separated region list")
        return ",".join(regions)

    @property
    def region_list(self) -> tuple[str, ...] | None:
        """Return configured regions, or ``None`` when all regions are requested."""
        if self.regions == "all":
            return None
        return _comma_separated(self.regions)

    @property
    def enabled_fixers(self) -> tuple[str, ...]:
        """Fixers permitted on real AWS (AWS_ENABLED_FIXERS)."""
        return _comma_separated(self.aws_enabled_fixers)

    @property
    def allowed_prefixes(self) -> tuple[str, ...]:
        """Return the allowed resource-name prefixes."""
        return _comma_separated(self.allowed_resource_prefixes)

    @property
    def protected_resource_list(self) -> tuple[str, ...]:
        """Return the explicitly protected resource identifiers."""
        return _comma_separated(self.protected_resources)


settings = Settings()
