"""Environment-backed application settings."""

from typing import Literal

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
    db_url: str = "sqlite:///mscan.db"
    demo_backend: Literal["aws", "moto"] = "aws"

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
    def allowed_prefixes(self) -> tuple[str, ...]:
        """Return the allowed resource-name prefixes."""
        return _comma_separated(self.allowed_resource_prefixes)

    @property
    def protected_resource_list(self) -> tuple[str, ...]:
        """Return the explicitly protected resource identifiers."""
        return _comma_separated(self.protected_resources)


settings = Settings()
