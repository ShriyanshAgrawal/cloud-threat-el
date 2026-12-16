"""Core Pydantic data models — the contracts between all modules."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class Status(str, Enum):
    PASS  = "PASS"
    FAIL  = "FAIL"
    ERROR = "ERROR"
    NA    = "NA"


class Exposure(BaseModel):
    internet_reachable: bool = False
    exposed_ports: List[int] = Field(default_factory=list)


class CheckResult(BaseModel):
    """
    Output of a single check against a single resource.

    Every check must return at least one CheckResult per resource —
    including PASS results, so compliance % is accurate.
    """
    check_id:          str
    service:           str
    region:            str
    resource_id:       str
    resource_arn:      str = ""
    status:            Status
    severity:          Severity
    cis_control:       str = "TBD"
    cis_section:       str = "TBD"
    title:             str
    evidence:          Dict[str, Any] = Field(default_factory=dict)
    explanation:       str = ""
    remediation_text:  str = ""
    auto_fixable:      bool = False
    fixer_id:          Optional[str] = None
    exposure:          Exposure = Field(default_factory=Exposure)
    tags:              Dict[str, str] = Field(default_factory=dict)
    scan_id:           str = ""
    timestamp:         datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    check_duration_ms: float = 0.0
    error_code:        Optional[str] = None
    # Backward-compat shim — the old /scan route uses these field names
    resource:          str = ""  # filled from resource_id if blank
    type:              str = ""  # filled from service if blank
    issue:             str = ""  # filled from title if blank

    def model_post_init(self, __context: Any) -> None:
        if not self.resource:
            object.__setattr__(self, "resource", self.resource_id)
        if not self.type:
            object.__setattr__(self, "type", self.service)
        if not self.issue:
            object.__setattr__(self, "issue", self.title)


class RiskTier(int, Enum):
    SAFE       = 1
    DISRUPTIVE = 2
    ADVISORY   = 3


class PlanState(str, Enum):
    PLANNED          = "PLANNED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED         = "APPROVED"
    REJECTED         = "REJECTED"
    EXECUTING        = "EXECUTING"
    EXECUTED         = "EXECUTED"
    VERIFIED         = "VERIFIED"
    FAILED_VERIFY    = "FAILED_VERIFY"
    ROLLED_BACK      = "ROLLED_BACK"


class ScanSummary(BaseModel):
    scan_id:    str = Field(default_factory=lambda: str(uuid4()))
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    ended_at:   Optional[datetime] = None
    services:   List[str] = Field(default_factory=list)
    regions:    List[str] = Field(default_factory=list)
    total:      int = 0
    passed:     int = 0
    failed:     int = 0
    errors:     int = 0
    na:         int = 0
    duration_s: float = 0.0
