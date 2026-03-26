from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

FindingType = Literal[
    "email",
    "password",
    "api_key",
    "token",
    "stack_trace",
    "hardcoded_secret",
    "suspicious_pattern",
]

RiskLevel = Literal["Low", "Medium", "High", "Critical"]


class Evidence(BaseModel):
    filename: str
    line_start: int
    line_end: int
    matched_fragment: str = Field(default="")
    context: str = Field(default="")


class Finding(BaseModel):
    finding_type: FindingType
    severity: RiskLevel
    title: str
    value_masked: str | None = None
    confidence: float = Field(ge=0, le=1)
    evidence: Evidence


class RiskBreakdownItem(BaseModel):
    finding_type: FindingType
    count: int
    subtotal_risk_score: float
    weight: float


class RiskReport(BaseModel):
    total_risk_score: float
    final_risk_level: RiskLevel
    breakdown: list[RiskBreakdownItem]


class AnalyzeResponse(BaseModel):
    summary: str
    themes: list[str] = Field(default_factory=list)
    unusual_behavior: list[str] = Field(default_factory=list)
    findings: dict[str, list[Finding]] = Field(default_factory=dict)
    risk: RiskReport

