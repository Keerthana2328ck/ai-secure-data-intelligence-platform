from __future__ import annotations

from app.core.types import FindingType, RiskLevel


SEVERITY_WEIGHTS: dict[RiskLevel, float] = {
    "Low": 10.0,
    "Medium": 40.0,
    "High": 70.0,
    "Critical": 100.0,
}

DEFAULT_THRESHOLDS: dict[RiskLevel, float] = {
    "Critical": 120.0,
    "High": 70.0,
    "Medium": 30.0,
    "Low": 0.0,
}

FINDING_SEVERITY: dict[FindingType, RiskLevel] = {
    "password": "Critical",
    "api_key": "High",
    "token": "High",
    "stack_trace": "Medium",
    "email": "Low",
    "hardcoded_secret": "High",
    "suspicious_pattern": "Medium",
}

# Prevent outliers from dominating score.
MAX_TOTAL_RISK_SCORE: float = 250.0

