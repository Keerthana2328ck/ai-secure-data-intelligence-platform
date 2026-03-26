from __future__ import annotations

from app.core.config import DEFAULT_THRESHOLDS, FINDING_SEVERITY, MAX_TOTAL_RISK_SCORE, SEVERITY_WEIGHTS
from app.core.types import Finding, RiskBreakdownItem, RiskReport, RiskLevel


def score_risk(findings: list[Finding]) -> RiskReport:
    total = 0.0
    by_type: dict[str, dict[str, float | int]] = {}
    has_critical = any(f.severity == "Critical" for f in findings)

    for f in findings:
        weight = SEVERITY_WEIGHTS.get(f.severity, 0.0)
        total += weight * f.confidence

        t = f.finding_type
        entry = by_type.setdefault(t, {"count": 0, "subtotal": 0.0, "weight": weight})
        entry["count"] = int(entry["count"]) + 1
        entry["subtotal"] = float(entry["subtotal"]) + weight * f.confidence
        entry["weight"] = float(entry["weight"]) if entry["weight"] is not None else weight

    total = min(total, MAX_TOTAL_RISK_SCORE)

    # Policy: if any critical finding exists, the overall risk must be critical.
    final_level: RiskLevel = "Low"
    if has_critical:
        final_level = "Critical"
    elif total >= DEFAULT_THRESHOLDS["Critical"]:
        final_level = "Critical"
    elif total >= DEFAULT_THRESHOLDS["High"]:
        final_level = "High"
    elif total >= DEFAULT_THRESHOLDS["Medium"]:
        final_level = "Medium"

    breakdown: list[RiskBreakdownItem] = []
    for finding_type, info in sorted(by_type.items(), key=lambda kv: kv[0]):
        breakdown.append(
            RiskBreakdownItem(
                finding_type=finding_type,  # type: ignore[arg-type]
                count=int(info["count"]),
                subtotal_risk_score=float(info["subtotal"]),
                weight=float(info["weight"]),
            )
        )

    return RiskReport(
        total_risk_score=round(total, 2),
        final_risk_level=final_level,
        breakdown=breakdown,
    )

