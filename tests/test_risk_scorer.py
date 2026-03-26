from app.core.types import Evidence, Finding
from app.risk.scorer import score_risk


def test_risk_scorer_critical_password():
    findings = [
        Finding(
            finding_type="password",
            severity="Critical",
            title="Password exposed in logs",
            value_masked="abcd...ef",
            confidence=1.0,
            evidence=Evidence(
                filename="x.log",
                line_start=1,
                line_end=1,
                matched_fragment="password=abcd",
                context="",
            ),
        )
    ]
    report = score_risk(findings)
    assert report.final_risk_level == "Critical"

