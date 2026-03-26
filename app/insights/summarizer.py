from __future__ import annotations

from app.core.types import Finding


def summarize_findings(*, findings: list[Finding], unusual_behavior: list[str]) -> tuple[str, list[str]]:
    themes: list[str] = []

    if any(f.finding_type == "api_key" for f in findings):
        themes.append("API key exposed in logs")

    if any(f.finding_type == "token" for f in findings):
        themes.append("Authentication token exposed in logs")

    if any(f.finding_type == "password" for f in findings):
        themes.append("Password exposed in logs")

    if any(f.finding_type == "hardcoded_secret" for f in findings):
        themes.append("Hardcoded secret exposed")

    if any(f.finding_type == "stack_trace" for f in findings):
        themes.append("Error stack traces present")

    if any(f.finding_type == "email" for f in findings):
        themes.append("Email addresses exposed")

    if any(f.finding_type == "suspicious_pattern" for f in findings):
        themes.append("Suspicious patterns detected (possible attack attempts)")

    themes = list(dict.fromkeys(themes))  # stable unique

    finding_types = {}
    for f in findings:
        finding_types[f.finding_type] = finding_types.get(f.finding_type, 0) + 1

    findings_summary = ", ".join(
        f"{k}: {v}" for k, v in sorted(finding_types.items(), key=lambda kv: kv[0])
    )
    unusual_summary = "; ".join(unusual_behavior) if unusual_behavior else "None detected"

    summary = (
        "Security scan completed. "
        f"Detected findings -> {findings_summary}. "
        f"Unusual behavior -> {unusual_summary}."
    )

    return summary, themes

