from __future__ import annotations

import os

from fastapi import UploadFile

from app.core.types import AnalyzeResponse, Finding
from app.engine.log_analyzer import LogAnalyzer
from app.engine.log_scanner import iter_lines_text, iter_lines_upload
from app.ai.llm_client import llm_enhance_insights
from app.insights.summarizer import summarize_findings
from app.risk.scorer import score_risk


class AnalyzeService:
    def __init__(self) -> None:
        self._analyzer = LogAnalyzer()

    def analyze(self, *, text: str | None, uploads: list[UploadFile]) -> AnalyzeResponse:
        all_findings: list[Finding] = []
        all_unusual: list[str] = []

        if text and text.strip():
            findings, unusual = self._analyzer.analyze_lines(
                iter_lines_text(text), filename="input_text.txt"
            )
            all_findings.extend(findings)
            all_unusual.extend(unusual)

        for upload in uploads:
            name = upload.filename or "upload"
            _, ext = os.path.splitext(name)
            ext = ext.lower()
            if ext not in {".log", ".txt"}:
                continue

            findings, unusual = self._analyzer.analyze_lines(
                iter_lines_upload(upload), filename=name
            )
            all_findings.extend(findings)
            all_unusual.extend(unusual)

        risk = score_risk(all_findings)
        summary, themes = summarize_findings(findings=all_findings, unusual_behavior=all_unusual)

        # Optional LLM enhancement (off by default).
        findings_payload = [
            {
                "finding_type": f.finding_type,
                "severity": f.severity,
                "title": f.title,
                "value_masked": f.value_masked,
                "confidence": f.confidence,
                "evidence": {
                    "filename": f.evidence.filename,
                    "line_start": f.evidence.line_start,
                    "line_end": f.evidence.line_end,
                    "matched_fragment": f.evidence.matched_fragment,
                },
            }
            for f in all_findings
        ]
        summary, themes, all_unusual = llm_enhance_insights(
            findings_payload=findings_payload,
            summary=summary,
            themes=themes,
            unusual_behavior=all_unusual,
        )

        grouped: dict[str, list[Finding]] = {}
        for f in all_findings:
            grouped.setdefault(f.finding_type, []).append(f)

        # Ensure stable empty sections rather than missing keys.
        for k in [
            "email",
            "password",
            "api_key",
            "token",
            "stack_trace",
            "hardcoded_secret",
            "suspicious_pattern",
        ]:
            grouped.setdefault(k, [])

        return AnalyzeResponse(
            summary=summary,
            themes=themes,
            unusual_behavior=all_unusual,
            findings=grouped,
            risk=risk,
        )

