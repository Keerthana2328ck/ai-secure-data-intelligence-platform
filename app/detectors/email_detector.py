from __future__ import annotations

import re

from app.core.types import Evidence, Finding, RiskLevel
from app.detectors.base import Detector


class EmailDetector(Detector):
    def __init__(self) -> None:
        self._email_re = re.compile(
            r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
            re.IGNORECASE,
        )

    def reset(self) -> None:
        # Stateless detector.
        return None

    def process_line(self, *, line: str, line_number: int, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        for match in self._email_re.finditer(line):
            email = match.group(0)
            findings.append(
                Finding(
                    finding_type="email",
                    severity="Low",
                    title="Email address exposed in logs",
                    value_masked=None,
                    confidence=0.9,
                    evidence=Evidence(
                        filename=filename,
                        line_start=line_number,
                        line_end=line_number,
                        matched_fragment=email,
                        context=line[:300],
                    ),
                )
            )
        return findings

