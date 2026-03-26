from __future__ import annotations

import re

from app.core.types import Evidence, Finding
from app.core.utils import mask_secret
from app.core.utils import redact_secret_in_line
from app.detectors.base import Detector


class PasswordDetector(Detector):
    def __init__(self) -> None:
        self._patterns: list[re.Pattern[str]] = [
            re.compile(
                r"(?i)\b(password|passwd|pwd)\b\s*[:=]\s*[\"']?([^\s\"',;]{4,})",
                re.IGNORECASE,
            ),
            re.compile(
                r'(?i)"(password|passwd|pwd)"\s*:\s*"([^"]{4,})"',
                re.IGNORECASE,
            ),
        ]

    def reset(self) -> None:
        return None

    def process_line(self, *, line: str, line_number: int, filename: str) -> list[Finding]:
        findings: list[Finding] = []

        for pat in self._patterns:
            for match in pat.finditer(line):
                value = match.group(2).strip()
                masked = mask_secret(value)
                findings.append(
                    Finding(
                        finding_type="password",
                        severity="Critical",
                        title="Password exposed in logs",
                        value_masked=masked,
                        confidence=0.85,
                        evidence=Evidence(
                            filename=filename,
                            line_start=line_number,
                            line_end=line_number,
                            matched_fragment=masked,
                            context=redact_secret_in_line(line[:300], value, masked=masked),
                        ),
                    )
                )
        return findings

