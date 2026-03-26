from __future__ import annotations

import re

from app.core.types import Evidence, Finding
from app.core.utils import mask_secret, redact_secret_in_line
from app.detectors.base import Detector


class ApiKeyDetector(Detector):
    def __init__(self) -> None:
        # Two dedicated patterns so group indexes stay deterministic.
        self._kv_re = re.compile(
            r"(?i)\b(api[_-]?key|x-api-key|access[_-]?key|client[_-]?id|secret[_-]?key)\b\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{16,})",
            re.IGNORECASE,
        )
        self._header_re = re.compile(
            r"(?i)\bX-API-KEY\b\s*:\s*[\"']?([A-Za-z0-9_\-]{16,})",
            re.IGNORECASE,
        )

    def reset(self) -> None:
        return None

    def process_line(self, *, line: str, line_number: int, filename: str) -> list[Finding]:
        findings: list[Finding] = []

        for match in self._kv_re.finditer(line):
            value = match.group(2).strip()
            masked = mask_secret(value)
            findings.append(
                Finding(
                    finding_type="api_key",
                    severity="High",
                    title="API key exposed in logs",
                    value_masked=masked,
                    confidence=0.75,
                    evidence=Evidence(
                        filename=filename,
                        line_start=line_number,
                        line_end=line_number,
                        matched_fragment=match.group(0)[:200],
                        context=redact_secret_in_line(line[:300], value, masked=masked),
                    ),
                )
            )

        for match in self._header_re.finditer(line):
            value = match.group(1).strip()
            masked = mask_secret(value)
            findings.append(
                Finding(
                    finding_type="api_key",
                    severity="High",
                    title="API key exposed in logs",
                    value_masked=masked,
                    confidence=0.75,
                    evidence=Evidence(
                        filename=filename,
                        line_start=line_number,
                        line_end=line_number,
                        matched_fragment=match.group(0)[:200],
                        context=redact_secret_in_line(line[:300], value, masked=masked),
                    ),
                )
            )
        return findings

