from __future__ import annotations

import re

from app.core.types import Evidence, Finding
from app.core.utils import mask_secret, redact_secret_in_line
from app.detectors.base import Detector


class TokenDetector(Detector):
    def __init__(self) -> None:
        self._jwt_re = re.compile(
            r"(?i)\bbearer\s+([A-Za-z0-9\-_]+=*\.[A-Za-z0-9\-_]+=*\.[A-Za-z0-9\-_]+=*)",
            re.IGNORECASE,
        )
        self._token_re = re.compile(
            r"(?i)\b(access_token|refresh_token|id_token|token)\b\s*[:=]\s*[\"']?([A-Za-z0-9_\-\.=]{8,})",
            re.IGNORECASE,
        )
        self._query_token_re = re.compile(
            r"(?i)\b(access_token|token|refresh_token)=([A-Za-z0-9_\-\.=]{8,})",
            re.IGNORECASE,
        )

    def reset(self) -> None:
        return None

    def process_line(self, *, line: str, line_number: int, filename: str) -> list[Finding]:
        findings: list[Finding] = []

        for match in self._jwt_re.finditer(line):
            token = match.group(1)
            masked = mask_secret(token)
            findings.append(
                Finding(
                    finding_type="token",
                    severity="High",
                    title="Token exposed in logs",
                    value_masked=masked,
                    confidence=0.85,
                    evidence=Evidence(
                        filename=filename,
                        line_start=line_number,
                        line_end=line_number,
                        matched_fragment=masked,
                        context=redact_secret_in_line(line[:300], token, masked=masked),
                    ),
                )
            )

        for match in self._token_re.finditer(line):
            token = match.group(2)
            masked = mask_secret(token)
            findings.append(
                Finding(
                    finding_type="token",
                    severity="High",
                    title="Token exposed in logs",
                    value_masked=masked,
                    confidence=0.7,
                    evidence=Evidence(
                        filename=filename,
                        line_start=line_number,
                        line_end=line_number,
                        matched_fragment=masked,
                        context=redact_secret_in_line(line[:300], token, masked=masked),
                    ),
                )
            )

        for match in self._query_token_re.finditer(line):
            token = match.group(2)
            masked = mask_secret(token)
            findings.append(
                Finding(
                    finding_type="token",
                    severity="High",
                    title="Token exposed in logs",
                    value_masked=masked,
                    confidence=0.6,
                    evidence=Evidence(
                        filename=filename,
                        line_start=line_number,
                        line_end=line_number,
                        matched_fragment=masked,
                        context=redact_secret_in_line(line[:300], token, masked=masked),
                    ),
                )
            )

        return findings

