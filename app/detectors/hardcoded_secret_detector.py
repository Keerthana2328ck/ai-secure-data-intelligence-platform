from __future__ import annotations

import re

from app.core.types import Evidence, Finding
from app.core.utils import mask_secret, redact_secret_in_line
from app.detectors.base import Detector


class HardcodedSecretDetector(Detector):
    def __init__(self) -> None:
        self._pem_start_re = re.compile(r"-----BEGIN (?:[A-Z ]*?)PRIVATE KEY-----", re.IGNORECASE)
        self._pem_end_re = re.compile(r"-----END (?:[A-Z ]*?)PRIVATE KEY-----", re.IGNORECASE)

        # Common secret env var style (deterministic subset).
        self._aws_secret_re = re.compile(
            r"(?i)\bAWS_SECRET_ACCESS_KEY\b\s*[:=]\s*[\"']?([A-Za-z0-9\/+=]{20,})"
        )
        self._gcp_sa_re = re.compile(
            r"(?i)\bGOOGLE_APPLICATION_CREDENTIALS\b\s*[:=]\s*[\"']?([^\s\"']+)"
        )

        self.reset()

    def reset(self) -> None:
        self._in_pem = False
        self._pem_start_line = 0
        self._pem_end_line = 0
        self._pem_start_fragment = ""
        self._filename = ""

    def _emit_pem(self) -> list[Finding]:
        if not self._in_pem:
            return []

        if self._pem_end_line - self._pem_start_line + 1 < 2:
            self._in_pem = False
            return []

        return [
            Finding(
                finding_type="hardcoded_secret",
                severity="High",
                title="Hardcoded private key exposed",
                value_masked=mask_secret(self._pem_start_fragment)
                if self._pem_start_fragment
                else None,
                confidence=0.9,
                evidence=Evidence(
                    filename=self._filename,
                    line_start=self._pem_start_line,
                    line_end=self._pem_end_line,
                    matched_fragment=self._pem_start_fragment[:200],
                    context="(private key PEM block captured)",
                ),
            )
        ]

    def process_line(self, *, line: str, line_number: int, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        self._filename = filename

        if self._in_pem:
            if self._pem_end_re.search(line):
                self._pem_end_line = line_number
                emitted = self._emit_pem()
                for f in emitted:
                    f.evidence.filename = filename  # type: ignore[misc]
                findings.extend(emitted)
                self.reset()
            else:
                self._pem_end_line = line_number
            return findings

        # Inline secrets on a single line.
        for pat in (self._aws_secret_re, self._gcp_sa_re):
            m = pat.search(line)
            if not m:
                continue

            value = m.group(1).strip()
            masked = mask_secret(value)
            findings.append(
                Finding(
                    finding_type="hardcoded_secret",
                    severity="High",
                    title="Hardcoded secret exposed",
                    value_masked=masked,
                    confidence=0.75,
                    evidence=Evidence(
                        filename=filename,
                        line_start=line_number,
                        line_end=line_number,
                        matched_fragment=masked,
                        context=redact_secret_in_line(line[:300], value, masked=masked),
                    ),
                )
            )

        # PEM block start.
        if self._pem_start_re.search(line):
            self._in_pem = True
            self._pem_start_line = line_number
            self._pem_end_line = line_number
            self._pem_start_fragment = line.strip()

        return findings

    def finalize(self) -> list[Finding]:
        if not self._in_pem:
            return []
        return self._emit_pem()

