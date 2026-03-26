from __future__ import annotations

import re

from app.core.types import Evidence, Finding
from app.detectors.base import Detector


class SuspiciousPatternDetector(Detector):
    def __init__(self) -> None:
        self._sql_injection_re = re.compile(
            r"(?i)\b(?:union\s+select|select\s+.+\s+from|or\s+1=1|--\s|/\*\s*).*"
        )
        self._path_traversal_re = re.compile(r"(\.\./|\.\.\\\\|\~\/|\%2e\%2e\/|\%2e\%2e\\)", re.IGNORECASE)
        self._cmd_injection_re = re.compile(
            r"(?i)\b(?:curl|wget|bash|sh|powershell|cmd|nc|netcat)\b.*?(?:;|&&|\||\b-e\b)",
            re.IGNORECASE,
        )
        self._generic_suspicious_separators_re = re.compile(r"(?:;|&&|\|\|)\s*(?:curl|wget|bash|sh|powershell)", re.IGNORECASE)

    def reset(self) -> None:
        return None

    def process_line(self, *, line: str, line_number: int, filename: str) -> list[Finding]:
        findings: list[Finding] = []

        for pat, title, frag_conf in (
            (self._sql_injection_re, "Suspicious SQL pattern in logs", 0.65),
            (self._path_traversal_re, "Path traversal attempt in logs", 0.65),
            (self._cmd_injection_re, "Command injection pattern in logs", 0.65),
            (self._generic_suspicious_separators_re, "Suspicious command execution pattern", 0.6),
        ):
            if pat.search(line):
                findings.append(
                    Finding(
                        finding_type="suspicious_pattern",
                        severity="Medium",
                        title=title,
                        value_masked=None,
                        confidence=frag_conf,
                        evidence=Evidence(
                            filename=filename,
                            line_start=line_number,
                            line_end=line_number,
                            matched_fragment=line[:200],
                            context=line[:300],
                        ),
                    )
                )
        return findings

