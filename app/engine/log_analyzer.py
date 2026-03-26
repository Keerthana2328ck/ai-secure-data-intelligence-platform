from __future__ import annotations

from collections.abc import Iterable, Iterator

from app.detectors.api_key_detector import ApiKeyDetector
from app.detectors.base import Detector
from app.detectors.email_detector import EmailDetector
from app.detectors.hardcoded_secret_detector import HardcodedSecretDetector
from app.detectors.password_detector import PasswordDetector
from app.detectors.stack_trace_detector import StackTraceDetector
from app.detectors.suspicious_pattern_detector import SuspiciousPatternDetector
from app.detectors.token_detector import TokenDetector
from app.insights.unusual_behavior import UnusualBehaviorDetector

from app.core.types import Finding


class LogAnalyzer:
    def __init__(self, detectors: list[Detector] | None = None) -> None:
        self.detectors: list[Detector] = detectors or [
            EmailDetector(),
            PasswordDetector(),
            ApiKeyDetector(),
            TokenDetector(),
            HardcodedSecretDetector(),
            StackTraceDetector(),
            SuspiciousPatternDetector(),
        ]
        self.behavior_detector = UnusualBehaviorDetector()

    def analyze_lines(
        self, lines: Iterable[tuple[int, str]], *, filename: str
    ) -> tuple[list[Finding], list[str]]:
        findings: list[Finding] = []

        for detector in self.detectors:
            detector.reset()
        self.behavior_detector.reset()

        for line_number, line in lines:
            for detector in self.detectors:
                findings.extend(
                    detector.process_line(line=line, line_number=line_number, filename=filename)
                )
            self.behavior_detector.process_line(line=line, line_number=line_number)

        for detector in self.detectors:
            findings.extend(detector.finalize())

        return findings, self.behavior_detector.finalize()

