from __future__ import annotations

import re

from app.core.types import Evidence, Finding
from app.detectors.base import Detector


class StackTraceDetector(Detector):
    def __init__(self) -> None:
        self._start_markers: list[re.Pattern[str]] = [
            re.compile(r"Traceback \\(most recent call last\\):", re.IGNORECASE),
            re.compile(r"\bStack trace\b", re.IGNORECASE),
            re.compile(r"^\s*(?:Exception|Error|TypeError|ValueError|RuntimeError)\b", re.IGNORECASE),
        ]

        self._continuation_markers: list[re.Pattern[str]] = [
            re.compile(r'^\s*File ".*", line \d+, in .*', re.IGNORECASE),
            re.compile(r"^\s*at\s+.*\(", re.IGNORECASE),
            re.compile(r"^\s*at\s+.*", re.IGNORECASE),
            re.compile(r"^\s*\w+(?:Exception|Error):", re.IGNORECASE),
        ]

        self.reset()

    def reset(self) -> None:
        self._in_trace = False
        self._trace_start_line = 0
        self._trace_first_fragment = ""
        self._trace_last_line = 0
        self._trace_line_count = 0
        self._filename = ""

    def _looks_like_continuation(self, line: str) -> bool:
        if not line.strip():
            return False
        for pat in self._continuation_markers:
            if pat.search(line):
                return True
        # Many stack traces contain indented lines even if they don't match strict patterns.
        return bool(line.startswith(" ") or line.startswith("\t"))

    def _emit_trace(self) -> list[Finding]:
        if not self._in_trace or self._trace_line_count < 3:
            # Too short to be confident.
            self._in_trace = False
            return []

        finding = Finding(
            finding_type="stack_trace",
            severity="Medium",
            title="Error stack trace exposed",
            value_masked=None,
            confidence=min(0.85, 0.4 + 0.05 * self._trace_line_count),
            evidence=Evidence(
                filename=self._filename,
                line_start=self._trace_start_line,
                line_end=self._trace_last_line,
                matched_fragment=self._trace_first_fragment[:200],
                context="(stack trace captured)",
            ),
        )
        return [finding]

    def process_line(self, *, line: str, line_number: int, filename: str) -> list[Finding]:
        findings: list[Finding] = []
        self._filename = filename

        # If a trace is currently open, decide whether to continue it.
        if self._in_trace:
            if self._looks_like_continuation(line):
                self._trace_last_line = line_number
                self._trace_line_count += 1
                return []

            # End condition: a non-continuation line after a reasonable trace.
            if self._trace_line_count >= 3:
                emitted = self._emit_trace()
                findings.extend(emitted)
                self.reset()

                # Re-check current line for a new trace start.
            else:
                self.reset()

        for pat in self._start_markers:
            if pat.search(line):
                self._in_trace = True
                self._trace_start_line = line_number
                self._trace_last_line = line_number
                self._trace_first_fragment = line
                self._trace_line_count = 1
                break

        return findings

    def finalize(self) -> list[Finding]:
        if not self._in_trace:
            return []

        # Emit with whatever we collected. filename can't be set here, so we set it to empty;
        # analyze_service will fill by post-processing.
        finding = Finding(
            finding_type="stack_trace",
            severity="Medium",
            title="Error stack trace exposed",
            value_masked=None,
            confidence=min(0.85, 0.4 + 0.05 * self._trace_line_count),
            evidence=Evidence(
                filename=self._filename,
                line_start=self._trace_start_line,
                line_end=self._trace_last_line,
                matched_fragment=self._trace_first_fragment[:200],
                context="(stack trace captured)",
            ),
        )
        if finding.evidence.line_end - finding.evidence.line_start + 1 >= 3:
            return [finding]
        return []

