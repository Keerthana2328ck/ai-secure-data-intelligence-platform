from __future__ import annotations

from abc import ABC, abstractmethod

from app.core.types import Finding


class Detector(ABC):
    """
    Line-based detector with optional multi-line state.
    """

    @abstractmethod
    def reset(self) -> None: ...

    @abstractmethod
    def process_line(self, *, line: str, line_number: int, filename: str) -> list[Finding]: ...

    def finalize(self) -> list[Finding]:
        return []

