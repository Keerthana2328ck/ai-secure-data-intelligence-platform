from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AnalyzeTextRequest(BaseModel):
    text: str = Field(..., description="Text content to analyze")


class ErrorResponse(BaseModel):
    detail: str
    meta: dict[str, Any] = Field(default_factory=dict)

