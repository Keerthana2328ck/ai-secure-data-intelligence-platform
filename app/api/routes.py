from __future__ import annotations

import os

import anyio
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from fastapi import UploadFile

from app.api.schemas import ErrorResponse
from app.core.types import AnalyzeResponse
from app.services.analyze_service import AnalyzeService


router = APIRouter()
_service = AnalyzeService()


def _is_json_request(request: Request) -> bool:
    content_type = request.headers.get("content-type", "")
    return content_type.startswith("application/json")


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze(request: Request) -> AnalyzeResponse | JSONResponse:
    text: str | None = None
    uploads: list[UploadFile] = []

    if _is_json_request(request):
        body = await request.json()
        if isinstance(body, dict):
            text = body.get("text")
    else:
        form = await request.form()
        # `text` is optional for multipart; `files` is expected as a multi-upload field.
        text = form.get("text")
        maybe_files = form.getlist("files") if hasattr(form, "getlist") else []
        # Avoid brittle isinstance checks across fastapi/starlette versions.
        uploads = [f for f in maybe_files if hasattr(f, "filename") and hasattr(f, "file")]

    if (not text or not str(text).strip()) and not uploads:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(detail="No input provided. Send JSON {text} or multipart {files}.").model_dump(),
        )

    # Enforce file extensions early (service also ignores, but we fail fast).
    bad_files: list[str] = []
    for u in uploads:
        name = u.filename or "upload"
        _, ext = os.path.splitext(name)
        if ext.lower() not in {".log", ".txt"}:
            bad_files.append(name)
    if bad_files:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                detail="Only .log and .txt files are supported.",
                meta={"bad_files": bad_files},
            ).model_dump(),
        )

    analyzed = await anyio.to_thread.run_sync(lambda: _service.analyze(text=text, uploads=uploads))
    return analyzed

