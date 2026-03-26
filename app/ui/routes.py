from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse


router = APIRouter()


@router.get("/")
def index() -> FileResponse:
    ui_root = Path(__file__).resolve().parent
    return FileResponse(ui_root / "index.html")

