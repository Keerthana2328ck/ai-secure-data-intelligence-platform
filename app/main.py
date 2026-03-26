from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.routes import router as api_router
from app.ui.routes import router as ui_router


app = FastAPI(
    title="AI Secure Data Intelligence Platform",
    version="0.1.0",
)

app.include_router(api_router)
app.include_router(ui_router)

# Serve UI static assets (style + client JS).
static_dir = Path(__file__).resolve().parent / "ui" / "static"
app.mount("/static", StaticFiles(directory=str(static_dir), html=False), name="static")

