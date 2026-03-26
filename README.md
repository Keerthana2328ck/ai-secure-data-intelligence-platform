# AI Secure Data Intelligence Platform

This project provides a log analysis engine that scans `.log` and `.txt` content for sensitive information and security risks.

## API

`POST /analyze`

- Supports JSON input: `{ "text": "..." }`
- Supports multipart form upload with optional `text` and one or more `files` (must be `.log` or `.txt`)

## Run locally

```bash
uvicorn app.main:app --reload --port 8000
```

Open the UI at:
- `http://localhost:8000/`

Backend endpoint:
- `POST http://localhost:8000/analyze`

