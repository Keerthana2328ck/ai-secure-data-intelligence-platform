from __future__ import annotations

from collections.abc import Iterator
from typing import AsyncIterator

from fastapi import UploadFile


def iter_lines_text(text: str) -> Iterator[tuple[int, str]]:
    """
    Iterate over lines without loading extra copies. Uses `splitlines()` for simplicity.
    """
    for idx, line in enumerate(text.splitlines(), start=1):
        yield idx, line


def iter_lines_upload(upload_file: UploadFile, encoding: str = "utf-8") -> Iterator[tuple[int, str]]:
    """
    Read the upload file line-by-line using the underlying file handle.
    """
    line_number = 0
    # upload_file.file is a SpooledTemporaryFile-like object with readline()
    while True:
        raw = upload_file.file.readline()
        if not raw:
            break
        line_number += 1
        if isinstance(raw, bytes):
            line = raw.decode(encoding, errors="ignore").rstrip("\r\n")
        else:
            # Some file-like objects may yield str already.
            line = str(raw).rstrip("\r\n")
        yield line_number, line

