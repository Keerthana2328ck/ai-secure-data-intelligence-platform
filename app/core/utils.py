from __future__ import annotations


def mask_secret(value: str, keep_start: int = 4, keep_end: int = 2) -> str:
    """
    Mask sensitive values while keeping a short fingerprint for troubleshooting.
    """
    if value is None:
        return ""

    v = value.strip()
    if len(v) <= keep_start + keep_end + 3:
        return "*" * max(6, len(v))

    return f"{v[:keep_start]}...{v[-keep_end:]}"


def redact_secret_in_line(line: str, secret_value: str, masked: str | None = None) -> str:
    """
    Redact a detected secret from a log line to avoid returning raw secrets in API responses.
    """
    if not line or not secret_value:
        return line
    m = masked if masked is not None else mask_secret(secret_value)
    return line.replace(secret_value, m)

