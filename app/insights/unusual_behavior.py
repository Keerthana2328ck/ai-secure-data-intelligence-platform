from __future__ import annotations

import re


class UnusualBehaviorDetector:
    def __init__(self) -> None:
        self._failed_login_re = re.compile(
            r"(?i)\b(failed login|invalid password|authentication failed|login failed)\b"
        )
        self._ip_re = re.compile(
            r"(?i)\b(?:from|ip|client_ip|remote_ip)\b[:= ]+(\d{1,3}(?:\.\d{1,3}){3})"
        )

        self.reset()

    def reset(self) -> None:
        self._failed_login_count = 0
        self._ips: dict[str, int] = {}

    def process_line(self, *, line: str, line_number: int) -> None:
        if self._failed_login_re.search(line):
            self._failed_login_count += 1
            m = self._ip_re.search(line)
            if m:
                ip = m.group(1)
                self._ips[ip] = self._ips.get(ip, 0) + 1

    def finalize(self) -> list[str]:
        warnings: list[str] = []
        if self._failed_login_count >= 5:
            top_ip = None
            if self._ips:
                top_ip = sorted(self._ips.items(), key=lambda kv: kv[1], reverse=True)[0][0]
            suffix = f" (top IP: {top_ip})" if top_ip else ""
            warnings.append(f"Multiple failed login attempts detected ({self._failed_login_count}){suffix}")
        return warnings

