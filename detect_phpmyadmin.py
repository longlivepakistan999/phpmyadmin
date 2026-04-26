#!/usr/bin/env python3
"""phpMyAdmin detection script.

Usage:
    python3 detect_phpmyadmin.py <domain>

Examples:
    python3 detect_phpmyadmin.py example.com
    python3 detect_phpmyadmin.py https://example.com
    python3 detect_phpmyadmin.py http://example.com:8080
"""

from __future__ import annotations

import re
import sys
import ssl
import socket
from urllib import request, error
from urllib.parse import urlparse, urlunparse

COMMON_PATHS = [
    "/phpmyadmin/",
    "/phpMyAdmin/",
    "/pma/",
    "/PMA/",
    "/myadmin/",
    "/mysql/",
    "/dbadmin/",
    "/sqlmanager/",
    "/mysqlmanager/",
    "/php-myadmin/",
    "/phpmyadmin2/",
    "/admin/phpmyadmin/",
    "/db/phpmyadmin/",
    "/",
]

INDICATORS = [
    re.compile(rb"phpMyAdmin", re.IGNORECASE),
    re.compile(rb'name=["\']pma_username["\']'),
    re.compile(rb'name=["\']pma_password["\']'),
    re.compile(rb"pmahomme"),
    re.compile(rb"phpmyadmin\.css"),
]

VERSION_PATTERNS = [
    re.compile(rb"phpMyAdmin\s+([\d.]+(?:[-\w]+)?)", re.IGNORECASE),
    re.compile(rb"v(?:ersion)?[\s=:]+([\d.]+(?:[-\w]+)?)[^\d]*phpMyAdmin", re.IGNORECASE),
    re.compile(rb'PMA_VERSION["\']\s*[:=]\s*["\']([\d.]+(?:[-\w]+)?)["\']'),
]

USER_AGENT = "Mozilla/5.0 (compatible; phpMyAdmin-Detector/1.0)"
TIMEOUT = 8


def normalize_targets(raw: str) -> list[str]:
    """Return one or two base URLs to probe (https first, then http if needed)."""
    raw = raw.strip().rstrip("/")
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        return [urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))]
    return [f"https://{raw}", f"http://{raw}"]


def fetch(url: str) -> tuple[int, dict[str, str], bytes] | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
            body = resp.read(200_000)
            return resp.status, dict(resp.headers), body
    except error.HTTPError as exc:
        try:
            body = exc.read(200_000)
        except Exception:
            body = b""
        return exc.code, dict(exc.headers or {}), body
    except (error.URLError, socket.timeout, ConnectionError, ssl.SSLError, OSError):
        return None


def extract_version(body: bytes, headers: dict[str, str]) -> str | None:
    for pattern in VERSION_PATTERNS:
        match = pattern.search(body)
        if match:
            return match.group(1).decode("ascii", errors="ignore")
    powered_by = headers.get("X-Powered-By", "")
    match = re.search(r"phpMyAdmin/([\d.]+)", powered_by, re.IGNORECASE)
    if match:
        return match.group(1)
    return None


def looks_like_phpmyadmin(body: bytes, headers: dict[str, str]) -> bool:
    hits = sum(1 for pat in INDICATORS if pat.search(body))
    if hits >= 1 and re.search(rb"phpMyAdmin", body, re.IGNORECASE):
        return True
    if "phpmyadmin" in headers.get("Set-Cookie", "").lower():
        return True
    if "phpmyadmin" in headers.get("X-Powered-By", "").lower():
        return True
    return False


def detect(target: str) -> dict | None:
    for path in COMMON_PATHS:
        url = target + path
        result = fetch(url)
        if result is None:
            continue
        status, headers, body = result
        if status >= 400 and status not in (401, 403):
            continue
        if looks_like_phpmyadmin(body, headers):
            return {
                "url": url,
                "status": status,
                "version": extract_version(body, headers),
            }
    return None


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"Usage: {argv[0]} <domain>", file=sys.stderr)
        return 2

    for target in normalize_targets(argv[1]):
        finding = detect(target)
        if finding:
            version = finding["version"] or "unknown"
            print(f"[+] phpMyAdmin detected: {finding['url']} (status={finding['status']}, version={version})")
            return 0

    print("[-] phpMyAdmin not detected")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
