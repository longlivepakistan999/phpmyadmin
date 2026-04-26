#!/usr/bin/env python3
"""phpMyAdmin detection script.

Single target:
    python3 detect_phpmyadmin.py example.com
    python3 detect_phpmyadmin.py https://example.com

Batch scan:
    python3 detect_phpmyadmin.py a.com b.com https://c.com
    python3 detect_phpmyadmin.py -f domains.txt
    cat domains.txt | python3 detect_phpmyadmin.py -f -
    python3 detect_phpmyadmin.py -f domains.txt -t 20 -o results.txt
"""

from __future__ import annotations

import argparse
import re
import sys
import ssl
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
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


def scan_one(domain: str) -> tuple[str, dict | None]:
    """Scan a single domain, trying https then http when no scheme is given."""
    for target in normalize_targets(domain):
        finding = detect(target)
        if finding:
            return domain, finding
    return domain, None


def format_result(domain: str, finding: dict | None) -> str:
    if finding:
        version = finding["version"] or "unknown"
        return f"[+] {domain} -> {finding['url']} (status={finding['status']}, version={version})"
    return f"[-] {domain} -> phpMyAdmin not detected"


def load_domains_from_file(path: str) -> list[str]:
    """Load one-domain-per-line from a file or '-' for stdin. Skips blanks/# comments."""
    stream = sys.stdin if path == "-" else open(path, "r", encoding="utf-8", errors="ignore")
    try:
        domains = []
        for line in stream:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            domains.append(line)
        return domains
    finally:
        if stream is not sys.stdin:
            stream.close()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="detect_phpmyadmin.py",
        description="Detect phpMyAdmin installations on one or many domains.",
    )
    parser.add_argument("domains", nargs="*", help="One or more domains/URLs to scan.")
    parser.add_argument("-f", "--file", help="Read domains from FILE (one per line, '-' for stdin).")
    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="Concurrent workers for batch scans (default: 10).")
    parser.add_argument("-o", "--output", help="Append findings to OUTPUT file as well as printing them.")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv[1:])

    domains: list[str] = list(args.domains)
    if args.file:
        domains.extend(load_domains_from_file(args.file))

    seen, ordered = set(), []
    for domain in domains:
        if domain not in seen:
            seen.add(domain)
            ordered.append(domain)
    domains = ordered

    if not domains:
        print("Usage: detect_phpmyadmin.py [-f FILE] [-t N] [-o OUT] [domain ...]", file=sys.stderr)
        return 2

    out_fp = open(args.output, "a", encoding="utf-8") if args.output else None
    found_any = False
    try:
        if len(domains) == 1:
            domain, finding = scan_one(domains[0])
            line = format_result(domain, finding)
            print(line)
            if out_fp:
                out_fp.write(line + "\n")
            found_any = finding is not None
        else:
            workers = max(1, min(args.threads, len(domains)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(scan_one, d): d for d in domains}
                for future in as_completed(futures):
                    domain, finding = future.result()
                    line = format_result(domain, finding)
                    print(line, flush=True)
                    if out_fp:
                        out_fp.write(line + "\n")
                        out_fp.flush()
                    if finding:
                        found_any = True
    finally:
        if out_fp:
            out_fp.close()

    return 0 if found_any else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        sys.exit(130)
