#!/usr/bin/env python3
"""phpMyAdmin detection script.

Single target:
    python3 detect_phpmyadmin.py example.com
    python3 detect_phpmyadmin.py https://example.com

Batch scan from file (results streamed to OUTPUT, progress shown in place):
    python3 detect_phpmyadmin.py -f domains.txt
    python3 detect_phpmyadmin.py -f domains.txt -o results.txt -t 20
"""

from __future__ import annotations

import argparse
import re
import sys
import ssl
import socket
import threading
import time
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
DEFAULT_OUTPUT = "phpmyadmin_results.txt"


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
    """Load one-domain-per-line from a file. Skips blanks and '#' comments, dedupes."""
    seen, ordered = set(), []
    with open(path, "r", encoding="utf-8", errors="ignore") as fp:
        for line in fp:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line not in seen:
                seen.add(line)
                ordered.append(line)
    return ordered


def fmt_elapsed(seconds: float) -> str:
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def render_progress(done: int, total: int, started: float) -> None:
    """Overwrite a single status line on stderr."""
    pct = (done / total * 100.0) if total else 100.0
    elapsed = fmt_elapsed(time.monotonic() - started)
    line = f"\r[Progress] {done}/{total} ({pct:5.1f}%) | Elapsed {elapsed}"
    sys.stderr.write(line.ljust(72))
    sys.stderr.flush()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="detect_phpmyadmin.py",
        description="Detect phpMyAdmin on a single domain or a list of domains read from a file.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("domain", nargs="?", help="A single domain or URL to scan.")
    group.add_argument("-f", "--file", help="Read one domain per line from FILE for batch scanning.")
    parser.add_argument("-o", "--output",
                        help=f"Append results to OUTPUT file (default for batch mode: {DEFAULT_OUTPUT}).")
    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="Concurrent workers for batch scans (default: 10).")
    return parser.parse_args(argv)


def run_single(domain: str, output: str | None) -> int:
    _, finding = scan_one(domain)
    line = format_result(domain, finding)
    print(line)
    if output:
        with open(output, "a", encoding="utf-8") as fp:
            fp.write(line + "\n")
    return 0 if finding else 1


def run_batch(path: str, output: str, threads: int) -> int:
    domains = load_domains_from_file(path)
    total = len(domains)
    if total == 0:
        print(f"[!] no domains found in {path}", file=sys.stderr)
        return 2

    workers = max(1, min(threads, total))
    write_lock = threading.Lock()
    progress_lock = threading.Lock()
    started = time.monotonic()
    done = 0
    found_any = False

    print(f"[*] scanning {total} target(s) with {workers} worker(s); writing to {output}", file=sys.stderr)
    out_fp = open(output, "a", encoding="utf-8")
    try:
        render_progress(0, total, started)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(scan_one, d) for d in domains]
            for future in as_completed(futures):
                domain, finding = future.result()
                line = format_result(domain, finding)
                with write_lock:
                    out_fp.write(line + "\n")
                    out_fp.flush()
                with progress_lock:
                    done += 1
                    if finding:
                        found_any = True
                    render_progress(done, total, started)
        sys.stderr.write("\n")
        sys.stderr.flush()
    finally:
        out_fp.close()

    elapsed = fmt_elapsed(time.monotonic() - started)
    print(f"[*] done: {done}/{total} scanned in {elapsed}; results -> {output}", file=sys.stderr)
    return 0 if found_any else 1


def main(argv: list[str]) -> int:
    args = parse_args(argv[1:])
    if args.file:
        output = args.output or DEFAULT_OUTPUT
        return run_batch(args.file, output, args.threads)
    return run_single(args.domain, args.output)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        sys.stderr.write("\n[!] interrupted\n")
        sys.exit(130)
