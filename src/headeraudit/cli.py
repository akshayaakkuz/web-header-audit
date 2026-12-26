"""Command line interface: ``headeraudit FILE...`` or ``headeraudit --url URL``."""

from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request
from typing import List, Optional
from urllib.parse import urlsplit

from .checks import audit
from .model import SEVERITY_RANK, Response
from .parse import ParseError, parse_responses
from .report import RENDERERS, summary

USER_AGENT = "web-header-audit/0.1 (single request; audit of own site)"


def fetch(url: str, timeout: float = 10.0) -> Response:
    """Make ONE GET request and return the final response head."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("URL must start with http:// or https://")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        handle = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as error:  # 4xx/5xx still carry headers worth auditing
        handle = error
    with handle:
        return Response(status=handle.status if hasattr(handle, "status") else handle.code,
                        status_line=f"HTTP {getattr(handle, 'status', '')}",
                        headers=list(handle.headers.items()))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headeraudit",
        description="Audit HTTP security headers, CSP and cookie flags. "
                    "Reads saved `curl -sI` output; only use --url on sites you own or may test.",
    )
    parser.add_argument("files", nargs="*", help="saved response heads (`curl -sI URL > file`), or - for stdin")
    parser.add_argument("--url", action="append", default=[], metavar="URL",
                        help="fetch this URL with a single GET instead of reading a file (repeatable)")
    parser.add_argument("--http", action="store_true",
                        help="the saved responses were served over plain HTTP (skips HTTPS-only checks)")
    parser.add_argument("--format", choices=sorted(RENDERERS), default="text")
    parser.add_argument("--fail-on", choices=["high", "medium", "low"], metavar="SEVERITY",
                        help="exit 1 if any finding is at or above high, medium or low")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.files and not args.url:
        parser.error("give at least one file or --url")

    results = []
    try:
        for path in args.files:
            text = sys.stdin.read() if path == "-" else open(path, encoding="utf-8", errors="replace").read()
            final = parse_responses(text)[-1]  # after redirects, audit the final response
            results.append(summary("stdin" if path == "-" else path, audit(final, https=not args.http)))
        for url in args.url:
            results.append(summary(url, audit(fetch(url), https=url.lower().startswith("https://"))))
    except (OSError, ParseError, ValueError) as error:
        print(f"headeraudit: {error}", file=sys.stderr)
        return 2

    sys.stdout.write(RENDERERS[args.format](results))
    if args.fail_on:
        limit = SEVERITY_RANK[args.fail_on]
        for result in results:
            if any(SEVERITY_RANK[f["severity"]] <= limit for f in result["findings"]):
                return 1
    return 0
