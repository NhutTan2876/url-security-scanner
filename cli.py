"""Command-line interface for URL Security Scanner."""

from __future__ import annotations

import argparse
import json
import sys

from url_scanner import format_link_report_text, scan_url


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Multi-layer URL security scanner (heuristics, safe HTTP/HTML check, SSRF guard, RDAP, optional VT/urlscan)."
    )
    parser.add_argument("url", help="URL or text containing a URL to inspect")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run static heuristic and SSRF checks only (no network requests)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full structured report as JSON",
    )
    args = parser.parse_args(argv)

    try:
        report = scan_url(
            args.url,
            fetch_live=not args.offline,
            use_rdap=not args.offline,
            use_vt=not args.offline,
            use_urlscan=not args.offline,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_link_report_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
