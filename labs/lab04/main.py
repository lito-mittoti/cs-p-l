"""CLI utility for Lab 4 (Variant 7): fetch and analyze CVE from NVD API 2.0."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def load_response(path: Path) -> Any:
    """Read a local UTF-8 JSON NVD API response file."""
    return json.loads(path.read_text(encoding="utf-8"))


def build_parser() -> argparse.ArgumentParser:
    """Configure CLI argument parser (--cve and --input)."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Analyze a CVE record from NVD API 2.0 using Variant 7 rule.",
    )
    parser.add_argument("--cve", required=True)
    parser.add_argument("--input", type=Path, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: 0=report, 1=data/network error, 2=invalid args/variant."""
    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not (1 <= VARIANT_NUMBER <= 15)
    ):
        print(
            "Configuration error: VARIANT_NUMBER must be an integer from 1 to 15.",
            file=sys.stderr,
        )
        return 2
    args = build_parser().parse_args(argv)
    if not CVE_PATTERN.fullmatch(args.cve):
        print(f"Invalid CVE format: '{args.cve}'.", file=sys.stderr)
        return 2

    if args.input is not None:
        try:
            payload = load_response(args.input)
        except FileNotFoundError:
            print(f"File read error: file '{args.input}' not found.", file=sys.stderr)
            return 1
        except OSError:
            print(f"File read error: unable to read '{args.input}'.", file=sys.stderr)
            return 1
        except json.JSONDecodeError:
            print("Format error: invalid JSON.", file=sys.stderr)
            return 1
    else:
        try:
            payload = api_client.fetch_response(args.cve)
        except requests.exceptions.Timeout:
            print("Network error: NVD API request timed out.", file=sys.stderr)
            return 1
        except requests.exceptions.ConnectionError:
            print("Network error: failed to connect to NVD API.", file=sys.stderr)
            return 1
        except requests.exceptions.HTTPError as exc:
            code = exc.response.status_code if exc.response is not None else "unknown"
            print(f"HTTP error from NVD API (status {code}).", file=sys.stderr)
            return 1
        except api_client.UnexpectedStatusError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        except (json.JSONDecodeError, requests.exceptions.JSONDecodeError):
            print("Format error: invalid JSON.", file=sys.stderr)
            return 1
        except requests.exceptions.RequestException:
            print("Network error while querying NVD API.", file=sys.stderr)
            return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Data validation error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
