"""CLI entry point for Lab 2 (Variant 7): demo (OOP) and analyze subcommands."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from labs.lab02.task1 import run_demo
from labs.lab02.task2 import DEFAULT_MASS_THRESHOLD, analyze_user_activity
from shared.student import GROUP_NAME, VARIANT_NUMBER


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for demo and analyze subcommands."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description=(
            f"Lab 2 (group {GROUP_NAME}, variant {VARIANT_NUMBER}): "
            "OOP account model and User Activity Audit CLI."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "demo",
        help="Run OOP classes demonstration (Task 1).",
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze user activity CSV log (Task 2, Variant 7).",
    )
    analyze_parser.add_argument("--activity-log", type=Path, required=True)
    analyze_parser.add_argument("--after-hours", action="store_true")
    analyze_parser.add_argument("--out-report", type=Path, required=True)
    analyze_parser.add_argument("--log-file", type=Path, default=None)
    analyze_parser.add_argument(
        "--mass-threshold",
        type=int,
        default=DEFAULT_MASS_THRESHOLD,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute selected CLI subcommand and return exit code."""
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        run_demo()
        return 0
    if args.command == "analyze":
        if args.mass_threshold <= 0:
            print(
                "[ERROR] --mass-threshold must be a positive integer.",
                file=sys.stderr,
            )
            return 2
        try:
            analyze_user_activity(
                activity_log=args.activity_log,
                out_report=args.out_report,
                after_hours=args.after_hours,
                log_file=args.log_file,
                mass_threshold=args.mass_threshold,
            )
            return 0
        except (FileNotFoundError, ValueError, OSError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
