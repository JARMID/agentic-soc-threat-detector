"""Command-line interface for rule validation and JSONL log replay."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from agentic_soc_threat_detector.engine import DetectionEngine
from agentic_soc_threat_detector.validator import load_rules, validate_rules_directory


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="agentic-soc",
        description="Validate multi-SIEM detection rules and replay JSONL telemetry.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate",
        help="Validate YAML detection rules and verify Splunk SPL / KQL parity.",
    )
    validate_parser.add_argument(
        "--rules",
        type=Path,
        default=Path("detections/rules"),
        help="Directory containing YAML detection rules.",
    )
    validate_parser.add_argument(
        "--splunk",
        type=Path,
        default=None,
        help="Directory containing Splunk SPL files (defaults to sibling splunk/).",
    )
    validate_parser.add_argument(
        "--kql",
        type=Path,
        default=None,
        help="Directory containing Defender XDR KQL files (defaults to sibling kql/).",
    )
    validate_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit validation report as JSON.",
    )

    replay_parser = subparsers.add_parser(
        "replay",
        help="Replay a JSONL telemetry file against YAML detection rules.",
    )
    replay_parser.add_argument(
        "--logs",
        type=Path,
        required=True,
        help="Path to input JSONL telemetry file.",
    )
    replay_parser.add_argument(
        "--rules",
        type=Path,
        default=Path("detections/rules"),
        help="Directory containing YAML detection rules.",
    )
    replay_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit alerts as JSON.",
    )
    replay_parser.add_argument(
        "--fail-on-alert",
        action="store_true",
        help="Return exit code 2 if one or more alerts fire.",
    )

    return parser


def _cmd_validate(args: argparse.Namespace) -> int:
    report = validate_rules_directory(
        rules_dir=args.rules,
        splunk_dir=args.splunk,
        kql_dir=args.kql,
    )
    if args.as_json:
        print(report.model_dump_json(indent=2))
    else:
        status = "PASS" if report.valid else "FAIL"
        print(f"Validation {status}: checked {report.rules_checked} rule(s).")
        for issue in report.issues:
            print(f"  [{issue.level.upper()}] {issue.rule_file}: {issue.message}")
    return 0 if report.valid else 1


def _cmd_replay(args: argparse.Namespace) -> int:
    if not args.logs.is_file():
        print(f"Error: log file not found: {args.logs}", file=sys.stderr)
        return 1

    try:
        rules = load_rules(args.rules)
        engine = DetectionEngine(rules)
        alerts = engine.replay_jsonl(args.logs)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        output = {
            "rules_loaded": len(rules),
            "alerts_count": len(alerts),
            "alerts": [alert.model_dump(mode="json") for alert in alerts],
        }
        print(json.dumps(output, indent=2))
    else:
        print(f"Replayed {args.logs.name} with {len(rules)} rule(s): {len(alerts)} alert(s).")
        for alert in alerts:
            print(
                f"  [{alert.severity.upper()}] {alert.rule_id} "
                f"({alert.mitre_attack} | {alert.tactic}) count={alert.matched_count}"
            )

    if args.fail_on_alert and alerts:
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a standard process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "validate":
        return _cmd_validate(args)
    return _cmd_replay(args)


if __name__ == "__main__":
    raise SystemExit(main())
