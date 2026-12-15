"""Schema, MITRE ID, safe regex, and multi-SIEM parity validation for YAML rules."""

from __future__ import annotations

import re
import re._parser as re_parser
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from agentic_soc_threat_detector.models import DetectionRule, ValidationIssue, ValidationReport

MITRE_ID_PATTERN = re.compile(r"^(?:T\d{4}|AML\.T\d{4})$")
BACKREFERENCE_PATTERN = re.compile(r"\\[1-9]")
MAX_REGEX_LENGTH = 256


def _walk_regex_ast(nodes: Any, *, inside_repeat: bool = False) -> str | None:
    """Recursively inspect parsed regex AST nodes for nested quantifiers and backrefs."""
    repeat_ops = (
        re_parser.MAX_REPEAT,
        re_parser.MIN_REPEAT,
        re_parser.POSSESSIVE_REPEAT,
    )
    for op, av in nodes:
        if op in (re_parser.GROUPREF, re_parser.GROUPREF_EXISTS):
            return "Regex pattern contains backreferences, which are disallowed."
        if op in repeat_ops:
            min_r, max_r, subpattern = av
            is_multi = max_r == re_parser.MAXREPEAT or max_r > 1
            is_variable = min_r != max_r
            if inside_repeat and (is_multi or is_variable):
                return "Regex pattern contains nested quantifiers with ReDoS risk."
            reason = _walk_regex_ast(
                subpattern,
                inside_repeat=(inside_repeat or is_multi or is_variable),
            )
            if reason:
                return reason
            continue
        if op == re_parser.ATOMIC_GROUP:
            reason = _walk_regex_ast(av, inside_repeat=inside_repeat)
            if reason:
                return reason
            continue
        if op == re_parser.SUBPATTERN:
            reason = _walk_regex_ast(av[3], inside_repeat=inside_repeat)
            if reason:
                return reason
            continue
        if op == re_parser.BRANCH:
            if inside_repeat and len(av[1]) > 1:
                return "Regex pattern contains repeated alternation with ReDoS risk."
            for branch in av[1]:
                reason = _walk_regex_ast(branch, inside_repeat=inside_repeat)
                if reason:
                    return reason
            continue
        if op in (re_parser.ASSERT, re_parser.ASSERT_NOT):
            reason = _walk_regex_ast(av[1], inside_repeat=inside_repeat)
            if reason:
                return reason
    return None


def check_safe_regex(pattern: str) -> str | None:
    """Return an error reason if a regex is invalid or unsafe, else None."""
    if not pattern:
        return "Regex pattern must not be empty."
    if len(pattern) > MAX_REGEX_LENGTH:
        return f"Regex pattern exceeds max length of {MAX_REGEX_LENGTH} characters."
    if BACKREFERENCE_PATTERN.search(pattern):
        return "Regex pattern contains backreferences, which are disallowed."
    try:
        parsed = re_parser.parse(pattern)
        ast_issue = _walk_regex_ast(parsed)
        if ast_issue:
            return ast_issue
        re.compile(pattern)
    except re.error as exc:
        return f"Invalid regex syntax: {exc}"
    return None


def _discover_rule_files(rules_dir: Path) -> list[Path]:
    yml_files = list(rules_dir.glob("*.yml"))
    yaml_files = list(rules_dir.glob("*.yaml"))
    return sorted({*yml_files, *yaml_files})


def _check_counterpart_query(
    query_path: Path,
    rule: DetectionRule,
    query_kind: str,
    required_keyword: str,
) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    if not query_path.is_file():
        issues.append(
            ValidationIssue(
                rule_file=f"{rule.id}.yml",
                message=f"Missing {query_kind} counterpart file: {query_path.name}",
            )
        )
        return issues

    content = query_path.read_text(encoding="utf-8").strip()
    if not content:
        issues.append(
            ValidationIssue(
                rule_file=f"{rule.id}.yml",
                message=f"Empty {query_kind} counterpart file: {query_path.name}",
            )
        )
        return issues

    lowered = content.lower()
    if required_keyword not in lowered:
        issues.append(
            ValidationIssue(
                rule_file=f"{rule.id}.yml",
                message=(
                    f"{query_kind} counterpart {query_path.name} missing "
                    f"'{required_keyword}' operator."
                ),
            )
        )
    if rule.mitre_attack not in content:
        issues.append(
            ValidationIssue(
                rule_file=f"{rule.id}.yml",
                message=(
                    f"{query_kind} counterpart {query_path.name} missing "
                    f"MITRE tag '{rule.mitre_attack}'."
                ),
            )
        )
    return issues


def validate_rule_data(
    raw_data: Any,
    rule_path: Path,
    splunk_dir: Path | None = None,
    kql_dir: Path | None = None,
) -> tuple[DetectionRule | None, list[ValidationIssue]]:
    """Validate parsed YAML data against schema, safety, and SIEM parity checks."""
    file_label = rule_path.name
    if not isinstance(raw_data, dict):
        return None, [
            ValidationIssue(rule_file=file_label, message="YAML root document must be a mapping.")
        ]

    try:
        rule = DetectionRule.model_validate(raw_data)
    except ValidationError as exc:
        issues = [
            ValidationIssue(
                rule_file=file_label,
                message=f"Schema error at {'.'.join(str(p) for p in err['loc'])}: {err['msg']}",
            )
            for err in exc.errors()
        ]
        return None, issues

    issues: list[ValidationIssue] = []

    if rule.id != rule_path.stem:
        issues.append(
            ValidationIssue(
                rule_file=file_label,
                message=f"Rule id '{rule.id}' must match filename stem '{rule_path.stem}'.",
            )
        )

    if not MITRE_ID_PATTERN.match(rule.mitre_attack):
        issues.append(
            ValidationIssue(
                rule_file=file_label,
                message=(
                    f"Invalid MITRE ID '{rule.mitre_attack}'. "
                    "Expected parent format T#### or AML.T####."
                ),
            )
        )

    if not rule.match.has_predicates():
        issues.append(
            ValidationIssue(
                rule_file=file_label,
                message="Rule match block must define at least one predicate.",
            )
        )

    if rule.threshold < 1:
        issues.append(
            ValidationIssue(
                rule_file=file_label,
                message="Rule threshold must be >= 1.",
            )
        )
    elif rule.threshold > 1:
        if rule.window_seconds is None or rule.window_seconds <= 0:
            issues.append(
                ValidationIssue(
                    rule_file=file_label,
                    message="Threshold rules (>1) require positive window_seconds.",
                )
            )
        if not rule.group_by:
            issues.append(
                ValidationIssue(
                    rule_file=file_label,
                    message="Threshold rules (>1) require at least one group_by field.",
                )
            )

    if not rule.false_positives:
        issues.append(
            ValidationIssue(
                rule_file=file_label,
                message="Rule must document at least one false_positives note.",
            )
        )

    if not rule.response_playbook:
        issues.append(
            ValidationIssue(
                rule_file=file_label,
                message="Rule must define at least one response_playbook step.",
            )
        )

    for field_name, pattern in rule.match.regex.items():
        regex_error = check_safe_regex(pattern)
        if regex_error is not None:
            issues.append(
                ValidationIssue(
                    rule_file=file_label,
                    message=f"Unsafe regex on field '{field_name}': {regex_error}",
                )
            )

    if splunk_dir is not None:
        issues.extend(
            _check_counterpart_query(
                splunk_dir / f"{rule_path.stem}.spl",
                rule,
                query_kind="Splunk SPL",
                required_keyword="stats",
            )
        )

    if kql_dir is not None:
        issues.extend(
            _check_counterpart_query(
                kql_dir / f"{rule_path.stem}.kql",
                rule,
                query_kind="Defender XDR KQL",
                required_keyword="where",
            )
        )

    return rule, issues


def validate_rules_directory(
    rules_dir: Path,
    splunk_dir: Path | None = None,
    kql_dir: Path | None = None,
) -> ValidationReport:
    """Validate every YAML detection rule in a directory and check SIEM parity."""
    if not rules_dir.is_dir():
        return ValidationReport(
            valid=False,
            rules_checked=0,
            issues=[
                ValidationIssue(
                    rule_file=str(rules_dir),
                    message=f"Rules directory does not exist: {rules_dir}",
                )
            ],
        )

    resolved_splunk = splunk_dir if splunk_dir is not None else rules_dir.parent / "splunk"
    resolved_kql = kql_dir if kql_dir is not None else rules_dir.parent / "kql"

    rule_files = _discover_rule_files(rules_dir)
    if not rule_files:
        return ValidationReport(
            valid=False,
            rules_checked=0,
            issues=[
                ValidationIssue(
                    rule_file=str(rules_dir),
                    message="No YAML rule files found.",
                )
            ],
        )

    all_issues: list[ValidationIssue] = []
    seen_ids: set[str] = set()

    for rule_path in rule_files:
        try:
            raw_data = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            all_issues.append(
                ValidationIssue(
                    rule_file=rule_path.name,
                    message=f"YAML parse error: {exc}",
                )
            )
            continue

        rule, issues = validate_rule_data(
            raw_data=raw_data,
            rule_path=rule_path,
            splunk_dir=resolved_splunk,
            kql_dir=resolved_kql,
        )
        all_issues.extend(issues)
        if rule is not None:
            if rule.id in seen_ids:
                all_issues.append(
                    ValidationIssue(
                        rule_file=rule_path.name,
                        message=f"Duplicate rule id '{rule.id}'.",
                    )
                )
            seen_ids.add(rule.id)

    has_errors = any(issue.level == "error" for issue in all_issues)
    return ValidationReport(
        valid=not has_errors,
        rules_checked=len(rule_files),
        issues=all_issues,
    )


def load_rules(rules_dir: Path) -> list[DetectionRule]:
    """Load all YAML detection rules from a directory for log replay."""
    rule_files = _discover_rule_files(rules_dir)
    if not rule_files:
        raise ValueError(f"No YAML detection rules found in {rules_dir}")

    rules: list[DetectionRule] = []
    for rule_path in rule_files:
        raw_data = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        rule, issues = validate_rule_data(
            raw_data=raw_data,
            rule_path=rule_path,
            splunk_dir=None,
            kql_dir=None,
        )
        if rule is None or issues:
            details = "; ".join(item.message for item in issues)
            raise ValueError(f"Invalid rule file {rule_path.name}: {details}")
        rules.append(rule)
    return rules
