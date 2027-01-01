"""Unit tests for rule schema, safe regex, and multi-SIEM parity validation."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agentic_soc_threat_detector.models import DetectionRule, LogEvent
from agentic_soc_threat_detector.validator import (
    check_safe_regex,
    load_rules,
    validate_rule_data,
    validate_rules_directory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "detections" / "rules"
SPLUNK_DIR = REPO_ROOT / "detections" / "splunk"
KQL_DIR = REPO_ROOT / "detections" / "kql"


def _sample_rule_dict(rule_id: str = "sample_rule") -> dict:
    return {
        "id": rule_id,
        "title": "Sample detection rule",
        "severity": "medium",
        "tactic": "Execution",
        "mitre_attack": "T1059",
        "description": "Detects synthetic test events.",
        "match": {"equals": {"event_type": "test_event"}},
        "threshold": 1,
        "false_positives": ["Synthetic unit test traffic."],
        "response_playbook": ["Review event log."],
    }


def test_repo_rules_pass_full_validation_and_siem_parity() -> None:
    report = validate_rules_directory(RULES_DIR, SPLUNK_DIR, KQL_DIR)
    assert report.valid is True
    assert report.rules_checked == 6
    assert report.issues == []

    for rule_file in sorted(RULES_DIR.glob("*.yml")):
        assert (SPLUNK_DIR / f"{rule_file.stem}.spl").is_file()
        assert (KQL_DIR / f"{rule_file.stem}.kql").is_file()


def test_group_by_normalizes_string_and_none() -> None:
    data = _sample_rule_dict()
    data["group_by"] = "source_ip"
    rule = DetectionRule.model_validate(data)
    assert rule.group_by == ["source_ip"]

    data["group_by"] = None
    rule_none = DetectionRule.model_validate(data)
    assert rule_none.group_by == []


def test_log_event_nested_field_lookup() -> None:
    event = LogEvent.model_validate(
        {
            "timestamp": "2026-03-10T10:00:00Z",
            "event_type": "auth_login",
            "actor": {"ip": "198.51.100.7"},
        }
    )
    assert event.get_field("event_type") == "auth_login"
    assert event.get_field("actor.ip") == "198.51.100.7"
    assert event.get_field("actor.missing") is None
    assert event.get_field("unknown_field") is None


@pytest.mark.parametrize(
    ("pattern", "expected_fragment"),
    [
        ("", "must not be empty"),
        ("a" * 260, "exceeds max length"),
        ("(a+)+$", "nested quantifiers"),
        (r"(foo)\1", "backreferences"),
        ("[unclosed", "Invalid regex syntax"),
    ],
)
def test_check_safe_regex_rejects_unsafe_patterns(
    pattern: str, expected_fragment: str
) -> None:
    error = check_safe_regex(pattern)
    assert error is not None
    assert expected_fragment in error


def test_check_safe_regex_accepts_safe_pattern() -> None:
    assert check_safe_regex(r"(?:169\.254\.169\.254|metadata\.google\.internal)") is None


def test_validate_rule_data_catches_invalid_fields(tmp_path: Path) -> None:
    rule_path = tmp_path / "sample_rule.yml"

    # Non-mapping YAML root
    rule, issues = validate_rule_data(["not", "a", "dict"], rule_path)
    assert rule is None
    assert "mapping" in issues[0].message

    # Pydantic schema error
    rule, issues = validate_rule_data({"id": "sample_rule"}, rule_path)
    assert rule is None
    assert any("Schema error" in issue.message for issue in issues)

    # Multiple semantic validation failures in one rule
    bad_data = _sample_rule_dict(rule_id="wrong_stem")
    bad_data["mitre_attack"] = "INVALID-MITRE-ID"
    bad_data["match"] = {}
    bad_data["threshold"] = 3
    bad_data["window_seconds"] = 0
    bad_data["group_by"] = []
    bad_data["false_positives"] = []
    bad_data["response_playbook"] = []
    rule, issues = validate_rule_data(bad_data, rule_path)
    assert rule is not None
    messages = "\n".join(i.message for i in issues)
    assert "must match filename stem" in messages
    assert "Invalid MITRE ID" in messages
    assert "at least one predicate" in messages
    assert "positive window_seconds" in messages
    assert "at least one group_by" in messages
    assert "false_positives" in messages
    assert "response_playbook" in messages

    # Threshold below 1 and unsafe regex
    bad_threshold = _sample_rule_dict()
    bad_threshold["threshold"] = 0
    bad_threshold["match"] = {"regex": {"payload": "(a+)+"}}
    _, issues = validate_rule_data(bad_threshold, rule_path)
    messages = "\n".join(i.message for i in issues)
    assert "threshold must be >= 1" in messages
    assert "Unsafe regex" in messages


def test_validate_rules_directory_edge_cases(tmp_path: Path) -> None:
    # Missing directory
    missing_report = validate_rules_directory(tmp_path / "does_not_exist")
    assert missing_report.valid is False
    assert missing_report.rules_checked == 0

    # Empty directory
    rules_dir = tmp_path / "rules"
    splunk_dir = tmp_path / "splunk"
    kql_dir = tmp_path / "kql"
    rules_dir.mkdir()
    splunk_dir.mkdir()
    kql_dir.mkdir()

    empty_report = validate_rules_directory(rules_dir, splunk_dir, kql_dir)
    assert empty_report.valid is False
    assert "No YAML rule files found" in empty_report.issues[0].message

    # Malformed YAML + counterpart failures
    (rules_dir / "broken.yml").write_text("id: [unterminated", encoding="utf-8")
    (rules_dir / "sample_rule.yml").write_text(
        yaml.safe_dump(_sample_rule_dict("sample_rule")), encoding="utf-8"
    )
    (splunk_dir / "sample_rule.spl").write_text("", encoding="utf-8")
    (kql_dir / "sample_rule.kql").write_text("SigninLogs | take 5", encoding="utf-8")

    report = validate_rules_directory(rules_dir, splunk_dir, kql_dir)
    assert report.valid is False
    assert report.rules_checked == 2
    joined = "\n".join(i.message for i in report.issues)
    assert "YAML parse error" in joined
    assert "Empty Splunk SPL" in joined
    assert "missing 'where'" in joined
    assert "missing MITRE tag" in joined


def test_validate_missing_counterparts_and_duplicate_ids(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    splunk_dir = tmp_path / "splunk"
    kql_dir = tmp_path / "kql"
    rules_dir.mkdir()
    splunk_dir.mkdir()
    kql_dir.mkdir()

    data = _sample_rule_dict("dup_rule")
    (rules_dir / "dup_rule.yml").write_text(yaml.safe_dump(data), encoding="utf-8")
    (rules_dir / "dup_rule.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")

    report = validate_rules_directory(rules_dir, splunk_dir, kql_dir)
    assert report.valid is False
    joined = "\n".join(i.message for i in report.issues)
    assert "Missing Splunk SPL" in joined
    assert "Missing Defender XDR KQL" in joined
    assert "Duplicate rule id" in joined


def test_load_rules_error_paths(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(ValueError, match="No YAML detection rules found"):
        load_rules(empty_dir)

    (empty_dir / "bad.yml").write_text("not_a_valid_rule: true\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid rule file"):
        load_rules(empty_dir)
