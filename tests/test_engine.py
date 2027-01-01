"""Unit and integration tests for the streaming JSONL detection engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agentic_soc_threat_detector.engine import DetectionEngine
from agentic_soc_threat_detector.models import DetectionRule, LogEvent, MatchSpec
from agentic_soc_threat_detector.validator import load_rules

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "detections" / "rules"
ATTACK_FIXTURE = REPO_ROOT / "fixtures" / "attack_samples.jsonl"
BENIGN_FIXTURE = REPO_ROOT / "fixtures" / "benign_baseline.jsonl"


def test_true_positive_alerts_on_attack_samples() -> None:
    rules = load_rules(RULES_DIR)
    engine = DetectionEngine(rules)
    alerts = engine.replay_jsonl(ATTACK_FIXTURE)

    assert len(alerts) == 7

    by_rule = {alert.rule_id: alert for alert in alerts}
    assert set(by_rule) == {
        "auth_brute_force",
        "cloud_ssrf_metadata_probe",
        "ai_agent_tool_loop_anomaly",
        "secret_exfil_egress",
        "ci_agent_pat_supply_chain_exfil",
        "ai_desktop_telemetry_diff_bypass",
    }

    assert by_rule["auth_brute_force"].mitre_attack == "T1110"
    assert by_rule["auth_brute_force"].severity == "high"
    assert by_rule["auth_brute_force"].tactic == "Credential Access"
    assert by_rule["auth_brute_force"].matched_count == 5

    metadata_alerts = [a for a in alerts if a.rule_id == "cloud_ssrf_metadata_probe"]
    assert len(metadata_alerts) == 2
    assert all(a.mitre_attack == "T1552" and a.severity == "critical" for a in metadata_alerts)

    assert by_rule["ai_agent_tool_loop_anomaly"].mitre_attack == "AML.T0051"
    assert by_rule["ai_agent_tool_loop_anomaly"].severity == "high"
    assert by_rule["ai_agent_tool_loop_anomaly"].tactic == "Execution"
    assert by_rule["ai_agent_tool_loop_anomaly"].matched_count == 4

    assert by_rule["secret_exfil_egress"].mitre_attack == "T1041"
    assert by_rule["secret_exfil_egress"].severity == "critical"
    assert by_rule["secret_exfil_egress"].tactic == "Exfiltration"

    assert by_rule["ci_agent_pat_supply_chain_exfil"].mitre_attack == "T1041"
    assert by_rule["ci_agent_pat_supply_chain_exfil"].severity == "critical"
    assert by_rule["ci_agent_pat_supply_chain_exfil"].tactic == "Exfiltration"

    assert by_rule["ai_desktop_telemetry_diff_bypass"].mitre_attack == "T1041"
    assert by_rule["ai_desktop_telemetry_diff_bypass"].severity == "high"
    assert by_rule["ai_desktop_telemetry_diff_bypass"].tactic == "Exfiltration"


def test_zero_false_positives_on_benign_baseline() -> None:
    rules = load_rules(RULES_DIR)
    engine = DetectionEngine(rules)
    alerts = engine.replay_jsonl(BENIGN_FIXTURE)
    assert alerts == []


def test_sliding_window_below_at_and_expired_boundaries() -> None:
    rules = [r for r in load_rules(RULES_DIR) if r.id == "auth_brute_force"]
    engine = DetectionEngine(rules)
    start = datetime(2026, 3, 10, 12, 0, 0, tzinfo=UTC)

    # 4 events inside 120s window: strictly below threshold of 5.
    below_events = [
        LogEvent.model_validate(
            {
                "event_id": f"e-{idx}",
                "timestamp": start + timedelta(seconds=idx * 10),
                "event_type": "auth_login",
                "status": "failure",
                "source_ip": "198.51.100.88",
                "target_account": "admin",
            }
        )
        for idx in range(4)
    ]
    assert engine.replay_events(below_events) == []

    # 5th event arrives at +125s, so e-0 (at +0s) is expired (>120s old): still only 4 active.
    expired_fifth = LogEvent.model_validate(
        {
            "event_id": "e-4",
            "timestamp": start + timedelta(seconds=125),
            "event_type": "auth_login",
            "status": "failure",
            "source_ip": "198.51.100.88",
            "target_account": "admin",
        }
    )
    assert engine.process_event(expired_fifth) == []

    # 6th event at +126s brings active count inside [6s, 126s] to 5 (e-1..e-5): fires once.
    triggering_sixth = LogEvent.model_validate(
        {
            "event_id": "e-5",
            "timestamp": start + timedelta(seconds=126),
            "event_type": "auth_login",
            "status": "failure",
            "source_ip": "198.51.100.88",
            "target_account": "admin",
        }
    )
    alerts = engine.process_event(triggering_sixth)
    assert len(alerts) == 1
    assert alerts[0].matched_count == 5
    assert alerts[0].event_ids == ["e-1", "e-2", "e-3", "e-4", "e-5"]
    assert alerts[0].group_key == {"source_ip": "198.51.100.88", "target_account": "admin"}

    # Post-alert window reset prevents immediate repeat on single follow-up event.
    followup = LogEvent.model_validate(
        {
            "event_id": "e-6",
            "timestamp": start + timedelta(seconds=127),
            "event_type": "auth_login",
            "status": "failure",
            "source_ip": "198.51.100.88",
            "target_account": "admin",
        }
    )
    assert engine.process_event(followup) == []

    engine.reset()
    assert engine.process_event(followup) == []


def test_group_isolation_missing_group_field_and_naive_timestamps() -> None:
    rules = [r for r in load_rules(RULES_DIR) if r.id == "auth_brute_force"]
    engine = DetectionEngine(rules)
    naive_start = datetime(2026, 3, 10, 14, 0, 0)

    # Missing target_account is ignored cleanly.
    incomplete = LogEvent.model_validate(
        {
            "timestamp": naive_start,
            "event_type": "auth_login",
            "status": "failure",
            "source_ip": "198.51.100.99",
        }
    )
    assert engine.process_event(incomplete) == []

    # Separate source IPs do not merge counts.
    events = [
        LogEvent.model_validate(
            {
                "timestamp": naive_start + timedelta(seconds=idx),
                "event_type": "auth_login",
                "status": "failure",
                "source_ip": f"198.51.100.{10 + (idx % 2)}",
                "target_account": "ops",
            }
        )
        for idx in range(8)
    ]
    assert engine.replay_events(events) == []


def test_contains_any_predicate_and_malformed_jsonl(tmp_path: Path) -> None:
    rule = DetectionRule(
        id="contains_rule",
        title="Contains check",
        severity="low",
        tactic="Execution",
        mitre_attack="T1059",
        description="Checks contains_any predicate.",
        match=MatchSpec(
            equals={"event_type": "proc_start"},
            contains_any={"command": ["encoded", "bypass"]},
        ),
        threshold=1,
        false_positives=["Admin scripts."],
        response_playbook=["Inspect process tree."],
    )
    engine = DetectionEngine([rule])

    no_field = LogEvent.model_validate(
        {"timestamp": "2026-03-10T10:00:00Z", "event_type": "proc_start"}
    )
    non_match = LogEvent.model_validate(
        {"timestamp": "2026-03-10T10:00:01Z", "event_type": "proc_start", "command": "status"}
    )
    matched = LogEvent.model_validate(
        {
            "timestamp": "2026-03-10T10:00:02Z",
            "event_type": "proc_start",
            "command": "run ENCODED payload",
        }
    )
    assert engine.process_event(no_field) == []
    assert engine.process_event(non_match) == []
    assert len(engine.process_event(matched)) == 1

    # Blank lines are skipped; malformed JSON raises a clear ValueError.
    bad_log = tmp_path / "bad.jsonl"
    bad_log.write_text("\n{not valid json}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed telemetry record at bad.jsonl:2"):
        engine.replay_jsonl(bad_log)
