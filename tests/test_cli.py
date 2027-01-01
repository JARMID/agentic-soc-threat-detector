"""CLI exit-code and JSON output verification tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentic_soc_threat_detector.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "detections" / "rules"
ATTACK_FIXTURE = REPO_ROOT / "fixtures" / "attack_samples.jsonl"
BENIGN_FIXTURE = REPO_ROOT / "fixtures" / "benign_baseline.jsonl"


def test_cli_validate_text_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["validate", "--rules", str(RULES_DIR)])
    captured = capsys.readouterr()
    assert code == 0
    assert "Validation PASS: checked 6 rule(s)." in captured.out

    code_json = main(["validate", "--rules", str(RULES_DIR), "--json"])
    captured_json = capsys.readouterr()
    assert code_json == 0
    payload = json.loads(captured_json.out)
    assert payload["valid"] is True
    assert payload["rules_checked"] == 6
    assert payload["issues"] == []


def test_cli_validate_failure_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["validate", "--rules", str(tmp_path / "missing")])
    captured = capsys.readouterr()
    assert code == 1
    assert "Validation FAIL" in captured.out


def test_cli_replay_json_and_text_outputs(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "replay",
            "--logs",
            str(ATTACK_FIXTURE),
            "--rules",
            str(RULES_DIR),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["rules_loaded"] == 6
    assert payload["alerts_count"] == 7
    rule_ids = {item["rule_id"] for item in payload["alerts"]}
    assert rule_ids == {
        "auth_brute_force",
        "cloud_ssrf_metadata_probe",
        "ai_agent_tool_loop_anomaly",
        "secret_exfil_egress",
        "ci_agent_pat_supply_chain_exfil",
        "ai_desktop_telemetry_diff_bypass",
    }

    code_text = main(
        [
            "replay",
            "--logs",
            str(ATTACK_FIXTURE),
            "--rules",
            str(RULES_DIR),
        ]
    )
    captured_text = capsys.readouterr()
    assert code_text == 0
    assert "7 alert(s)" in captured_text.out


def test_cli_replay_fail_on_alert_and_error_handling(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    benign_code = main(
        [
            "replay",
            "--logs",
            str(BENIGN_FIXTURE),
            "--rules",
            str(RULES_DIR),
            "--fail-on-alert",
        ]
    )
    assert benign_code == 0

    attack_code = main(
        [
            "replay",
            "--logs",
            str(ATTACK_FIXTURE),
            "--rules",
            str(RULES_DIR),
            "--fail-on-alert",
        ]
    )
    assert attack_code == 2

    missing_code = main(
        [
            "replay",
            "--logs",
            str(tmp_path / "nope.jsonl"),
            "--rules",
            str(RULES_DIR),
        ]
    )
    captured = capsys.readouterr()
    assert missing_code == 1
    assert "log file not found" in captured.err

    bad_log = tmp_path / "broken.jsonl"
    bad_log.write_text("{broken\n", encoding="utf-8")
    bad_code = main(
        [
            "replay",
            "--logs",
            str(bad_log),
            "--rules",
            str(RULES_DIR),
        ]
    )
    captured_bad = capsys.readouterr()
    assert bad_code == 1
    assert "Malformed telemetry record" in captured_bad.err


def test_cli_module_execution_subprocess() -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "agentic_soc_threat_detector.cli",
            "validate",
            "--rules",
            str(RULES_DIR),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["valid"] is True
    assert data["rules_checked"] == 6
