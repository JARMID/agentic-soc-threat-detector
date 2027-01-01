# agentic-soc-threat-detector

Defensive detection-as-code toolkit for validating multi-SIEM rules and replaying synthetic JSONL telemetry. It pairs structured YAML detection rules with Splunk SPL queries, Microsoft Defender XDR / Sentinel KQL queries, a deterministic streaming replay engine, and DevSecOps CI gates.

## Detection pipeline

```mermaid
flowchart LR
    Logs["JSONL Telemetry"] --> Engine["Streaming Replay Engine"]
    Rules["YAML Rules"] --> Validator["Schema & Parity Validator"]
    SPL["Splunk SPL Queries"] --> Validator
    KQL["Defender XDR KQL Queries"] --> Validator
    Validator --> Engine
    Engine --> Single["Single-Event Rules"]
    Engine --> Window["Sliding-Window Rules"]
    Single --> Alerts["JSON / CLI Alerts"]
    Window --> Alerts
```

## MITRE ATT&CK and ATLAS coverage

All rules map to three parent tactics across MITRE ATT&CK and MITRE ATLAS.

| Rule ID | Parent Tactic | MITRE ID | Severity | Evaluation Mode | Splunk / KQL Counterparts |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `auth_brute_force` | Credential Access | `T1110` | high | 5 events / 120s window | `auth_brute_force.spl` / `SigninLogs` |
| `cloud_ssrf_metadata_probe` | Credential Access | `T1552` | critical | Single event | `cloud_ssrf_metadata_probe.spl` / `DeviceNetworkEvents` |
| `ai_agent_tool_loop_anomaly` | Execution | `AML.T0051` | high | 4 events / 60s window | `ai_agent_tool_loop_anomaly.spl` / `CustomAITelemetry_CL` |
| `secret_exfil_egress` | Exfiltration | `T1041` | critical | Single event | `secret_exfil_egress.spl` / `CloudAppEvents` |
| `ci_agent_pat_supply_chain_exfil` | Exfiltration | `T1041` | critical | Single event | `ci_agent_pat_supply_chain_exfil.spl` / `CloudAppEvents` |
| `ai_desktop_telemetry_diff_bypass` | Exfiltration | `T1041` | high | Single event | `ai_desktop_telemetry_diff_bypass.spl` / `DeviceNetworkEvents` |

## Splunk SPL and Defender XDR KQL usage

Each YAML rule in `detections/rules/` has matching queries in `detections/splunk/` and `detections/kql/`.

- Splunk: import any `.spl` file under `detections/splunk/` as a scheduled alert. Each query uses `bin _time`, `stats`, and `where` with parent MITRE tags.
- Microsoft Defender XDR / Sentinel: paste any `.kql` file under `detections/kql/` into Advanced Hunting or Analytics Rules targeting `SigninLogs`, `DeviceNetworkEvents`, `CustomAITelemetry_CL`, or `CloudAppEvents`.

## Quick start and CLI usage

Install in editable mode with developer tools, or run directly with `PYTHONPATH=src`:

```bash
pip install -e ".[dev]"
```

Validate all YAML rules, safe regex constraints, and SIEM file parity:

```bash
PYTHONPATH=src python -m agentic_soc_threat_detector.cli validate --rules detections/rules --json
```

Replay synthetic attack telemetry and print structured JSON alerts:

```bash
PYTHONPATH=src python -m agentic_soc_threat_detector.cli replay \
  --logs fixtures/attack_samples.jsonl \
  --rules detections/rules \
  --json
```

Verify zero false positives against the benign baseline (exits non-zero if any alert fires):

```bash
PYTHONPATH=src python -m agentic_soc_threat_detector.cli replay \
  --logs fixtures/benign_baseline.jsonl \
  --rules detections/rules \
  --fail-on-alert
```

## DevSecOps CI gates

The workflow in `.github/workflows/ci.yml` enforces six checks on every push and pull request:

1. Linting via `ruff check src tests`
2. Static security checks via `bandit -r src`
3. Dependency vulnerability audit via `pip-audit`
4. CycloneDX SBOM export uploaded as a build artifact (`sbom.cdx.json`)
5. Rule schema and multi-SIEM parity check via `cli validate` plus benign baseline check
6. Unit and integration tests via `pytest --cov=agentic_soc_threat_detector --cov-fail-under=85`

## License

MIT License. Copyright (c) 2026 Khalef Abdelmadjid.
