"""Deterministic streaming JSONL log-replay engine for single and windowed rules."""

from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from agentic_soc_threat_detector.models import Alert, DetectionRule, LogEvent
from agentic_soc_threat_detector.validator import check_safe_regex


def _normalize_timestamp(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


WindowKey = tuple[str, tuple[tuple[str, str], ...]]
WindowEntry = tuple[datetime, str]


@dataclass(frozen=True)
class CompiledRule:
    """Detection rule paired with precompiled regular expressions."""

    rule: DetectionRule
    regex_patterns: dict[str, re.Pattern[str]]


class DetectionEngine:
    """Evaluates single-event and sliding-window detection rules over telemetry streams."""

    def __init__(self, rules: Sequence[DetectionRule]) -> None:
        self._compiled_rules: list[CompiledRule] = []
        for rule in rules:
            compiled_map: dict[str, re.Pattern[str]] = {}
            for field_name, pattern in rule.match.regex.items():
                issue = check_safe_regex(pattern)
                if issue:
                    raise ValueError(f"Unsafe regex in rule '{rule.id}' ({field_name}): {issue}")
                compiled_map[field_name] = re.compile(pattern)
            self._compiled_rules.append(CompiledRule(rule=rule, regex_patterns=compiled_map))
        self._windows: dict[WindowKey, deque[WindowEntry]] = defaultdict(deque)

    def reset(self) -> None:
        """Clear accumulated sliding-window state across all rules."""
        self._windows.clear()

    @staticmethod
    def matches_event(compiled: CompiledRule, event: LogEvent) -> bool:
        """Return True if an event satisfies all predicates on a compiled rule."""
        match_spec = compiled.rule.match

        for field_name, expected in match_spec.equals.items():
            if event.get_field(field_name) != expected:
                return False

        for field_name, forbidden in match_spec.not_equals.items():
            if event.get_field(field_name) == forbidden:
                return False

        for field_name, substrings in match_spec.contains_any.items():
            raw_value = event.get_field(field_name)
            if raw_value is None:
                return False
            lowered = str(raw_value).lower()
            if not any(sub.lower() in lowered for sub in substrings):
                return False

        for field_name, pattern in compiled.regex_patterns.items():
            raw_value = event.get_field(field_name)
            if raw_value is None or pattern.search(str(raw_value)) is None:
                return False

        return True

    def process_event(self, event: LogEvent) -> list[Alert]:
        """Evaluate a single telemetry event and return any triggered alerts."""
        event_ts = _normalize_timestamp(event.timestamp)
        event_id = event.event_id or ""
        alerts: list[Alert] = []

        for compiled in self._compiled_rules:
            if not self.matches_event(compiled, event):
                continue

            rule = compiled.rule
            if rule.threshold <= 1:
                alerts.append(
                    Alert(
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        tactic=rule.tactic,
                        mitre_attack=rule.mitre_attack,
                        triggered_at=event_ts,
                        matched_count=1,
                        group_key={},
                        event_ids=[event_id] if event_id else [],
                        summary=f"{rule.title} matched single event.",
                    )
                )
                continue

            group_dict: dict[str, Any] = {}
            missing_group_field = False
            for field_name in rule.group_by:
                value = event.get_field(field_name)
                if value is None:
                    missing_group_field = True
                    break
                group_dict[field_name] = value

            if missing_group_field:
                continue

            window_key = (
                rule.id,
                tuple((k, str(v)) for k, v in group_dict.items()),
            )
            window_entries = self._windows[window_key]
            window_entries.append((event_ts, event_id))

            window_seconds = rule.window_seconds or 0
            # Keep entries inside [event_ts - window_seconds, event_ts] deterministically.
            active_entries = deque(
                entry
                for entry in window_entries
                if 0.0 <= (event_ts - entry[0]).total_seconds() <= float(window_seconds)
            )
            self._windows[window_key] = active_entries

            if len(active_entries) >= rule.threshold:
                matched_ids = [eid for _, eid in active_entries if eid]
                alerts.append(
                    Alert(
                        rule_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        tactic=rule.tactic,
                        mitre_attack=rule.mitre_attack,
                        triggered_at=event_ts,
                        matched_count=len(active_entries),
                        group_key=group_dict,
                        event_ids=matched_ids,
                        summary=(
                            f"{rule.title} reached {len(active_entries)} events "
                            f"within {window_seconds}s."
                        ),
                    )
                )
                active_entries.clear()

        return alerts

    def replay_events(self, events: Iterable[LogEvent]) -> list[Alert]:
        """Process an iterable of parsed LogEvent instances."""
        alerts: list[Alert] = []
        for event in events:
            alerts.extend(self.process_event(event))
        return alerts

    def replay_jsonl(self, log_path: Path) -> list[Alert]:
        """Stream a JSONL telemetry file line by line and return all alerts."""
        alerts: list[Alert] = []
        with log_path.open("r", encoding="utf-8") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    payload = json.loads(stripped)
                    event = LogEvent.model_validate(payload)
                except (json.JSONDecodeError, ValidationError) as exc:
                    raise ValueError(
                        f"Malformed telemetry record at {log_path.name}:{line_number}: {exc}"
                    ) from exc
                alerts.extend(self.process_event(event))
        return alerts
