"""Typed Pydantic models for detection rules, telemetry events, alerts, and reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]


class MatchSpec(BaseModel):
    """Structured field predicates evaluated against an incoming log event."""

    model_config = ConfigDict(extra="forbid")

    equals: dict[str, Any] = Field(default_factory=dict)
    not_equals: dict[str, Any] = Field(default_factory=dict)
    contains_any: dict[str, list[str]] = Field(default_factory=dict)
    regex: dict[str, str] = Field(default_factory=dict)

    def has_predicates(self) -> bool:
        """Return True when at least one predicate condition is configured."""
        return bool(self.equals or self.not_equals or self.contains_any or self.regex)


class DetectionRule(BaseModel):
    """Structured YAML detection rule definition."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: Severity
    tactic: str = Field(min_length=1)
    mitre_attack: str = Field(min_length=1)
    description: str = Field(min_length=1)
    match: MatchSpec
    threshold: int = 1
    window_seconds: int | None = None
    group_by: list[str] = Field(default_factory=list)
    false_positives: list[str] = Field(default_factory=list)
    response_playbook: list[str] = Field(default_factory=list)

    @field_validator("group_by", mode="before")
    @classmethod
    def _normalize_group_by(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        return value


class LogEvent(BaseModel):
    """Normalized telemetry event parsed from JSONL input."""

    model_config = ConfigDict(extra="allow")

    timestamp: datetime
    event_type: str = Field(min_length=1)
    event_id: str | None = None

    def get_field(self, field_path: str) -> Any:
        """Read a top-level, extra, or dot-delimited nested field from the event."""
        parts = field_path.split(".")
        root_key = parts[0]

        if root_key in self.__class__.model_fields:
            current: Any = getattr(self, root_key)
        elif self.model_extra and root_key in self.model_extra:
            current = self.model_extra[root_key]
        else:
            return None

        for part in parts[1:]:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current


class Alert(BaseModel):
    """Alert produced when an event or sliding window matches a detection rule."""

    rule_id: str
    title: str
    severity: Severity
    tactic: str
    mitre_attack: str
    triggered_at: datetime
    matched_count: int = Field(ge=1)
    group_key: dict[str, Any] = Field(default_factory=dict)
    event_ids: list[str] = Field(default_factory=list)
    summary: str


class ValidationIssue(BaseModel):
    """Single validation finding tied to a rule file."""

    rule_file: str
    level: Literal["error", "warning"] = "error"
    message: str


class ValidationReport(BaseModel):
    """Aggregate result produced by the rule suite validator."""

    valid: bool
    rules_checked: int
    issues: list[ValidationIssue] = Field(default_factory=list)
