"""Defensive multi-SIEM detection validation and log-replay package."""

from agentic_soc_threat_detector.engine import DetectionEngine
from agentic_soc_threat_detector.models import (
    Alert,
    DetectionRule,
    LogEvent,
    MatchSpec,
    ValidationIssue,
    ValidationReport,
)
from agentic_soc_threat_detector.validator import load_rules, validate_rules_directory

__all__ = [
    "Alert",
    "DetectionEngine",
    "DetectionRule",
    "LogEvent",
    "MatchSpec",
    "ValidationIssue",
    "ValidationReport",
    "load_rules",
    "validate_rules_directory",
]
