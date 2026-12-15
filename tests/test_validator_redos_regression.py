"""Security regression tests for AST-based ReDoS checks and engine validation."""

from __future__ import annotations

import pytest

from agentic_soc_threat_detector.engine import DetectionEngine
from agentic_soc_threat_detector.models import DetectionRule, MatchSpec
from agentic_soc_threat_detector.validator import check_safe_regex


@pytest.mark.parametrize(
    "pattern",
    [
        "((a)+)+",
        "(a{1,10})+",
        "(?:x*y)+",
        "(a|aa)+",
        r"(foo)\1",
        r"(?>((a)+)+b)",
        r"(?:((a)+)+b)++",
        r"(a)(?(1)((a)+)+b|c)",
        r"(a?){30}a{30}",
    ],
)
def test_check_safe_regex_rejects_nested_quantifiers_and_repeated_alternations(
    pattern: str,
) -> None:
    """M2 regression: AST check must reject ReDoS patterns regardless of grouping."""
    issue = check_safe_regex(pattern)
    assert issue is not None


def test_detection_engine_rejects_unsafe_regex_on_direct_init() -> None:
    """M2 regression: DetectionEngine must enforce check_safe_regex outside load_rules."""
    unsafe_rule = DetectionRule(
        id="unsafe_test_rule",
        title="Unsafe Regex Test Rule",
        severity="high",
        mitre_attack="T1059",
        tactic="Execution",
        description="Synthetic rule testing direct init validation.",
        match=MatchSpec(regex={"payload": "((a)+)+"}),
    )
    with pytest.raises(ValueError, match="Unsafe regex"):
        DetectionEngine([unsafe_rule])
