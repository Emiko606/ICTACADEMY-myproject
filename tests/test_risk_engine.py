"""Tests for the centralized risk scoring engine."""

import pytest

from core.models import Classification, Finding, Severity
from core.risk_engine import assess_risk, classify


def make(rule_id: str, severity: Severity, category: str = "test") -> Finding:
    """Create a minimal finding for testing."""
    return Finding(rule_id, rule_id, "description", severity, category)


def test_no_findings_scores_zero() -> None:
    assessment = assess_risk([])
    assert assessment.score == 0
    assert assessment.classification == Classification.LOW


def test_duplicate_rules_are_scored_once() -> None:
    first = make("A", Severity.MEDIUM)
    first.evidence = ["one"]
    second = make("A", Severity.HIGH)
    second.evidence = ["two"]

    assessment = assess_risk([first, second])

    assert len(assessment.findings) == 1
    assert assessment.score == 25
    assert assessment.findings[0].evidence == ["one", "two"]
    assert first.points == 0  # The input was not modified


def test_category_cap() -> None:
    findings = [make(name, Severity.HIGH) for name in ("A", "B", "C")]
    assert assess_risk(findings).score == 45


def test_total_cap_and_contributions_add_up() -> None:
    findings = [make(name, Severity.CRITICAL, name) for name in "ABCD"]
    assessment = assess_risk(findings)
    assert assessment.score == 100
    assert sum(item.points for item in assessment.findings) == 100
    assert assessment.classification == Classification.CRITICAL


def test_info_adds_no_points() -> None:
    assert assess_risk([make("A", Severity.INFO)]).score == 0


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, Classification.LOW),
        (19, Classification.LOW),
        (20, Classification.GUARDED),
        (40, Classification.MODERATE),
        (60, Classification.HIGH),
        (80, Classification.CRITICAL),
        (100, Classification.CRITICAL),
    ],
)
def test_classification_boundaries(score: int, expected: Classification) -> None:
    assert classify(score) == expected


def test_incomplete_analysis_is_mentioned() -> None:
    assessment = assess_risk([], incomplete=True)
    assert any("incomplete" in item for item in assessment.recommendations)