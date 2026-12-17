"""Centralized risk scoring.

Rules:
1. Each rule ID is scored once. Repeat matches only add evidence.
2. Each category can contribute at most CATEGORY_SCORE_CAP points.
3. The total score is limited to MAX_SCORE.

The points stored on the findings always add up to the final score.
"""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace

from core.config import (
    CATEGORY_SCORE_CAP,
    CLASSIFICATION_ADVICE,
    CLASSIFICATION_THRESHOLDS,
    MAX_SCORE,
    SEVERITY_POINTS,
)
from core.models import Classification, Finding
from utils.helpers import limit_evidence


@dataclass
class RiskAssessment:
    """The outcome of scoring a list of findings."""

    findings: list[Finding]
    score: int
    classification: Classification
    recommendations: list[str]


def merge_duplicates(findings: Iterable[Finding]) -> list[Finding]:
    """Combine findings that share a rule ID, keeping the highest severity."""
    merged: dict[str, Finding] = {}

    for finding in findings:
        existing = merged.get(finding.rule_id)
        if existing is None:
            # Copy so that the analyzer's original object is never changed
            merged[finding.rule_id] = replace(
                finding, evidence=limit_evidence(finding.evidence), points=0
            )
            continue

        evidence = limit_evidence(existing.evidence + finding.evidence)
        stronger = existing
        if SEVERITY_POINTS[finding.severity] > SEVERITY_POINTS[existing.severity]:
            stronger = finding
        merged[finding.rule_id] = replace(stronger, evidence=evidence, points=0)

    return list(merged.values())


def classify(score: int) -> Classification:
    """Convert a score from 0 to 100 into a risk band."""
    for minimum, classification in CLASSIFICATION_THRESHOLDS:
        if score >= minimum:
            return classification
    raise ValueError(
        f"Score {score!r} is not covered by CLASSIFICATION_THRESHOLDS. "
        "Ensure the thresholds include an entry with minimum=0."
    )


def build_recommendations(
    findings: list[Finding], classification: Classification, incomplete: bool
) -> list[str]:
    """Create a list of unique recommendations, most important first."""
    recommendations = [CLASSIFICATION_ADVICE[classification]]

    if incomplete:
        recommendations.append(
            "The analysis was incomplete. Do not treat the score as evidence "
            "that the file is safe."
        )

    for finding in findings:
        if finding.recommendation and finding.recommendation not in recommendations:
            recommendations.append(finding.recommendation)

    return recommendations


def assess_risk(findings: Iterable[Finding], incomplete: bool = False) -> RiskAssessment:
    """Score findings and return them sorted from most to least severe."""
    ordered = sorted(
        merge_duplicates(findings),
        key=lambda item: (-SEVERITY_POINTS[item.severity], item.rule_id),
    )

    category_totals: dict[str, int] = defaultdict(int)
    score = 0

    for i, finding in enumerate(ordered):
        points = min(
            SEVERITY_POINTS[finding.severity],
            CATEGORY_SCORE_CAP - category_totals[finding.category],
            MAX_SCORE - score,
        )
        ordered[i] = replace(finding, points=points)
        category_totals[finding.category] += points
        score += points

    classification = classify(score)
    return RiskAssessment(
        findings=ordered,
        score=score,
        classification=classification,
        recommendations=build_recommendations(ordered, classification, incomplete),
    )