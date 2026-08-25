"""
scoring.py
-----------
Turns a list of indicators.Finding objects (from indicators.py and
url_analysis.py) into a single 0-100 threat score and a five-tier
classification.

SCORING MODEL (documented here so it stays inspectable/defensible)
--------------------------------------------------------------------
Each CATEGORY that has at least one finding contributes its fixed weight
(config.CATEGORY_WEIGHTS), capped at config.CATEGORY_CAP -- so a category
with many individual keyword hits can't dominate the score on its own;
what matters most is which DISTINCT categories are present, not how many
keywords matched within one category.

A small bonus is added per additional category beyond the first
(config.MULTI_CATEGORY_BONUS_PER_EXTRA, capped at
config.MULTI_CATEGORY_BONUS_CAP), reflecting that several independent
techniques appearing together in the same message is a stronger signal
than any single technique alone -- this is the same principle real
phishing triage uses: one suspicious word rarely means much, but urgency
language + a credential request + a suspicious link together is a much
stronger signal.

This intentionally means a single harmless keyword match in one category
can never push the score past that category's own capped weight.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from app import config
from app.indicators import Finding


@dataclass
class ScoreBreakdown:
    total_score: int
    classification: str
    category_scores: dict[str, int] = field(default_factory=dict)
    categories_present: list[str] = field(default_factory=list)
    multi_category_bonus: int = 0


def compute_score(findings: list[Finding]) -> ScoreBreakdown:
    by_category: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_category[f.category].append(f)

    category_scores: dict[str, int] = {}
    for category, category_findings in by_category.items():
        weight = config.CATEGORY_WEIGHTS.get(category, 10)
        # Every category present contributes its full weight once,
        # regardless of how many individual findings/keywords fired
        # within it (capped, so no single category ever dominates).
        category_scores[category] = min(weight, config.CATEGORY_CAP)

    base_score = sum(category_scores.values())

    categories_present = list(category_scores.keys())
    extra_categories = max(0, len(categories_present) - 1)
    multi_category_bonus = min(
        extra_categories * config.MULTI_CATEGORY_BONUS_PER_EXTRA,
        config.MULTI_CATEGORY_BONUS_CAP,
    )

    total = min(config.MAX_SCORE, base_score + multi_category_bonus)

    return ScoreBreakdown(
        total_score=total,
        classification=classify_score(total),
        category_scores=category_scores,
        categories_present=categories_present,
        multi_category_bonus=multi_category_bonus,
    )


def classify_score(score: int) -> str:
    for low, high, label in config.CLASSIFICATION_BANDS:
        if low <= score <= high:
            return label
    return config.CLASSIFICATION_BANDS[-1][2]  # defensive fallback
