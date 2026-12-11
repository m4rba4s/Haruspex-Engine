"""Tests for :mod:`scope_scanner.confidence`."""

from __future__ import annotations

import math
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scope_scanner.confidence import (  # noqa: E402
    LEVEL_THRESHOLDS,
    MAX_CONFIDENCE,
    ConfidenceAssessment,
    assess_findings,
)


def _finding(evidence: object, **extra: object) -> dict[str, object]:
    finding: dict[str, object] = {
        "category": "web",
        "title": "Example finding",
        "source": "test-source",
        "evidence": evidence,
    }
    finding.update(extra)
    return finding


class ConfidenceAssessmentTests(unittest.TestCase):
    def test_assessment_is_immutable_and_serializable(self) -> None:
        assessment = ConfidenceAssessment(score=0.5, level="medium", rationale="because")
        self.assertEqual(
            assessment.to_dict(),
            {"score": 0.5, "level": "medium", "rationale": "because"},
        )
        with self.assertRaises(AttributeError):
            assessment.score = 0.9  # type: ignore[misc]

    def test_independent_evidence_is_combined_without_double_counting(self) -> None:
        one = assess_findings([_finding([{"source": "nuclei", "reliability": 0.60}])])
        two = assess_findings(
            [
                _finding(
                    [
                        {"source": "nuclei", "reliability": 0.60},
                        {"source": "nmap", "reliability": 0.40},
                    ]
                )
            ]
        )
        duplicate = assess_findings(
            [
                _finding(
                    [
                        {"source": "nuclei", "reliability": 0.60},
                        {"source": "NUCLEI", "reliability": 0.60},
                    ]
                )
            ]
        )

        key = "web::example finding"
        self.assertAlmostEqual(one[key].score, 0.60, places=4)
        self.assertAlmostEqual(two[key].score, 0.76, places=4)
        self.assertEqual(duplicate[key].score, one[key].score)

    def test_score_is_monotonic_when_independent_evidence_is_added(self) -> None:
        assessments = assess_findings(
            [
                _finding(
                    [
                        {"source": "nuclei", "reliability": 0.40},
                        {"source": "nmap", "reliability": 0.50},
                    ]
                )
            ]
        )
        assessment = assessments["web::example finding"]
        self.assertGreater(assessment.score, 0.40)
        self.assertGreater(assessment.score, 0.50)
        self.assertIn("independent source", assessment.rationale)

    def test_unverified_evidence_is_penalised(self) -> None:
        verified = assess_findings([_finding({"source": "nuclei", "reliability": 0.60}, verified=True)])
        unverified = assess_findings([_finding({"source": "nuclei", "reliability": 0.60}, verified=False)])

        key = "web::example finding"
        self.assertAlmostEqual(verified[key].score, 0.60, places=4)
        self.assertAlmostEqual(unverified[key].score, 0.45, places=4)
        self.assertLess(unverified[key].score, verified[key].score)
        self.assertIn("unverified", unverified[key].rationale)

    def test_provider_confirmation_boosts_confidence(self) -> None:
        ordinary = assess_findings([_finding({"source": "nuclei", "reliability": 0.60})])
        confirmed = assess_findings(
            [
                _finding(
                    {"source": "nuclei", "reliability": 0.60},
                    confirmation="provider-confirmed-candidate",
                )
            ]
        )

        key = "web::example finding"
        self.assertGreater(confirmed[key].score, ordinary[key].score)
        self.assertIn("provider confirmation", confirmed[key].rationale)

    def test_old_or_explicitly_expired_evidence_contributes_no_weight(self) -> None:
        now = datetime.now(UTC)
        old = assess_findings(
            [
                _finding(
                    {
                        "source": "nuclei",
                        "reliability": 0.90,
                        "timestamp": (now - timedelta(days=400)).isoformat(),
                    }
                )
            ]
        )
        expired = assess_findings(
            [
                _finding(
                    {
                        "source": "nuclei",
                        "reliability": 0.90,
                        "expires_at": (now - timedelta(minutes=1)).isoformat(),
                    }
                )
            ]
        )

        key = "web::example finding"
        self.assertEqual(old[key].score, 0.0)
        self.assertEqual(expired[key].score, 0.0)
        self.assertEqual(old[key].level, "low")

    def test_freshness_decay_is_applied(self) -> None:
        now = datetime.now(UTC)
        recent = assess_findings(
            [_finding({"source": "nuclei", "reliability": 0.80, "timestamp": now.isoformat()})]
        )
        older = assess_findings(
            [
                _finding(
                    {
                        "source": "nuclei",
                        "reliability": 0.80,
                        "timestamp": (now - timedelta(days=30)).isoformat(),
                    }
                )
            ]
        )

        key = "web::example finding"
        self.assertLess(older[key].score, recent[key].score)
        self.assertAlmostEqual(older[key].score / recent[key].score, math.exp(-1), places=2)

    def test_normalized_keys_merge_duplicate_findings(self) -> None:
        assessments = assess_findings(
            [
                _finding({"source": "nuclei", "reliability": 0.40}, category=" Web ", title=" Title "),
                _finding({"source": "nmap", "reliability": 0.40}, category="web", title="title"),
            ]
        )
        self.assertEqual(list(assessments), ["web::title"])
        self.assertAlmostEqual(assessments["web::title"].score, 0.64, places=4)

    def test_documented_level_thresholds(self) -> None:
        cases = {
            0.39: "low",
            LEVEL_THRESHOLDS["medium"]: "medium",
            LEVEL_THRESHOLDS["high"]: "high",
            LEVEL_THRESHOLDS["very_high"]: "very_high",
        }
        for reliability, expected_level in cases.items():
            assessments = assess_findings([_finding({"source": "custom", "reliability": reliability})])
            self.assertEqual(assessments["web::example finding"].level, expected_level)

    def test_malformed_findings_are_safe(self) -> None:
        assessments = assess_findings(
            [
                None,
                42,
                "not-a-finding",
                {},
                {"title": "", "evidence": "something"},
                {"title": "No evidence"},
            ]
        )
        self.assertEqual(list(assessments), ["general::no evidence"])
        self.assertEqual(assessments["general::no evidence"].score, 0.0)
        self.assertEqual(assessments["general::no evidence"].level, "low")

    def test_non_finite_values_never_leave_the_valid_range(self) -> None:
        assessments = assess_findings(
            [
                _finding(
                    {
                        "source": "custom",
                        "reliability": float("nan"),
                        "timestamp": "not-a-date",
                    }
                ),
                _finding(
                    {
                        "source": "other",
                        "reliability": 1.0,
                    }
                ),
            ]
        )
        for assessment in assessments.values():
            self.assertTrue(math.isfinite(assessment.score))
            self.assertGreaterEqual(assessment.score, 0.0)
            self.assertLessEqual(assessment.score, MAX_CONFIDENCE)
            self.assertEqual(round(assessment.score, 4), assessment.score)

    def test_confidence_is_capped_at_099(self) -> None:
        assessments = assess_findings(
            [
                _finding(
                    [
                        {"source": "one", "reliability": 1.0},
                        {"source": "two", "reliability": 0.99},
                    ]
                )
            ]
        )
        assessment = assessments["web::example finding"]
        self.assertEqual(assessment.score, MAX_CONFIDENCE)
        self.assertLessEqual(assessment.score, 0.99)
        self.assertIn("capped", assessment.rationale)


if __name__ == "__main__":
    unittest.main()
