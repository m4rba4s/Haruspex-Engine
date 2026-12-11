"""Confidence scoring for ScopeScan findings.

The scorer treats evidence from different sources as independent.  For every
usable source it calculates an adjusted weight and combines the weights with

.. math::

    confidence = 1 - \\prod_i (1 - w_i)

The adjustment is deliberately conservative:

* the source has a documented base reliability;
* evidence freshness is multiplied by ``exp(-age_days / 30)``;
* provider-confirmed evidence receives a small reliability boost;
* explicitly unverified evidence is penalised; and
* the final score is capped at ``0.99``.

Only distinct sources are combined.  Repeating the same source therefore does
not manufacture confidence.

Confidence levels use the following inclusive lower bounds:

``low``
    ``0.0000 <= score < 0.4000``
``medium``
    ``0.4000 <= score < 0.7000``
``high``
    ``0.7000 <= score < 0.9000``
``very_high``
    ``0.9000 <= score <= 0.9900``
"""

from __future__ import annotations

import math
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

__all__ = [
    "ConfidenceAssessment",
    "DEFAULT_SOURCE_RELIABILITY",
    "FRESHNESS_DECAY_DAYS",
    "LEVEL_THRESHOLDS",
    "MAX_CONFIDENCE",
    "MAX_EVIDENCE_AGE_DAYS",
    "PROVIDER_CONFIRMATION_BOOST",
    "SOURCE_RELIABILITY",
    "UNVERIFIED_PENALTY",
    "assess_findings",
]


#: Base reliability for evidence produced by a known source.  Unknown sources
#: use :data:`DEFAULT_SOURCE_RELIABILITY`; callers can still provide an
#: explicit per-evidence reliability value.
SOURCE_RELIABILITY: dict[str, float] = {
    "provider": 0.95,
    "provider-confirmed": 0.95,
    "manual": 0.80,
    "operator": 0.80,
    "nuclei": 0.85,
    "nuclei-http": 0.85,
    "nuclei-https": 0.85,
    "dns-audit": 0.75,
    "tls-audit": 0.75,
    "cloud-audit": 0.70,
    "nmap": 0.65,
    "nikto": 0.60,
    "http": 0.55,
    "web-audit": 0.60,
    "waf-assessment": 0.60,
    "waf-variants": 0.55,
    "network-assessment": 0.60,
}

#: Reliability assigned to a source that is not in :data:`SOURCE_RELIABILITY`.
DEFAULT_SOURCE_RELIABILITY = 0.50

#: Freshness follows exponential decay with this characteristic time in days.
FRESHNESS_DECAY_DAYS = 30.0

#: Evidence older than this many days is expired and contributes no weight.
MAX_EVIDENCE_AGE_DAYS = 365.0

#: Absolute reliability boost for provider-confirmed evidence.
PROVIDER_CONFIRMATION_BOOST = 0.10

#: Multiplier applied to explicitly unverified evidence.
UNVERIFIED_PENALTY = 0.75

#: A finding can never be assigned absolute certainty by this heuristic.
MAX_CONFIDENCE = 0.99

#: Inclusive lower bounds for each confidence level.
LEVEL_THRESHOLDS: dict[str, float] = {
    "low": 0.0,
    "medium": 0.40,
    "high": 0.70,
    "very_high": 0.90,
}

_TIMESTAMP_KEYS = (
    "timestamp",
    "observed_at",
    "observed",
    "detected_at",
    "last_seen",
    "seen_at",
    "created_at",
    "date",
)
_EXPIRY_KEYS = ("expires_at", "expiry", "expiration", "valid_until")
_MAX_AGE_KEYS = ("max_age_days", "ttl_days", "evidence_ttl_days")
_EVIDENCE_COLLECTION_KEYS = ("evidence", "evidence_items", "evidence_records", "observations")


@dataclass(frozen=True, slots=True)
class ConfidenceAssessment:
    """A confidence score, qualitative level, and human-readable rationale."""

    score: float
    level: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of the assessment."""

        return {"score": self.score, "level": self.level, "rationale": self.rationale}


@dataclass(frozen=True, slots=True)
class _Evidence:
    """Calculated evidence contribution used internally by the scorer."""

    source: str
    reliability: float
    age_days: float
    freshness: float
    weight: float
    provider_confirmed: bool
    unverified: bool
    expired: bool


def _text(value: Any) -> str:
    """Return a compact string representation without accepting containers."""

    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (Mapping, Sequence)) and not isinstance(value, (str, bytes, bytearray)):
        return ""
    return str(value).strip()


def _normalized_text(value: Any, default: str = "") -> str:
    """Normalize a key component using Unicode NFKC and collapsed whitespace."""

    text = _text(value)
    if not text:
        return default
    text = unicodedata.normalize("NFKC", text)
    return " ".join(text.split()).casefold()


def _finite_float(value: Any, default: float | None = None) -> float | None:
    """Return a finite float for *value*, or *default*."""

    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(number):
        return default
    return number


def _parse_datetime(value: Any) -> datetime | None:
    """Parse common timestamp representations, returning ``None`` on failure."""

    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime(value.year, value.month, value.day)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            parsed = datetime.fromtimestamp(float(value), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    else:
        text = _text(value)
        if not text:
            return None
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _first_present(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _provider_confirmation(mapping: Mapping[str, Any]) -> bool | None:
    """Return provider-confirmation state, or ``None`` when it is unspecified."""

    for key in ("provider_confirmed", "provider_verified", "provider_confirmation", "confirmed_by_provider"):
        if key not in mapping:
            continue
        value = mapping[key]
        if isinstance(value, str):
            normalized = value.strip().casefold()
            if normalized in {"true", "yes", "1", "confirmed", "verified"}:
                return True
            if "provider-confirmed" in normalized or "provider confirmed" in normalized:
                return True
            if normalized in {"false", "no", "0", "unconfirmed", "unverified"}:
                return False
        else:
            return bool(value)
    for key in ("confirmation", "confirmation_status", "verification_status"):
        if key in mapping:
            value = _normalized_text(mapping[key])
            if "provider-confirmed" in value or "provider confirmed" in value:
                return True
            if "unverified" in value or "not-verified" in value:
                return False
    return None


def _unverified(mapping: Mapping[str, Any]) -> bool | None:
    """Return explicit unverified state, or ``None`` when it is unspecified."""

    for key in ("verified", "validated", "confirmed", "unverified", "verification"):
        if key not in mapping:
            continue
        value = mapping[key]
        if key == "unverified":
            if isinstance(value, str):
                normalized = value.strip().casefold()
                if normalized in {"true", "yes", "1", "unverified"}:
                    return True
                if normalized in {"false", "no", "0", "verified"}:
                    return False
            else:
                return bool(value)
            continue
        if isinstance(value, str):
            normalized = value.strip().casefold().replace("_", "-")
            if normalized in {"false", "no", "0", "unverified", "not-verified", "invalid"}:
                return True
            if normalized in {"true", "yes", "1", "verified", "valid"}:
                return False
        else:
            return not bool(value)
    for key in ("confirmation", "confirmation_status", "verification_status", "status", "state"):
        if key in mapping:
            value = _normalized_text(mapping[key]).replace("_", "-")
            if "unverified" in value or "not-verified" in value or "not validated" in value:
                return True
            if value in {"verified", "validated", "confirmed"}:
                return False
    return None


def _looks_like_evidence_record(value: Mapping[str, Any]) -> bool:
    marker_keys = {
        "source",
        "tool",
        "scanner",
        "text",
        "evidence",
        "url",
        "link",
        "href",
        "timestamp",
        "observed_at",
        "reliability",
        "weight",
        "verified",
        "provider_confirmed",
        "confirmation",
    }
    return bool(marker_keys.intersection(value))


def _records(value: Any, default_source: str = "") -> list[dict[str, Any]]:
    """Convert a supported evidence container into evidence records."""

    if value is None:
        return []
    if isinstance(value, Mapping):
        if _looks_like_evidence_record(value):
            return [dict(value)]
        records: list[dict[str, Any]] = []
        for source, item in sorted(value.items(), key=lambda pair: str(pair[0])):
            if isinstance(item, Mapping):
                record = dict(item)
                record.setdefault("source", source)
            else:
                record = {"source": source, "text": item}
            records.append(record)
        return records
    if isinstance(value, (str, bytes, bytearray)):
        text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
        text = text.strip()
        if not text:
            return []
        text_record: dict[str, Any] = {"text": text}
        normalized = _normalized_text(text)
        if normalized in SOURCE_RELIABILITY and not default_source:
            text_record["source"] = text
        return [text_record]
    if isinstance(value, Iterable):
        records = []
        for item in value:
            if isinstance(item, Mapping):
                records.append(dict(item))
            elif isinstance(item, (str, bytes, bytearray)):
                records.extend(_records(item, default_source))
        return records
    return []


def _source_name(record: Mapping[str, Any], default_source: str) -> str:
    source = _text(_first_present(record, ("source", "tool", "scanner")))
    return source or default_source or "unknown"


def _source_reliability(
    record: Mapping[str, Any],
    parent: Mapping[str, Any],
    source: str,
) -> float:
    explicit = _finite_float(_first_present(record, ("reliability", "source_reliability", "weight")))
    if explicit is None:
        explicit = _finite_float(_first_present(parent, ("reliability", "source_reliability", "weight")))
    if explicit is not None:
        return min(1.0, max(0.0, explicit))
    return SOURCE_RELIABILITY.get(_normalized_text(source), DEFAULT_SOURCE_RELIABILITY)


def _timestamp_for(record: Mapping[str, Any], parent: Mapping[str, Any]) -> datetime | None:
    value = _first_present(record, _TIMESTAMP_KEYS)
    if value is None:
        value = _first_present(parent, _TIMESTAMP_KEYS)
    return _parse_datetime(value)


def _expiry_for(record: Mapping[str, Any], parent: Mapping[str, Any]) -> datetime | None:
    value = _first_present(record, _EXPIRY_KEYS)
    if value is None:
        value = _first_present(parent, _EXPIRY_KEYS)
    return _parse_datetime(value)


def _max_age_for(record: Mapping[str, Any], parent: Mapping[str, Any]) -> float:
    value = _finite_float(_first_present(record, _MAX_AGE_KEYS))
    if value is None:
        value = _finite_float(_first_present(parent, _MAX_AGE_KEYS))
    if value is None or value < 0:
        return MAX_EVIDENCE_AGE_DAYS
    return value


def _age_for(
    record: Mapping[str, Any],
    parent: Mapping[str, Any],
    timestamp: datetime | None,
    now: datetime,
) -> float:
    explicit = _finite_float(_first_present(record, ("age_days",)))
    if explicit is None:
        explicit = _finite_float(_first_present(parent, ("age_days",)))
    if explicit is not None:
        return max(0.0, explicit)
    if timestamp is None:
        return 0.0
    return max(0.0, (now - timestamp).total_seconds() / 86400.0)


def _calculate_evidence(
    record: Mapping[str, Any],
    parent: Mapping[str, Any],
    default_source: str,
    now: datetime,
) -> _Evidence:
    source = _source_name(record, default_source)
    reliability = _source_reliability(record, parent, source)
    timestamp = _timestamp_for(record, parent)
    age_days = _age_for(record, parent, timestamp, now)
    expiry = _expiry_for(record, parent)
    max_age = _max_age_for(record, parent)

    expired = expiry is not None and now >= expiry
    expired = expired or age_days >= max_age
    expired_flag = _first_present(record, ("expired", "is_expired"))
    if expired_flag is None:
        expired_flag = _first_present(parent, ("expired", "is_expired"))
    if isinstance(expired_flag, str):
        expired = expired or expired_flag.strip().casefold() in {"true", "yes", "1", "expired"}
    elif expired_flag is not None:
        expired = expired or bool(expired_flag)
    freshness = math.exp(-age_days / FRESHNESS_DECAY_DAYS)

    provider_state = _provider_confirmation(record)
    if provider_state is None:
        provider_state = _provider_confirmation(parent)
    provider_confirmed = bool(provider_state)

    unverified_state = _unverified(record)
    if unverified_state is None:
        unverified_state = _unverified(parent)
    unverified = bool(unverified_state)

    if expired:
        weight = 0.0
    else:
        adjusted_reliability = reliability
        if provider_confirmed:
            adjusted_reliability = min(1.0, adjusted_reliability + PROVIDER_CONFIRMATION_BOOST)
        weight = adjusted_reliability * freshness
        if unverified:
            weight *= UNVERIFIED_PENALTY
        weight = min(1.0, max(0.0, weight))

    return _Evidence(
        source=source,
        reliability=reliability,
        age_days=age_days,
        freshness=freshness,
        weight=weight,
        provider_confirmed=provider_confirmed,
        unverified=unverified,
        expired=expired,
    )


def _finding_evidence(finding: Mapping[str, Any], now: datetime) -> list[_Evidence]:
    default_source = _text(_first_present(finding, ("source", "tool", "scanner")))
    records: list[dict[str, Any]] = []
    for field_name in _EVIDENCE_COLLECTION_KEYS:
        records.extend(_records(finding.get(field_name), default_source))

    sources_value = finding.get("sources")
    source_records = _records(sources_value, "")
    for record in source_records:
        if not _text(record.get("source")):
            record["source"] = default_source
    records.extend(source_records)

    calculated = [_calculate_evidence(record, finding, default_source, now) for record in records]
    if not calculated:
        return []

    # Only distinct, normalized sources are independent.  If duplicate evidence
    # exists for one source, retain the strongest contribution.
    strongest: dict[str, _Evidence] = {}
    for evidence in calculated:
        source_key = _normalized_text(evidence.source, "unknown")
        previous = strongest.get(source_key)
        if previous is None or evidence.weight > previous.weight:
            strongest[source_key] = evidence
    return sorted(strongest.values(), key=lambda item: (_normalized_text(item.source, "unknown"), item.source))


def _level(score: float) -> str:
    if score < LEVEL_THRESHOLDS["medium"]:
        return "low"
    if score < LEVEL_THRESHOLDS["high"]:
        return "medium"
    if score < LEVEL_THRESHOLDS["very_high"]:
        return "high"
    return "very_high"


def _rationale(evidence: list[_Evidence], score: float, raw_score: float) -> str:
    if not evidence:
        return "No usable evidence was supplied; confidence is 0.0000 (low)."

    details: list[str] = []
    for item in evidence:
        state = " expired" if item.expired else ""
        details.append(
            f"{item.source} (weight {item.weight:.4f}; reliability {item.reliability:.4f}, "
            f"freshness {item.freshness:.4f}, age {item.age_days:.1f} days{state})"
        )

    parts = [f"{len(evidence)} independent source(s): " + "; ".join(details)]
    if any(item.provider_confirmed for item in evidence):
        parts.append(f"provider confirmation added up to {PROVIDER_CONFIRMATION_BOOST:.2f} reliability")
    if any(item.unverified for item in evidence):
        parts.append(f"unverified evidence was multiplied by {UNVERIFIED_PENALTY:.2f}")
    parts.append(f"combined with 1 - product(1 - w) to obtain {raw_score:.4f}")
    if raw_score > MAX_CONFIDENCE:
        parts.append(f"capped at {MAX_CONFIDENCE:.4f}")
    parts.append(f"final confidence {score:.4f}")
    return "; ".join(parts) + "."


def assess_findings(findings: Iterable[Mapping[str, Any]]) -> dict[str, ConfidenceAssessment]:
    """Assess findings and return one assessment per normalized category/title.

    The result key is ``"<normalized category>::<normalized title>"``.  Unicode
    is normalized to NFKC, whitespace is collapsed, and case is ignored.  A
    title is required; malformed entries are ignored rather than producing an
    invalid score.

    Evidence may be a string, a mapping, or a sequence under ``evidence``,
    ``evidence_items``, ``evidence_records``, ``observations``, or ``sources``.
    Evidence records may provide ``source``, ``timestamp``/``observed_at``,
    ``expires_at``, ``reliability``, ``verified``, and ``provider_confirmed``.
    """

    now = datetime.now(UTC)
    if isinstance(findings, Mapping):
        candidate_items: list[Any] = [findings] if "title" in findings else []
    elif findings is None or isinstance(findings, (str, bytes, bytearray)):
        candidate_items = []
    else:
        try:
            candidate_items = list(findings)
        except TypeError:
            candidate_items = []

    grouped: dict[str, list[_Evidence]] = {}
    for finding in candidate_items:
        if not isinstance(finding, Mapping):
            continue
        title = _text(finding.get("title"))
        if not title:
            continue
        category = _normalized_text(finding.get("category"), "general")
        normalized_title = _normalized_text(title)
        if not normalized_title:
            continue
        key = f"{category}::{normalized_title}"
        grouped.setdefault(key, []).extend(_finding_evidence(finding, now))

    assessments: dict[str, ConfidenceAssessment] = {}
    for key in sorted(grouped):
        evidence = grouped[key]
        remaining = 1.0
        for item in evidence:
            remaining *= 1.0 - item.weight
        raw_score = 1.0 - remaining
        if not math.isfinite(raw_score):
            raw_score = 0.0
        score = round(min(MAX_CONFIDENCE, max(0.0, raw_score)), 4)
        assessments[key] = ConfidenceAssessment(
            score=score,
            level=_level(score),
            rationale=_rationale(evidence, score, raw_score),
        )
    return assessments
