from __future__ import annotations

import math
import random
import statistics
import time
from collections import Counter
from dataclasses import dataclass

from .models import ModuleResult
from .modules import ScanContext, format_url_host
from .web_audit import AdaptivePolicy, _safe_get


@dataclass(frozen=True, slots=True)
class TimingProfile:
    name: str
    mean_interval: float
    distribution: str
    description: str


PROFILES = {
    "low-and-slow": TimingProfile(
        "low-and-slow",
        0.8,
        "exponential",
        "Long-tailed inter-arrival intervals with sub-second cap for lab execution",
    ),
    "periodic": TimingProfile("periodic", 0.25, "constant", "Near-fixed beacon interval with small jitter"),
    "burst": TimingProfile("burst", 0.05, "alternating", "Alternating fast and slow intervals"),
    "jittered": TimingProfile("jittered", 0.2, "lognormal", "Lognormal timing with heavy jitter"),
}


def generate_schedule(profile: str, count: int, seed: int = 1337) -> list[float]:
    definition = PROFILES[profile]
    rng = random.Random(seed)  # nosec B311
    schedule = []
    for index in range(count):
        if definition.distribution == "exponential":
            interval = min(2.0, max(0.05, rng.expovariate(1 / definition.mean_interval)))
        elif definition.distribution == "constant":
            interval = max(0.01, definition.mean_interval + rng.uniform(-0.01, 0.01))
        elif definition.distribution == "alternating":
            interval = 0.01 if index % 2 == 0 else 0.4
        else:
            interval = min(2.0, rng.lognormvariate(math.log(definition.mean_interval), 0.5))
        schedule.append(interval)
    return schedule


def _percentile(values: list[float], quantile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _lag1_autocorrelation(values: list[float]) -> float:
    if len(values) < 3:
        return 0.0
    left = values[:-1]
    right = values[1:]
    mean_left = statistics.fmean(left)
    mean_right = statistics.fmean(right)
    numerator = sum((a - mean_left) * (b - mean_right) for a, b in zip(left, right, strict=False))
    denominator_left = sum((a - mean_left) ** 2 for a in left)
    denominator_right = sum((b - mean_right) ** 2 for b in right)
    denominator = math.sqrt(denominator_left * denominator_right)
    return numerator / denominator if denominator else 0.0


def _entropy(values: list[float]) -> float:
    if not values:
        return 0.0
    minimum, maximum = min(values), max(values)
    if minimum == maximum:
        return 0.0
    buckets = [min(7, int((value - minimum) / (maximum - minimum) * 8)) for value in values]
    counts = Counter(buckets)
    total = len(values)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def temporal_metrics(values: list[float]) -> dict[str, float]:
    if not values:
        return {"count": 0, "mean": 0, "stddev": 0, "cv": 0, "p50": 0, "p95": 0, "lag1": 0, "entropy": 0}
    mean = statistics.fmean(values)
    stddev = statistics.stdev(values) if len(values) > 1 else 0.0
    return {
        "count": len(values),
        "mean": mean,
        "stddev": stddev,
        "cv": stddev / mean if mean else 0.0,
        "p50": _percentile(values, 0.50),
        "p95": _percentile(values, 0.95),
        "lag1": _lag1_autocorrelation(values),
        "entropy": _entropy(values),
    }


def run_apt_simulation(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="apt-simulation")
    started = time.monotonic()
    if not context.active:
        result.finish("skipped", summary="APT temporal simulation requires explicit --active")
        return result
    count = {"quick": 6, "standard": 12, "deep": 24}[context.profile]
    url = f"https://{format_url_host(context.target)}/health"
    observations = []
    for profile in PROFILES:
        # Each timing experiment receives its own bounded request budget.
        policy = AdaptivePolicy(base_delay=0, jitter=0, max_requests=count + 2)
        schedule = generate_schedule(profile, count)
        intervals = []
        statuses = []
        for interval in schedule:
            if time.monotonic() - started >= context.timeout:
                break
            time.sleep(interval)
            response = _safe_get(url, context, policy, min(10, context.timeout))
            status = response.get("status", 0)
            statuses.append(status)
            intervals.append(interval)
        metrics = temporal_metrics(intervals)
        observations.append(
            {
                "profile": profile,
                "description": PROFILES[profile].description,
                "statuses": statuses,
                "blocked": sum(status in {403, 406, 429} for status in statuses),
                "requests_made": policy.requests,
                "metrics": metrics,
            }
        )
    result.data = {
        "observations": observations,
        "identity_spoofing_used": False,
        "proxy_rotation_used": False,
        "recommendations": {
            "periodic_detection": (
                "Alert on low CV and strong lag-1 autocorrelation when count >= 12 and mean interval is stable."
            ),
            "burst_detection": "Alert on short p95 intervals and high burst ratio, not just total request count.",
            "entropy_detection": (
                "Compare per-profile entropy with the authorized baseline instead of using a universal threshold."
            ),
            "low_and_slow": "Use longer observation windows and lag-aware detection to catch low-rate beacons.",
        },
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    result.finish("success", summary=f"APT temporal simulation: {len(observations)} profiles analyzed")
    return result
