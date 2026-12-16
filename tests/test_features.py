"""Regression tests for behavioural feature extraction (security-relevant state handling)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from jyuneslymer.features import FEATURE_NAMES, FeatureExtractor, to_vector
from jyuneslymer.models import AccessEvent, Action

T0 = datetime(2025, 3, 4, 9, 0, tzinfo=UTC)
VICTIM = "0123456789ab"
HOME_IP, ATTACKER_IP = "198.51.100.5", "189.9.34.121"


def _established(fx: FeatureExtractor) -> None:
    for i in range(40):
        fx.observe(
            AccessEvent(
                timestamp=T0 + timedelta(seconds=30 * i),
                principal=VICTIM,
                source_ip=HOME_IP,
                country="TR",
                action=Action.READ,
                bucket="finance",
                object_key=f"doc-{i}",
                bytes_transferred=1000,
            )
        )


def _read_from(ts: datetime, ip: str, country: str) -> AccessEvent:
    return AccessEvent(
        timestamp=ts,
        principal=VICTIM,
        source_ip=ip,
        country=country,
        action=Action.READ,
        bucket="finance",
        object_key="doc-1",
        bytes_transferred=1000,
    )


def test_failed_auth_cannot_launder_a_location_into_the_victim_profile() -> None:
    fx = FeatureExtractor()
    _established(fx)
    t1 = T0 + timedelta(days=1)
    probe = AccessEvent(
        timestamp=t1,
        principal=VICTIM,
        source_ip=ATTACKER_IP,
        country="BR",
        action=Action.AUTH,
        success=False,
    )
    assert fx.observe(probe)["new_country"] == 1.0
    # Long after the novelty period of that failed probe, the stolen key is used from there:
    # the location must still be new, because a failed authentication proves nothing.
    later = fx.observe(_read_from(t1 + timedelta(minutes=90), ATTACKER_IP, "BR"))
    assert later["new_country"] == 1.0
    assert later["new_ip"] == 1.0


def test_verified_activity_still_becomes_familiar() -> None:
    fx = FeatureExtractor()
    _established(fx)
    t1 = T0 + timedelta(days=1)
    first = fx.observe(_read_from(t1, "203.0.113.9", "DE"))
    assert first["new_country"] == 1.0
    later = fx.observe(_read_from(t1 + timedelta(minutes=90), "203.0.113.9", "DE"))
    assert later["new_country"] == 0.0 and later["new_ip"] == 0.0


def test_vector_layout_is_stable() -> None:
    fx = FeatureExtractor()
    features = fx.observe(_read_from(T0, HOME_IP, "TR"))
    assert tuple(features) == FEATURE_NAMES
    assert to_vector(features).shape == (len(FEATURE_NAMES),)
