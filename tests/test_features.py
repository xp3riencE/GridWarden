"""Regression tests for behavioural feature extraction (security-relevant state handling)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from jyuneslymer.features import (
    FEATURE_NAMES,
    MAX_LOCATIONS_PER_PRINCIPAL,
    TRUST_MIN_SECONDS,
    FeatureExtractor,
    to_vector,
)
from jyuneslymer.models import AccessEvent, Action

T0 = datetime(2025, 3, 4, 9, 0, tzinfo=UTC)
VICTIM = "0123456789ab"
HOME_IP, ATTACKER_IP = "198.51.100.5", "189.9.34.121"
TRUST_MIN_SECONDS_TD = timedelta(seconds=TRUST_MIN_SECONDS)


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
    # A traveller working normally from there for a few hours earns trust ...
    for i in range(1, 12):
        f = fx.observe(_read_from(t1 + timedelta(minutes=30 * i), "203.0.113.9", "DE"))
        assert f["new_country"] == 1.0  # ... but not before TRUST_MIN_SECONDS
    later = fx.observe(_read_from(t1 + TRUST_MIN_SECONDS_TD + timedelta(minutes=1),
                                  "203.0.113.9", "DE"))
    assert later["new_country"] == 0.0 and later["new_ip"] == 0.0


def test_prime_then_wait_does_not_make_a_location_familiar() -> None:
    # Regression: one harmless request from the attacker's location, then a wait of more
    # than an hour, used to switch off new_ip/new_country (and every exfiltration rule).
    fx = FeatureExtractor()
    _established(fx)
    t1 = T0 + timedelta(days=1)
    assert fx.observe(_read_from(t1, ATTACKER_IP, "RU"))["new_country"] == 1.0
    for minutes in (61, 180, 24 * 60):
        f = fx.observe(_read_from(t1 + timedelta(minutes=minutes), ATTACKER_IP, "RU"))
        assert f["new_country"] == 1.0 and f["new_ip"] == 1.0, minutes


def test_only_confirmed_requests_build_trust() -> None:
    # The live engine confirms only requests it allowed without an alert.
    fx = FeatureExtractor(auto_trust=False)
    _established(fx)  # before establishment every location is learned directly
    t1 = T0 + timedelta(days=1)
    events = [_read_from(t1 + timedelta(minutes=30 * i), ATTACKER_IP, "RU") for i in range(20)]
    for ev in events:
        fx.observe(ev)  # alerted: never confirmed
    probe = t1 + timedelta(hours=12)
    assert fx.observe(_read_from(probe, ATTACKER_IP, "RU"))["new_country"] == 1.0
    for ev in events:
        fx.confirm(ev)
    assert fx.observe(_read_from(probe + timedelta(minutes=1), ATTACKER_IP, "RU"))[
        "new_country"
    ] == 0.0


def test_missing_geo_information_is_not_out_of_distribution() -> None:
    # Regression: without a geo header every event had country=None and
    # distinct_countries_window=0, a value never seen in training (z=-11), which made the
    # autoencoder saturate and multiplied benign blocks. Unknown counts as one country.
    fx = FeatureExtractor()
    f = fx.observe(_read_from(T0, HOME_IP, None))  # type: ignore[arg-type]
    assert f["distinct_countries_window"] == 1.0
    assert f["new_country"] == 0.0
    f = fx.observe(_read_from(T0 + timedelta(seconds=5), HOME_IP, "TR"))
    assert f["distinct_countries_window"] == 2.0


def test_ip_state_is_bounded_for_unauthenticated_floods() -> None:
    # Regression: unauthenticated requests share the principal "anonymous", so eviction
    # (which ran only for new principals) never trimmed per-IP state.
    fx = FeatureExtractor(max_principals=100)
    for i in range(3000):
        fx.observe(AccessEvent(timestamp=T0 + timedelta(milliseconds=i), principal="anonymous",
                               source_ip=f"2001:db8::{i:x}", action=Action.AUTH, success=False))
    assert len(fx._ips) <= 100
    anon = fx._principals["anonymous"]
    assert len(anon.novel_ips) <= MAX_LOCATIONS_PER_PRINCIPAL
    assert len(anon.ips) <= MAX_LOCATIONS_PER_PRINCIPAL


def test_long_window_delete_counter() -> None:
    fx = FeatureExtractor()
    ctx = {}
    for i in range(30):
        _, ctx = fx.observe_with_context(AccessEvent(
            timestamp=T0 + timedelta(seconds=20 * i), principal=VICTIM, source_ip=HOME_IP,
            action=Action.DELETE, bucket="finance", object_key=f"doc-{i}"))
    assert ctx["deletes_long_window"] == 30.0
    _, ctx = fx.observe_with_context(_read_from(T0 + timedelta(hours=2), HOME_IP, "TR"))
    assert ctx["deletes_long_window"] == 0.0


def test_vector_layout_is_stable() -> None:
    fx = FeatureExtractor()
    features = fx.observe(_read_from(T0, HOME_IP, "TR"))
    assert tuple(features) == FEATURE_NAMES
    assert to_vector(features).shape == (len(FEATURE_NAMES),)
