"""Tests for the explainable rule engine."""

from __future__ import annotations

import math
from collections import Counter

import pytest

from jyuneslymer.detection.rules import (
    DERIVED_NAMES,
    SEVERITY_RANK,
    RuleEngine,
    RuleThresholds,
    derive_matrix,
    window_counts,
)
from jyuneslymer.features import FEATURE_NAMES, FeatureExtractor, to_vector
from jyuneslymer.models import AccessEvent, Action, AttackType, Severity
from jyuneslymer.simulator.traffic import simulate_normal

ENGINE = RuleEngine()


def feats(**overrides: float) -> dict[str, float]:
    """A quiet, benign-looking feature dict; override what a test needs."""
    base = dict.fromkeys(FEATURE_NAMES, 0.0)
    base.update(rate_1m=2.0, rate_window=5.0, read_ratio=0.6, list_ratio=0.4,
                ip_distinct_principals=1.0, distinct_ips_window=1.0, hour_cos=1.0,
                distinct_countries_window=1.0, is_read=1.0, log_bytes_out_window=11.0,
                distinct_objects_window=3.0)
    base.update(overrides)
    return base


def event(action: Action = Action.READ, success: bool = True, **kw: object) -> AccessEvent:
    return AccessEvent(principal="abcdef012345", source_ip="203.0.113.7", action=action,
                       bucket="finance", success=success, **kw)


def strong(hits: list) -> list:
    return [h for h in hits if SEVERITY_RANK[h.severity] >= SEVERITY_RANK[Severity.HIGH]]


def ids(hits: list) -> set[str]:
    return {h.rule_id for h in hits}


# ----------------------------------------------------------------------------- benign
def test_quiet_benign_event_fires_nothing() -> None:
    assert ENGINE.evaluate(event(), feats()) == []


def test_single_mistyped_key_is_not_brute_force() -> None:
    hits = ENGINE.evaluate(event(Action.AUTH, success=False),
                           feats(ip_failures_window=1, is_auth=1, is_failure=1))
    assert strong(hits) == []


def test_backup_job_reading_thousands_of_objects_is_silent() -> None:
    f = feats(rate_1m=70, rate_window=320, read_ratio=1.0, list_ratio=0.0,
              distinct_objects_window=318, log_bytes_out_window=21.2, off_hours=1)
    assert ENGINE.evaluate(event(), f) == []


def test_etl_writing_compressed_parquet_is_not_ransomware() -> None:
    f = feats(rate_window=60, read_ratio=0.15, write_ratio=0.85, list_ratio=0.0,
              high_entropy_write_ratio=1.0, mean_write_entropy=7.85, overwrite_ratio=0.0,
              log_bytes_in_window=20.5, is_write=1, is_read=0)
    assert ENGINE.evaluate(event(Action.WRITE, payload_entropy=7.9), f) == []


def test_editing_a_few_office_files_in_place_is_not_ransomware() -> None:
    f = feats(rate_window=12, read_ratio=0.6, write_ratio=0.4, list_ratio=0.0,
              high_entropy_write_ratio=1.0, mean_write_entropy=7.7, overwrite_ratio=1.0)
    assert strong(ENGINE.evaluate(event(Action.WRITE), f)) == []


def test_sync_client_full_relist_is_not_enumeration() -> None:
    f = feats(rate_1m=80, rate_window=85, read_ratio=0.0, list_ratio=1.0)
    assert ENGINE.evaluate(event(Action.LIST), f) == []


def test_housekeeping_deletes_are_not_mass_deletion() -> None:
    f = feats(rate_window=14, read_ratio=0.2, list_ratio=0.1, delete_ratio=0.7)
    assert ENGINE.evaluate(event(Action.DELETE), f) == []


# ----------------------------------------------------------------------------- attacks
def test_brute_force_escalates_with_failures() -> None:
    ev = event(Action.AUTH, success=False)
    medium = ENGINE.evaluate(ev, feats(ip_failures_window=4, is_auth=1))
    high = ENGINE.evaluate(ev, feats(ip_failures_window=10, is_auth=1))
    critical = ENGINE.evaluate(ev, feats(ip_failures_window=120, is_auth=1))
    assert medium[0].severity is Severity.MEDIUM
    assert high[0].rule_id == "BF-001" and high[0].severity is Severity.HIGH
    assert critical[0].severity is Severity.CRITICAL
    assert all(h.attack_type is AttackType.BRUTE_FORCE for h in medium + high + critical)
    assert "10 failed requests" in high[0].description


def test_credential_stuffing() -> None:
    hits = ENGINE.evaluate(event(Action.AUTH, success=False),
                           feats(ip_failures_window=5, ip_distinct_principals=9, is_auth=1))
    assert "BF-003" in ids(hits)


def test_success_right_after_brute_force_is_critical() -> None:
    hits = ENGINE.evaluate(event(Action.LIST), feats(ip_failures_window=30))
    assert hits[0].rule_id == "BF-004"
    assert hits[0].severity is Severity.CRITICAL


def test_own_probing_failures_are_not_mistaken_for_brute_force_success() -> None:
    # Enumeration: the failures on the IP are this principal's own failed probes.
    f = feats(ip_failures_window=30, rate_window=60, failure_ratio=0.5, list_ratio=0.55,
              read_ratio=0.45, new_ip=1)
    hits = ENGINE.evaluate(event(Action.LIST), f)
    assert "BF-004" not in ids(hits)
    assert strong(hits)[0].attack_type is AttackType.ENUMERATION


def test_mass_deletion() -> None:
    f = feats(rate_window=40, read_ratio=0.0, list_ratio=0.05, delete_ratio=0.95)
    hits = ENGINE.evaluate(event(Action.DELETE), f)
    assert hits[0].rule_id == "DEL-002"
    assert hits[0].attack_type is AttackType.MASS_DELETION


def test_ransomware_shape() -> None:
    f = feats(rate_window=40, read_ratio=0.5, write_ratio=0.5, list_ratio=0.0,
              high_entropy_write_ratio=1.0, mean_write_entropy=7.95, overwrite_ratio=1.0)
    hits = ENGINE.evaluate(event(Action.WRITE), f)
    assert hits[0].rule_id == "RAN-002"
    assert hits[0].attack_type is AttackType.RANSOMWARE


def test_ransomware_burst_survives_diluted_ratios() -> None:
    # 12 encrypted overwrites, but the victim's earlier text edits drag the mean entropy down.
    f = feats(rate_window=40, read_ratio=0.5, write_ratio=0.5, list_ratio=0.0,
              high_entropy_write_ratio=0.6, mean_write_entropy=6.9, overwrite_ratio=0.6)
    assert "RAN-002" in ids(ENGINE.evaluate(event(Action.WRITE), f))


def test_exfiltration_from_new_country() -> None:
    f = feats(rate_1m=90, rate_window=95, read_ratio=0.96, list_ratio=0.04,
              distinct_objects_window=90, log_bytes_out_window=20.0, new_ip=1, new_country=1)
    hits = ENGINE.evaluate(event(), f)
    assert hits[0].rule_id == "EXF-002"
    assert hits[0].attack_type is AttackType.DATA_EXFILTRATION


def test_enumeration() -> None:
    f = feats(rate_1m=100, rate_window=110, list_ratio=0.55, read_ratio=0.45,
              failure_ratio=0.45, ip_failures_window=50, new_ip=1,
              distinct_objects_window=40, log_bytes_out_window=8.0)
    hits = ENGINE.evaluate(event(Action.LIST), f)
    assert strong(hits)[0].attack_type is AttackType.ENUMERATION
    assert "EXF-002" not in ids(hits)  # tiny probe reads are not a bulk download


def test_credential_misuse_at_night_from_new_country() -> None:
    hits = ENGINE.evaluate(event(), feats(new_country=1, new_ip=1, off_hours=1))
    assert hits[0].rule_id == "CRM-001"
    assert hits[0].severity is Severity.MEDIUM
    daytime = ENGINE.evaluate(event(), feats(new_country=1, new_ip=1, off_hours=0))
    assert "CRM-001" not in ids(daytime)


def test_destruction_from_new_location_is_critical_correlation() -> None:
    f = feats(rate_window=40, read_ratio=0.0, list_ratio=0.05, delete_ratio=0.95,
              new_ip=1, new_country=1)
    hits = ENGINE.evaluate(event(Action.DELETE), f)
    assert hits[0].rule_id == "COR-001"
    assert hits[0].severity is Severity.CRITICAL
    assert hits[0].attack_type is AttackType.MASS_DELETION


def test_hits_are_sorted_by_severity() -> None:
    f = feats(rate_window=40, read_ratio=0.0, list_ratio=0.05, delete_ratio=0.95,
              new_ip=1, new_country=1, off_hours=1)
    ranks = [SEVERITY_RANK[h.severity] for h in ENGINE.evaluate(event(Action.DELETE), f)]
    assert ranks == sorted(ranks, reverse=True)


def test_thresholds_are_configurable() -> None:
    lenient = RuleEngine(RuleThresholds(bf_ip_failures_medium=50, bf_ip_failures_high=60,
                                        bf_ip_failures_critical=70))
    hits = lenient.evaluate(event(Action.AUTH, success=False),
                            feats(ip_failures_window=10, is_auth=1))
    assert hits == []


# ----------------------------------------------------------------------------- helpers
def test_window_counts_and_derive_matrix_agree() -> None:
    f = feats(rate_window=40, write_ratio=0.5, read_ratio=0.25, delete_ratio=0.25,
              overwrite_ratio=0.5, high_entropy_write_ratio=1.0, failure_ratio=0.1)
    counts = window_counts(f)
    assert counts["writes_window"] == pytest.approx(20)
    assert counts["overwrites_window"] == pytest.approx(10)
    derived = derive_matrix(to_vector(f))
    assert derived.shape == (1, len(DERIVED_NAMES))
    for i, name in enumerate(DERIVED_NAMES[:-1]):
        assert derived[0, i] == pytest.approx(math.log1p(counts[name]))
    assert derived[0, -1] == pytest.approx(counts["log_bytes_per_object_window"])


# ----------------------------------------------------------------------------- simulated data
def test_rules_stay_quiet_on_simulated_benign_traffic() -> None:
    events, ctx = simulate_normal(seed=11, hours=12.0, n_users=30)
    roles = {u.principal: u.role for u in ctx.users}
    fx = FeatureExtractor(window_seconds=300)
    strong_hits: Counter[str] = Counter()
    for ev in events:
        for hit in strong(ENGINE.evaluate(ev, fx.observe(ev))):
            strong_hits[roles.get(ev.principal, "?")] += 1
    # Hard negatives (backup, ETL, sync, app backend) must never trip a blocking rule.
    for role in ("backup", "etl", "sync", "app"):
        assert strong_hits[role] == 0, strong_hits
    assert sum(strong_hits.values()) / len(events) < 0.001, strong_hits


def test_diluted_mass_deletion_hits_the_long_window_budget() -> None:
    # Regression: two cheap reads per delete keep delete_ratio ~0.33 and ~25 deletes per
    # window, under every ratio-based path; the hourly budget does not depend on the ratio.
    f = feats(rate_window=75, read_ratio=0.66, delete_ratio=0.33, list_ratio=0.01,
              is_delete=1.0, is_read=0.0)
    assert ENGINE.evaluate(event(Action.DELETE), f) == []
    hits = ENGINE.evaluate(event(Action.DELETE), f, {"deletes_long_window": 40.0})
    assert "DEL-003" in ids(hits) and strong(hits)
    assert hits[0].attack_type is AttackType.MASS_DELETION
    # only on deletes, and quiet below the budget
    assert ENGINE.evaluate(event(Action.READ), f, {"deletes_long_window": 60.0}) == []
    assert ENGINE.evaluate(event(Action.DELETE), f, {"deletes_long_window": 26.0}) == []


def test_new_ip_alone_does_not_make_relisting_enumeration() -> None:
    # Office NAT pools and ISP changes stay "new" until trusted; a sync client re-listing
    # everything from such an address is not enumeration without failures.
    f = feats(rate_window=40, list_ratio=0.9, read_ratio=0.1, new_ip=1.0, is_list=1.0)
    assert strong(ENGINE.evaluate(event(Action.LIST), f)) == []
    f.update(failure_ratio=0.2)
    assert "ENU-002" in ids(ENGINE.evaluate(event(Action.LIST), f))
    f.update(failure_ratio=0.0, new_country=1.0)
    assert "ENU-002" in ids(ENGINE.evaluate(event(Action.LIST), f))
