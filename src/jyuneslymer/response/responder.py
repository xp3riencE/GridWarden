"""Automated incident response.

The :class:`Responder` turns a :class:`~jyuneslymer.models.Detection` into concrete
actions. Policy:

* ``ALLOW``  - nothing happens; ``respond`` returns ``None``.
* ``ALERT``  - the request is allowed but an :class:`~jyuneslymer.models.Alert` with no
  actions is stored and sent to the notifier.
* ``BLOCK``  - the request is refused by the gateway and the responder contains the threat:

  1. the source IP is banned for ``settings.ban_ttl_seconds`` (``0`` = permanent until
     lifted). Loopback and unspecified addresses are never banned (that would lock out the
     operator / a reverse proxy on the same host); the skip is logged.
  2. the principal (API key id) is banned for the same duration unless it is
     ``"anonymous"`` or *unverified*. A failed ``AUTH`` event carries the key id the client
     claimed, not one it proved: banning (or revoking) that key would let anyone who knows a
     key id - it is not secret - lock the legitimate holder out with a few bad requests.
     The source IP ban contains the attacker instead.
  3. if ``settings.revoke_keys_on_block`` and the attack is a credential-compromise class
     (data exfiltration, ransomware, mass deletion, credential misuse) and the principal is
     a verified, existing API key, the key is revoked.
  4. if ``settings.lock_bucket_on_destructive_attack`` and the attack is destructive
     (ransomware, mass deletion) and the event targets a bucket, the bucket is put into a
     read-only lockdown so no further writes/deletes succeed until an operator unlocks it.
     A lockdown affects every writer of the bucket, so it also needs destructive *evidence*:
     the blocked request is itself a write/delete, or a destructive rule fired. A read or
     list that only the classifier calls "ransomware" is contained by the bans and the key
     revocation instead.

  Every action taken is recorded as a short human-readable string in
  ``Alert.actions_taken``. Actions already in place (an active ban, a revoked key, a locked
  bucket) are not repeated. The alert severity is derived from the risk score and the rule
  hits and is at least ``HIGH`` for blocks.

* De-duplication: an alert for the same ``(principal, source_ip, attack_type)`` created in
  the last :data:`DEDUP_WINDOW` suppresses a new alert row for repeated ``ALERT`` verdicts
  and for ``BLOCK`` verdicts that did not take any new action. ``respond`` then returns
  ``None``.
* Failures of the notifier, and of individual containment actions, are logged and never
  propagate into request handling.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from collections.abc import Callable
from datetime import datetime, timedelta

from jyuneslymer.config import Settings
from jyuneslymer.models import (
    AccessEvent,
    Action,
    Alert,
    AttackType,
    Ban,
    BanKind,
    Detection,
    Severity,
    Verdict,
    severity_for_score,
    utcnow,
)
from jyuneslymer.persistence import Database
from jyuneslymer.response.notifier import Notifier, NullNotifier, WebhookNotifier

logger = logging.getLogger(__name__)

ANONYMOUS = "anonymous"
DEDUP_WINDOW = timedelta(seconds=60)

#: Attack classes that indicate the API key itself is compromised.
KEY_COMPROMISE_ATTACKS: frozenset[AttackType] = frozenset(
    {
        AttackType.DATA_EXFILTRATION,
        AttackType.RANSOMWARE,
        AttackType.MASS_DELETION,
        AttackType.CREDENTIAL_MISUSE,
    }
)
#: Attack classes that destroy data; the target bucket is locked read-only.
DESTRUCTIVE_ATTACKS: frozenset[AttackType] = frozenset(
    {AttackType.RANSOMWARE, AttackType.MASS_DELETION}
)

_SEVERITY_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _max_severity(*values: Severity) -> Severity:
    return max(values, key=_SEVERITY_ORDER.index)


def is_local_address(ip: str) -> bool:
    """True for loopback / unspecified addresses (including IPv4-mapped IPv6 forms)."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback or addr.is_unspecified


def is_unverified_principal(event: AccessEvent) -> bool:
    """True when the event's principal was claimed but not proven (failed authentication)."""
    return event.action is Action.AUTH and not event.success


def _format_ttl(ttl_seconds: int) -> str:
    return "permanently" if ttl_seconds <= 0 else f"for {ttl_seconds}s"


class Responder:
    """Applies the response policy described in the module docstring.

    When ``notifier`` is ``None`` a :class:`WebhookNotifier` is created if
    ``settings.webhook_url`` is set, otherwise a :class:`NullNotifier` is used.
    ``clock`` is injectable for tests.
    """

    def __init__(
        self,
        db: Database,
        settings: Settings,
        notifier: Notifier | None = None,
        *,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.db = db
        self.settings = settings
        self._owns_notifier = notifier is None
        if notifier is None:
            notifier = (
                WebhookNotifier(settings.webhook_url) if settings.webhook_url else NullNotifier()
            )
        self.notifier: Notifier = notifier
        self._clock = clock
        # Serialises check-then-act sequences (dedup, "ban unless already banned").
        self._lock = threading.Lock()

    def close(self) -> None:
        """Close the notifier if this responder created it."""
        if self._owns_notifier:
            close = getattr(self.notifier, "close", None)
            if callable(close):
                close()

    # -- access control ----------------------------------------------------------------------

    def check_access(self, principal: str, ip: str) -> Ban | None:
        """Return an active ban on the principal or the IP, or ``None`` if access is allowed."""
        now = self._clock()
        if principal and principal != ANONYMOUS:
            ban = self.db.active_ban(BanKind.PRINCIPAL, principal, now=now)
            if ban is not None:
                return ban
        if ip:
            return self.db.active_ban(BanKind.IP, ip.strip(), now=now)
        return None

    # -- response ----------------------------------------------------------------------------

    def respond(self, event: AccessEvent, detection: Detection) -> Alert | None:
        """Act on a detection. Returns the new alert, or ``None`` (ALLOW or de-duplicated)."""
        if detection.verdict == Verdict.ALLOW:
            return None
        with self._lock:
            now = self._clock()
            if detection.verdict == Verdict.BLOCK:
                actions = self._contain(event, detection, now)
            else:
                actions = []
            recent = self.db.find_recent_alert(
                event.principal, event.source_ip, detection.attack_type, now - DEDUP_WINDOW
            )
            # A repeat is suppressed unless it escalates (ALERT -> BLOCK) or took new action.
            escalates = detection.verdict == Verdict.BLOCK and (
                recent is None or recent.verdict != Verdict.BLOCK
            )
            if recent is not None and not actions and not escalates:
                logger.debug(
                    "suppressed duplicate %s alert for principal=%s ip=%s attack=%s",
                    detection.verdict.value,
                    event.principal,
                    event.source_ip,
                    detection.attack_type.value,
                )
                return None
            alert = Alert(
                created_at=now,
                event_id=event.event_id,
                principal=event.principal,
                source_ip=event.source_ip,
                bucket=event.bucket,
                attack_type=detection.attack_type,
                severity=self._severity(detection),
                risk_score=detection.risk_score,
                verdict=detection.verdict,
                reasons=list(detection.reasons),
                actions_taken=actions,
            )
            self.db.add_alert(alert)
        logger.warning(
            "%s alert %s: principal=%s ip=%s attack=%s score=%.1f actions=%s",
            alert.verdict.value.upper(),
            alert.alert_id,
            alert.principal,
            alert.source_ip,
            alert.attack_type.value,
            alert.risk_score,
            alert.actions_taken,
        )
        self._notify(alert)
        return alert

    @staticmethod
    def _severity(detection: Detection) -> Severity:
        severity = severity_for_score(detection.risk_score)
        for hit in detection.rule_hits:
            severity = _max_severity(severity, hit.severity)
        if detection.verdict == Verdict.BLOCK:
            severity = _max_severity(severity, Severity.HIGH)
        return severity

    def _notify(self, alert: Alert) -> None:
        try:
            self.notifier.notify(alert)
        except Exception:
            logger.exception("notifier failed for alert %s", alert.alert_id)

    # -- containment actions -----------------------------------------------------------------

    def _contain(self, event: AccessEvent, detection: Detection, now: datetime) -> list[str]:
        actions: list[str] = []
        attack = detection.attack_type
        steps: list[tuple[str, Callable[[], str | None]]] = [
            ("IP ban", lambda: self._ban_ip(event, attack, now)),
            ("principal ban", lambda: self._ban_principal(event, attack, now)),
            ("key revocation", lambda: self._revoke_key(event, attack)),
            ("bucket lockdown", lambda: self._lock_bucket(event, detection)),
        ]
        for name, step in steps:
            try:
                result = step()
            except Exception:
                logger.exception("response action '%s' failed for event %s", name, event.event_id)
                actions.append(f"{name} failed")
                continue
            if result:
                actions.append(result)
        return actions

    def _ban(self, kind: BanKind, value: str, attack: AttackType, now: datetime) -> bool:
        if self.db.active_ban(kind, value, now=now) is not None:
            return False
        ttl = self.settings.ban_ttl_seconds
        self.db.add_ban(
            Ban(
                kind=kind,
                value=value,
                reason=f"automatic block: {attack.value}",
                created_at=now,
                expires_at=None if ttl <= 0 else now + timedelta(seconds=ttl),
            )
        )
        return True

    def _ban_ip(self, event: AccessEvent, attack: AttackType, now: datetime) -> str | None:
        ip = event.source_ip.strip()
        if not ip:
            logger.warning("event %s has no source IP; skipping IP ban", event.event_id)
            return None
        if is_local_address(ip):
            logger.info("not banning local address %s (event %s)", ip, event.event_id)
            return None
        if self._ban(BanKind.IP, ip, attack, now):
            return f"banned IP {ip} {_format_ttl(self.settings.ban_ttl_seconds)}"
        return None

    def _ban_principal(self, event: AccessEvent, attack: AttackType, now: datetime) -> str | None:
        principal = event.principal
        if not principal or principal == ANONYMOUS:
            return None
        if is_unverified_principal(event):
            logger.info(
                "not banning unverified principal %s (failed authentication, event %s)",
                principal,
                event.event_id,
            )
            return None
        if self._ban(BanKind.PRINCIPAL, principal, attack, now):
            return f"banned principal {principal} {_format_ttl(self.settings.ban_ttl_seconds)}"
        return None

    def _revoke_key(self, event: AccessEvent, attack: AttackType) -> str | None:
        if not self.settings.revoke_keys_on_block or attack not in KEY_COMPROMISE_ATTACKS:
            return None
        if is_unverified_principal(event):
            return None
        key = self.db.get_api_key(event.principal)
        if key is None or key.revoked:
            return None
        if self.db.revoke_api_key(key.key_id, f"automatic revocation: {attack.value}"):
            return f"revoked API key {key.key_id}"
        return None

    def _lock_bucket(self, event: AccessEvent, detection: Detection) -> str | None:
        attack = detection.attack_type
        if (
            not self.settings.lock_bucket_on_destructive_attack
            or attack not in DESTRUCTIVE_ATTACKS
            or not event.bucket
        ):
            return None
        destructive_request = event.action in (Action.WRITE, Action.DELETE)
        destructive_rule = any(h.attack_type in DESTRUCTIVE_ATTACKS for h in detection.rule_hits)
        if not (destructive_request or destructive_rule):
            logger.info(
                "not locking bucket %s: %s verdict without destructive evidence (event %s)",
                event.bucket,
                attack.value,
                event.event_id,
            )
            return None
        if self.db.is_bucket_locked(event.bucket):
            return None
        self.db.lock_bucket(event.bucket, f"automatic lockdown: {attack.value}")
        return f"locked bucket {event.bucket} (read-only)"
