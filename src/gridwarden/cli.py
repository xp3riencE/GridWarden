"""Command line interface: ``gridwarden <command>`` (or ``python -m gridwarden``).

Commands: ``serve``, ``train``, ``evaluate``, ``keygen``, ``create-key``, ``simulate``,
``demo``. Run ``gridwarden <command> --help`` for the options of each.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .config import Settings

__all__ = ["ADMIN_TOKEN_FILE", "load_or_create_admin_token", "main"]

logger = logging.getLogger(__name__)

ADMIN_TOKEN_FILE = "admin.token"  # noqa: S105 - a file name, not a secret
_MIN_TOKEN_LEN = 16
_MAX_TOKEN_LEN = 512


# ------------------------------------------------------------------------------ helpers
def _out(text: str = "", stream: TextIO | None = None) -> None:
    (stream or sys.stdout).write(text + "\n")


def _err(text: str) -> None:
    sys.stderr.write(text + "\n")


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    cells = [[str(h) for h in headers]] + [[str(c) for c in r] for r in rows]
    widths = [max(len(row[i]) for row in cells) for i in range(len(headers))]

    def line(row: Sequence[str]) -> str:
        return "  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip()

    sep = "  ".join("-" * w for w in widths)
    return "\n".join([line(cells[0]), sep, *(line(r) for r in cells[1:])])


def _pct(value: Any) -> str:
    return f"{float(value) * 100:.2f}%" if isinstance(value, int | float) else "-"


def _settings(**overrides: Any) -> Settings:
    base = Settings()
    clean = {k: v for k, v in overrides.items() if v is not None}
    return base.model_copy(update=clean) if clean else base


def load_or_create_admin_token(path: Path) -> tuple[str, bool]:
    """Read the admin token from ``path``; create it (mode 0600) if missing.

    Returns ``(token, created)``. Refuses symlinks and non-regular files.
    """
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    token = secrets.token_urlsafe(32)
    try:
        fd = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600
        )
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(token + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return token, True

    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{path} is not a regular file")
    if st.st_mode & 0o077:
        logger.warning("%s is readable by group/others; run: chmod 600 %s", path, path)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, encoding="ascii") as fh:
        value = fh.read(_MAX_TOKEN_LEN + 2).strip()
    if not (_MIN_TOKEN_LEN <= len(value) <= _MAX_TOKEN_LEN) or not value.isprintable():
        raise ValueError(f"{path} does not contain a valid admin token")
    return value, False


# ------------------------------------------------------------------------------ commands
def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    settings = Settings()
    host = args.host or settings.host
    port = args.port or settings.port
    if settings.admin_token is None or not settings.admin_token.get_secret_value():
        token_path = Path(settings.data_dir) / ADMIN_TOKEN_FILE
        try:
            token, created = load_or_create_admin_token(token_path)
        except (OSError, ValueError) as exc:
            _err(f"error: cannot prepare the admin token: {exc}")
            return 2
        # The app factory reads its settings from the environment of this process.
        os.environ["GW_ADMIN_TOKEN"] = token
        verb = "generated a new" if created else "using the"
        _out(
            f"GW_ADMIN_TOKEN is not set: {verb} admin token stored in {token_path} "
            f"(mode 0600). Read it with: cat {token_path}"
        )
    _out(f"GridWarden gateway on http://{host}:{port}  (dashboard: /, health: /healthz)")
    uvicorn.run(
        "gridwarden.api.app:create_app",
        factory=True,
        host=host,
        port=port,
        log_level=normalize_log_level(settings.log_level, warn=False).lower(),
        proxy_headers=False,  # client IP handling is governed by GW_TRUST_PROXY_HEADERS
        server_header=False,
    )
    return 0


def _print_report(report: dict[str, Any]) -> None:
    benign = report.get("benign", {})
    clf = report.get("classifier", {})
    evaluation = report.get("evaluation", {})
    _out(
        f"Models trained at {report.get('trained_at', '-')} "
        f"(feature version {report.get('feature_version', '-')}, "
        f"scikit-learn {report.get('sklearn_version', '-')})"
    )
    training = report.get("training", {})
    _out(
        f"Training rows: {training.get('rows', '-')}  |  evaluation events: "
        f"{evaluation.get('events', '-')} (benign {evaluation.get('benign_events', '-')}, "
        f"seeds {evaluation.get('seeds', '-')})"
    )
    _out()
    _out(
        _table(
            ["Benign traffic", "Value"],
            [
                ["alert rate", _pct(benign.get("alert_rate"))],
                ["block rate", _pct(benign.get("block_rate"))],
                ["anomaly score >= 0.7", _pct(report.get("anomaly", {}).get("benign_rate_ge_0_7"))],
                ["classifier macro F1", clf.get("macro_f1", "-")],
            ],
        )
    )
    _out()
    rows = []
    for attack, s in sorted(report.get("attacks", {}).items()):
        median = s.get("median_events_before_first_block")
        rows.append(
            [
                attack,
                f"{s.get('sessions_blocked', 0)}/{s.get('sessions', 0)}",
                _pct(s.get("incident_detection")),
                _pct(s.get("event_recall_block")),
                "-" if median is None else f"{median:g}",
                clf.get(attack, {}).get("f1", "-"),
            ]
        )
    _out(
        _table(
            [
                "Attack",
                "Sessions blocked",
                "Incident det.",
                "Event recall",
                "Median before block",
                "Classifier F1",
            ],
            rows,
        )
    )
    targets = report.get("targets_met", {})
    if targets:
        failed = [k for k, ok in targets.items() if not ok]
        _out()
        _out("All targets met." if not failed else f"Targets NOT met: {', '.join(failed)}")
    timing = report.get("timing_seconds", {})
    if timing:
        _out(f"Total time: {timing.get('total', '-')} s")


def cmd_train(args: argparse.Namespace) -> int:
    from .detection import train_models

    settings = _settings(
        training_hours=args.hours, training_users=args.users, training_seed=args.seed
    )
    out = Path(args.out) if args.out else settings.resolved_model_dir
    _out(
        f"Training on simulated traffic ({settings.training_hours:g} h x "
        f"{settings.training_users} users, seed {settings.training_seed}) -> {out}"
    )
    try:
        report = train_models(settings, out_dir=out)
    except ValueError as exc:
        _err(f"error: {exc}")
        return 2
    _print_report(report)
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    model_dir = Path(args.model_dir) if args.model_dir else Settings().resolved_model_dir
    path = model_dir / "report.json"
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        _err(f"error: no report at {path}; run `gridwarden train` first")
        return 1
    except (OSError, ValueError) as exc:
        _err(f"error: cannot read {path}: {exc}")
        return 1
    if not isinstance(report, dict):
        _err(f"error: {path} is not a training report")
        return 1
    _print_report(report)
    return 0


def cmd_keygen(_: argparse.Namespace) -> int:
    from .crypto import generate_master_key

    _out(generate_master_key())
    return 0


def cmd_create_key(args: argparse.Namespace) -> int:
    from .persistence import Database, migrate_legacy_database

    settings = Settings()
    Path(settings.data_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
    migrate_legacy_database(settings.legacy_database_path, settings.database_path)
    with Database(settings.database_path) as db:
        try:
            record, plaintext = db.create_api_key(args.name, args.bucket or None)
        except ValueError as exc:
            _err(f"error: {exc}")
            return 2
    _out(
        f"Created API key {record.key_id} ({record.name}); buckets: "
        f"{', '.join(record.allowed_buckets) or 'all'}"
    )
    _out("Store it now - it cannot be shown again:")
    _out(plaintext)
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    from .simulator import generate_dataset

    try:
        events = generate_dataset(seed=args.seed, hours=args.hours, n_users=args.users)
    except ValueError as exc:
        _err(f"error: {exc}")
        return 2
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for event in events:
            fh.write(event.model_dump_json() + "\n")
    attacks = sum(1 for e in events if e.label is not None and e.label.value != "normal")
    _out(f"Wrote {len(events)} events ({attacks} labelled attack events) to {out}")
    return 0


def _demo_token(args: argparse.Namespace) -> str | None:
    if args.admin_token:
        return str(args.admin_token)
    if args.admin_token_file:
        try:
            return Path(args.admin_token_file).read_text(encoding="utf-8").strip() or None
        except OSError as exc:
            _err(f"error: cannot read {args.admin_token_file}: {exc}")
            return None
    return os.environ.get("GW_ADMIN_TOKEN") or None


def _print_demo(report: dict[str, Any]) -> None:
    health = report.get("health") or {}
    body = health.get("body") or {}
    _out(
        f"Gateway {report.get('base_url')}  models_ready={body.get('models_ready', '-')}  "
        f"storage={body.get('storage', '-')}"
    )
    setup = report.get("setup") or {}
    if setup:
        _out(
            f"Setup: {len(setup.get('keys_created', []))} keys, buckets "
            f"{', '.join(setup.get('buckets', []))}, "
            f"{setup.get('objects_uploaded', 0)} objects uploaded"
        )
    normal = report.get("normal") or {}
    _out(
        f"Legitimate traffic: {normal.get('requests_sent', 0)} requests, "
        f"{normal.get('wrongly_blocked', 0)} wrongly blocked, statuses "
        f"{normal.get('status_counts', {})}"
    )
    _out()
    rows = []
    for name, r in report.get("scenarios", {}).items():
        rows.append(
            [
                name,
                "BLOCKED" if r.get("blocked") else "not blocked",
                r.get("first_block_at_request") or "-",
                r.get("requests_sent", 0),
                f"{r.get('attacker_ip', '-')} ({r.get('attacker_country') or '??'})",
                " ".join(f"{k}:{v}" for k, v in sorted((r.get("status_counts") or {}).items())),
            ]
        )
    if rows:
        _out(
            _table(
                ["Scenario", "Result", "Blocked at #", "Requests", "Attacker", "HTTP statuses"],
                rows,
            )
        )
    summary = report.get("summary") or {}
    _out()
    _out(
        f"Scenarios blocked: {summary.get('scenarios_blocked', 0)}/"
        f"{summary.get('scenarios_run', 0)}  |  legit wrongly blocked: "
        f"{summary.get('legit_wrongly_blocked', 0)}  |  duration "
        f"{summary.get('duration_s', '-')} s"
    )
    if report.get("error"):
        _out(f"Demo error: {report['error']}")


def cmd_demo(args: argparse.Namespace) -> int:
    from .simulator import run_live_demo

    token = _demo_token(args)
    if not token:
        _err(
            "error: an admin token is required (--admin-token, --admin-token-file or "
            "GW_ADMIN_TOKEN)"
        )
        return 2
    try:
        report = run_live_demo(
            args.url,
            token,
            scenarios=args.scenario or None,
            timeout=args.timeout,
            pace=args.pace,
            seed=args.seed,
        )
    except ValueError as exc:
        _err(f"error: {exc}")
        return 2
    if args.json:
        _out(json.dumps(report, indent=2, sort_keys=True, default=str))
    else:
        _print_demo(report)
    summary = report.get("summary") or {}
    success = (
        bool(report.get("ok"))
        and summary.get("scenarios_blocked") == summary.get("scenarios_run")
        and not summary.get("legit_wrongly_blocked")
    )
    return 0 if success else 1


# ------------------------------------------------------------------------------ parser
def _positive_float(value: str) -> float:
    try:
        f = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if not f > 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return f


def _positive_int(value: str) -> int:
    try:
        i = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}") from None
    if i < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return i


def _port(value: str) -> int:
    i = _positive_int(value)
    if i > 65535:
        raise argparse.ArgumentTypeError("must be <= 65535")
    return i


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gridwarden",
        description="GridWarden: AI-powered protection layer for cloud object storage. "
        "Configuration comes from GW_* environment variables.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    sub.required = True

    p = sub.add_parser("serve", help="run the security gateway (uvicorn)")
    p.add_argument("--host", help="bind address (default: GW_HOST)")
    p.add_argument("--port", type=_port, help="port (default: GW_PORT)")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("train", help="train the detection models on simulated traffic")
    p.add_argument("--hours", type=_positive_float, help="simulated hours per training day")
    p.add_argument("--users", type=_positive_int, help="simulated users")
    p.add_argument("--seed", type=int, help="training seed")
    p.add_argument("--out", help="model directory (default: <data_dir>/models)")
    p.set_defaults(func=cmd_train)

    p = sub.add_parser("evaluate", help="print the stored training/evaluation report")
    p.add_argument("--model-dir", help="model directory (default: <data_dir>/models)")
    p.set_defaults(func=cmd_evaluate)

    p = sub.add_parser("keygen", help="print a new random master encryption key")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("create-key", help="create a client API key (printed once)")
    p.add_argument("--name", required=True, help="human-readable key name")
    p.add_argument(
        "--bucket",
        action="append",
        metavar="BUCKET",
        help="restrict the key to this bucket (repeatable; default: all)",
    )
    p.set_defaults(func=cmd_create_key)

    p = sub.add_parser("simulate", help="write a synthetic labelled dataset as JSON lines")
    p.add_argument("--out", required=True, help="output file (e.g. events.jsonl)")
    p.add_argument("--hours", type=_positive_float, default=24.0)
    p.add_argument("--users", type=_positive_int, default=40)
    p.add_argument("--seed", type=int, default=7)
    p.set_defaults(func=cmd_simulate)

    p = sub.add_parser("demo", help="attack a running gateway and show what gets blocked")
    p.add_argument("--url", default="http://localhost:8080", help="gateway base URL")
    p.add_argument(
        "--admin-token",
        help="admin token (prefer --admin-token-file or the "
        "GW_ADMIN_TOKEN environment variable: arguments are visible in ps)",
    )
    p.add_argument("--admin-token-file", help="file containing the admin token")
    p.add_argument(
        "--scenario",
        action="append",
        metavar="NAME",
        help="attack scenario to run (repeatable; default: all)",
    )
    p.add_argument("--timeout", type=_positive_float, default=10.0)
    p.add_argument(
        "--pace", type=float, default=0.02, help="pause between legitimate requests in seconds"
    )
    p.add_argument("--seed", type=int, help="seed for reproducible names/addresses")
    p.add_argument("--json", action="store_true", help="print the raw JSON report")
    p.set_defaults(func=cmd_demo)
    return parser


_LOG_LEVEL_ALIASES = {"WARN": "WARNING", "FATAL": "CRITICAL"}
_LOG_LEVELS = ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG")


def normalize_log_level(value: str | None, default: str = "INFO", *, warn: bool = True) -> str:
    """A ``GW_LOG_LEVEL`` value as a level name both logging and uvicorn accept."""
    name = (value or "").strip().upper()
    name = _LOG_LEVEL_ALIASES.get(name, name)
    if name not in _LOG_LEVELS:
        if value and warn:
            _err(f"warning: unknown log level {value!r}; using {default}")
        return default
    return name


def _configured_log_level() -> str:
    try:
        return normalize_log_level(Settings().log_level)
    except Exception:  # invalid settings are reported by the command itself
        return "INFO"


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    level = logging.DEBUG if args.verbose else logging.WARNING
    if args.command in ("serve", "train"):
        # GW_LOG_LEVEL governs the gateway's own loggers too (not only uvicorn's).
        level = logging.DEBUG if args.verbose else getattr(logging, _configured_log_level())
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
