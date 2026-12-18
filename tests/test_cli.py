"""Tests for the command line interface."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from gridwarden import cli
from gridwarden.crypto import decode_master_key
from gridwarden.models import AccessEvent, AttackType
from gridwarden.persistence import Database


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolated GW_* environment with a temporary data dir and no admin token."""
    for name in list(os.environ):
        if name.startswith("GW_"):
            monkeypatch.delenv(name)
    data_dir = tmp_path / "data"
    monkeypatch.setenv("GW_DATA_DIR", str(data_dir))
    # setenv first so monkeypatch restores the variable even if a command sets it.
    monkeypatch.setenv("GW_ADMIN_TOKEN", "placeholder")
    monkeypatch.delenv("GW_ADMIN_TOKEN")
    monkeypatch.chdir(tmp_path)  # no stray .env file
    return data_dir


def test_keygen_prints_a_valid_master_key(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["keygen"]) == 0
    first = capsys.readouterr().out.strip()
    assert len(decode_master_key(first)) == 32
    cli.main(["keygen"])
    assert capsys.readouterr().out.strip() != first


def test_create_key(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        cli.main(["create-key", "--name", "backup", "--bucket", "finance", "--bucket", "hr-docs"])
        == 0
    )
    out = capsys.readouterr().out
    api_key = out.strip().splitlines()[-1]
    assert api_key.startswith("gw_")
    with Database(env / "gridwarden.db") as db:
        record = db.verify_api_key(api_key)
        assert record is not None
        assert record.name == "backup"
        assert record.allowed_buckets == ["finance", "hr-docs"]
    assert "finance, hr-docs" in out


def test_create_key_migrates_legacy_database(
    env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env.mkdir(mode=0o700)
    with Database(env / "jyuneslymer.db") as db:  # left behind by v0.1.0
        _, old_key = db.create_api_key("old")
    assert cli.main(["create-key", "--name", "new"]) == 0
    new_key = capsys.readouterr().out.strip().splitlines()[-1]
    assert not (env / "jyuneslymer.db").exists()
    with Database(env / "gridwarden.db") as db:
        assert {k.name for k in db.list_api_keys()} == {"old", "new"}
        assert db.verify_api_key(new_key) is not None
        assert db.verify_api_key("jym_" + old_key.removeprefix("gw_")) is not None


def test_create_key_rejects_invalid_bucket(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["create-key", "--name", "x", "--bucket", "../etc"]) == 2
    assert "invalid bucket" in capsys.readouterr().err


def test_simulate_writes_jsonl(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "out" / "events.jsonl"
    assert (
        cli.main(["simulate", "--out", str(out), "--hours", "2", "--users", "6", "--seed", "3"])
        == 0
    )
    lines = out.read_text().splitlines()
    assert lines
    events = [AccessEvent.model_validate_json(line) for line in lines]
    assert all(e.label is not None for e in events)
    assert {e.label for e in events} - {AttackType.NORMAL}
    assert events == sorted(events, key=lambda e: e.timestamp)
    assert f"Wrote {len(events)} events" in capsys.readouterr().out
    # Deterministic for the same seed.
    again = tmp_path / "again.jsonl"
    cli.main(["simulate", "--out", str(again), "--hours", "2", "--users", "6", "--seed", "3"])
    assert again.read_text() == out.read_text()


def test_simulate_rejects_bad_arguments(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        cli.main(["simulate", "--out", str(tmp_path / "x"), "--hours", "-1"])


def _fake_report() -> dict[str, Any]:
    attacks = {
        a.value: {
            "sessions": 4,
            "sessions_blocked": 4,
            "incident_detection": 1.0,
            "event_recall_block": 0.95,
            "median_events_before_first_block": 2.0,
        }
        for a in AttackType
        if a is not AttackType.NORMAL
    }
    return {
        "trained_at": "2026-01-01T00:00:00+00:00",
        "feature_version": 2,
        "sklearn_version": "1.x",
        "training": {"rows": 1000},
        "evaluation": {"events": 500, "benign_events": 450, "seeds": [1]},
        "benign": {"alert_rate": 0.01, "block_rate": 0.002},
        "anomaly": {"benign_rate_ge_0_7": 0.005},
        "classifier": {"macro_f1": 0.95, "ransomware": {"f1": 0.9}},
        "attacks": attacks,
        "targets_met": {"benign_block_rate": True},
        "timing_seconds": {"total": 1.5},
    }


def test_train_prints_metrics_table(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from gridwarden import detection

    seen: dict[str, Any] = {}

    def fake_train(settings: Any, out_dir: Path | None = None) -> dict[str, Any]:
        seen.update(
            hours=settings.training_hours,
            users=settings.training_users,
            seed=settings.training_seed,
            out=out_dir,
        )
        return _fake_report()

    monkeypatch.setattr(detection, "train_models", fake_train)
    out_dir = env / "m"
    assert (
        cli.main(["train", "--hours", "6", "--users", "12", "--seed", "5", "--out", str(out_dir)])
        == 0
    )
    assert seen == {"hours": 6.0, "users": 12, "seed": 5, "out": out_dir}
    text = capsys.readouterr().out
    assert "ransomware" in text and "credential_misuse" in text
    assert "0.20%" in text  # benign block rate
    assert "All targets met." in text


def test_evaluate(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["evaluate"]) == 1
    assert "gridwarden train" in capsys.readouterr().err
    model_dir = env / "models"
    model_dir.mkdir(parents=True)
    (model_dir / "report.json").write_text(json.dumps(_fake_report()))
    assert cli.main(["evaluate"]) == 0
    text = capsys.readouterr().out
    assert "brute_force" in text and "4/4" in text
    (model_dir / "report.json").write_text("{not json")
    assert cli.main(["evaluate", "--model-dir", str(model_dir)]) == 1


def test_serve_generates_admin_token(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import uvicorn

    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append({"app": app, **kw}))
    assert cli.main(["serve", "--host", "127.0.0.1", "--port", "9999"]) == 0
    token_file = env / "admin.token"
    token = token_file.read_text().strip()
    assert len(token) >= 32
    assert token_file.stat().st_mode & 0o777 == 0o600
    assert os.environ["GW_ADMIN_TOKEN"] == token
    out = capsys.readouterr().out
    assert token not in out
    assert str(token_file) in out
    (call,) = calls
    assert call["app"] == "gridwarden.api.app:create_app"
    assert call["factory"] is True
    assert call["host"] == "127.0.0.1" and call["port"] == 9999
    assert call["proxy_headers"] is False

    # A second start reuses the stored token.
    monkeypatch.delenv("GW_ADMIN_TOKEN")
    assert cli.main(["serve"]) == 0
    assert os.environ["GW_ADMIN_TOKEN"] == token


def test_serve_never_prints_env_token(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: None)
    monkeypatch.setenv("GW_ADMIN_TOKEN", "env-provided-secret-token-123")
    assert cli.main(["serve"]) == 0
    out = capsys.readouterr().out
    assert "env-provided-secret-token-123" not in out
    assert not (env / "admin.token").exists()


def test_admin_token_file_safety(tmp_path: Path) -> None:
    target = tmp_path / "real"
    target.write_text("x" * 40)
    link = tmp_path / "admin.token"
    link.symlink_to(target)
    with pytest.raises((ValueError, OSError)):
        cli.load_or_create_admin_token(link)
    short = tmp_path / "short.token"
    short.write_text("abc")
    with pytest.raises(ValueError):
        cli.load_or_create_admin_token(short)


def test_demo_prints_results(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from gridwarden import simulator

    captured: dict[str, Any] = {}

    def fake_demo(
        base_url: str,
        admin_token: str,
        scenarios: list[str] | None = None,
        timeout: float = 10.0,
        **kw: Any,
    ) -> dict[str, Any]:
        captured.update(url=base_url, token=admin_token, scenarios=scenarios)
        return {
            "ok": True,
            "base_url": base_url,
            "error": None,
            "health": {"status_code": 200, "body": {"models_ready": True, "storage": "local"}},
            "setup": {"keys_created": ["a", "b"], "buckets": ["x"], "objects_uploaded": 3},
            "normal": {"requests_sent": 50, "wrongly_blocked": 0, "status_counts": {"200": 50}},
            "scenarios": {
                "ransomware": {
                    "blocked": True,
                    "first_block_at_request": 3,
                    "requests_sent": 3,
                    "attacker_ip": "203.0.113.1",
                    "attacker_country": "KP",
                    "status_counts": {"200": 2, "403": 1},
                }
            },
            "summary": {
                "scenarios_run": 1,
                "scenarios_blocked": 1,
                "legit_wrongly_blocked": 0,
                "duration_s": 0.5,
            },
        }

    monkeypatch.setattr(simulator, "run_live_demo", fake_demo)
    assert (
        cli.main(
            ["demo", "--url", "http://gw:8080", "--admin-token", "tok", "--scenario", "ransomware"]
        )
        == 0
    )
    assert captured == {"url": "http://gw:8080", "token": "tok", "scenarios": ["ransomware"]}
    out = capsys.readouterr().out
    assert "BLOCKED" in out and "ransomware" in out and "1/1" in out

    # Token from a file; JSON output.
    token_file = env.parent / "tok.txt"
    token_file.write_text("file-token\n")
    assert cli.main(["demo", "--admin-token-file", str(token_file), "--json"]) == 0
    assert captured["token"] == "file-token"
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_demo_requires_token(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["demo", "--url", "http://localhost:1"]) == 2
    assert "admin token" in capsys.readouterr().err


def test_demo_against_unreachable_gateway(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["demo", "--url", "http://127.0.0.1:9", "--admin-token", "t", "--timeout", "1"])
    assert code == 1
    assert "unreachable" in capsys.readouterr().out


def test_no_command_shows_usage(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 2


def test_python_dash_m_entry_point(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "gridwarden", "keygen"],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=tmp_path,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert len(decode_master_key(result.stdout.strip())) == 32


@pytest.mark.parametrize(
    ("value", "root", "uvicorn_level"),
    [("WARNING", "WARNING", "warning"), ("warn", "WARNING", "warning"),
     ("DEBUG", "DEBUG", "debug"), ("nonsense", "INFO", "info")],
)
def test_log_level_controls_the_gateway_loggers(
    env: Path, monkeypatch: pytest.MonkeyPatch, value: str, root: str, uvicorn_level: str
) -> None:
    # Regression: GW_LOG_LEVEL only reached uvicorn; the gateway's own loggers stayed INFO
    # and "WARN" (valid for logging) crashed uvicorn at startup.
    import logging

    import uvicorn

    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append(kw))
    monkeypatch.setenv("GW_LOG_LEVEL", value)
    seen: dict[str, int] = {}
    monkeypatch.setattr(logging, "basicConfig", lambda **kw: seen.update(level=kw["level"]))
    assert cli.main(["serve"]) == 0
    assert seen["level"] == getattr(logging, root)
    assert calls[0]["log_level"] == uvicorn_level
