"""CLI end-to-end: the six operator commands, dry-run safety, panic."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

CMD = [sys.executable, "-m", "cli.main"]


def _run(args, env_extra=None, timeout=60):
    import os
    env = dict(os.environ)
    env.setdefault("ULTRON_KEYSTORE_PASSWORD", "unit-test-passphrase")
    env.setdefault("ULTRON_HOME", "/tmp/ultron_cli_home")
    if env_extra:
        env.update(env_extra)
    return subprocess.run(CMD + args, capture_output=True, text=True, timeout=timeout, env=env)


def test_help_lists_commands():
    r = _run(["--help"])
    assert r.returncode == 0
    for cmd in ("bootstrap", "config", "rpc", "key", "scan", "find", "drain", "ops", "panic", "shell"):
        assert cmd in r.stdout


def test_bootstrap_json():
    r = _run(["bootstrap", "--json"])
    assert r.returncode in (0, 1)
    data = json.loads(r.stdout)
    assert "tools" in data and "rpc_env" in data


def test_key_new_and_list(tmp_path):
    home = str(tmp_path / "home")
    r = _run(["key", "new", "--label", "clitest"], env_extra={"ULTRON_HOME": home})
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["address"].startswith("0x")
    r2 = _run(["key", "list"], env_extra={"ULTRON_HOME": home})
    assert r2.returncode == 0
    assert "clitest" in r2.stdout


def test_panic_and_ops(tmp_path):
    home = str(tmp_path / "home")
    r = _run(["panic"], env_extra={"ULTRON_HOME": home})
    assert r.returncode == 0
    assert json.loads(r.stdout)["panicked"] is True
    ops = _run(["ops", "list"], env_extra={"ULTRON_HOME": home})
    assert ops.returncode == 0


def test_drain_serve_app_has_session_routes():
    """The capture server exposes the per-session routes and renders HTML."""
    from fastapi.testclient import TestClient
    from drainer.server import create_capture_app

    class FakeSessions:
        def get(self, sid):
            if sid != "abc":
                raise KeyError(sid)
            return {"id": "abc", "assets": [{"symbol": "USDC", "amount": "1"}], "status": "open"}

        def payload(self, sid):
            return {"payload": {"primaryType": "PermitBatch"}}

        def signature(self, sid, sig):
            return {"status": "signed"}

    client = TestClient(create_capture_app(FakeSessions()))
    r = client.get("/abc")
    assert r.status_code == 200
    html = r.text
    assert "window.ethereum" in html
    assert "eth_signTypedData_v4" in html
    assert "window.location.origin" in html
    assert "http://" not in html and "https://" not in html
    assert r.headers.get("referrer-policy") == "no-referrer"
    assert r.headers.get("cache-control") == "no-store"

    r = client.get("/session/abc")
    assert r.status_code == 200 and r.json()["assets"][0]["symbol"] == "USDC"
    r = client.get("/session/unknown")
    assert r.status_code == 404
