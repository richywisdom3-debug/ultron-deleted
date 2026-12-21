"""API contract smoke tests (offline, no chain calls)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ULTRON_KEYSTORE_PASSWORD", "unit-test-passphrase")
    monkeypatch.setenv("ULTRON_HOME", str(tmp_path / "home"))
    from api.main import create_app
    app = create_app(api_token="test-token")
    return TestClient(app)


def _headers():
    return {"Authorization": "Bearer test-token"}


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["ok"] is True


def test_auth_required_on_protected_route(client):
    r = client.get("/targets")
    assert r.status_code == 401
    r = client.get("/targets", headers=_headers())
    assert r.status_code == 200


def test_create_and_list_targets(client):
    r = client.post("/targets", headers=_headers(),
                    json={"chain_id": 1, "address": "0x" + "ab" * 20, "kind": "contract", "label": "t"})
    assert r.status_code == 200
    rows = client.get("/targets", headers=_headers()).json()
    assert any(row["address"].lower() == "0x" + "ab" * 20 for row in rows)


def test_panic_endpoint(client):
    r = client.post("/panic", headers=_headers(), json={"chain": 1})
    assert r.status_code == 200 and r.json()["panicked"] is True


def test_ops_lifecycle_endpoints(client):
    # create an op directly through the store behind the API
    ctx = client.app.state.ctx
    ctx.store.create_op("op-api", 1, "exploit", {"x": 1})
    r = client.get("/ops/op-api", headers=_headers())
    assert r.status_code == 200 and r.json()["state"] == "planned"
    r = client.post("/ops/op-api/cancel", headers=_headers())
    assert r.status_code == 200 and r.json()["state"] == "abandoned"
    r = client.post("/ops/op-api/cancel", headers=_headers())
    assert r.status_code == 409


def test_keys_cold_roundtrip(client):
    addr = "0x" + "cd" * 20
    r = client.post("/keys/cold", headers=_headers(), json={"address": addr, "chain_id": 1, "label": "cold"})
    assert r.status_code == 200
    rows = client.get("/keys/cold", headers=_headers(), params={"chain": 1}).json()
    assert rows[0]["address"].lower() == addr


def test_profits_endpoint(client):
    r = client.get("/profits", headers=_headers())
    assert r.status_code == 200
    assert isinstance(r.json(), list)
