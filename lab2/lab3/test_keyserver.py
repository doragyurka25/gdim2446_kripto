import base64
import importlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


def _valid_pubkey():
    """65537 (0x010001) és egy tetszőleges, vezető-nulla-mentes n base64-ben."""
    n_int = (1 << 2047) + 12345  # biztosan nem indul 0x00 bájttal
    n_bytes = n_int.to_bytes((n_int.bit_length() + 7) // 8, "big")
    e_bytes = (65537).to_bytes(3, "big").lstrip(b"\x00")
    return {
        "n": base64.b64encode(n_bytes).decode("ascii"),
        "e": base64.b64encode(e_bytes).decode("ascii"),
    }


@pytest.fixture()
def ks_client(monkeypatch):
    monkeypatch.setenv("CONTROL_TOKEN", "teszt-token")
    import keyserver
    importlib.reload(keyserver)
    keyserver.app.testing = True
    return keyserver.app.test_client()


def test_register_valid_returns_ok(ks_client):
    body = {
        "client_id": "azim1234-1",
        "url": "https://azim1234-1.onrender.com",
        "pubkey": _valid_pubkey(),
    }
    resp = ks_client.post("/register", json=body)
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_lookup_after_register_returns_same_data(ks_client):
    pubkey = _valid_pubkey()
    body = {"client_id": "azim1234-1", "url": "https://azim1234-1.onrender.com", "pubkey": pubkey}
    ks_client.post("/register", json=body)

    resp = ks_client.get("/lookup/azim1234-1")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["client_id"] == "azim1234-1"
    assert data["url"] == "https://azim1234-1.onrender.com"
    assert data["pubkey"]["n"] == pubkey["n"]
    assert data["pubkey"]["e"] == pubkey["e"]


def test_lookup_unknown_client_returns_404(ks_client):
    resp = ks_client.get("/lookup/azim1234-9")
    assert resp.status_code == 404
    assert resp.get_json() == {"error": "not found"}


def test_register_overwrite_by_anyone_is_allowed(ks_client):
    """Ez szándékos gyengeség (lásd 2.1 és 5. fejezet) -- NEM szabad kijavítani,
    bárki felülírhatja bárki más bejegyzését."""
    pubkey1 = _valid_pubkey()
    pubkey2 = _valid_pubkey()

    ks_client.post(
        "/register",
        json={"client_id": "azim1234-1", "url": "https://real-owner.example", "pubkey": pubkey1},
    )
    resp = ks_client.post(
        "/register",
        json={"client_id": "azim1234-1", "url": "https://attacker.example", "pubkey": pubkey2},
    )
    assert resp.status_code == 200

    lookup = ks_client.get("/lookup/azim1234-1").get_json()
    assert lookup["url"] == "https://attacker.example"
    assert lookup["pubkey"]["n"] == pubkey2["n"]


def test_register_missing_fields_returns_400(ks_client):
    resp = ks_client.post("/register", json={"client_id": "azim1234-1"})
    assert resp.status_code == 400
    assert "error" in resp.get_json()


def test_register_invalid_json_body_returns_400(ks_client):
    resp = ks_client.post("/register", data="ez nem json", content_type="application/json")
    assert resp.status_code == 400


def test_register_wrong_e_returns_400(ks_client):
    """Az e mezőnek pontosan 65537-nek (AQAB) kell lennie."""
    body = _valid_pubkey()
    body["e"] = base64.b64encode((3).to_bytes(1, "big")).decode("ascii")
    resp = ks_client.post(
        "/register",
        json={"client_id": "azim1234-1", "url": "https://x.example", "pubkey": body},
    )
    assert resp.status_code == 400


def test_register_invalid_base64_n_returns_400(ks_client):
    body = {"n": "!!! nem base64 !!!", "e": "AQAB"}
    resp = ks_client.post(
        "/register",
        json={"client_id": "azim1234-1", "url": "https://x.example", "pubkey": body},
    )
    assert resp.status_code == 400


def test_register_empty_client_id_returns_400(ks_client):
    resp = ks_client.post(
        "/register",
        json={"client_id": "", "url": "https://x.example", "pubkey": _valid_pubkey()},
    )
    assert resp.status_code == 400


def test_log_requires_token(ks_client):
    resp = ks_client.get("/log")
    assert resp.status_code == 401

    resp = ks_client.get("/log", headers={"X-Control-Token": "teszt-token"})
    assert resp.status_code == 200


def test_log_contains_register_event(ks_client):
    ks_client.post(
        "/register",
        json={"client_id": "azim1234-1", "url": "https://x.example", "pubkey": _valid_pubkey()},
    )
    resp = ks_client.get("/log", headers={"X-Control-Token": "teszt-token"})
    assert "azim1234-1" in resp.get_data(as_text=True)
    assert "register" in resp.get_data(as_text=True)
