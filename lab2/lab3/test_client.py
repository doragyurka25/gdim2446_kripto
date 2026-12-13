import importlib
import os
import sys
import shared
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture()
def client_module(monkeypatch):
    # Üres env -> a modul betöltésekor NEM próbál regisztrálni a KeyServernél
    # (lásd a fájl végén: "if cc.client_id and cc.client_url and cc.keyserver_url").
    monkeypatch.setenv("CLIENT_ID", "")
    monkeypatch.setenv("PUBLIC_URL", "")
    monkeypatch.setenv("KEYSERVER_URL", "")
    monkeypatch.setenv("CONTROL_TOKEN", "teszt-token")
    monkeypatch.delenv("ALGORITHMS", raising=False)
    import client
    importlib.reload(client)
    return client


# ---------- 3.3: a közös kulcs tesztvektora ----------

def test_derive_shared_key_test_vector(client_module):
    key_a = bytes(range(0, 32))        # 00 01 02 ... 1f
    key_b = bytes(range(0x20, 0x40))   # 20 21 22 ... 3f
    alg = {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}
    k = shared.derive_shared_key(key_a, key_b, alg)
    assert k.hex() == "fdeab9acf3710362bd2658cdc9a29e8f"


def test_derive_shared_key_lengths_by_cipher(client_module):
    key_a = os.urandom(32)
    key_b = os.urandom(32)
    assert len(shared.derive_shared_key(key_a, key_b, {"cipher": "AES-128"})) == 16
    assert len(shared.derive_shared_key(key_a, key_b, {"cipher": "AES-192"})) == 24
    assert len(shared.derive_shared_key(key_a, key_b, {"cipher": "AES-256"})) == 32


def test_derive_shared_key_rejects_wrong_halfsecret_length(client_module):
    with pytest.raises(ValueError):
        shared.derive_shared_key(b"\x00" * 10, os.urandom(32), {"cipher": "AES-128"})


# ---------- RSA-OAEP oda-vissza ----------

def test_rsa_oaep_roundtrip(client_module):
    cc = client_module.ClientClass(client_id="azim1234-1")
    pubkey_dict = cc.generate_rsa_keypair()

    secret = os.urandom(32)
    ciphertext_b64 = cc._encrypt_rsa_oaep(pubkey_dict, secret)

    raw = shared.b64_decode_bytes(ciphertext_b64)
    assert len(raw) == 256  # 3.1: "A titkosított halfsecret pontosan 256 bájt"

    decrypted = cc._decrypt_rsa_oaep(ciphertext_b64)
    assert decrypted == secret


def test_rsa_oaep_pubkey_json_has_aqab_exponent(client_module):
    cc = client_module.ClientClass(client_id="azim1234-1")
    pubkey_dict = cc.generate_rsa_keypair()
    assert pubkey_dict["e"] == "AQAB"


# ---------- 3.2: algoritmusválasztási szabály ----------

AES128_CBC_SF = {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}
AES256_CBC_SF = {"cipher": "AES-256", "blocksize": 16, "mode": "CBC", "padding": "SF"}
AES128_ECB_SF = {"cipher": "AES-128", "blocksize": 16, "mode": "ECB", "padding": "SF"}


def test_choose_algorithm_returns_first_common_element(client_module):
    """A fogadó a kezdeményező listájának ELSŐ olyan elemét választja,
    amely az ő listájában is szerepel."""
    cc = client_module.ClientClass(
        client_id="azim1234-2",
        algorithms=[AES128_CBC_SF, AES128_ECB_SF],
    )
    initiator_list = [AES256_CBC_SF, AES128_ECB_SF, AES128_CBC_SF]
    chosen = cc._choose_algorithm(initiator_list)
    assert chosen == AES128_ECB_SF  # ez az első, ami a sajátjában is szerepel


def test_choose_algorithm_returns_none_when_no_common_element(client_module):
    cc = client_module.ClientClass(
        client_id="azim1234-2",
        algorithms=[AES128_ECB_SF],
    )
    initiator_list = [AES256_CBC_SF]
    chosen = cc._choose_algorithm(initiator_list)
    assert chosen is None


def test_default_algorithms_always_include_mandatory_aes128_cbc_sf(client_module):
    """Minden kliens listájában kötelezően szerepel az AES-128/CBC/SF leírás."""
    custom = [AES256_CBC_SF]  # a kötelező hiányzik -> a kódnak pótolnia kell
    parsed = client_module.parse_algorithms_list(custom)
    assert AES128_CBC_SF in parsed


# ---------- encrypt_msg_payload / decrypt_msg_payload (3.4) ----------

@pytest.mark.parametrize("mode", ["ECB", "CBC", "CFB", "OFB", "CTR"])
def test_encrypt_decrypt_roundtrip_all_modes(client_module, mode):
    cc = client_module.ClientClass(client_id="azim1234-1")
    key = os.urandom(16)
    alg = {"cipher": "AES-128", "blocksize": 16, "mode": mode, "padding": "SF"}

    for text in ["", "a", "a" * 16, "a" * 300, "árvíztűrő tükörfúrógép"]:
        payload = cc.encrypt_msg_payload(text, alg, key)
        assert cc.decrypt_msg_payload(payload, alg, key) == text


def test_encrypt_decrypt_roundtrip_non_sf_padding(client_module):
    """A padding mezőt ténylegesen figyelembe kell venni, nem hardkódolva kell lennie."""
    cc = client_module.ClientClass(client_id="azim1234-1")
    key = os.urandom(16)
    for padding_name in ("ZERO", "DES", "SF"):
        alg = {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": padding_name}
        payload = cc.encrypt_msg_payload("12345", alg, key)
        assert cc.decrypt_msg_payload(payload, alg, key) == "12345"


def test_ecb_payload_has_no_iv(client_module):
    cc = client_module.ClientClass(client_id="azim1234-1")
    key = os.urandom(16)
    alg = {"cipher": "AES-128", "blocksize": 16, "mode": "ECB", "padding": "SF"}
    # 15 bájt + 1 bájt SF-padding = pontosan 1 blokk (ha a bemenet már blokkméret-
    # többszörös lenne, a 3.4 szerint egy TELJES extra blokk kerülne a végére).
    payload = cc.encrypt_msg_payload("0123456789abcde", alg, key)
    raw = shared.b64_decode_bytes(payload)
    assert len(raw) == 16  # nincs IV, csak az 1 ciphertext blokk


# ---------- boríték (/inbox) validáció ----------

def test_inbox_rejects_missing_fields(client_module):
    app = client_module.app
    app.testing = True
    tc = app.test_client()
    resp = tc.post("/inbox", json={"type": "hello"})
    assert resp.status_code == 400


def test_inbox_rejects_empty_payload_for_non_bye(client_module):
    app = client_module.app
    app.testing = True
    tc = app.test_client()
    envelope = {
        "type": "hello",
        "from": "azim1234-1",
        "to": "azim1234-2",
        "session_id": "aabbccdd11223344",
        "payload": "",
    }
    resp = tc.post("/inbox", json=envelope)
    assert resp.status_code == 400


def test_inbox_accepts_bye_with_empty_payload(client_module):
    app = client_module.app
    app.testing = True
    tc = app.test_client()
    envelope = {
        "type": "bye",
        "from": "azim1234-1",
        "to": "azim1234-2",
        "session_id": "aabbccdd11223344",
        "payload": "",
    }
    resp = tc.post("/inbox", json=envelope)
    assert resp.status_code == 202
    assert resp.get_json() == {"status": "accepted"}


def test_inbox_accepts_valid_envelope(client_module):
    app = client_module.app
    app.testing = True
    tc = app.test_client()
    envelope = {
        "type": "hello",
        "from": "azim1234-1",
        "to": "azim1234-2",
        "session_id": "aabbccdd11223344",
        "payload": "c29tZS1wYXlsb2Fk",
    }
    resp = tc.post("/inbox", json=envelope)
    assert resp.status_code == 202


def test_control_endpoints_require_token(client_module):
    app = client_module.app
    app.testing = True
    tc = app.test_client()

    resp = tc.post("/control/start", json={"peer": "azim1234-2"})
    assert resp.status_code == 401

    resp = tc.get("/log")
    assert resp.status_code == 401


# ---------- 3.5: utalásüzenet értelmezése ----------

def test_transfer_regex_matches_spec_example(client_module):
    text = "OSSZEG=000000100;TOKEN=3f9a1c0b7d2e4a65;MEGJEGYZES=teszt"
    m = client_module.TRANSFER_RE.match(text)
    assert m is not None
    assert m.group("osszeg") == "000000100"
    assert m.group("token") == "3f9a1c0b7d2e4a65"
    assert m.group("megjegyzes") == "teszt"


def test_transfer_regex_rejects_wrong_format(client_module):
    assert client_module.TRANSFER_RE.match("OSSZEG=123;TOKEN=abc;MEGJEGYZES=x") is None
    assert client_module.TRANSFER_RE.match("ez egy sima szoveges uzenet") is None


def test_run_initiator_conversation_builds_correct_transfer_message(client_module, monkeypatch):
    """A /control/start transfer mezőjéből pontosan a 3.5 szerinti formátumú
    első üzenetnek kell keletkeznie, amit a fogadó a TRANSFER_RE-vel felismer."""
    cc = client_module.ClientClass(client_id="azim1234-1")
    sent = []
    monkeypatch.setattr(cc, "send_envelope", lambda *a, **k: sent.append(a))

    session_id = "aabbccdd11223344"
    cc.sessions[session_id] = {
        "session_id": session_id,
        "partner_id": "azim1234-2",
        "partner": {"url": "http://example.invalid", "pubkey": {}},
        "chosen": {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"},
        "shared_key": os.urandom(16),
        "transfer": {"amount": "100", "token": "3f9a1c0b7d2e4a65"},
    }

    cc.run_initiator_conversation(session_id)

    # Az első elküldött üzenet a titkosított utalás -- dekódoljuk és ellenőrizzük
    assert len(sent) == 3  # transfer + 2 kötelező üzenet
    first_payload_b64 = sent[0][4]
    session = cc.sessions[session_id]
    plain = cc.decrypt_msg_payload(first_payload_b64, session["chosen"], session["shared_key"])
    m = client_module.TRANSFER_RE.match(plain)
    assert m is not None
    assert m.group("osszeg") == "000000100"  # zfill(9) -> 9 számjegyre kiegészítve
    assert m.group("token") == "3f9a1c0b7d2e4a65"
