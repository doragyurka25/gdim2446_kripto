import ast
import hashlib
import secrets
import threading
import json
import base64
import urllib.error
import urllib.request 
import sys
from pathlib import Path
import os, re
from cryptography.hazmat.primitives.asymmetric import rsa
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import Flask, Response, jsonify, request

CLIENT_ID = os.getenv("CLIENT_ID","")
PUBLIC_URL = os.getenv("PUBLIC_URL","")
KEYSERVER_URL = os.getenv("KEYSERVER_URL","")
CONTROL_TOKEN = os.getenv("CONTROL_TOKEN","")

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
LAB2_DIR = ROOT_DIR / "lab2"

candidate_dirs = [
    ROOT_DIR / "lab2" / "lab2",
    ROOT_DIR,
    BASE_DIR.parent,
    LAB2_DIR,
    BASE_DIR,
]
for d in reversed(candidate_dirs):
    if d.exists() and str(d) not in sys.path:
        sys.path.insert(0, str(d))

import shared

TRANSFER_RE = re.compile(
    r"^OSSZEG=(?P<osszeg>\d{9});TOKEN=(?P<token>[0-9a-fA-F]{16});MEGJEGYZES=(?P<megjegyzes>.*)$",
    re.DOTALL,
)

from tombtitkositok import (
    add_padding,
    delete_padding,
    encrypt_vigenere,
    decrypt_vigenere,
    encrypt_AES,
    decrypt_AES,
    encrypt_ECB,
    decrypt_ECB,
    encrypt_CBC,
    decrypt_CBC,
    encrypt_CFB,
    decrypt_CFB,
    implement_OFB,
    implement_CTR,
)

DEFAULT_AES_CBC_SF = {
    "cipher": "AES-128",
    "blocksize": 16,
    "mode": "CBC",
    "padding": "SF",
}

DEFAULT_ALGORITHMS = [
    DEFAULT_AES_CBC_SF,
    {"cipher": "AES-128", "blocksize": 16, "mode": "CTR", "padding": "SF"},
    {"cipher": "VIGENERE-BIN", "blocksize": 16, "mode": "CBC", "padding": "SF"},
]

KEY_LENGTHS = {
    "AES-128": 16,
    "AES-192": 24,
    "AES-256": 32,
    "DES": 8,
    "3DES": 24,
    "VIGENERE-BIN": 16,
    "CUSTOM": 16,
}

PADDING_MAP = {"ZERO": 0, "DES": 1, "SF": 2}

#megkeresem a megfelelo algoritmust
def parse_algorithms_list(raw_value):
    if raw_value is None or raw_value == "":
        return [dict(item) for item in DEFAULT_ALGORITHMS]

    if isinstance(raw_value, str):
        parsed = json.loads(raw_value)
    elif isinstance(raw_value, list):
        parsed = raw_value
    else:
        raise ValueError("algorithms must be a JSON list or list")

    if not isinstance(parsed, list) or len(parsed) == 0:
        raise ValueError("algorithms must be a non-empty list")

    #lekerem a JSON-bol a megfelelo attributumokat ahhoz hogy eldontsem hogy 
    #a lab2-es kodolokbol melyiket kell itt hasznalnom
    cleaned = []
    for item in parsed:
        if not isinstance(item, dict):
            raise ValueError("Each algorithm entry must be an object")
        cipher = item.get("cipher")
        blocksize = item.get("blocksize")
        mode = item.get("mode")
        padding_mode = item.get("padding")
        if not all(isinstance(x, str) and x for x in (cipher, mode, padding_mode)):
            raise ValueError("Invalid algorithm fields")
        if not isinstance(blocksize, int) or blocksize <= 0:
            raise ValueError("Invalid algorithm blocksize")
        cleaned.append(
            {
                "cipher": cipher,
                "blocksize": blocksize,
                "mode": mode,
                "padding": padding_mode,
            }
        )

    # Kötelező AES-128 / CBC / SF biztosítása, ha nincs benne
    if DEFAULT_AES_CBC_SF not in cleaned:
        cleaned.append(dict(DEFAULT_AES_CBC_SF))

    return cleaned

class ClientClass():

    def __init__(self, client_id=None, client_url=None, active_session=None, control_token = None, algorithms = None, session_id=None, sessions = None, logs = None, keyserver_url = None):
        self.client_id = client_id if client_id is not None else CLIENT_ID
        self.client_url = client_url if client_url is not None else PUBLIC_URL
        self.keyserver_url = keyserver_url if keyserver_url is not None else KEYSERVER_URL
        self.active_session = active_session
        self.session_id = session_id 
        self.lock = threading.Lock()
        self.sessions = sessions if sessions is not None else {}
        self.logs =  logs if logs is not None else []
        self.private_key = None
        self.public_key = None
        self.pubkey_payload = None
        self.control_token = (
            control_token if control_token is not None else CONTROL_TOKEN
        )
        self.algorithms = (
            parse_algorithms_list(algorithms)
            if algorithms is not None
            else parse_algorithms_list(DEFAULT_ALGORITHMS)
        )

    #idobelyeggel stb letrehozom a logot
    def _log(self, session_id, message):
        ts = datetime.now(timezone.utc).isoformat()
        line = f"[{ts}] client_id={self.client_id} session_id={session_id or '-'} {message}"
        print(line, flush=True)

        with self.lock:
            self.logs.append(line)

    #felepiti a szabvanyos boritekot
    def send_envelope(self, session_id, partner_url, msg_type, recipient_id, payload_str):
        envelope = {
            "type": msg_type,
            "from": self.client_id,
            "to": recipient_id,
            "session_id": session_id,
            "payload": payload_str,
        }
        self._log(
            session_id,
            f"event=send_envelope type={msg_type} to={recipient_id} payload={payload_str}",
        )
        #elkuldom a requestet a 2. kliens /inbox-ara
        status, body = self.send_request(
            "POST",
            f"{partner_url.rstrip('/')}/inbox",
            payload_dict=envelope,
            timeout=15,
        )
        self._log(
            session_id,
            f"event=send_envelope_result type={msg_type} status={status} body={body}",
        )
        return status, body

    #RSA-val hasznaljak randomizalasra igy hasnlo bemenetek kulonbozo enkriptalt kimenetet adnak 
    def _encrypt_rsa_oaep(self, recipient_pubkey_dict: dict, secret_bytes: bytes) -> str:
        pub_key = shared._public_key_from_dict(recipient_pubkey_dict)
        encrypted = pub_key.encrypt(
            secret_bytes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()), #valtozo hosszu pszeudorandom kimenetet hoz letre a hashelo algoritmus segitsegeve
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        #ha nem megfelelo a hossz akkor kitoldom 0-okkal
        if len(encrypted) < 256:
            encrypted = encrypted.rjust(256, b"\x00")
        elif len(encrypted) > 256: #ha hosszabb akkor levagom megf. meretre
            encrypted = encrypted[-256:]
        return shared.b64_encode_bytes(encrypted)

    #most ugyanext csinalom hogy dekodoljam
    def _decrypt_rsa_oaep(self, b64_ciphertext: str) -> bytes:
        if self.private_key is None:
            raise RuntimeError("RSA private key is not initialized")
        raw = shared.b64_decode_bytes(b64_ciphertext)
        if len(raw) < 256:
            raw = raw.rjust(256, b"\x00")
        return self.private_key.decrypt(
            raw,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    
    def _select_cipher_funcs(self, alg_config: dict):
        cipher_name = alg_config["cipher"]
        mode = alg_config["mode"]

        #eldontom hogy melyik kodolo/dekodolo fuggvenyt kell hasznaljam a masik hazimbol
        if cipher_name == "VIGENERE-BIN":
            enc_fn, dec_fn = encrypt_vigenere, decrypt_vigenere
        elif cipher_name.startswith("AES"):
            enc_fn, dec_fn = encrypt_AES, decrypt_AES
        else:
            raise ValueError(f"Unsupported cipher '{cipher_name}'")

        mode_map = {
            "ECB": (encrypt_ECB, decrypt_ECB),
            "CBC": (encrypt_CBC, decrypt_CBC),
            "CFB": (encrypt_CFB, decrypt_CFB),
            "OFB": (implement_OFB, implement_OFB),
            "CTR": (implement_CTR, implement_CTR),
        }
        if mode not in mode_map:
            raise ValueError(f"Unsupported mode '{mode}'")

        #lkuldom hogy milyen algoritmussal es milyen moddal kodolok,dekodolok
        mode_enc, mode_dec = mode_map[mode]
        return enc_fn, dec_fn, mode_enc, mode_dec

    #a szoveget amit kuldok titkositanom kell
    def encrypt_msg_payload(self, plaintext: str, alg_config: dict, shared_key: bytes) -> str:
        #mennyi blocksize, melyik mod es melyik algoritmus
        blocksize = alg_config["blocksize"]
        mode = alg_config["mode"]
        enc_fn, _, mode_enc, _ = self._select_cipher_funcs(alg_config)

        #eldonti mennyi padding kell es paddingel
        raw_plain = bytearray(plaintext.encode("utf-8"))
        padding_type = PADDING_MAP[alg_config["padding"]]
        padded = add_padding(raw_plain, blocksize, padding_type)

        if mode == "ECB":
            cipher_bytes = mode_enc(padded, shared_key, b"", blocksize, enc_fn)
            combined = cipher_bytes
        else:
            #veletlen IV-t general
            iv = secrets.token_bytes(blocksize)
            cipher_bytes = mode_enc(padded, shared_key, iv, blocksize, enc_fn)
            combined = iv + cipher_bytes

        return shared.b64_encode_bytes(combined)

    def decrypt_msg_payload(self, b64_payload: str, alg_config: dict, shared_key: bytes) -> str:
        blocksize = alg_config["blocksize"]
        mode = alg_config["mode"]

        enc_fn, dec_fn, _, mode_dec = self._select_cipher_funcs(alg_config)

        raw = shared.b64_decode_bytes(b64_payload)
        if mode == "ECB":
            iv = b""
            cipher_bytes = raw
        else:
            if len(raw) < blocksize:
                raise ValueError("Payload shorter than IV blocksize")
            iv = raw[:blocksize]
            cipher_bytes = raw[blocksize:]

        if mode in ("CFB", "OFB", "CTR"):
            block_func = enc_fn
        else:
            block_func = dec_fn

        #megint kivalasztom hogy mennyi a padding es kitorlom
        decrypted_padded = mode_dec(cipher_bytes, shared_key, iv, blocksize, block_func)
        padding_type = PADDING_MAP[alg_config["padding"]]
        unpadded = delete_padding(decrypted_padded, blocksize, padding_type)
        return unpadded.decode("utf-8")

    #kivalasztom hogy melyik algoritmust hasznaljam
    def _choose_algorithm(self, initiator_algs: list):
        with self.lock:
            own_algs = list(self.algorithms)
        for alg in initiator_algs:
            if alg in own_algs:
                return alg
        return None

    #
    def send_encrypted_msg(self, session_id, session, plaintext: str):
        alg = session["chosen"]
        key = session["shared_key"]
        payload_b64 = self.encrypt_msg_payload(plaintext, alg, key)
        self._log(
            session_id,
            f"event=msg_encrypt plain={plaintext!r} payload_b64={payload_b64}",
        )
        self.send_envelope(
            session_id,
            session["partner"]["url"],
            "msg",
            session["partner_id"],
            payload_b64,
        )

    def run_initiator_conversation(self, session_id):
        with self.lock:
            session = self.sessions.get(session_id)
        if not session:
            return

        transfer = session.get("transfer")
        if isinstance(transfer, dict):
            amount = str(transfer.get("amount", "")).zfill(9)
            token = str(transfer.get("token", ""))
            note = str(transfer.get("note", "utalás"))
            transfer_msg = f"OSSZEG={amount};TOKEN={token};MEGJEGYZES={note}"
            self.send_encrypted_msg(session_id, session, transfer_msg)

        for idx in range(2):
            body_text = f"Uzenet #{idx + 1} ({session_id}): " + ("A" * 260)
            self.send_encrypted_msg(session_id, session, body_text)

    #validalja a boritekot es ha helyes akkor kulon szalon inditja a 
    #handle_message-t es 202-es statust kuld vissza
    def process_inbox(self):
        inbox = request.get_data(as_text=True)
        try:
            parsed_inbox = json.loads(inbox)
        except:
            return jsonify({"error":"Invalid inbox format"}), 400

        if not isinstance(parsed_inbox, dict):
            return jsonify({"error":"Invalid inbox format"}), 400

        inbtype = parsed_inbox.get("type")
        inbfrom = parsed_inbox.get("from")
        inbto = parsed_inbox.get("to")
        inbsession_id = parsed_inbox.get("session_id")
        inbpayload = parsed_inbox.get("payload")

        if inbtype == None or inbfrom == None or inbto == None or inbsession_id == None or inbpayload == None:
            return jsonify({"error":"Invalid inbox"}), 400

        if inbtype == "" or inbfrom == "" or inbto == "" or inbsession_id == "":
            return jsonify({"error":"Invalid inbox"}), 400

        if inbtype != "bye" and inbpayload == "":
            return jsonify({"error": "Invalid inbox payload"}), 400
        
        if not isinstance(inbtype, str) or not isinstance(inbfrom, str) or not isinstance(inbto, str) or not isinstance(inbsession_id, str) or not isinstance(inbpayload, str):
            return jsonify({"error":"Invalid inbox"}), 400

        threading.Thread(target=self.handle_message, args=(parsed_inbox,), daemon=True).start()
        return jsonify({"status":"accepted"}), 202

    #ellenorzom hogy megfelel-e a big endian formatumnak
    def _int_to_b64_big_endian(self, value: int):
        if value <= 0:
            raise ValueError("RSA parameter must be positive")
        byte_len = (value.bit_length() + 7) // 8 #annyi byte-ot szamol ki amennyi a szam tarolasahoz kell big-endianban
        raw_bytes = value.to_bytes(byte_len, byteorder="big", signed=False)
        raw_bytes = raw_bytes.lstrip(b"\x00") #biztosan nem lesz igy leading zero
        return base64.b64encode(raw_bytes).decode("ascii") # e = 65537 eseten pontosan "AQAB"-ot ad vissza

    #2048 bites RSA kulcspart generalok
    def generate_rsa_keypair(self):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )

        public_key = private_key.public_key()
        numbers = public_key.public_numbers()

        public_key_dict = {
            "n": self._int_to_b64_big_endian(numbers.n),
            "e": self._int_to_b64_big_endian(numbers.e),
        }

        with self.lock:
            self.private_key = private_key
            self.public_key = public_key
            self.pubkey_payload = public_key_dict

        n_hex = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big").hex()
        self._log(None,
            f"client_id={self.client_id} session_id=- event=rsa_keygen bits=2048 e={numbers.e} n_hex={n_hex[:32]}..."
        )
        return public_key_dict
    
    def send_request(self, method,url, payload_dict=None, timeout=10):

        method = method.upper()
        data = None
        headers = {}

        if payload_dict is not None:
            data = json.dumps(payload_dict).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url=url, data=data, headers=headers,method=method)

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                parsed = json.loads(raw) if raw else None
                return resp.status, parsed
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else None
            except ValueError:
                parsed = {"raw":raw}
            return err.code, parsed
        except (urllib.error.URLError,TimeoutError, ValueError) as err:
            return None, {"error":str(err)} 


    #lekerem a partnert akinek kell kuldjem
    def lookup_partner(self, partner_id):
        if not self.keyserver_url:
            return None, None, {"error": "keyserver_url is not configured"}
        
        url = f"{self.keyserver_url}/lookup/{partner_id}"
        status, data = self.send_request("GET", url)
        if status != 200 or not isinstance(data, dict):
            return None, status, data
        return data, status, data

    #elinditom a sessiont
    def start_session(self, partner_id, transfer=None):
        #lekerem a parntenrt, ha nincs akkor kilep
        partner_info, status, err_data = self.lookup_partner(partner_id)
        if partner_info is None:
            self._log(None, 
                f"Start session failed: lookup for '{partner_id}' failed (status={status}): {err_data}"
            )
            return None

        #lekerem url es publikus kulcs, ha nincs baj van
        partner_url = partner_info.get("url")
        partner_pubkey = partner_info.get("pubkey")
        if not partner_url or not partner_pubkey:
            self._log(None, f"Start session failed: missing URL for '{partner_id}'")
            return None

        # 8 véletlen bájt hexa alakban (16 hex karakter)
        session_id = secrets.token_hex(8)
        with self.lock:
            #kivalasztom hogy melyik algoritmust hasznalom
            own_algs = list(self.algorithms)

        #letrehozok egy sessiont
        session = {
            "session_id": session_id,
            "partner_id": partner_id,
            "role": "initiator",
            "state": "hello_sent",
            "partner": {
                "client_id": partner_info.get("client_id", partner_id),
                "url": partner_url,
                "pubkey": partner_info.get("pubkey"),
            },
            "initiator_algorithms": own_algs,
            "transfer": transfer,
            "key_a": None,
            "key_b":None,
            "chosen": None,
            "shared_key": None,
            "peer_msg_count": 0,           
        }

        with self.lock:
            self.sessions[session_id] = session
            self.active_session = session
            self.session_id = session_id

        #kodolom a payloadot es uj thread-en elkuldom a boritekot
        hello_payload = shared.b64_encode_json({"algorithms":own_algs})
        threading.Thread(target=self.send_envelope, args=(session_id, partner_url, "hello", partner_id, hello_payload), daemon=True,).start()
        return session_id

    
    def handle_message(self, envelope):
        #lekerem a boritekot
        msg_type = envelope.get("type")
        sender = envelope.get("from")
        recipient = envelope.get("to")
        session_id = envelope.get("session_id")
        payload = envelope.get("payload")

        if self.client_id and recipient != self.client_id:
            self._log(session_id,f"Ignored message for '{recipient}' on '{self.client_id}'")
            return

        with self.lock:
            session = self.sessions.get(session_id)

        if session is None:
            if msg_type != "hello":
                self._log(session_id, f"Unknown session '{session_id}' for type '{msg_type}'")
                return

            partner_info, status, err_data = self.lookup_partner(sender)
            if partner_info is None:
                self._log(session_id,f"Lookup failed for '{sender}' (status={status}): {err_data}")
                return

            try:
                hello_data = shared.b64_decode_json(payload)
                peer_algs = hello_data.get("algorithms", [])
                if not isinstance(peer_algs, list):
                    raise ValueError("algorithms must be list")
            except Exception as exc:
                self._log(session_id, f"event=hello_parse_error err={exc}")
                return

            chosen = self._choose_algorithm(peer_algs)

            with self.lock:
                own_algs = list(self.algorithms)

            session = {
                "session_id": session_id,
                "partner_id": sender,
                "role": "responder",
                "state": "hello_received",
                "partner": {
                    "client_id": partner_info.get("client_id", sender),
                    "url": partner_info.get("url"),
                    "pubkey": partner_info.get("pubkey"),
                },
                "initiator_algorithms": peer_algs,
                "chosen": chosen,
                "key_a": None,
                "key_b": None,
                "shared_key": None,
                "peer_msg_count": 0,  
            }

            with self.lock:
                self.sessions[session_id] = session
                self.active_session = session
                self.session_id = session_id

            self._log(session_id, f"event=alg_negotiated chosen={chosen}")
            ack_payload = shared.b64_encode_json({"algorithms": own_algs, "chosen": chosen})
            self.send_envelope(session_id, session["partner"]["url"], "ack", sender, ack_payload)
            return
        
        if msg_type == "ack":
            try:
                ack_data = shared.b64_decode_json(payload)
                chosen = ack_data.get("chosen")
                peer_algs = ack_data.get("algorithms", [])
            except Exception as exc:
                self._log(session_id, f"event=ack_parse_error err={exc}")
                self.send_envelope(session_id, session["partner"]["url"], "bye", sender, "")
                session["state"] = "closed"
                return

            expected_chosen = None
            for cand in session.get("initiator_algorithms", []):
                if isinstance(peer_algs, list) and cand in peer_algs:
                    expected_chosen = cand
                    break

            if chosen is None or chosen != expected_chosen:
                self._log(
                    session_id,
                    f"event=ack_rejected chosen={chosen} expected={expected_chosen}",
                )
                self.send_envelope(session_id, session["partner"]["url"], "bye", sender, "")
                session["state"] = "closed"
                return

            session["chosen"] = chosen
            session["state"] = "halfsecret_sent"
            key_a = secrets.token_bytes(32)
            session["key_a"] = key_a
            self._log(session_id, f"event=halfsecret_generated role=initiator key_a_hex={key_a.hex()}")

            enc_key_a = self._encrypt_rsa_oaep(session["partner"]["pubkey"], key_a)
            self.send_envelope(session_id, session["partner"]["url"], "halfsecret", sender, enc_key_a)
            return

        if msg_type == "halfsecret":
            role = session["role"]
            try:
                peer_secret = self._decrypt_rsa_oaep(payload)
            except Exception as exc:
                self._log(session_id, f"event=halfsecret_decrypt_error err={exc}")
                return

            if len(peer_secret) != 32:
                self._log(session_id, f"event=halfsecret_invalid_length len={len(peer_secret)}")
                return

            if role == "responder":
                key_a = peer_secret
                key_b = secrets.token_bytes(32)
                session["key_a"] = key_a
                session["key_b"] = key_b
                self._log(
                    session_id,
                    f"event=halfsecret_exchange role=responder key_a_hex={key_a.hex()} key_b_hex={key_b.hex()}",
                )
                if session.get("chosen") is None:
                    self.send_envelope(session_id, session["partner"]["url"], "bye", sender, "")
                    session["state"] = "closed"
                    return

                shared_key = shared.derive_shared_key(key_a, key_b, session["chosen"])
                session["shared_key"] = shared_key
                session["state"] = "ready"
                self._log(
                    session_id,
                    f"event=shared_key_derived alg={session['chosen']} key_hex={shared_key.hex()}",
                )
                enc_key_b = self._encrypt_rsa_oaep(session["partner"]["pubkey"], key_b)
                self.send_envelope(session_id, session["partner"]["url"], "halfsecret", sender, enc_key_b)
                return

            if role == "initiator":
                key_b = peer_secret
                key_a = session["key_a"]
                session["key_b"] = key_b
                shared_key = shared.derive_shared_key(key_a, key_b, session["chosen"])
                session["shared_key"] = shared_key
                session["state"] = "ready"
                self._log(
                    session_id,
                    f"event=halfsecret_received role=initiator key_b_hex={key_b.hex()}",
                )
                self._log(
                    session_id,
                    f"event=shared_key_derived alg={session['chosen']} key_hex={shared_key.hex()}",
                )
                self.run_initiator_conversation(session_id)
                return

        if msg_type == "msg":
            shared_key = session.get("shared_key")
            chosen = session.get("chosen")
            if not shared_key or not chosen:
                self._log(session_id, "event=msg_error reason=missing_shared_key_or_alg")
                return

            try:
                plain_text = self.decrypt_msg_payload(payload, chosen, shared_key)
            except Exception as exc:
                self._log(session_id, f"event=msg_decrypt_error err={exc}")
                return

            self._log(session_id, f"event=msg_decrypt plain={plain_text!r}")

            m = TRANSFER_RE.match(plain_text)
            if m:
                self._log(
                    session_id,
                    f"UTALAS osszeg={m.group('osszeg')} token={m.group('token')}",
                )

            if session["role"] == "responder":
                with self.lock:
                    session["peer_msg_count"] = session.get("peer_msg_count", 0) + 1
                    reply_text = (
                        f"Valasz #{session['peer_msg_count']} ({session_id}): "
                        + ("B" * 260)
                    )
                self.send_encrypted_msg(session_id, session, reply_text)
            elif session["role"] == "initiator":
                should_send_bye = False

                with self.lock:
                    session["peer_msg_count"] = session.get("peer_msg_count", 0) + 1

                    if (
                        session["peer_msg_count"] >= 2
                        and session.get("state") != "closed"
                    ):
                        session["state"] = "closed"
                        should_send_bye = True

                if should_send_bye:
                    self.send_envelope(
                        session_id,
                        session["partner"]["url"],
                        "bye",
                        sender,
                        "",
                    )
            return

        if msg_type == "bye":
            session["state"] = "closed"
            self._log(session_id, "event=session_closed by=peer")
            return

    #elmentem klienst
    def register_to_keyserver(self):
        if not self.keyserver_url or not self.client_id or not self.client_url:
            self._log(None, "event=register status=error reason=missing_config")
            return False, None

        with self.lock:
            pubkey_dict = self.pubkey_payload

        if pubkey_dict is None:
            pubkey_dict = self.generate_rsa_keypair()

        payload = {
            "client_id": self.client_id,
            "url": self.client_url,
            "pubkey": pubkey_dict,
        }
        target_url = f"{self.keyserver_url.rstrip('/')}/register"
        status, resp = self.send_request("POST", target_url, payload_dict=payload, timeout=15)
        ok = status == 200
        self._log(
            None,
            f"event=register url={target_url} status={status} response={resp}",
        )
        return ok, resp

    #beallitom a keyservert, az algoritmuslistat, generalok uj RSA kulcspart
    #es regisztral a keyServernel
    def control_configure(self):
        auth_err = shared.check_control_token(self)
        if auth_err is not None:
            return auth_err

        raw = request.get_data(as_text=True)
        try:
            body = json.loads(raw)
        except Exception:
            return jsonify({"error": "Invalid JSON"}), 400

        if not isinstance(body, dict):
            return jsonify({"error": "Body must be JSON object"}), 400

        new_ks = body.get("keyserver")
        if not isinstance(new_ks, str) or not new_ks:
            return jsonify({"error": "Missing or invalid keyserver"}), 400

        try:
            if "algorithms" in body and body.get("algorithms") is not None:
                new_algs = parse_algorithms_list(body.get("algorithms"))
            else:
                new_algs = parse_algorithms_list(DEFAULT_ALGORITHMS)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

        with self.lock:
            self.keyserver_url = new_ks
            self.algorithms = new_algs

        self.generate_rsa_keypair()
        ok, resp = self.register_to_keyserver()
        if not ok:
            return jsonify({"error": "KeyServer registration failed", "detail": resp}), 502

        self._log(None, f"event=control_configure keyserver={new_ks} algorithms={new_algs}")
        return jsonify({"status": "ok"}), 200

    #elindit egy uj sessiont
    def control_start(self):
        auth_err = shared.check_control_token(self)
        if auth_err is not None:
            return auth_err

        raw = request.get_data(as_text=True)
        try:
            body = json.loads(raw)
        except Exception:
            return jsonify({"error": "Invalid JSON"}), 400

        if not isinstance(body, dict):
            return jsonify({"error": "Body must be JSON object"}), 400

        #hasznalom a peer es a transfer parametereket
        peer = body.get("peer")
        if not isinstance(peer, str) or not peer:
            return jsonify({"error": "Missing or invalid peer"}), 400

        transfer = body.get("transfer")
        if transfer is not None and not isinstance(transfer, dict):
            return jsonify({"error": "Invalid transfer object"}), 400

        #elinditom az uj sessiont
        sid = self.start_session(peer, transfer=transfer)
        if not sid:
            return jsonify({"error": "Failed to start session"}), 400

        return jsonify({"status": "started", "session_id": sid}), 200

    def get_logs(self):
        err = shared.check_control_token(self)

        if err is not None:
            return err

        with self.lock:
            lines = list(self.logs)

        body = "\n".join(lines) + ("\n" if lines else "")
        return Response(body, status=200, mimetype="text/plain")

    def _check_ui_token(self) -> bool:
        expected = self.control_token or CONTROL_TOKEN
        if not expected:
            return False
        token = (
            request.headers.get("X-Control-Token")
            or request.args.get("token")
            or (request.get_json(silent=True) or {}).get("token")
            or ""
        )
        return token == expected

    def _resolve_active_session(self, session_id=None, peer_id=None):
        with self.lock:
            if session_id and session_id in self.sessions:
                return session_id, self.sessions[session_id]
            if peer_id:
                for sid in reversed(list(self.sessions.keys())):
                    sess = self.sessions[sid]
                    if sess.get("partner_id") == peer_id and sess.get("shared_key") and sess.get("chosen"):
                        return sid, sess
            if self.active_session:
                sid = self.active_session.get("session_id")
                if sid and self.active_session.get("shared_key") and self.active_session.get("chosen"):
                    return sid, self.active_session
            for sid in reversed(list(self.sessions.keys())):
                sess = self.sessions[sid]
                if sess.get("shared_key") and sess.get("chosen"):
                    return sid, sess
        return None, None

    def send_ui_message(self, text: str, session_id=None, peer_id=None):
        sid, session = self._resolve_active_session(session_id=session_id, peer_id=peer_id)
        if not sid or not session:
            return False, "Nincs kész (ready) session megosztott kulccsal."
        threading.Thread(
            target=self.send_encrypted_msg,
            args=(sid, session, text),
            daemon=True,
        ).start()
        return True, sid

    def send_ui_transfer(self, amount_raw: str, token_raw: str, note_raw: str = "", session_id=None, peer_id=None):
        sid, session = self._resolve_active_session(session_id=session_id, peer_id=peer_id)
        if not sid or not session:
            return False, "Nincs kész (ready) session megosztott kulccsal."

        digits = re.sub(r"\D", "", str(amount_raw or ""))
        if not digits:
            return False, "Az összegnek számjegyeket kell tartalmaznia."
        amount = digits.zfill(9)[-9:]

        token = str(token_raw or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F]{16}", token):
            return False, "A tokennek pontosan 16 hexadecimális karakterből kell állnia."

        note = str(note_raw if note_raw is not None else "")
        transfer_msg = f"OSSZEG={amount};TOKEN={token};MEGJEGYZES={note}"

        threading.Thread(
            target=self.send_encrypted_msg,
            args=(sid, session, transfer_msg),
            daemon=True,
        ).start()
        return True, sid

    def get_ui_parsed_logs(self):
        with self.lock:
            lines = list(self.logs)

        items = []
        for idx, line in enumerate(lines):
            ts_match = re.match(r"^\[([^\]]+)\]\s+(.*)$", line)
            ts = ts_match.group(1) if ts_match else ""
            rest = ts_match.group(2) if ts_match else line

            sid_match = re.search(r"\bsession_id=([^\s]+)", rest)
            sid = sid_match.group(1) if sid_match else "-"

            if "event=msg_encrypt " in rest:
                m = re.search(r"event=msg_encrypt plain=(.+?) payload_b64=", rest)
                plain_repr = m.group(1) if m else rest
                try:
                    plain_val = str(ast.literal_eval(plain_repr))
                except Exception:
                    plain_val = plain_repr
                items.append({
                    "id": idx,
                    "ts": ts,
                    "session_id": sid,
                    "kind": "transfer" if TRANSFER_RE.match(plain_val) else "outgoing",
                    "text": plain_val,
                })
            elif "event=msg_decrypt " in rest:
                m = re.search(r"event=msg_decrypt plain=(.+)$", rest)
                plain_repr = m.group(1) if m else rest
                try:
                    plain_val = str(ast.literal_eval(plain_repr))
                except Exception:
                    plain_val = plain_repr
                items.append({
                    "id": idx,
                    "ts": ts,
                    "session_id": sid,
                    "kind": "transfer" if TRANSFER_RE.match(plain_val) else "incoming",
                    "text": plain_val,
                })
        return items

app = Flask(__name__)
cc = ClientClass()

UI_HTML = """<!doctype html>
<html lang="hu">
 <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Client UI</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 960px; margin: 24px auto; padding: 0 16px; background: #111318; color: #eef1f5; }
        .row { display: flex; gap: 16px; flex-wrap: wrap; }
        .card { background: #1a1e26; border: 1px solid #2b3240; border-radius: 8px; padding: 16px; flex: 1 1 360px; }
        input, button { padding: 8px 10px; border-radius: 6px; border: 1px solid #394254; background: #0f1217; color: #eef1f5; }
        button { background: #2c6bed; border-color: #2c6bed; cursor: pointer; font-weight: 600; }
        button:hover { background: #3b79f5; }
        .chat-box { height: 280px; overflow-y: auto; background: #0f1217; border: 1px solid #2b3240; border-radius: 6px; padding: 10px; margin: 10px 0; font-size: 14px; }
        .msg { margin-bottom: 8px; padding: 6px 8px; border-radius: 6px; background: #181d27; }
        .meta { font-size: 11px; color: #9aa5b8; }
        .transfer-banner { border: 1px solid #2ea043; background: rgba(46, 160, 67, 0.14); padding: 10px; border-radius: 6px; margin-bottom: 8px; }
        .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 8px; }
        .status { font-size: 13px; color: #9aa5b8; margin-left: 8px; }
    </style>
    </head>
    <body>
    <h2>Kliens tesztfelület</h2>

    <div class="card" style="margin-bottom: 16px;">
        <label><strong>CONTROL_TOKEN:</strong></label>
        <input id="tokenInput" type="password" placeholder="Add meg a CONTROL_TOKEN-t" style="width: 320px;" />
        <button onclick="saveToken()">Belépés / Mentés</button>
        <span id="authStatus" class="status">Nincs hitelesítve</span>
    </div>

    <div class="row">
        <div class="card">
        <h3>Chat &amp; Session</h3>
        <div style="display:flex; gap:8px; margin-bottom:8px;">
            <input id="peerInput" type="text" placeholder="Partner client_id (pl. client-b)" style="flex:1;" />
            <button onclick="startSession()">Session indítása</button>
        </div>
        <div class="meta" id="sessionInfo">Aktív session: -</div>

        <div id="transfersBox"></div>
        <div id="chatBox" class="chat-box"></div>

        <div style="display:flex; gap:8px;">
            <input id="msgInput" type="text" placeholder="Üzenet szövege..." style="flex:1;" onkeydown="if(event.key==='Enter') sendChat()" />
            <button onclick="sendChat()">Küldés</button>
        </div>
        </div>

        <div class="card">
        <h3>Utalás küldése (3.5)</h3>
        <div class="grid-2">
            <input id="amountInput" type="text" placeholder="Összeg (pl. 1500)" />
            <input id="transferTokenInput" type="text" placeholder="Token (pl. tok-123)" />
        </div>
        <input id="noteInput" type="text" placeholder="Megjegyzés (opcionális)" style="width: 100%; box-sizing: border-box; margin-bottom: 8px;" />
        <button onclick="sendTransfer()">Utalás elküldése</button>
        <div id="actionResult" class="meta" style="margin-top: 10px;"></div>
        </div>
    </div>

    <script>
        let currentSessionId = null;
        let pollTimer = null;

        function getToken() {
        return sessionStorage.getItem("ui_control_token") || "";
        }

        function saveToken() {
        const val = document.getElementById("tokenInput").value.trim();
        sessionStorage.setItem("ui_control_token", val);
        refreshState();
        }

        async function apiFetch(url, options = {}) {
        const headers = Object.assign({}, options.headers || {}, {
            "Content-Type": "application/json",
            "X-Control-Token": getToken()
        });
        const res = await fetch(url, Object.assign({}, options, { headers }));
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            throw new Error(data.error || ("HTTP " + res.status));
        }
        return data;
        }

        async function startSession() {
        const peer = document.getElementById("peerInput").value.trim();
        if (!peer) return;
        try {
            const data = await apiFetch("/control/start", {
            method: "POST",
            body: JSON.stringify({ peer })
            });
            if (data.session_id) {
            currentSessionId = data.session_id;
            document.getElementById("sessionInfo").textContent = "Aktív session: " + currentSessionId;
            }
            document.getElementById("actionResult").textContent = "Session elindítva.";
            await refreshState();
        } catch (e) {
            document.getElementById("actionResult").textContent = "Hiba: " + e.message;
        }
        }

        async function sendChat() {
        const text = document.getElementById("msgInput").value.trim();
        const peer = document.getElementById("peerInput").value.trim();
        if (!text) return;
        try {
            await apiFetch("/ui/send", {
            method: "POST",
            body: JSON.stringify({
                type: "chat",
                peer: peer || undefined,
                session_id: currentSessionId || undefined,
                text
            })
            });
            document.getElementById("msgInput").value = "";
            await refreshState();
        } catch (e) {
            document.getElementById("actionResult").textContent = "Hiba: " + e.message;
        }
        }

        async function sendTransfer() {
        const amount = document.getElementById("amountInput").value.trim();
        const token = document.getElementById("transferTokenInput").value.trim();
        const note = document.getElementById("noteInput").value.trim();
        const peer = document.getElementById("peerInput").value.trim();
        if (!amount || !token) return;
        try {
            await apiFetch("/ui/send", {
            method: "POST",
            body: JSON.stringify({
                type: "transfer",
                peer: peer || undefined,
                session_id: currentSessionId || undefined,
                transfer: { amount, token, note }
            })
            });
            document.getElementById("actionResult").textContent = "Utalás elküldve.";
            await refreshState();
        } catch (e) {
            document.getElementById("actionResult").textContent = "Hiba: " + e.message;
        }
        }

        function renderEntries(entries) {
        const chatBox = document.getElementById("chatBox");
        const transfersBox = document.getElementById("transfersBox");
        chatBox.innerHTML = "";
        transfersBox.innerHTML = "";

        const list = Array.isArray(entries) ? entries : (entries.entries || entries.log || []);
        for (const item of list) {
            const raw = typeof item === "string" ? item : JSON.stringify(item);
            const ts = item.ts || item.timestamp || item.time || "";
            const dir = item.direction || item.dir || item.role || "";
            const text = item.plaintext || item.text || item.message || item.msg || raw;

            const isTransfer =
            item.kind === "tranfser" ||
            item.type === "transfer" ||
            raw.toUpperCase().includes("UTALAS") ||
            (typeof item === "object" && item !== null && item.transfer);

            if (isTransfer) {
            const div = document.createElement("div");
            div.className = "transfer-banner";
            div.innerHTML = `<strong>BEÉRKEZETT / RÖGZÍTETT UTALÁS</strong><div class="meta">${ts} ${dir}</div><div>${escapeHtml(text)}</div>`;
            transfersBox.appendChild(div);
            } else {
            const div = document.createElement("div");
            div.className = "msg";
            div.innerHTML = `<div class="meta">${ts} ${dir}</div><div>${escapeHtml(text)}</div>`;
            chatBox.appendChild(div);
            }
        }
        chatBox.scrollTop = chatBox.scrollHeight;
        }

        function escapeHtml(str) {
        return String(str)
            .replaceAll("&", "&amp;")
            .replaceAll("<", "&lt;")
            .replaceAll(">", "&gt;");
        }

        async function refreshState() {
        const authStatus = document.getElementById("authStatus");
        if (!getToken()) {
            authStatus.textContent = "Nincs megadva CONTROL_TOKEN";
            return;
        }
        try {
            const data = await apiFetch("/ui/log");
            authStatus.textContent = "Hitelesítve";
            renderEntries(data);
        } catch (e) {
            authStatus.textContent = "Hiba: " + e.message;
        }
        }

        document.getElementById("tokenInput").value = getToken();
        refreshState();
        pollTimer = setInterval(refreshState, 2500);
    </script>
    </body>
    </html>
    """

@app.get("/")
def ui_index():
        # A felület csak a CONTROL_TOKEN megadása után tölt be adatokat/műveleteket;
        # ha szigorúbban akarod, itt is ellenőrizheted a _check_ui_token()-t.
        return Response(UI_HTML, mimetype="text/html")

@app.get("/ui/log")
def ui_log():
        if not cc._check_ui_token():
            return jsonify({"error": "unauthorized"}), 401
        return jsonify({"entries": cc.get_ui_parsed_logs()}), 200

@app.post("/ui/send")
def ui_send():
        if not cc._check_ui_token():
            return jsonify({"error": "unauthorized"}), 401

        payload = request.get_json(silent=True) or {}
        msg_type = payload.get("type", "chat")
        peer = payload.get("peer") or None
        session_id = payload.get("session_id") or None

        if msg_type == "transfer":
            transfer = payload.get("transfer") or {}
            ok, result = cc.send_ui_transfer(
                transfer.get("amount", ""),
                transfer.get("token", ""),
                transfer.get("note", ""),
                session_id=session_id,
                peer_id=peer,
            )
            if not ok:
                return jsonify({"error": result}), 400
            return jsonify({"status": "queued", "type": "transfer", "session_id": result}), 200

        text = payload.get("text", "")
        ok, result = cc.send_ui_message(text, session_id=session_id, peer_id=peer)
        if not ok:
            return jsonify({"error": result}), 400
        return jsonify({"status": "queued", "type": "chat", "session_id": result}), 200

app.add_url_rule(
    "/inbox", 
    endpoint="inbox", 
    view_func=cc.process_inbox, 
    methods=["POST"])

app.add_url_rule(
    "/control/configure",
    endpoint="control_configure",
    view_func=cc.control_configure,
    methods=["POST"],
)
app.add_url_rule(
    "/control/start",
    endpoint="control_start",
    view_func=cc.control_start,
    methods=["POST"],
)
app.add_url_rule(
    "/log", 
    endpoint="log", 
    view_func=cc.get_logs, 
    methods=["GET"])

if cc.client_id and cc.client_url and cc.keyserver_url:
    cc.generate_rsa_keypair()
    cc.register_to_keyserver()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5001"))
    app.run(host="0.0.0.0", port=port, threaded=True)