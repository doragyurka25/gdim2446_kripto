import base64
import json
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import hashlib
from flask import Response, request

KEY_LENGTHS = {
    "AES-128": 16,
    "AES-192": 24,
    "AES-256": 32,
    "DES": 8,
    "3DES": 24,
    "VIGENERE-BIN": 16,
    "CUSTOM": 16,
}

def b64_encode_bytes(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64_decode_bytes(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def b64_encode_json(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return b64_encode_bytes(raw)


def b64_decode_json(b64_str: str):
    raw = b64_decode_bytes(b64_str)
    return json.loads(raw.decode("utf-8"))

def int_to_b64_be(value: int) -> str:
    byte_len = (value.bit_length() + 7) // 8
    raw = value.to_bytes(byte_len, "big", signed=False).lstrip(b"\x00")
    return b64_encode_bytes(raw)


def pubkey_from_dict(pubkey_dict: dict):
    n_int = int.from_bytes(b64_decode_bytes(pubkey_dict["n"]), "big", signed=False)
    e_int = int.from_bytes(b64_decode_bytes(pubkey_dict.get("e", "AQAB")), "big", signed=False)
    return rsa.RSAPublicNumbers(e_int, n_int).public_key()


def derive_shared_key(key_a: bytes, key_b: bytes, alg_config: dict) -> bytes:
    key_len = KEY_LENGTHS.get(alg_config["cipher"], 16)
    return hashlib.sha256(key_a + key_b).digest()[:key_len]


def _public_key_from_dict(pubkey_dict: dict):
    if not isinstance(pubkey_dict, dict):
        raise ValueError("Missing or invalid pubkey object")
    n_b64 = pubkey_dict.get("n")
    e_b64 = pubkey_dict.get("e", "AQAB")
    if not isinstance(n_b64, str) or not isinstance(e_b64, str):
        raise ValueError("Invalid pubkey n or e")
    n_int = int.from_bytes(b64_decode_bytes(n_b64), byteorder="big", signed=False)
    e_int = int.from_bytes(b64_decode_bytes(e_b64), byteorder="big", signed=False)
    return rsa.RSAPublicNumbers(e_int, n_int).public_key()

def derive_shared_key(key_a: bytes, key_b: bytes, alg_config: dict) -> bytes:
    if len(key_a) != 32 or len(key_b) != 32:
        raise ValueError("Half-secrets must each be 32 bytes")
    cipher_name = alg_config["cipher"]
    key_len = KEY_LENGTHS.get(cipher_name)
    if key_len is None or key_len <= 0 or key_len > 32:
        raise ValueError(f"Unsupported or invalid key length for cipher '{cipher_name}'")
    digest = hashlib.sha256(key_a + key_b).digest()
    return digest[:key_len]

def check_control_token(self):
    provided = request.headers.get("X-Control-Token")
    if not self.control_token or not provided or provided != self.control_token:
            return Response("Unauthorized\n", status=401, mimetype="text/plain")
    return None