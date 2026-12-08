"""Application-level authenticated encryption and PKCE/hashing helpers (stdlib-only, Pyodide-safe)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _derive_subkeys(master_key: str) -> tuple[bytes, bytes]:
    if not master_key or not master_key.strip():
        raise ValueError("ENCRYPTION_KEY is required.")
    raw = master_key.strip().encode("utf-8")
    enc_key = hmac.new(raw, b"clickup-mcp:enc:v1", hashlib.sha256).digest()
    mac_key = hmac.new(raw, b"clickup-mcp:mac:v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_token(plaintext: str, master_key: str) -> str:
    """Encrypt a token using SHA-256 CTR keystream + HMAC-SHA256 (encrypt-then-MAC)."""
    enc_key, mac_key = _derive_subkeys(master_key)
    nonce = secrets.token_bytes(16)
    pt_bytes = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(pt_bytes))
    ct_bytes = bytes(a ^ b for a, b in zip(pt_bytes, stream))
    mac = hmac.new(mac_key, b"v1:" + nonce + ct_bytes, hashlib.sha256).digest()
    return f"v1:{_b64e(nonce)}:{_b64e(ct_bytes)}:{_b64e(mac)}"


def decrypt_token(token_blob: str, master_key: str) -> str:
    """Verify MAC and decrypt a token encrypted by encrypt_token."""
    parts = token_blob.split(":")
    if len(parts) != 4 or parts[0] != "v1":
        raise ValueError("Unsupported encrypted token format.")
    enc_key, mac_key = _derive_subkeys(master_key)
    nonce = _b64d(parts[1])
    ct_bytes = _b64d(parts[2])
    given_mac = _b64d(parts[3])
    expected_mac = hmac.new(mac_key, b"v1:" + nonce + ct_bytes, hashlib.sha256).digest()
    if not hmac.compare_digest(given_mac, expected_mac):
        raise ValueError("Encrypted token integrity check failed.")
    stream = _keystream(enc_key, nonce, len(ct_bytes))
    pt_bytes = bytes(a ^ b for a, b in zip(ct_bytes, stream))
    return pt_bytes.decode("utf-8")


def hash_token(token: str) -> str:
    """Return a hex SHA-256 digest for storing opaque bearer tokens."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Verify OAuth 2.1 PKCE S256 code_verifier against code_challenge."""
    if not code_verifier or not code_challenge:
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = _b64e(digest)
    return hmac.compare_digest(computed, code_challenge)
