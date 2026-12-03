"""SSD v2.1 Cryptography, JCS Canonicalization, BIP-39 HKDF, and Envelope Helpers.

Implements Section 3 of docs/SSD_v2.1.md:
- RFC 8785 (JCS) deterministic JSON serialization (strict integer-only cents)
- BIP-39 24-word mnemonic -> 64-byte Master Seed -> HKDF-SHA256 Boss key derivation
- Ed25519 request & payload signing / verification
- X25519 ephemeral ECDH + HKDF-SHA256 + zlib + XChaCha20-Poly1305 (with AAD) hybrid envelopes
- Node R relay receipt signing / verification (relay_sig)
- Zero-knowledge encrypted backup snapshots (XChaCha20-Poly1305)
- HALF_UP integer commission calculation
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import math
import os
import uuid
import zlib
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from typing import Any

import nacl.bindings
import nacl.encoding
import nacl.exceptions
import nacl.public
import nacl.signing
from mnemonic import Mnemonic

PROTOCOL_VERSION = "2.1"
BIP39_HKDF_SALT = b"P2PServiceApp-v2.1"
BOSS_SIGN_INFO = b"boss-ed25519-sign-v1"
BOSS_ENC_INFO = b"boss-x25519-enc-v1"
BOSS_BACKUP_INFO = b"boss-backup-aead-v1"
ENVELOPE_HKDF_INFO = b"P2PServiceApp-v2.1-envelope"
BACKUP_AAD = b"P2PServiceApp-v2.1-backup"
GENESIS_HASH = "GENESIS"


class CryptoError(ValueError):
    """Raised when decryption, signature verification, or envelope binding fails."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# RFC 8785 (JCS) Canonical JSON
# ---------------------------------------------------------------------------


def _jcs_encode_value(value: Any, *, allow_float: bool = False) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not allow_float:
            raise CryptoError("Floating-point numbers are forbidden in SSD v2.1 financial payloads; use integer *_cents.")
        if math.isnan(value) or math.isinf(value):
            raise CryptoError("NaN/Infinity not allowed in JCS JSON")
        if value == 0.0:
            return "0"
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode_value(item, allow_float=allow_float) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 §3.2.3: sort object keys by UTF-16 code unit sequence
        items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        parts = []
        for k, v in items:
            if not isinstance(k, str):
                raise CryptoError(f"JSON object keys must be strings, got {type(k).__name__}")
            parts.append(f"{json.dumps(k, ensure_ascii=False)}:{_jcs_encode_value(v, allow_float=allow_float)}")
        return "{" + ",".join(parts) + "}"
    raise CryptoError(f"Unsupported type for JCS canonical JSON: {type(value).__name__}")


def jcs_canonicalize(obj: Any, *, allow_float: bool = False) -> bytes:
    """Serialize obj to RFC 8785 canonical JSON UTF-8 bytes."""
    return _jcs_encode_value(obj, allow_float=allow_float).encode("utf-8")


# ---------------------------------------------------------------------------
# Commission Math (Integer Cents, HALF_UP)
# ---------------------------------------------------------------------------


def calculate_commission_cents(
    price_cents: int, commission_type: str, commission_value: int
) -> int:
    """Calculate integer commission cents using strict ROUND_HALF_UP per SSD v2.1."""
    if commission_type == "PERCENTAGE_BPS":
        sign = -1 if price_cents < 0 else 1
        raw = (Decimal(abs(price_cents)) * Decimal(commission_value)) / Decimal(10000)
        rounded = int(raw.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
        return sign * rounded
    if commission_type == "FIXED_CENTS":
        if price_cents < 0:
            return -abs(int(commission_value))
        return int(commission_value)
    raise ValueError(f"Unsupported commission_type: {commission_type}")


# ---------------------------------------------------------------------------
# HKDF-SHA256 & BIP-39 Boss Key Derivation (SSD v2.1 §3.2)
# ---------------------------------------------------------------------------


def hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF using HMAC-SHA256."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


@dataclass(frozen=True)
class BossDerivedKeys:
    mnemonic: str
    sign_sk_hex: str
    verify_pub_hex: str
    encrypt_sk_hex: str
    encrypt_pub_hex: str
    backup_key_hex: str


def generate_boss_mnemonic() -> str:
    """Generate a standard 24-word English BIP-39 mnemonic (256-bit entropy)."""
    return Mnemonic("english").generate(strength=256)


def validate_bip39_mnemonic(phrase: str) -> bool:
    normalized = " ".join(phrase.strip().lower().split())
    return Mnemonic("english").check(normalized)


def derive_boss_keys_from_mnemonic(phrase: str) -> BossDerivedKeys:
    """Deterministically derive all Boss keys from a 24-word BIP-39 mnemonic (SSD v2.1 §3.2)."""
    normalized = " ".join(phrase.strip().lower().split())
    mnemo = Mnemonic("english")
    if not mnemo.check(normalized):
        raise CryptoError("Invalid BIP-39 mnemonic phrase")
    master_seed = mnemo.to_seed(normalized, passphrase="")  # 64-byte seed

    sign_seed = hkdf_sha256(master_seed, salt=BIP39_HKDF_SALT, info=BOSS_SIGN_INFO, length=32)
    enc_seed = hkdf_sha256(master_seed, salt=BIP39_HKDF_SALT, info=BOSS_ENC_INFO, length=32)
    backup_key = hkdf_sha256(master_seed, salt=BIP39_HKDF_SALT, info=BOSS_BACKUP_INFO, length=32)

    sign_sk = nacl.signing.SigningKey(sign_seed)
    enc_sk = nacl.public.PrivateKey(enc_seed)

    return BossDerivedKeys(
        mnemonic=normalized,
        sign_sk_hex=sign_sk.encode().hex(),
        verify_pub_hex=sign_sk.verify_key.encode().hex(),
        encrypt_sk_hex=enc_sk.encode().hex(),
        encrypt_pub_hex=enc_sk.public_key.encode().hex(),
        backup_key_hex=backup_key.hex(),
    )


# ---------------------------------------------------------------------------
# Device Keypair Generation & Ed25519 Signing
# ---------------------------------------------------------------------------


def generate_ed25519_keypair() -> tuple[str, str]:
    """Return (sign_sk_hex, verify_pub_hex)."""
    sk = nacl.signing.SigningKey.generate()
    return sk.encode().hex(), sk.verify_key.encode().hex()


def generate_x25519_keypair() -> tuple[str, str]:
    """Return (encrypt_sk_hex, encrypt_pub_hex)."""
    sk = nacl.public.PrivateKey.generate()
    return sk.encode().hex(), sk.public_key.encode().hex()


def ed25519_sign_hex(sign_sk_hex: str, message: bytes) -> str:
    sk = nacl.signing.SigningKey(bytes.fromhex(sign_sk_hex))
    return sk.sign(message).signature.hex()


def ed25519_verify_hex(verify_pub_hex: str, message: bytes, signature_hex: str) -> bool:
    try:
        vk = nacl.signing.VerifyKey(bytes.fromhex(verify_pub_hex))
        vk.verify(message, bytes.fromhex(signature_hex))
        return True
    except (nacl.exceptions.BadSignatureError, ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Request Layer Authentication (SSD v2.1 §3.3 & node_r.py)
# ---------------------------------------------------------------------------


def canonical_request_message(
    method: str, path: str, timestamp: str, nonce: str, body: bytes
) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode("utf-8")


def build_signed_headers(
    sign_sk_hex: str,
    device_id: str,
    method: str,
    path: str,
    body: bytes = b"",
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    import time

    ts = timestamp if timestamp is not None else str(int(time.time()))
    used_nonce = nonce if nonce is not None else str(uuid.uuid4())
    msg = canonical_request_message(method, path, ts, used_nonce, body)
    sig = ed25519_sign_hex(sign_sk_hex, msg)
    return {
        "X-Device-Id": device_id,
        "X-Timestamp": ts,
        "X-Nonce": used_nonce,
        "X-Signature": sig,
    }


# ---------------------------------------------------------------------------
# Node R Relay Receipt Signature (SSD v2.1 §3.4)
# ---------------------------------------------------------------------------


def relay_sig_message(
    client_record_id: str, encrypted_envelope_bytes: bytes, relay_received_at: str
) -> bytes:
    return f"{client_record_id}|{sha256_hex(encrypted_envelope_bytes)}|{relay_received_at}".encode(
        "utf-8"
    )


def sign_relay_receipt(
    relay_sign_sk_hex: str,
    client_record_id: str,
    encrypted_envelope_bytes: bytes,
    relay_received_at: str,
) -> str:
    msg = relay_sig_message(client_record_id, encrypted_envelope_bytes, relay_received_at)
    return ed25519_sign_hex(relay_sign_sk_hex, msg)


def verify_relay_receipt(
    relay_verify_pub_hex: str,
    client_record_id: str,
    encrypted_envelope_bytes: bytes,
    relay_received_at: str,
    relay_sig_hex: str,
) -> bool:
    msg = relay_sig_message(client_record_id, encrypted_envelope_bytes, relay_received_at)
    return ed25519_verify_hex(relay_verify_pub_hex, msg, relay_sig_hex)


# ---------------------------------------------------------------------------
# Hybrid Sign-then-Encrypt Envelope (SSD v2.1 §3.1)
# ---------------------------------------------------------------------------


def _envelope_aad(device_id: str, item_id: str) -> bytes:
    return f"{device_id}|{item_id}|v{PROTOCOL_VERSION}".encode("utf-8")


def seal_envelope(
    payload: dict[str, Any],
    *,
    sender_sign_sk_hex: str,
    recipient_encrypt_pub_hex: str,
    device_id: str,
    item_id: str,
) -> tuple[bytes, str, str, bytes]:
    """Sign canonical JCS bytes with sender Ed25519 and encrypt to recipient X25519.

    Returns (canonical_bytes, payload_hash_hex, sender_signature_hex, envelope_bytes).
    """
    canonical_bytes = jcs_canonicalize(payload)
    payload_hash = sha256_hex(canonical_bytes)
    sender_sig = ed25519_sign_hex(sender_sign_sk_hex, canonical_bytes)

    inner = json.dumps(
        {
            "canonical_bytes_b64": base64.b64encode(canonical_bytes).decode("ascii"),
            "signature": sender_sig,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    compressed = zlib.compress(inner, level=6)

    eph_sk = nacl.public.PrivateKey.generate()
    eph_pub_bytes = bytes(eph_sk.public_key)
    recipient_pub_bytes = bytes.fromhex(recipient_encrypt_pub_hex)
    if len(recipient_pub_bytes) != 32:
        raise CryptoError("recipient X25519 public key must be 32 bytes")

    shared_secret = nacl.bindings.crypto_scalarmult(bytes(eph_sk), recipient_pub_bytes)
    sym_key = hkdf_sha256(
        shared_secret,
        salt=eph_pub_bytes + recipient_pub_bytes,
        info=ENVELOPE_HKDF_INFO,
        length=32,
    )
    nonce = os.urandom(nacl.bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
    aad = _envelope_aad(device_id, item_id)
    ct = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        compressed, aad, nonce, sym_key
    )

    envelope_obj = {
        "protocol_version": PROTOCOL_VERSION,
        "ephemeral_pub_key": eph_pub_bytes.hex(),
        "nonce": nonce.hex(),
        "ciphertext_with_tag": base64.b64encode(ct).decode("ascii"),
    }
    envelope_bytes = json.dumps(envelope_obj, separators=(",", ":")).encode("utf-8")
    return canonical_bytes, payload_hash, sender_sig, envelope_bytes


def open_envelope(
    envelope_bytes: bytes,
    *,
    recipient_encrypt_sk_hex: str,
    sender_verify_pub_hex: str,
    expected_device_id: str,
    expected_item_id: str,
    inner_device_field: str = "device_id",
    inner_id_field: str = "record_id",
) -> tuple[dict[str, Any], bytes, str, str]:
    """Decrypt XChaCha20-Poly1305 envelope, verify AAD, Ed25519 signature, and inner bindings.

    Returns (parsed_payload, canonical_bytes, payload_hash_hex, sender_signature_hex).
    """
    try:
        envelope_obj = json.loads(envelope_bytes.decode("utf-8"))
    except Exception as exc:
        raise CryptoError("Malformed envelope JSON") from exc

    if envelope_obj.get("protocol_version") != PROTOCOL_VERSION:
        raise CryptoError(f"Unsupported protocol version: {envelope_obj.get('protocol_version')}")

    try:
        eph_pub_bytes = bytes.fromhex(envelope_obj["ephemeral_pub_key"])
        nonce = bytes.fromhex(envelope_obj["nonce"])
        ct = base64.b64decode(envelope_obj["ciphertext_with_tag"], validate=True)
    except Exception as exc:
        raise CryptoError("Invalid envelope cryptographic fields") from exc

    recipient_sk = nacl.public.PrivateKey(bytes.fromhex(recipient_encrypt_sk_hex))
    recipient_pub_bytes = bytes(recipient_sk.public_key)

    try:
        shared_secret = nacl.bindings.crypto_scalarmult(bytes(recipient_sk), eph_pub_bytes)
        sym_key = hkdf_sha256(
            shared_secret,
            salt=eph_pub_bytes + recipient_pub_bytes,
            info=ENVELOPE_HKDF_INFO,
            length=32,
        )
        aad = _envelope_aad(expected_device_id, expected_item_id)
        compressed = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            ct, aad, nonce, sym_key
        )
        inner_raw = zlib.decompress(compressed)
        inner = json.loads(inner_raw.decode("utf-8"))
        canonical_bytes = base64.b64decode(inner["canonical_bytes_b64"], validate=True)
        sender_sig = str(inner["signature"])
    except Exception as exc:
        raise CryptoError("Envelope decryption or AAD verification failed") from exc

    if not ed25519_verify_hex(sender_verify_pub_hex, canonical_bytes, sender_sig):
        raise CryptoError("Inner Ed25519 signature verification failed")

    try:
        payload = json.loads(canonical_bytes.decode("utf-8"))
    except Exception as exc:
        raise CryptoError("Invalid canonical payload JSON") from exc

    if not isinstance(payload, dict):
        raise CryptoError("Payload must be a JSON object")

    # SSD v2.1 §3.1: enforce strict outer-vs-inner context binding
    if payload.get(inner_device_field) != expected_device_id:
        raise CryptoError(
            f"Device ID mismatch: outer={expected_device_id!r}, inner={payload.get(inner_device_field)!r}"
        )
    if payload.get(inner_id_field) != expected_item_id:
        raise CryptoError(
            f"Record/Item ID mismatch: outer={expected_item_id!r}, inner={payload.get(inner_id_field)!r}"
        )

    return payload, canonical_bytes, sha256_hex(canonical_bytes), sender_sig


# ---------------------------------------------------------------------------
# Zero-Knowledge Encrypted Backup Snapshots (SSD v2.1 §1 & §3.2)
# ---------------------------------------------------------------------------


def encrypt_backup_snapshot(snapshot_data: dict[str, Any], backup_key_hex: str) -> bytes:
    key = bytes.fromhex(backup_key_hex)
    if len(key) != 32:
        raise CryptoError("backup key must be 32 bytes")
    plaintext = json.dumps(snapshot_data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(plaintext, level=6)
    nonce = os.urandom(nacl.bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
    ct = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
        compressed, BACKUP_AAD, nonce, key
    )
    wrapper = {
        "format": "P2PServiceApp-Backup-v2.1",
        "nonce": nonce.hex(),
        "ciphertext_with_tag": base64.b64encode(ct).decode("ascii"),
    }
    return json.dumps(wrapper, separators=(",", ":")).encode("utf-8")


def decrypt_backup_snapshot(blob: bytes, backup_key_hex: str) -> dict[str, Any]:
    key = bytes.fromhex(backup_key_hex)
    if len(key) != 32:
        raise CryptoError("backup key must be 32 bytes")
    try:
        wrapper = json.loads(blob.decode("utf-8"))
        if wrapper.get("format") != "P2PServiceApp-Backup-v2.1":
            raise CryptoError("Unrecognized backup format")
        nonce = bytes.fromhex(wrapper["nonce"])
        ct = base64.b64decode(wrapper["ciphertext_with_tag"], validate=True)
        compressed = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            ct, BACKUP_AAD, nonce, key
        )
        return json.loads(zlib.decompress(compressed).decode("utf-8"))
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("Backup snapshot decryption failed (wrong mnemonic or corrupted file)") from exc


# ---------------------------------------------------------------------------
# Offline QR Code SVG Helper
# ---------------------------------------------------------------------------


def make_qr_svg(data: str) -> str:
    """Return an inline SVG QR code string for offline pairing."""
    try:
        import segno

        qr = segno.make(data, error="m")
        buf = io.BytesIO()
        qr.save(buf, kind="svg", xmldecl=False, scale=4, border=2, dark="#111827", light="#ffffff")
        return buf.getvalue().decode("utf-8")
    except Exception:
        return ""
