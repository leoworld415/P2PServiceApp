#!/usr/bin/env python3
"""Node R — Blind Relay Service（SSD v2.1 完整閉環強化版）。

店內中繼只保存密文信封，從不解密內容。裝置以 Ed25519 簽章認證。

Canonical signing format
------------------------
客戶端簽署以下 UTF-8 字串的位元組（五段以換行連接）：

    METHOD\\nPATH\\nTIMESTAMP\\nNONCE\\nSHA256_HEX(raw body bytes)

- METHOD：大寫 HTTP 方法（GET、POST、DELETE）。
- PATH：僅 URL 路徑，不含 query string，例如 /api/v2/uplink/status。
- TIMESTAMP：Unix 秒，十進位數字字串。必須落在伺服器時間加減 CLOCK_SKEW
  秒之內（預設 300）。
- NONCE：同一裝置在時間窗內不可重複；重放會被拒絕。
- SHA256_HEX：原始 request body 的小寫十六進位 SHA-256。空 body（GET
  常見）是對空位元組雜湊，即
  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855。

Ed25519 簽章以十六進位放在 X-Signature（大小寫皆可）。必要標頭：
X-Device-Id、X-Timestamp、X-Nonce、X-Signature。

Roles (SSD v2.1)
----------------
THERAPIST：
  - POST /api/v2/uplink/records
  - GET  /api/v2/uplink/status
  - GET  /api/v2/downlink/sync
  - POST /api/v2/downlink/ack
BOSS：
  - GET  /api/v2/uplink/fetch (?limit=&after_id=)
  - POST /api/v2/uplink/ack | POST /api/v2/uplink/purge | DELETE /api/v2/uplink/purge
  - POST /api/v2/downlink/catalog
  - POST /api/v2/downlink/receipt
  - POST /api/v2/admin/devices
  - GET  /api/v2/admin/devices
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import sqlite3
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from typing import Any, Generator

import nacl.encoding
import nacl.exceptions
import nacl.public
import nacl.signing
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

log = logging.getLogger("node_r")

DEFAULT_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
)
EMPTY_BODY_SHA256 = hashlib.sha256(b"").hexdigest()
MAX_NONCE_LEN = 128
MAX_DEVICE_ID_LEN = 128
MAX_CLIENT_RECORD_ID_LEN = 128
ED25519_SIG_HEX_LEN = 128
ED25519_PUB_HEX_LEN = 64
X25519_PUB_HEX_LEN = 64
ROLES = frozenset({"THERAPIST", "BOSS"})
ACTIVE = "ACTIVE"
REVOKED = "REVOKED"


def _env(name: str, default: str) -> str:
    value = os.environ.get(name)
    return default if value is None or value == "" else value


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return int(raw)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _parse_cidrs(raw: str | None) -> tuple[str, ...]:
    if raw is None or raw.strip() == "":
        return DEFAULT_CIDRS
    parts = tuple(p.strip() for p in raw.split(",") if p.strip())
    return parts or DEFAULT_CIDRS


@dataclass
class Settings:
    db_path: str = field(default_factory=lambda: _env("NODE_R_DB", "node_r.db"))
    host: str = field(default_factory=lambda: _env("NODE_R_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("NODE_R_PORT", 8000))
    clock_skew: int = field(default_factory=lambda: _env_int("NODE_R_CLOCK_SKEW", 300))
    max_envelope: int = field(
        default_factory=lambda: _env_int("NODE_R_MAX_ENVELOPE", 64 * 1024)
    )
    pending_cap: int = field(default_factory=lambda: _env_int("NODE_R_PENDING_CAP", 5000))
    min_free_bytes: int = field(
        default_factory=lambda: _env_int("NODE_R_DISK_MIN_FREE", 200 * 1024 * 1024)
    )
    max_body: int = field(default_factory=lambda: _env_int("NODE_R_MAX_BODY", 128 * 1024))
    allowed_cidrs: tuple[str, ...] = field(
        default_factory=lambda: _parse_cidrs(os.environ.get("NODE_R_ALLOWED_CIDRS"))
    )
    enforce_cidr: bool = field(
        default_factory=lambda: _env_bool("NODE_R_ENFORCE_CIDR", True)
    )
    ssl_cert: str | None = field(
        default_factory=lambda: os.environ.get("NODE_R_SSL_CERT") or None
    )
    ssl_key: str | None = field(
        default_factory=lambda: os.environ.get("NODE_R_SSL_KEY") or None
    )
    fetch_limit_max: int = 200
    allow_testclient: bool = field(
        default_factory=lambda: _env_bool("NODE_R_ALLOW_TESTCLIENT", False)
    )


@dataclass
class AuthContext:
    device_id: str
    role: str
    verify_pub_key: str = ""


def canonical_message(
    method: str, path: str, timestamp: str, nonce: str, body: bytes
) -> bytes:
    """組成 canonical string 的 UTF-8 位元組，供簽署與驗簽共用。"""
    body_hash = hashlib.sha256(body).hexdigest()
    return f"{method}\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode("utf-8")


def sign_request(
    signing_key: nacl.signing.SigningKey,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> str:
    """回傳 hex 編碼的 Ed25519 簽章（不含訊息本身）。"""
    signed = signing_key.sign(canonical_message(method, path, timestamp, nonce, body))
    return signed.signature.hex()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_relay_receipt(
    relay_signing_key: nacl.signing.SigningKey,
    client_record_id: str,
    envelope: bytes,
    relay_received_at: str,
) -> str:
    """SSD v2.1 §3.4: Node R 收件時間戳與密文雜湊簽章。"""
    msg = f"{client_record_id}|{sha256_hex(envelope)}|{relay_received_at}".encode("utf-8")
    return relay_signing_key.sign(msg).signature.hex()


@contextmanager
def connect(db_path: str) -> Generator[sqlite3.Connection, None, None]:
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _ensure_relay_identity(conn: sqlite3.Connection) -> tuple[nacl.signing.SigningKey, str]:
    row = conn.execute(
        "SELECT sign_sk_hex, verify_pub_hex FROM relay_identity WHERE id = 1"
    ).fetchone()
    if row is not None:
        sk = nacl.signing.SigningKey(bytes.fromhex(row["sign_sk_hex"]))
        return sk, row["verify_pub_hex"]
    sk = nacl.signing.SigningKey.generate()
    sk_hex = sk.encode().hex()
    pub_hex = sk.verify_key.encode().hex()
    conn.execute(
        "INSERT INTO relay_identity (id, sign_sk_hex, verify_pub_hex) VALUES (1, ?, ?)",
        (sk_hex, pub_hex),
    )
    return sk, pub_hex


def get_relay_identity(settings: Settings) -> tuple[nacl.signing.SigningKey, str]:
    init_db(settings)
    with connect(settings.db_path) as conn:
        return _ensure_relay_identity(conn)


def init_db(settings: Settings) -> None:
    with connect(settings.db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS relay_identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                sign_sk_hex TEXT NOT NULL,
                verify_pub_hex TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        _ensure_relay_identity(conn)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS device_registry (
                device_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                verify_pub_key TEXT NOT NULL,
                encrypt_pub_key TEXT NOT NULL DEFAULT '',
                display_name TEXT NOT NULL DEFAULT '',
                status TEXT DEFAULT 'ACTIVE',
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        _ensure_column(conn, "device_registry", "encrypt_pub_key", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "device_registry", "display_name", "TEXT NOT NULL DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS uplink_queue (
                relay_id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_record_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                encrypted_envelope BLOB NOT NULL,
                relay_received_at TEXT NOT NULL,
                relay_sig TEXT NOT NULL DEFAULT '',
                UNIQUE (device_id, client_record_id)
            )
            """
        )
        _ensure_column(conn, "uplink_queue", "relay_sig", "TEXT NOT NULL DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS used_nonces (
                device_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                ts INTEGER NOT NULL,
                PRIMARY KEY (device_id, nonce)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ack_log (
                ack_id INTEGER PRIMARY KEY AUTOINCREMENT,
                boss_device_id TEXT NOT NULL,
                relay_ids TEXT NOT NULL,
                body_sha256 TEXT NOT NULL,
                signature TEXT NOT NULL,
                ts INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS acked_records (
                device_id TEXT NOT NULL,
                client_record_id TEXT NOT NULL,
                relay_id INTEGER,
                acked_at INTEGER NOT NULL,
                PRIMARY KEY (device_id, client_record_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS downlink_catalog (
                version INTEGER PRIMARY KEY,
                payload_json TEXT NOT NULL,
                boss_signature TEXT NOT NULL,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS downlink_receipts (
                receipt_id TEXT PRIMARY KEY,
                target_device_id TEXT NOT NULL,
                encrypted_receipt BLOB NOT NULL,
                boss_signature TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pairing_tokens (
                token TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used_at INTEGER,
                claimed_by TEXT
            )
            """
        )


def _validate_ed25519_pub_hex(pubkey_hex: str) -> str:
    key_hex = pubkey_hex.strip().lower()
    if len(key_hex) != ED25519_PUB_HEX_LEN:
        raise ValueError("verify_pub_key must be 32-byte Ed25519 public key hex")
    try:
        nacl.signing.VerifyKey(key_hex, encoder=nacl.encoding.HexEncoder)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("invalid Ed25519 public key") from exc
    return key_hex


def _validate_x25519_pub_hex(pubkey_hex: str) -> str:
    key_hex = pubkey_hex.strip().lower()
    if not key_hex:
        return ""
    if len(key_hex) != X25519_PUB_HEX_LEN:
        raise ValueError("encrypt_pub_key must be 32-byte X25519 public key hex")
    try:
        nacl.public.PublicKey(bytes.fromhex(key_hex))
    except Exception as exc:  # noqa: BLE001
        raise ValueError("invalid X25519 public key") from exc
    return key_hex


def register_device(
    settings: Settings,
    device_id: str,
    role: str,
    pubkey_hex: str,
    encrypt_pubkey_hex: str = "",
    display_name: str = "",
    status_value: str = ACTIVE,
) -> None:
    if not device_id or len(device_id) > MAX_DEVICE_ID_LEN:
        raise ValueError("invalid device_id")
    role = role.upper()
    if role not in ROLES:
        raise ValueError("role must be THERAPIST or BOSS")
    status_norm = status_value.upper()
    if status_norm not in {ACTIVE, REVOKED}:
        raise ValueError("status must be ACTIVE or REVOKED")
    key_hex = _validate_ed25519_pub_hex(pubkey_hex)
    enc_hex = _validate_x25519_pub_hex(encrypt_pubkey_hex)

    init_db(settings)
    with connect(settings.db_path) as conn:
        conn.execute(
            """
            INSERT INTO device_registry (
                device_id, role, verify_pub_key, encrypt_pub_key, display_name, status, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(device_id) DO UPDATE SET
                role = excluded.role,
                verify_pub_key = excluded.verify_pub_key,
                encrypt_pub_key = CASE WHEN excluded.encrypt_pub_key != '' THEN excluded.encrypt_pub_key ELSE device_registry.encrypt_pub_key END,
                display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE device_registry.display_name END,
                status = excluded.status,
                updated_at = CURRENT_TIMESTAMP
            """,
            (device_id, role, key_hex, enc_hex, display_name.strip(), status_norm),
        )
    log.info("registered device_id=%s role=%s status=%s", device_id, role, status_norm)


def revoke_device(settings: Settings, device_id: str) -> bool:
    if not device_id:
        raise ValueError("invalid device_id")
    init_db(settings)
    with connect(settings.db_path) as conn:
        cur = conn.execute(
            """
            UPDATE device_registry
            SET status = ?, updated_at = CURRENT_TIMESTAMP
            WHERE device_id = ?
            """,
            (REVOKED, device_id),
        )
        if cur.rowcount == 0:
            return False
    log.info("revoked device_id=%s", device_id)
    return True


def _client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


def _ip_allowed(host: str | None, settings: Settings) -> bool:
    if not settings.enforce_cidr:
        return True
    if host is None:
        return False
    if settings.allow_testclient and host == "testclient":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    for cidr in settings.allowed_cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            log.warning("ignoring invalid CIDR %s", cidr)
            continue
        if ip in network:
            return True
    return False


def _disk_free(db_path: str) -> int:
    directory = os.path.dirname(os.path.abspath(db_path)) or "."
    return shutil.disk_usage(directory).free


def _purge_old_nonces(conn: sqlite3.Connection, now: int, clock_skew: int) -> None:
    cutoff = now - max(clock_skew * 2, 600)
    conn.execute("DELETE FROM used_nonces WHERE ts < ?", (cutoff,))


class UplinkRecord(BaseModel):
    client_record_id: str = Field(..., min_length=1, max_length=MAX_CLIENT_RECORD_ID_LEN)
    encrypted_envelope: str


class AckRequest(BaseModel):
    relay_ids: list[int] = Field(default_factory=list, max_length=200)


class CatalogPublishRequest(BaseModel):
    version: int | None = Field(default=None, ge=1)
    payload_json: str = Field(..., min_length=2)
    boss_signature: str = Field(..., min_length=128, max_length=128)


class ReceiptPublishRequest(BaseModel):
    receipt_id: str = Field(..., min_length=1, max_length=128)
    target_device_id: str = Field(..., min_length=1, max_length=MAX_DEVICE_ID_LEN)
    encrypted_receipt: str
    boss_signature: str = Field(..., min_length=128, max_length=128)


class DownlinkAckRequest(BaseModel):
    receipt_ids: list[str] = Field(default_factory=list, max_length=200)


class AdminDeviceRequest(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=MAX_DEVICE_ID_LEN)
    role: str = Field(default="THERAPIST")
    verify_pub_key: str | None = Field(default=None)
    encrypt_pub_key: str = Field(default="")
    display_name: str = Field(default="")
    status: str = Field(default=ACTIVE)


class MintPairTokenRequest(BaseModel):
    role: str
    ttl_sec: int = Field(default=300, ge=60, le=1800)


class ClaimPairTokenRequest(BaseModel):
    pair_token: str = Field(..., min_length=16, max_length=128)
    device_id: str = Field(..., min_length=1, max_length=64)
    display_name: str = Field(default="", max_length=128)
    verify_pub_key: str = Field(..., min_length=64, max_length=64)
    encrypt_pub_key: str = Field(default="", max_length=64)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings
        init_db(settings)
        yield

    app = FastAPI(
        title="Node R - Blind Relay Service",
        version="2.1",
        lifespan=lifespan,
    )
    app.state.settings = settings

    @app.middleware("http")
    async def gate_middleware(request: Request, call_next):
        current: Settings = request.app.state.settings
        if not _ip_allowed(_client_ip(request), current):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "client address not allowed"},
            )
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                length = int(content_length)
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "invalid content-length"},
                )
            if length > current.max_body:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "request body too large"},
                )
        return await call_next(request)

    async def authenticate(
        request: Request,
        x_device_id: str = Header(..., alias="X-Device-Id"),
        x_timestamp: str = Header(..., alias="X-Timestamp"),
        x_nonce: str = Header(..., alias="X-Nonce"),
        x_signature: str = Header(..., alias="X-Signature"),
    ) -> AuthContext:
        current: Settings = request.app.state.settings
        body = await request.body()
        if len(body) > current.max_body:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="request body too large",
            )

        if not x_device_id or len(x_device_id) > MAX_DEVICE_ID_LEN:
            raise HTTPException(status_code=400, detail="invalid device id")
        if not x_nonce or len(x_nonce) > MAX_NONCE_LEN:
            raise HTTPException(status_code=400, detail="invalid nonce")

        try:
            ts = int(x_timestamp)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid timestamp") from exc

        now = int(time.time())
        if abs(now - ts) > current.clock_skew:
            raise HTTPException(status_code=401, detail="TIMESTAMP_SKEW: timestamp out of sync")

        with connect(current.db_path) as conn:
            _purge_old_nonces(conn, now, current.clock_skew)
            row = conn.execute(
                """
                SELECT verify_pub_key, status, role
                FROM device_registry
                WHERE device_id = ?
                """,
                (x_device_id,),
            ).fetchone()

        if row is None:
            raise HTTPException(status_code=401, detail="device not registered")
        if row["status"] != ACTIVE:
            raise HTTPException(status_code=403, detail="device revoked")

        try:
            verify_key = nacl.signing.VerifyKey(
                row["verify_pub_key"], encoder=nacl.encoding.HexEncoder
            )
            message = canonical_message(
                request.method, request.url.path, x_timestamp, x_nonce, body
            )
            signature = bytes.fromhex(x_signature)
            verify_key.verify(message, signature)
        except (nacl.exceptions.BadSignatureError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=401, detail="invalid signature") from exc

        try:
            with connect(current.db_path) as conn:
                conn.execute(
                    "INSERT INTO used_nonces (device_id, nonce, ts) VALUES (?, ?, ?)",
                    (x_device_id, x_nonce, ts),
                )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=401, detail="nonce replayed") from exc

        return AuthContext(
            device_id=x_device_id,
            role=row["role"],
            verify_pub_key=row["verify_pub_key"],
        )

    def require_role(*roles: str):
        async def _inner(auth: AuthContext = Depends(authenticate)) -> AuthContext:
            if auth.role not in roles:
                raise HTTPException(status_code=403, detail="forbidden role")
            return auth

        return _inner

    def _detect_portal_host(request: Request) -> str:
        req_host = (request.url.hostname or "").strip()
        if (
            req_host
            and req_host not in {"127.0.0.1", "localhost", "0.0.0.0", "::1"}
            and all(c.isalnum() or c in ".-" for c in req_host)
            and len(req_host) <= 253
        ):
            return req_host
        rfc1918 = (
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
        )
        found: list[str] = []
        for probe in ("192.168.1.1", "10.0.0.1", "172.16.0.1"):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect((probe, 80))
                ip = s.getsockname()[0]
                if any(ipaddress.ip_address(ip) in net for net in rfc1918) and ip not in found:
                    found.append(ip)
            except OSError:
                continue
            finally:
                s.close()
        for prefix in ("192.168.", "10.", "172."):
            for ip in found:
                if ip.startswith(prefix):
                    return ip
        return found[0] if found else (req_host or "127.0.0.1")

    def _qr_svg(url: str) -> str:
        try:
            import segno

            buf = io.BytesIO()
            segno.make(url, error="m").save(
                buf, kind="svg", xmldecl=False, scale=5, border=2, dark="#0f172a", light="#ffffff"
            )
            return buf.getvalue().decode("utf-8")
        except Exception:
            return ""

    @app.get("/", response_class=HTMLResponse)
    def store_portal(request: Request) -> HTMLResponse:
        """非技術人員友善入口頁：顯示門市區網 IP 與 Node A / Node B 手機掃碼 QR Code。"""
        host_ip = _detect_portal_host(request)
        scheme = request.url.scheme or "http"
        node_a_port = _env_int("NODE_A_PORT", 8001)
        node_b_port = _env_int("NODE_B_PORT", 8002)
        node_a_url = f"{scheme}://{host_ip}:{node_a_port}"
        node_b_url = f"{scheme}://{host_ip}:{node_b_port}"
        relay_port = request.url.port or (443 if scheme == "https" else 80)
        relay_url = f"{scheme}://{host_ip}:{relay_port}"

        qr_a = _qr_svg(node_a_url)
        qr_b = _qr_svg(node_b_url)
        page = f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>P2PServiceApp · 門市掃碼連線首頁</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang TC", "Microsoft JhengHei", sans-serif; background: #f1f5f9; color: #0f172a; }}
  .wrap {{ max-width: 920px; margin: 0 auto; padding: 28px 18px 48px; }}
  .hero {{ background: linear-gradient(135deg, #0f172a 0%, #0f766e 100%); color: #fff; padding: 24px; border-radius: 18px; margin-bottom: 20px; }}
  .hero h1 {{ margin: 0 0 6px; font-size: 1.45rem; }}
  .hero p {{ margin: 0; opacity: 0.9; font-size: 0.95rem; }}
  .ip-pill {{ display: inline-block; margin-top: 12px; background: rgba(255,255,255,0.16); padding: 6px 14px; border-radius: 999px; font-family: monospace; font-size: 0.92rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 18px; }}
  .card {{ background: #fff; border: 1px solid #dbe3ec; border-radius: 16px; padding: 22px; text-align: center; box-shadow: 0 6px 20px rgba(15,23,42,0.06); }}
  .tag {{ display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; margin-bottom: 8px; }}
  .tag-a {{ background: #ccfbf1; color: #0f766e; }}
  .tag-b {{ background: #dcfce7; color: #166534; }}
  .card h2 {{ margin: 4px 0 6px; font-size: 1.2rem; }}
  .card p {{ margin: 0 0 14px; color: #475569; font-size: 0.88rem; }}
  .qr {{ display: flex; justify-content: center; padding: 12px; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; margin-bottom: 14px; }}
  .qr svg {{ max-width: 210px; height: auto; }}
  .url {{ display: block; font-family: monospace; font-size: 0.9rem; color: #0f766e; margin-bottom: 14px; word-break: break-all; }}
  .btn {{ display: inline-block; padding: 11px 20px; border-radius: 10px; text-decoration: none; font-weight: 700; color: #fff; background: #0f766e; }}
  .btn-b {{ background: #0f3d3e; }}
  .steps {{ background: #fff; border: 1px solid #dbe3ec; border-radius: 16px; padding: 18px 22px; margin-top: 20px; font-size: 0.9rem; color: #334155; }}
  .steps h3 {{ margin: 0 0 8px; font-size: 1rem; color: #0f172a; }}
  .steps ol {{ margin: 0; padding-left: 20px; line-height: 1.8; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <h1>P2PServiceApp · 門市連線首頁 (Store Portal)</h1>
      <p>員工與老闆手機完全免安裝 App — 連上店內 Wi-Fi 後直接掃描下方 QR Code 即可使用！</p>
      <div class="ip-pill">Node R 區網位址：{html.escape(relay_url)}</div>
    </div>
    <div class="grid">
      <div class="card">
        <span class="tag tag-a">NODE A · 技師手機</span>
        <h2>技師工作台 / Therapist Site</h2>
        <p>離線記帳、客戶核對螢幕、沖銷單與個人回佣對帳</p>
        <div class="qr">{qr_a}</div>
        <a class="url" href="{html.escape(node_a_url)}" target="_blank">{html.escape(node_a_url)}</a>
        <a class="btn" href="{html.escape(node_a_url)}" target="_blank">直接開啟 Node A</a>
      </div>
      <div class="card">
        <span class="tag tag-b">NODE B · 老闆手機</span>
        <h2>老闆總控台 / Boss Site</h2>
        <p>拉取對帳、防弊稽核、發放結算收據、目錄與報表</p>
        <div class="qr">{qr_b}</div>
        <a class="url" href="{html.escape(node_b_url)}" target="_blank">{html.escape(node_b_url)}</a>
        <a class="btn btn-b" href="{html.escape(node_b_url)}" target="_blank">直接開啟 Node B</a>
      </div>
    </div>
    <div class="steps">
      <h3>手機使用只要 3 步驟（Zero-Install for Phones）</h3>
      <ol>
        <li>確認手機已連上<strong>與這台店內電腦相同的 Wi-Fi</strong>。</li>
        <li>用手機相機掃描上方的 <strong>Node A（技師）</strong> 或 <strong>Node B（老闆）</strong> QR Code 直接開啟網頁。</li>
        <li>點瀏覽器選單的<strong>「加入主畫面 / Add to Home Screen」</strong>，下次就像一般 App 一樣一鍵打開！</li>
      </ol>
    </div>
  </div>
</body>
</html>"""
        return HTMLResponse(content=page)

    @app.get("/api/v2/health")
    def health_check(request: Request) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        with connect(current.db_path) as conn:
            _, relay_pub_hex = _ensure_relay_identity(conn)
        return {
            "status": "ok",
            "server_unix_ts": int(time.time()),
            "relay_verify_pub_key": relay_pub_hex,
        }

    @app.post("/api/v2/uplink/records")
    def uplink_records(
        record: UplinkRecord,
        request: Request,
        auth: AuthContext = Depends(require_role("THERAPIST")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        try:
            envelope = base64.b64decode(record.encrypted_envelope, validate=True)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=422, detail="invalid base64") from exc
        if len(envelope) > current.max_envelope:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="envelope too large",
            )

        if current.min_free_bytes > 0 and _disk_free(current.db_path) < current.min_free_bytes:
            raise HTTPException(
                status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                detail="insufficient storage",
            )

        received_at = str(int(time.time()))
        with connect(current.db_path) as conn:
            relay_sk, _ = _ensure_relay_identity(conn)
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                """
                SELECT relay_id, encrypted_envelope, relay_received_at, relay_sig
                FROM uplink_queue
                WHERE device_id = ? AND client_record_id = ?
                """,
                (auth.device_id, record.client_record_id),
            ).fetchone()
            if existing is not None:
                if bytes(existing["encrypted_envelope"]) == envelope:
                    return {
                        "status": "success",
                        "relay_id": existing["relay_id"],
                        "relay_received_at": existing["relay_received_at"],
                        "relay_sig": existing["relay_sig"],
                    }
                raise HTTPException(status_code=409, detail="record conflict")

            pending = conn.execute(
                "SELECT COUNT(*) AS n FROM uplink_queue WHERE device_id = ?",
                (auth.device_id,),
            ).fetchone()["n"]
            if pending >= current.pending_cap:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="pending cap exceeded",
                )

            relay_sig = sign_relay_receipt(
                relay_sk, record.client_record_id, envelope, received_at
            )
            cur = conn.execute(
                """
                INSERT INTO uplink_queue (
                    client_record_id, device_id, encrypted_envelope, relay_received_at, relay_sig
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (record.client_record_id, auth.device_id, envelope, received_at, relay_sig),
            )
            relay_id = cur.lastrowid

        return {
            "status": "success",
            "relay_id": relay_id,
            "relay_received_at": received_at,
            "relay_sig": relay_sig,
        }

    @app.get("/api/v2/uplink/fetch")
    def fetch_uplink(
        request: Request,
        limit: int = Query(default=200, ge=1),
        after_id: int = Query(default=0, ge=0),
        auth: AuthContext = Depends(require_role("BOSS")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        fetch_limit = min(limit, current.fetch_limit_max)
        with connect(current.db_path) as conn:
            rows = conn.execute(
                """
                SELECT relay_id, client_record_id, device_id,
                       encrypted_envelope, relay_received_at, relay_sig
                FROM uplink_queue
                WHERE relay_id > ?
                ORDER BY relay_id ASC
                LIMIT ?
                """,
                (after_id, fetch_limit),
            ).fetchall()

        items = []
        for row in rows:
            items.append(
                {
                    "relay_id": row["relay_id"],
                    "client_record_id": row["client_record_id"],
                    "device_id": row["device_id"],
                    "encrypted_envelope": base64.b64encode(
                        bytes(row["encrypted_envelope"])
                    ).decode("ascii"),
                    "relay_received_at": row["relay_received_at"],
                    "relay_sig": row["relay_sig"],
                }
            )
        return {"status": "success", "items": items}

    def _ack(
        req: AckRequest, request: Request, auth: AuthContext
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        now = int(time.time())
        raw_body: bytes = request.state.raw_body
        body_hash = sha256_hex(raw_body)
        signature = request.headers.get("x-signature", "")

        relay_ids = list(dict.fromkeys(req.relay_ids))
        purged: list[int] = []
        with connect(current.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO ack_log (
                    boss_device_id, relay_ids, body_sha256, signature, ts
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (auth.device_id, json.dumps(relay_ids), body_hash, signature, now),
            )
            if relay_ids:
                placeholders = ",".join("?" for _ in relay_ids)
                rows = conn.execute(
                    f"""
                    SELECT relay_id, device_id, client_record_id
                    FROM uplink_queue
                    WHERE relay_id IN ({placeholders})
                    """,
                    relay_ids,
                ).fetchall()
                for row in rows:
                    conn.execute(
                        """
                        INSERT INTO acked_records (
                            device_id, client_record_id, relay_id, acked_at
                        )
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(device_id, client_record_id) DO UPDATE SET
                            relay_id = excluded.relay_id,
                            acked_at = excluded.acked_at
                        """,
                        (
                            row["device_id"],
                            row["client_record_id"],
                            row["relay_id"],
                            now,
                        ),
                    )
                    purged.append(int(row["relay_id"]))
                if purged:
                    purged_ph = ",".join("?" for _ in purged)
                    conn.execute(
                        f"DELETE FROM uplink_queue WHERE relay_id IN ({purged_ph})",
                        purged,
                    )

        return {
            "status": "success",
            "purged_ids": purged,
            "purged_count": len(purged),
        }

    async def _prepare_ack(
        request: Request,
        req: AckRequest,
        auth: AuthContext = Depends(require_role("BOSS")),
    ) -> dict[str, Any]:
        request.state.raw_body = await request.body()
        return _ack(req, request, auth)

    app.add_api_route(
        "/api/v2/uplink/ack",
        _prepare_ack,
        methods=["POST"],
        name="ack_uplink",
    )
    app.add_api_route(
        "/api/v2/uplink/purge",
        _prepare_ack,
        methods=["POST", "DELETE"],
        name="purge_uplink",
    )

    @app.get("/api/v2/uplink/status")
    def record_status(
        request: Request,
        client_record_id: str = Query(..., min_length=1, max_length=MAX_CLIENT_RECORD_ID_LEN),
        auth: AuthContext = Depends(require_role("THERAPIST")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        with connect(current.db_path) as conn:
            queued = conn.execute(
                """
                SELECT 1 FROM uplink_queue
                WHERE device_id = ? AND client_record_id = ?
                """,
                (auth.device_id, client_record_id),
            ).fetchone()
            if queued is not None:
                state = "queued"
            else:
                acked = conn.execute(
                    """
                    SELECT 1 FROM acked_records
                    WHERE device_id = ? AND client_record_id = ?
                    """,
                    (auth.device_id, client_record_id),
                ).fetchone()
                state = "acked" if acked is not None else "unknown"
        return {
            "status": "success",
            "client_record_id": client_record_id,
            "state": state,
        }

    # ------------------------------------------------------------------
    # SSD v2.1 Downlink APIs (Catalog & Personal Encrypted Receipts)
    # ------------------------------------------------------------------

    @app.post("/api/v2/downlink/catalog")
    def publish_catalog(
        req: CatalogPublishRequest,
        request: Request,
        auth: AuthContext = Depends(require_role("BOSS")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        try:
            verify_key = nacl.signing.VerifyKey(
                auth.verify_pub_key, encoder=nacl.encoding.HexEncoder
            )
            verify_key.verify(
                req.payload_json.encode("utf-8"), bytes.fromhex(req.boss_signature)
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid catalog boss_signature") from exc

        with connect(current.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT MAX(version) AS max_v FROM downlink_catalog").fetchone()
            current_v = int(row["max_v"] or 0)
            version = req.version if req.version is not None else current_v + 1
            if version <= current_v:
                raise HTTPException(
                    status_code=409,
                    detail=f"catalog version {version} must be greater than current {current_v}",
                )
            conn.execute(
                """
                INSERT INTO downlink_catalog (version, payload_json, boss_signature, updated_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                """,
                (version, req.payload_json, req.boss_signature.lower()),
            )
        return {"status": "success", "version": version}

    @app.post("/api/v2/downlink/receipt")
    def publish_receipt(
        req: ReceiptPublishRequest,
        request: Request,
        auth: AuthContext = Depends(require_role("BOSS")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        try:
            encrypted_bytes = base64.b64decode(req.encrypted_receipt, validate=True)
        except Exception as exc:
            raise HTTPException(status_code=422, detail="invalid base64 encrypted_receipt") from exc
        if len(encrypted_bytes) > current.max_envelope:
            raise HTTPException(status_code=413, detail="receipt envelope too large")

        with connect(current.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            target = conn.execute(
                "SELECT device_id, role FROM device_registry WHERE device_id = ?",
                (req.target_device_id,),
            ).fetchone()
            if target is None or target["role"] != "THERAPIST":
                raise HTTPException(status_code=404, detail="target therapist device not found")

            existing = conn.execute(
                "SELECT encrypted_receipt FROM downlink_receipts WHERE receipt_id = ?",
                (req.receipt_id,),
            ).fetchone()
            if existing is not None:
                if bytes(existing["encrypted_receipt"]) == encrypted_bytes:
                    return {"status": "success", "receipt_id": req.receipt_id}
                raise HTTPException(status_code=409, detail="receipt_id conflict")

            conn.execute(
                """
                INSERT INTO downlink_receipts (
                    receipt_id, target_device_id, encrypted_receipt, boss_signature
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    req.receipt_id,
                    req.target_device_id,
                    encrypted_bytes,
                    req.boss_signature.lower(),
                ),
            )
        return {"status": "success", "receipt_id": req.receipt_id}

    @app.get("/api/v2/downlink/sync")
    def sync_downlink(
        request: Request,
        catalog_ver: int = Query(default=0, ge=0),
        auth: AuthContext = Depends(require_role("THERAPIST")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        with connect(current.db_path) as conn:
            cat_row = conn.execute(
                """
                SELECT version, payload_json, boss_signature, updated_at
                FROM downlink_catalog
                WHERE version > ?
                ORDER BY version DESC
                LIMIT 1
                """,
                (catalog_ver,),
            ).fetchone()

            receipt_rows = conn.execute(
                """
                SELECT receipt_id, target_device_id, encrypted_receipt, boss_signature, created_at
                FROM downlink_receipts
                WHERE target_device_id = ?
                ORDER BY created_at ASC
                """,
                (auth.device_id,),
            ).fetchall()

        catalog_update = None
        if cat_row is not None:
            catalog_update = {
                "version": cat_row["version"],
                "payload_json": cat_row["payload_json"],
                "boss_signature": cat_row["boss_signature"],
                "updated_at": cat_row["updated_at"],
            }

        my_receipts = [
            {
                "receipt_id": r["receipt_id"],
                "target_device_id": r["target_device_id"],
                "encrypted_receipt": base64.b64encode(bytes(r["encrypted_receipt"])).decode(
                    "ascii"
                ),
                "boss_signature": r["boss_signature"],
                "created_at": r["created_at"],
            }
            for r in receipt_rows
        ]
        return {
            "status": "success",
            "catalog_update": catalog_update,
            "my_receipts": my_receipts,
        }

    @app.post("/api/v2/downlink/ack")
    def ack_downlink(
        req: DownlinkAckRequest,
        request: Request,
        auth: AuthContext = Depends(require_role("THERAPIST")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        receipt_ids = list(dict.fromkeys(req.receipt_ids))
        acked: list[str] = []
        if receipt_ids:
            with connect(current.db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                ph = ",".join("?" for _ in receipt_ids)
                rows = conn.execute(
                    f"""
                    SELECT receipt_id FROM downlink_receipts
                    WHERE target_device_id = ? AND receipt_id IN ({ph})
                    """,
                    [auth.device_id, *receipt_ids],
                ).fetchall()
                acked = [r["receipt_id"] for r in rows]
                if acked:
                    del_ph = ",".join("?" for _ in acked)
                    conn.execute(
                        f"""
                        DELETE FROM downlink_receipts
                        WHERE target_device_id = ? AND receipt_id IN ({del_ph})
                        """,
                        [auth.device_id, *acked],
                    )
        return {"status": "success", "acked_ids": acked, "acked_count": len(acked)}

    # ------------------------------------------------------------------
    # SSD v2.1 Admin Device Management API (BOSS only)
    # ------------------------------------------------------------------

    @app.get("/api/v2/admin/devices")
    def list_devices(
        request: Request,
        auth: AuthContext = Depends(require_role("BOSS")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        with connect(current.db_path) as conn:
            rows = conn.execute(
                """
                SELECT device_id, role, verify_pub_key, encrypt_pub_key,
                       display_name, status, updated_at
                FROM device_registry
                ORDER BY role ASC, device_id ASC
                """
            ).fetchall()
        return {
            "status": "success",
            "devices": [dict(r) for r in rows],
        }

    @app.post("/api/v2/admin/devices")
    def admin_upsert_device(
        req: AdminDeviceRequest,
        request: Request,
        auth: AuthContext = Depends(require_role("BOSS")),
    ) -> dict[str, Any]:
        current: Settings = request.app.state.settings
        status_norm = req.status.upper()
        if status_norm not in {ACTIVE, REVOKED}:
            raise HTTPException(status_code=400, detail="status must be ACTIVE or REVOKED")
        if req.device_id == auth.device_id and status_norm == REVOKED:
            raise HTTPException(status_code=400, detail="cannot revoke active boss device")

        with connect(current.db_path) as conn:
            existing = conn.execute(
                "SELECT verify_pub_key, encrypt_pub_key, role, display_name FROM device_registry WHERE device_id = ?",
                (req.device_id,),
            ).fetchone()

        verify_pub = req.verify_pub_key or (existing["verify_pub_key"] if existing else None)
        if not verify_pub:
            raise HTTPException(status_code=400, detail="verify_pub_key is required for new device")

        role = req.role.upper() if req.role else (existing["role"] if existing else "THERAPIST")
        encrypt_pub = req.encrypt_pub_key or (existing["encrypt_pub_key"] if existing else "")
        display_name = req.display_name or (existing["display_name"] if existing else "")

        try:
            register_device(
                current,
                req.device_id,
                role,
                verify_pub,
                encrypt_pubkey_hex=encrypt_pub,
                display_name=display_name,
                status_value=status_norm,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "status": "success",
            "device": {
                "device_id": req.device_id,
                "role": role,
                "verify_pub_key": verify_pub.lower(),
                "encrypt_pub_key": encrypt_pub.lower(),
                "display_name": display_name,
                "status": status_norm,
            },
        }

    # ------------------------------------------------------------------
    # Android Node R Zero-Trust One-Scan QR Pairing Protocol
    # ------------------------------------------------------------------
    _safe_id_re = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

    def _is_loopback_request(request: Request) -> bool:
        host = request.client.host if request.client else ""
        if host in {"127.0.0.1", "::1", "testclient"}:
            return True
        if host.startswith("::ffff:127."):
            return True
        return False

    def _active_boss_pubkeys(conn: sqlite3.Connection) -> dict[str, str] | None:
        row = conn.execute(
            """
            SELECT device_id, display_name, verify_pub_key, encrypt_pub_key
            FROM device_registry
            WHERE role = 'BOSS' AND status = 'ACTIVE'
            ORDER BY updated_at DESC
            LIMIT 1
            """
        ).fetchone()
        return dict(row) if row is not None else None

    def _get_or_mint_token(
        conn: sqlite3.Connection, role: str, ttl_sec: int = 300, force_new: bool = False
    ) -> tuple[str, int]:
        now = int(time.time())
        conn.execute(
            "DELETE FROM pairing_tokens WHERE expires_at < ? OR (used_at IS NOT NULL AND used_at < ?)",
            (now - 3600, now - 3600),
        )
        if not force_new:
            row = conn.execute(
                """
                SELECT token, expires_at FROM pairing_tokens
                WHERE role = ? AND used_at IS NULL AND expires_at > ?
                ORDER BY expires_at DESC LIMIT 1
                """,
                (role, now + 30),
            ).fetchone()
            if row is not None:
                return row["token"], int(row["expires_at"])
        else:
            conn.execute(
                "DELETE FROM pairing_tokens WHERE role = ? AND used_at IS NULL",
                (role,),
            )
        token = secrets.token_hex(16)
        expires_at = now + max(60, min(1800, ttl_sec))
        conn.execute(
            "INSERT INTO pairing_tokens (token, role, expires_at) VALUES (?, ?, ?)",
            (token, role, expires_at),
        )
        return token, expires_at

    def _build_qr_bundle(
        role: str,
        relay_url: str,
        relay_pub: str,
        token: str,
        expires_at: int,
        boss: dict[str, str] | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": "P2PServiceApp-Relay-Pair-v2.1",
            "role": role,
            "relay_url": relay_url,
            "relay_verify_pub_key": relay_pub,
            "pair_token": token,
        }
        if role == "THERAPIST" and boss is not None:
            payload["boss_device_id"] = boss["device_id"]
            payload["shop_name"] = boss["display_name"]
            payload["boss_verify_pub_key"] = boss["verify_pub_key"]
            payload["boss_encrypt_pub_key"] = boss["encrypt_pub_key"]
        payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return {
            "role": role,
            "token": token,
            "expires_at": expires_at,
            "remaining_sec": max(0, expires_at - int(time.time())),
            "payload_json": payload_json,
            "qr_svg": _qr_svg(payload_json),
        }

    @app.get("/api/v2/pairing/kiosk-state")
    def pairing_kiosk_state(request: Request) -> dict[str, Any]:
        if not _is_loopback_request(request):
            raise HTTPException(
                status_code=403,
                detail="Kiosk state can only be read locally on the Node R device",
            )
        current: Settings = request.app.state.settings
        host_ip = _detect_portal_host(request)
        scheme = request.url.scheme or "http"
        relay_port = request.url.port or current.port
        relay_url = f"{scheme}://{host_ip}:{relay_port}"
        node_a_url = f"http://{host_ip}:{_env_int('NODE_A_PORT', 8001)}"
        node_b_url = f"http://{host_ip}:{_env_int('NODE_B_PORT', 8002)}"

        with connect(current.db_path) as conn:
            _, relay_pub = _ensure_relay_identity(conn)
            boss = _active_boss_pubkeys(conn)
            b_tok, b_exp = _get_or_mint_token(conn, "BOSS", 300, False)
            t_tok, t_exp = _get_or_mint_token(conn, "THERAPIST", 300, False)
            devs = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT device_id, role, display_name, status, updated_at
                    FROM device_registry ORDER BY role ASC, updated_at DESC
                    """
                ).fetchall()
            ]

        return {
            "status": "ok",
            "lan_ip": host_ip,
            "relay_url": relay_url,
            "relay_verify_pub_key": relay_pub,
            "boss_paired": boss is not None,
            "boss_info": (
                {"device_id": boss["device_id"], "display_name": boss["display_name"]}
                if boss
                else None
            ),
            "devices": devs,
            "boss_qr": _build_qr_bundle("BOSS", relay_url, relay_pub, b_tok, b_exp, boss),
            "therapist_qr": _build_qr_bundle("THERAPIST", relay_url, relay_pub, t_tok, t_exp, boss),
            "web_portal": {
                "node_a_url": node_a_url,
                "node_a_qr_svg": _qr_svg(node_a_url),
                "node_b_url": node_b_url,
                "node_b_qr_svg": _qr_svg(node_b_url),
            },
        }

    @app.post("/api/v2/pairing/tokens")
    def mint_pairing_token_py(req: MintPairTokenRequest, request: Request) -> dict[str, Any]:
        if not _is_loopback_request(request):
            raise HTTPException(
                status_code=403,
                detail="Pairing tokens can only be minted locally on the Node R device",
            )
        role_up = req.role.strip().upper()
        if role_up not in ROLES:
            raise HTTPException(status_code=400, detail="role must be BOSS or THERAPIST")
        current: Settings = request.app.state.settings
        host_ip = _detect_portal_host(request)
        scheme = request.url.scheme or "http"
        relay_port = request.url.port or current.port
        relay_url = f"{scheme}://{host_ip}:{relay_port}"
        with connect(current.db_path) as conn:
            _, relay_pub = _ensure_relay_identity(conn)
            boss = _active_boss_pubkeys(conn)
            tok, exp = _get_or_mint_token(conn, role_up, req.ttl_sec, True)
        return {
            "status": "success",
            "qr": _build_qr_bundle(role_up, relay_url, relay_pub, tok, exp, boss),
        }

    @app.post("/api/v2/pairing/claim")
    def claim_pairing_token_py(req: ClaimPairTokenRequest, request: Request) -> dict[str, Any]:
        dev_id = req.device_id.strip()
        if not _safe_id_re.match(dev_id):
            raise HTTPException(status_code=400, detail="invalid device_id")
        try:
            v_hex = _validate_ed25519_pub_hex(req.verify_pub_key)
            e_hex = _validate_x25519_pub_hex(req.encrypt_pub_key)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        current: Settings = request.app.state.settings
        now = int(time.time())
        with connect(current.db_path) as conn:
            _, relay_pub = _ensure_relay_identity(conn)
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT role, expires_at, used_at FROM pairing_tokens WHERE token = ?",
                (req.pair_token.strip(),),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=401, detail="pairing token not found")
            if row["used_at"] is not None:
                raise HTTPException(status_code=409, detail="pairing token already used")
            if int(row["expires_at"]) < now:
                raise HTTPException(status_code=401, detail="pairing token expired")

            role = row["role"]
            conn.execute(
                """
                INSERT INTO device_registry (
                    device_id, role, verify_pub_key, encrypt_pub_key, display_name, status, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 'ACTIVE', CURRENT_TIMESTAMP)
                ON CONFLICT(device_id) DO UPDATE SET
                    role = excluded.role,
                    verify_pub_key = excluded.verify_pub_key,
                    encrypt_pub_key = excluded.encrypt_pub_key,
                    display_name = excluded.display_name,
                    status = 'ACTIVE',
                    updated_at = CURRENT_TIMESTAMP
                """,
                (dev_id, role, v_hex, e_hex, req.display_name.strip()),
            )
            conn.execute(
                "UPDATE pairing_tokens SET used_at = ?, claimed_by = ? WHERE token = ?",
                (now, dev_id, req.pair_token.strip()),
            )
            boss = _active_boss_pubkeys(conn)

        return {
            "status": "success",
            "role": role,
            "device_id": dev_id,
            "relay_verify_pub_key": relay_pub,
            "boss_device_id": boss["device_id"] if boss else "",
            "shop_name": boss["display_name"] if boss else "",
            "boss_verify_pub_key": boss["verify_pub_key"] if boss else "",
            "boss_encrypt_pub_key": boss["encrypt_pub_key"] if boss else "",
        }

    return app


app = create_app()


def _settings_from_cli(args: argparse.Namespace) -> Settings:
    settings = Settings()
    if getattr(args, "db", None):
        settings.db_path = args.db
    if getattr(args, "host", None):
        settings.host = args.host
    if getattr(args, "port", None):
        settings.port = args.port
    if getattr(args, "ssl_cert", None):
        settings.ssl_cert = args.ssl_cert
    if getattr(args, "ssl_key", None):
        settings.ssl_key = args.ssl_key
    return settings


def _cmd_register(args: argparse.Namespace) -> int:
    settings = _settings_from_cli(args)
    try:
        register_device(
            settings,
            args.device_id,
            args.role,
            args.pubkey,
            encrypt_pubkey_hex=getattr(args, "encrypt_pubkey", "") or "",
            display_name=getattr(args, "display_name", "") or "",
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"registered {args.device_id} as {args.role.upper()}")
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    settings = _settings_from_cli(args)
    if not revoke_device(settings, args.device_id):
        print(f"error: device {args.device_id} not found", file=sys.stderr)
        return 1
    print(f"revoked {args.device_id}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    settings = _settings_from_cli(args)
    init_db(settings)
    _, relay_pub = get_relay_identity(settings)
    log.info("Node R relay_verify_pub_key=%s", relay_pub)
    serve_app = create_app(settings)
    import uvicorn

    kwargs: dict[str, Any] = {
        "host": settings.host,
        "port": settings.port,
        "log_level": "info",
    }
    if settings.ssl_cert and settings.ssl_key:
        kwargs["ssl_certfile"] = settings.ssl_cert
        kwargs["ssl_keyfile"] = settings.ssl_key
    elif settings.ssl_cert or settings.ssl_key:
        print("error: both --ssl-cert and --ssl-key are required", file=sys.stderr)
        return 2
    uvicorn.run(serve_app, **kwargs)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Node R blind relay (SSD v2.1)")
    sub = parser.add_subparsers(dest="command", required=True)

    reg = sub.add_parser("register", help="Register or update a device public key")
    reg.add_argument("--device-id", required=True)
    reg.add_argument("--role", required=True, choices=["THERAPIST", "BOSS", "therapist", "boss"])
    reg.add_argument("--pubkey", required=True, help="Ed25519 public key hex")
    reg.add_argument("--encrypt-pubkey", default="", help="Optional X25519 public key hex")
    reg.add_argument("--display-name", default="", help="Optional display name")
    reg.add_argument("--db", default=None, help="SQLite path (default NODE_R_DB or node_r.db)")
    reg.set_defaults(func=_cmd_register)

    rev = sub.add_parser("revoke", help="Revoke a registered device")
    rev.add_argument("--device-id", required=True)
    rev.add_argument("--db", default=None)
    rev.set_defaults(func=_cmd_revoke)

    srv = sub.add_parser("serve", help="Run the uvicorn server")
    srv.add_argument("--host", default=None, help="Bind address (default 127.0.0.1)")
    srv.add_argument("--port", type=int, default=None)
    srv.add_argument("--db", default=None)
    srv.add_argument("--ssl-cert", default=None)
    srv.add_argument("--ssl-key", default=None)
    srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
