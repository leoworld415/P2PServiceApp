#!/usr/bin/env python3
"""Node B — Boss Authority & Dashboard Site Backend (FastAPI + SQLite WAL + SSD v2.1).

Provides:
- BIP-39 24-word mnemonic -> HKDF-SHA256 deterministic Boss keys (Ed25519, X25519, Backup AEAD)
- Fetch -> X25519 Decrypt -> Ed25519 Verify -> Inner/Outer Device ID Check -> Idempotent Persist -> Purge
- Ordered (device_id, seq_no ASC) hash-chain & anti-cheat audit engine:
  PENDING_GAP, HASH_BROKEN, CLOCK_SKEW, DUPLICATE_REVERSAL, OVER_REVERSAL, HIGH_REVERSAL
- Node R system clock anomaly detection (>±120s alert)
- Signed Service Catalog management & publishing to Node R
- Encrypted personal Settlement Receipt issuance (bound to up_to_seq_no & settled_balance_cents)
- Therapist whitelist registration & immediate revocation via Node R /api/v2/admin/devices
- Daily / Weekly / Monthly analytics reports + CSV export
- Zero-knowledge encrypted backup snapshot export & restore (XChaCha20-Poly1305)
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import sys
import time
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Generator

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from shared.crypto_v21 import (  # noqa: E402
    CryptoError,
    GENESIS_HASH,
    build_signed_headers,
    calculate_commission_cents,
    decrypt_backup_snapshot,
    derive_boss_keys_from_mnemonic,
    ed25519_sign_hex,
    encrypt_backup_snapshot,
    generate_boss_mnemonic,
    jcs_canonicalize,
    make_qr_svg,
    open_envelope,
    seal_envelope,
    verify_relay_receipt,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SESSION_COOKIE_NAME = "node_b_session"
SESSION_TTL_SECONDS = 12 * 3600


def hash_pin(pin: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 100_000)
    return f"pbkdf2_sha256${salt.hex()}${dk.hex()}"


def verify_pin(pin: str, stored: str) -> bool:
    try:
        scheme, salt_hex, hash_hex = stored.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), bytes.fromhex(salt_hex), 100_000)
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False

DEFAULT_STARTER_CATALOG = [
    ("SVC-BODY-60", "全身指壓按摩 / Full Body Massage (60m)", 60, 12000, "PERCENTAGE_BPS", 3500),
    ("SVC-OIL-90", "精油舒壓療程 / Aroma Oil Therapy (90m)", 90, 18000, "PERCENTAGE_BPS", 4000),
    ("SVC-FOOT-45", "足底反射調理 / Foot Reflexology (45m)", 45, 7500, "PERCENTAGE_BPS", 3500),
    ("SVC-NECK-30", "肩頸深層放鬆 / Neck & Shoulder Relief (30m)", 30, 5500, "FIXED_CENTS", 2000),
]


def _env(name: str, default: str) -> str:
    v = os.environ.get(name)
    return default if v is None or v == "" else v


def _env_int(name: str, default: int) -> int:
    v = os.environ.get(name)
    return default if v is None or v == "" else int(v)


@dataclass
class NodeBSettings:
    db_path: str = field(default_factory=lambda: _env("NODE_B_DB", "data/node_b.db"))
    host: str = field(default_factory=lambda: _env("NODE_B_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _env_int("NODE_B_PORT", 8002))
    default_device_id: str = field(default_factory=lambda: _env("NODE_B_DEVICE_ID", "BOSS_01"))
    default_shop_name: str = field(default_factory=lambda: _env("NODE_B_SHOP_NAME", "禪意養生館 · Zen Salon"))
    default_relay_url: str = field(default_factory=lambda: _env("NODE_R_URL", "http://192.168.1.10:8000"))
    force_relay_url: bool = False
    boss_pin: str | None = field(default_factory=lambda: os.environ.get("NODE_B_PIN") or None)
    clock_skew_record_threshold_sec: int = 600
    relay_clock_anomaly_threshold_sec: int = 120
    http_transport: httpx.BaseTransport | None = None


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


def _get_cfg(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM node_config WHERE key = ?", (key,)).fetchone()
    return row["value"] if row is not None else default


def _set_cfg(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        """
        INSERT INTO node_config (key, value) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (key, value),
    )


def _apply_boss_keys(conn: sqlite3.Connection, mnemonic_phrase: str) -> None:
    keys = derive_boss_keys_from_mnemonic(mnemonic_phrase)
    _set_cfg(conn, "mnemonic", keys.mnemonic)
    _set_cfg(conn, "sign_sk_hex", keys.sign_sk_hex)
    _set_cfg(conn, "verify_pub_hex", keys.verify_pub_hex)
    _set_cfg(conn, "encrypt_sk_hex", keys.encrypt_sk_hex)
    _set_cfg(conn, "encrypt_pub_hex", keys.encrypt_pub_hex)
    _set_cfg(conn, "backup_key_hex", keys.backup_key_hex)


def init_db(settings: NodeBSettings) -> None:
    with connect(settings.db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS node_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_ledger (
                record_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                therapist_name TEXT NOT NULL,
                seq_no INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                catalog_version INTEGER NOT NULL,
                record_type TEXT NOT NULL,
                reversal_target_id TEXT,
                service_id TEXT DEFAULT '',
                service_name TEXT NOT NULL,
                duration_minutes INTEGER NOT NULL,
                custom_price_cents INTEGER NOT NULL,
                applied_commission_bps INTEGER NOT NULL,
                commission_due_cents INTEGER NOT NULL,
                note TEXT DEFAULT '',
                client_timestamp TEXT NOT NULL,
                customer_confirmed_at TEXT,
                relay_id INTEGER,
                relay_received_at TEXT NOT NULL,
                relay_sig TEXT NOT NULL,
                audit_flags TEXT DEFAULT '[]',
                imported_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS therapist_chain_state (
                device_id TEXT PRIMARY KEY,
                therapist_name TEXT NOT NULL,
                verify_pub_key TEXT NOT NULL,
                encrypt_pub_key TEXT NOT NULL DEFAULT '',
                verified_seq_no INTEGER DEFAULT 0,
                verified_record_hash TEXT DEFAULT 'GENESIS',
                commission_override_bps INTEGER,
                status TEXT DEFAULT 'ACTIVE',
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS boss_settlements (
                receipt_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                up_to_seq_no INTEGER NOT NULL,
                period_start TEXT NOT NULL DEFAULT '',
                period_end TEXT NOT NULL DEFAULT '',
                amount_received_cents INTEGER NOT NULL,
                remaining_balance_cents INTEGER NOT NULL,
                payment_method TEXT DEFAULT 'CASH',
                note TEXT DEFAULT '',
                boss_signature TEXT NOT NULL,
                published_to_relay INTEGER DEFAULT 0,
                settled_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS catalog_items (
                service_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                default_duration INTEGER NOT NULL,
                suggested_price_cents INTEGER NOT NULL,
                commission_type TEXT NOT NULL,
                commission_value INTEGER NOT NULL,
                is_active INTEGER DEFAULT 1,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        ml_cols = {row["name"] for row in conn.execute("PRAGMA table_info(master_ledger)").fetchall()}
        if "payment_method" not in ml_cols:
            conn.execute("ALTER TABLE master_ledger ADD COLUMN payment_method TEXT DEFAULT 'CASH'")
        if "dual_reconciled_at" not in ml_cols:
            conn.execute("ALTER TABLE master_ledger ADD COLUMN dual_reconciled_at TEXT")
        if "dual_reconciled_channel" not in ml_cols:
            conn.execute("ALTER TABLE master_ledger ADD COLUMN dual_reconciled_channel TEXT DEFAULT ''")
        if "dual_reconcile_note" not in ml_cols:
            conn.execute("ALTER TABLE master_ledger ADD COLUMN dual_reconcile_note TEXT DEFAULT ''")

        if not _get_cfg(conn, "mnemonic"):
            mnemonic_phrase = generate_boss_mnemonic()
            _apply_boss_keys(conn, mnemonic_phrase)
            _set_cfg(conn, "boss_device_id", settings.default_device_id)
            _set_cfg(conn, "shop_name", settings.default_shop_name)
            _set_cfg(conn, "relay_url", settings.default_relay_url)
            _set_cfg(conn, "relay_verify_pub_key", "")
            _set_cfg(conn, "clock_offset", "0")
            _set_cfg(conn, "relay_clock_anomaly", "0")
            _set_cfg(conn, "catalog_version", "0")
        elif settings.force_relay_url and settings.default_relay_url:
            _set_cfg(conn, "relay_url", settings.default_relay_url.strip().rstrip("/"))

        if settings.boss_pin:
            _set_cfg(conn, "boss_pin_hash", hash_pin(settings.boss_pin.strip()))

        cat_count = conn.execute("SELECT COUNT(*) AS n FROM catalog_items").fetchone()["n"]
        if cat_count == 0:
            for sid, name, dur, price, ctype, cval in DEFAULT_STARTER_CATALOG:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO catalog_items (
                        service_id, name, default_duration, suggested_price_cents,
                        commission_type, commission_value, is_active
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 1)
                    """,
                    (sid, name, dur, price, ctype, cval),
                )


def _make_client(settings: NodeBSettings) -> httpx.Client:
    kwargs: dict[str, Any] = {"timeout": 10.0}
    if settings.http_transport is not None:
        kwargs["transport"] = settings.http_transport
    return httpx.Client(**kwargs)


def _signed_relay_request(
    client: httpx.Client,
    conn: sqlite3.Connection,
    method: str,
    path: str,
    *,
    query: str = "",
    body: bytes = b"",
) -> httpx.Response:
    relay_url = _get_cfg(conn, "relay_url").rstrip("/")
    device_id = _get_cfg(conn, "boss_device_id")
    sign_sk = _get_cfg(conn, "sign_sk_hex")
    offset = int(_get_cfg(conn, "clock_offset", "0"))

    def _do(ts_offset: int) -> httpx.Response:
        ts = str(int(time.time()) + ts_offset)
        headers = build_signed_headers(sign_sk, device_id, method, path, body, timestamp=ts)
        if body:
            headers["Content-Type"] = "application/json"
        url = f"{relay_url}{path}{query}"
        return client.request(method, url, content=body if body else None, headers=headers)

    resp = _do(offset)
    if resp.status_code == 401 and "timestamp" in resp.text.lower():
        health = client.get(f"{relay_url}/api/v2/health")
        if health.status_code == 200:
            new_offset = int(health.json()["server_unix_ts"]) - int(time.time())
            _set_cfg(conn, "clock_offset", str(new_offset))
            resp = _do(new_offset)
    return resp


def _parse_iso_unix(iso_str: str) -> int | None:
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except Exception:
        return None


def recompute_audit_for_device(
    conn: sqlite3.Connection,
    device_id: str,
    *,
    clock_skew_threshold: int = 600,
) -> dict[str, Any]:
    """SSD v2.1 §3.4 & §8 ordered (seq_no ASC) hash chain + reversal + clock audit."""
    rows = conn.execute(
        """
        SELECT record_id, seq_no, prev_hash, record_hash, record_type,
               reversal_target_id, custom_price_cents, client_timestamp, relay_received_at
        FROM master_ledger
        WHERE device_id = ?
        ORDER BY seq_no ASC
        """,
        (device_id,),
    ).fetchall()

    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    verified_seq = 0
    verified_hash = GENESIS_HASH
    chain_continuous = True

    price_by_id: dict[str, int] = {}
    rev_count_by_target: dict[str, int] = defaultdict(int)
    rev_sum_by_target: dict[str, int] = defaultdict(int)
    day_totals: dict[str, int] = defaultdict(int)
    day_reversals: dict[str, int] = defaultdict(int)

    for r in rows:
        price_by_id[r["record_id"]] = int(r["custom_price_cents"])
        day_key = (r["client_timestamp"] or "")[:10]
        day_totals[day_key] += 1
        if r["record_type"] == "REVERSAL":
            day_reversals[day_key] += 1

    flags_by_record: dict[str, list[str]] = {}
    for r in rows:
        rec_id = r["record_id"]
        seq = int(r["seq_no"])
        flags: list[str] = []

        # 1. Hash-chain & out-of-order gap check
        if seq > expected_seq:
            flags.append("PENDING_GAP")
            chain_continuous = False
        elif seq == expected_seq:
            if r["prev_hash"] != expected_prev_hash:
                flags.append("HASH_BROKEN")
                chain_continuous = False
            elif chain_continuous:
                verified_seq = seq
                verified_hash = r["record_hash"]
        else:
            # Duplicate seq_no anomaly
            flags.append("HASH_BROKEN")
            chain_continuous = False

        expected_seq = seq + 1
        expected_prev_hash = r["record_hash"]

        # 2. Clock skew check
        client_ts = _parse_iso_unix(r["client_timestamp"])
        try:
            relay_ts = int(r["relay_received_at"])
        except (TypeError, ValueError):
            relay_ts = None
        if client_ts is not None and relay_ts is not None:
            if abs(relay_ts - client_ts) > clock_skew_threshold:
                flags.append("CLOCK_SKEW")

        # 3. Reversal checks (DUPLICATE_REVERSAL, OVER_REVERSAL, HIGH_REVERSAL)
        if r["record_type"] == "REVERSAL":
            target_id = r["reversal_target_id"] or ""
            rev_count_by_target[target_id] += 1
            rev_abs = abs(int(r["custom_price_cents"]))
            rev_sum_by_target[target_id] += rev_abs
            if rev_count_by_target[target_id] > 1:
                flags.append("DUPLICATE_REVERSAL")
            orig_price = price_by_id.get(target_id)
            if orig_price is not None and rev_sum_by_target[target_id] > abs(orig_price):
                flags.append("OVER_REVERSAL")
            day_key = (r["client_timestamp"] or "")[:10]
            if day_totals[day_key] >= 3 and (day_reversals[day_key] / day_totals[day_key]) > 0.30:
                flags.append("HIGH_REVERSAL")

        flags_by_record[rec_id] = flags
        conn.execute(
            "UPDATE master_ledger SET audit_flags = ? WHERE record_id = ?",
            (json.dumps(flags), rec_id),
        )

    conn.execute(
        """
        UPDATE therapist_chain_state
        SET verified_seq_no = ?, verified_record_hash = ?, updated_at = CURRENT_TIMESTAMP
        WHERE device_id = ?
        """,
        (verified_seq, verified_hash, device_id),
    )
    return {
        "device_id": device_id,
        "verified_seq_no": verified_seq,
        "verified_record_hash": verified_hash,
        "flagged_count": sum(1 for fl in flags_by_record.values() if fl),
    }


def _therapist_financials(conn: sqlite3.Connection, device_id: str) -> dict[str, int]:
    rows = conn.execute(
        """
        SELECT seq_no, custom_price_cents, commission_due_cents
        FROM master_ledger
        WHERE device_id = ?
        ORDER BY seq_no ASC
        """,
        (device_id,),
    ).fetchall()
    settlements = conn.execute(
        """
        SELECT up_to_seq_no, amount_received_cents, remaining_balance_cents
        FROM boss_settlements
        WHERE device_id = ?
        ORDER BY up_to_seq_no DESC, settled_at DESC
        """,
        (device_id,),
    ).fetchall()

    total_rev = sum(int(r["custom_price_cents"]) for r in rows)
    total_comm = sum(int(r["commission_due_cents"]) for r in rows)
    total_settled = sum(int(s["amount_received_cents"]) for s in settlements)
    max_seq = max((int(r["seq_no"]) for r in rows), default=0)
    last_settled_seq = max((int(s["up_to_seq_no"]) for s in settlements), default=0)
    remaining = total_comm - total_settled
    return {
        "record_count": len(rows),
        "max_seq_no": max_seq,
        "last_settled_seq_no": last_settled_seq,
        "total_revenue_cents": total_rev,
        "total_commission_cents": total_comm,
        "total_settled_cents": total_settled,
        "outstanding_balance_cents": remaining,
    }


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------


class BossConfigUpdate(BaseModel):
    shop_name: str | None = None
    relay_url: str | None = None
    allow_relay_url_change: bool = False
    boss_pin: str | None = None
    boss_device_id: str | None = None
    boss_whatsapp: str | None = None
    boss_wechat: str | None = None


class MarkReconcileRequest(BaseModel):
    record_id: str = Field(..., min_length=1, max_length=128)
    channel: str = Field(default="WHATSAPP", max_length=24)
    reconciled: bool = True
    note: str = Field(default="", max_length=200)


class SmsReconcileRequest(BaseModel):
    text: str = Field(..., min_length=4, max_length=100000)
    channel: str = Field(default="WHATSAPP", max_length=24)


_REC_ID_RE = re.compile(r"(REC-[A-Za-z0-9._-]{3,80})")
_CHK_RE = re.compile(r"\bCHK-([0-9A-Fa-f]{6,16})\b")
_AMT_RE = re.compile(r"(?:實收|Amount|金額)?[：:\s]*\$?\s*(-?\d+(?:\.\d{1,2})?)")


def _parse_sms_receipts(raw_text: str) -> list[dict[str, Any]]:
    """Parse one or multiple WhatsApp/WeChat payment receipt messages."""
    matches = list(_REC_ID_RE.finditer(raw_text))
    if not matches:
        return []
    items: list[dict[str, Any]] = []
    for idx, m in enumerate(matches):
        rec_id = m.group(1).strip()
        # Capture surrounding context window around this record_id
        start = max(0, m.start() - 260) if idx == 0 else max(matches[idx - 1].end(), m.start() - 260)
        end = min(len(raw_text), m.end() + 220) if idx + 1 == len(matches) else min(matches[idx + 1].start(), m.end() + 220)
        chunk = raw_text[start:end]
        chk_m = _CHK_RE.search(chunk)
        verify_code = f"CHK-{chk_m.group(1).upper()}" if chk_m else ""
        # Prefer explicit "實收：$120.00" or "$120.00"
        amt_m = re.search(r"(?:實收[：:\s]*|Amount[：:\s]*)\$?\s*(-?\d+(?:\.\d{1,2})?)", chunk)
        if not amt_m:
            amt_m = re.search(r"\$\s*(-?\d+(?:\.\d{1,2})?)", chunk)
        sms_cents = None
        if amt_m:
            try:
                sms_cents = int(round(float(amt_m.group(1)) * 100))
            except ValueError:
                sms_cents = None
        items.append(
            {
                "record_id": rec_id,
                "verify_code": verify_code,
                "sms_amount_cents": sms_cents,
            }
        )
    return items


class RegisterTherapistRequest(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=64)
    display_name: str = Field(..., min_length=1, max_length=120)
    verify_pub_key: str = Field(..., min_length=64, max_length=64)
    encrypt_pub_key: str = Field(..., min_length=64, max_length=64)
    commission_override_bps: int | None = Field(default=None, ge=0, le=10000)
    sync_to_relay: bool = True


class DeviceStatusRequest(BaseModel):
    status: str  # ACTIVE | REVOKED
    sync_to_relay: bool = True


class CatalogItemRequest(BaseModel):
    service_id: str | None = None
    name: str = Field(..., min_length=1, max_length=120)
    default_duration: int = Field(..., ge=0, le=1440)
    suggested_price_cents: int = Field(..., ge=0)
    commission_type: str = Field(default="PERCENTAGE_BPS")
    commission_value: int = Field(..., ge=0)
    is_active: bool = True


class IssueSettlementRequest(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=64)
    up_to_seq_no: int | None = Field(default=None, ge=0)
    amount_received_cents: int = Field(..., ge=0)
    payment_method: str = Field(default="CASH", max_length=32)
    note: str = Field(default="", max_length=500)
    publish_to_relay: bool = True


class ImportMnemonicRequest(BaseModel):
    mnemonic: str = Field(..., min_length=20)


class RestoreBackupRequest(BaseModel):
    backup_blob: str


class PinLoginRequest(BaseModel):
    pin: str = Field(..., min_length=1, max_length=128)


class SetPinRequest(BaseModel):
    new_pin: str = Field(..., min_length=4, max_length=128)
    current_pin: str | None = None


class ClaimRelayPairingRequest(BaseModel):
    qr_json: str | None = None
    relay_url: str | None = None
    pair_token: str | None = None
    relay_verify_pub_key: str | None = None


def create_app(settings: NodeBSettings | None = None) -> FastAPI:
    settings = settings or NodeBSettings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings
        init_db(settings)
        yield

    app = FastAPI(title="Node B - Boss Site (SSD v2.1)", version="2.1", lifespan=lifespan)
    app.state.settings = settings
    app.state.sessions: dict[str, int] = {}
    init_db(settings)

    def _pin_hash(db_path: str) -> str:
        with connect(db_path) as conn:
            return _get_cfg(conn, "boss_pin_hash", "")

    def _is_authenticated(request: Request) -> bool:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        if not token:
            return False
        exp = request.app.state.sessions.get(token)
        if exp is None:
            return False
        if exp < int(time.time()):
            request.app.state.sessions.pop(token, None)
            return False
        return True

    @app.middleware("http")
    async def boss_pin_auth_middleware(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/node-b/") and path not in {
            "/api/node-b/auth/status",
            "/api/node-b/auth/login",
            "/api/node-b/auth/logout",
        }:
            stored = _pin_hash(request.app.state.settings.db_path)
            if stored and not _is_authenticated(request):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Boss PIN authentication required"},
                )
        return await call_next(request)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(STATIC_DIR / "index.html"))

    @app.get("/api/node-b/auth/status")
    def auth_status(request: Request) -> dict[str, Any]:
        stored = _pin_hash(request.app.state.settings.db_path)
        pin_enabled = bool(stored)
        return {
            "pin_enabled": pin_enabled,
            "authenticated": (not pin_enabled) or _is_authenticated(request),
        }

    @app.post("/api/node-b/auth/login")
    def auth_login(req: PinLoginRequest, request: Request) -> JSONResponse:
        stored = _pin_hash(request.app.state.settings.db_path)
        if not stored:
            return JSONResponse({"status": "success", "pin_enabled": False})
        if not verify_pin(req.pin.strip(), stored):
            raise HTTPException(status_code=401, detail="Invalid Boss PIN")
        token = secrets.token_urlsafe(32)
        request.app.state.sessions[token] = int(time.time()) + SESSION_TTL_SECONDS
        resp = JSONResponse({"status": "success", "authenticated": True})
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="strict",
            max_age=SESSION_TTL_SECONDS,
            path="/",
        )
        return resp

    @app.post("/api/node-b/auth/logout")
    def auth_logout(request: Request) -> JSONResponse:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        if token:
            request.app.state.sessions.pop(token, None)
        resp = JSONResponse({"status": "success"})
        resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return resp

    @app.post("/api/node-b/auth/set-pin")
    def auth_set_pin(req: SetPinRequest, request: Request) -> JSONResponse:
        stored = _pin_hash(request.app.state.settings.db_path)
        if stored:
            if not req.current_pin or not verify_pin(req.current_pin.strip(), stored):
                raise HTTPException(status_code=401, detail="Current PIN is incorrect")
        with connect(request.app.state.settings.db_path) as conn:
            _set_cfg(conn, "boss_pin_hash", hash_pin(req.new_pin.strip()))
        request.app.state.sessions.clear()
        token = secrets.token_urlsafe(32)
        request.app.state.sessions[token] = int(time.time()) + SESSION_TTL_SECONDS
        resp = JSONResponse({"status": "success", "pin_enabled": True})
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="strict",
            max_age=SESSION_TTL_SECONDS,
            path="/",
        )
        return resp

    @app.get("/api/node-b/state")
    def get_state(request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            boss_device_id = _get_cfg(conn, "boss_device_id")
            verify_pub = _get_cfg(conn, "verify_pub_hex")
            encrypt_pub = _get_cfg(conn, "encrypt_pub_hex")
            relay_url = _get_cfg(conn, "relay_url")
            relay_pub = _get_cfg(conn, "relay_verify_pub_key")

            pairing = {
                "type": "P2PServiceApp-Boss-Pairing-v2.1",
                "boss_device_id": boss_device_id,
                "shop_name": _get_cfg(conn, "shop_name"),
                "boss_verify_pub_key": verify_pub,
                "boss_encrypt_pub_key": encrypt_pub,
                "relay_url": relay_url,
                "relay_verify_pub_key": relay_pub,
            }
            pairing_json = json.dumps(pairing, ensure_ascii=False, separators=(",", ":"))

            ledger_rows = conn.execute(
                "SELECT * FROM master_ledger ORDER BY imported_at DESC, seq_no DESC LIMIT 500"
            ).fetchall()
            ledger = []
            for r in ledger_rows:
                item = dict(r)
                item["audit_flags"] = json.loads(item["audit_flags"] or "[]")
                item["verify_code"] = f"CHK-{str(item.get('record_hash', ''))[:8].upper()}"
                item["payment_method"] = item.get("payment_method") or "CASH"
                ledger.append(item)

            # Full-table SQL aggregation (never truncated by UI LIMIT 500 / LIMIT 200)
            agg_ledger = conn.execute(
                """
                SELECT COUNT(*) AS total_records,
                       COALESCE(SUM(CASE WHEN record_type = 'SERVICE' THEN 1 ELSE 0 END), 0) AS total_orders,
                       COALESCE(SUM(custom_price_cents), 0) AS total_rev,
                       COALESCE(SUM(commission_due_cents), 0) AS total_comm,
                       COALESCE(SUM(CASE WHEN dual_reconciled_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS reconciled_cnt,
                       COALESCE(SUM(CASE WHEN record_type = 'SERVICE' AND dual_reconciled_at IS NULL THEN 1 ELSE 0 END), 0) AS unreconciled_svc
                FROM master_ledger
                """
            ).fetchone()
            total_records_all = int(agg_ledger["total_records"])
            total_orders = int(agg_ledger["total_orders"])
            total_rev = int(agg_ledger["total_rev"])
            total_comm = int(agg_ledger["total_comm"])
            reconciled_cnt = int(agg_ledger["reconciled_cnt"])
            unreconciled_svc = int(agg_ledger["unreconciled_svc"])

            audit_counts: dict[str, int] = defaultdict(int)
            for fl_row in conn.execute(
                "SELECT audit_flags FROM master_ledger WHERE audit_flags IS NOT NULL AND audit_flags != '[]'"
            ).fetchall():
                for f in json.loads(fl_row["audit_flags"] or "[]"):
                    audit_counts[f] += 1

            total_settled = int(
                conn.execute(
                    "SELECT COALESCE(SUM(amount_received_cents), 0) AS s FROM boss_settlements"
                ).fetchone()["s"]
            )

            therapist_rows = conn.execute(
                "SELECT * FROM therapist_chain_state ORDER BY status ASC, device_id ASC"
            ).fetchall()
            therapists = []
            for tr in therapist_rows:
                td = dict(tr)
                td.update(_therapist_financials(conn, tr["device_id"]))
                therapists.append(td)

            settlements = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM boss_settlements ORDER BY settled_at DESC LIMIT 200"
                ).fetchall()
            ]
            catalog = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM catalog_items ORDER BY is_active DESC, name ASC"
                ).fetchall()
            ]

            bootstrap_cmd = (
                f"python node-r/node_r.py register --device-id {boss_device_id} "
                f"--role BOSS --pubkey {verify_pub} --encrypt-pubkey {encrypt_pub}"
            )

            return {
                "profile": {
                    "boss_device_id": boss_device_id,
                    "shop_name": _get_cfg(conn, "shop_name"),
                    "verify_pub_key": verify_pub,
                    "encrypt_pub_key": encrypt_pub,
                    "relay_url": relay_url,
                    "relay_verify_pub_key": relay_pub,
                    "relay_url_locked": bool(relay_pub),
                    "catalog_version": int(_get_cfg(conn, "catalog_version", "0")),
                    "clock_offset": int(_get_cfg(conn, "clock_offset", "0")),
                    "relay_clock_anomaly": _get_cfg(conn, "relay_clock_anomaly", "0") == "1",
                    "pin_enabled": bool(_get_cfg(conn, "boss_pin_hash", "")),
                    "boss_whatsapp": _get_cfg(conn, "boss_whatsapp", ""),
                    "boss_wechat": _get_cfg(conn, "boss_wechat", ""),
                    "bootstrap_cli": bootstrap_cmd,
                },
                "pairing": {
                    "payload": pairing,
                    "json": pairing_json,
                    "qr_svg": make_qr_svg(pairing_json),
                },
                "summary": {
                    "total_records": total_records_all,
                    "total_service_orders": total_orders,
                    "total_revenue_cents": total_rev,
                    "total_commission_due_cents": total_comm,
                    "total_settled_cents": total_settled,
                    "outstanding_balance_cents": total_comm - total_settled,
                    "active_therapists": sum(1 for t in therapists if t["status"] == "ACTIVE"),
                    "audit_counts": dict(audit_counts),
                    "total_alerts": sum(audit_counts.values()),
                    "dual_reconciled_count": reconciled_cnt,
                    "unreconciled_service_count": unreconciled_svc,
                },
                "therapists": therapists,
                "ledger": ledger,
                "settlements": settlements,
                "catalog": catalog,
            }

    @app.post("/api/node-b/config")
    def update_config(req: BossConfigUpdate, request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            if req.shop_name is not None:
                _set_cfg(conn, "shop_name", req.shop_name.strip())
            if req.relay_url is not None:
                new_url = req.relay_url.strip().rstrip("/")
                cur_url = _get_cfg(conn, "relay_url").strip().rstrip("/")
                if _get_cfg(conn, "relay_verify_pub_key") and new_url != cur_url:
                    if not req.allow_relay_url_change:
                        raise HTTPException(
                            status_code=400,
                            detail="Node R address is locked after pairing. Re-pair via QR or use Advanced Unlock.",
                        )
                    pin_hash = _get_cfg(conn, "boss_pin_hash", "")
                    if pin_hash and not verify_pin((req.boss_pin or "").strip(), pin_hash):
                        raise HTTPException(
                            status_code=401,
                            detail="Valid Boss PIN is required to unlock and change Node R address.",
                        )
                _set_cfg(conn, "relay_url", new_url)
            if req.boss_device_id is not None:
                _set_cfg(conn, "boss_device_id", req.boss_device_id.strip())
            if req.boss_whatsapp is not None:
                _set_cfg(conn, "boss_whatsapp", req.boss_whatsapp.strip())
            if req.boss_wechat is not None:
                _set_cfg(conn, "boss_wechat", req.boss_wechat.strip())
        return {"status": "success"}

    @app.post("/api/node-b/reconcile/mark")
    def mark_dual_reconcile(req: MarkReconcileRequest, request: Request) -> dict[str, Any]:
        """Mark or unmark a single ledger record as verified via WhatsApp/WeChat SMS."""
        current: NodeBSettings = request.app.state.settings
        ch = (req.channel or "WHATSAPP").strip().upper()
        if ch not in {"WHATSAPP", "WECHAT", "MANUAL"}:
            raise HTTPException(status_code=400, detail="channel must be WHATSAPP, WECHAT, or MANUAL")
        now_iso = datetime.now(timezone.utc).isoformat() if req.reconciled else None
        with connect(current.db_path) as conn:
            cur = conn.execute(
                """
                UPDATE master_ledger
                SET dual_reconciled_at = ?,
                    dual_reconciled_channel = ?,
                    dual_reconcile_note = ?
                WHERE record_id = ?
                """,
                (now_iso, ch if req.reconciled else "", req.note.strip(), req.record_id.strip()),
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail="Record not found in master_ledger")
        return {
            "status": "success",
            "record_id": req.record_id.strip(),
            "reconciled": req.reconciled,
            "channel": ch if req.reconciled else "",
        }

    @app.post("/api/node-b/reconcile/sms")
    def reconcile_sms_batch(req: SmsReconcileRequest, request: Request) -> dict[str, Any]:
        """Cross-check pasted WhatsApp/WeChat payment SMS receipts against master_ledger."""
        current: NodeBSettings = request.app.state.settings
        ch = (req.channel or "WHATSAPP").strip().upper()
        if ch not in {"WHATSAPP", "WECHAT"}:
            ch = "WHATSAPP"
        parsed = _parse_sms_receipts(req.text)
        if not parsed:
            raise HTTPException(
                status_code=400,
                detail="No receipt records (REC-...) found in pasted WhatsApp/WeChat message",
            )
        now_iso = datetime.now(timezone.utc).isoformat()
        matched: list[dict[str, Any]] = []
        mismatched: list[dict[str, Any]] = []
        missing_in_ledger: list[dict[str, Any]] = []

        with connect(current.db_path) as conn:
            for entry in parsed:
                rec_id = entry["record_id"]
                row = conn.execute(
                    """
                    SELECT record_id, device_id, therapist_name, seq_no, record_hash,
                           service_name, custom_price_cents, payment_method
                    FROM master_ledger WHERE record_id = ?
                    """,
                    (rec_id,),
                ).fetchone()
                if row is None:
                    missing_in_ledger.append(
                        {
                            "record_id": rec_id,
                            "verify_code": entry["verify_code"],
                            "sms_amount_cents": entry["sms_amount_cents"],
                            "reason": "NOT_SYNCED_OR_MISSING",
                        }
                    )
                    continue

                expected_code = f"CHK-{str(row['record_hash'])[:8].upper()}"
                expected_cents = int(row["custom_price_cents"])
                reasons: list[str] = []
                if entry["verify_code"] and entry["verify_code"] != expected_code:
                    reasons.append(f"verify_code mismatch (SMS={entry['verify_code']} vs Ledger={expected_code})")
                if entry["sms_amount_cents"] is not None and entry["sms_amount_cents"] != expected_cents:
                    reasons.append(
                        f"amount mismatch (SMS=${entry['sms_amount_cents']/100:.2f} vs Ledger=${expected_cents/100:.2f})"
                    )
                if reasons:
                    mismatched.append(
                        {
                            "record_id": rec_id,
                            "therapist_name": row["therapist_name"],
                            "seq_no": row["seq_no"],
                            "expected_code": expected_code,
                            "sms_code": entry["verify_code"],
                            "expected_amount_cents": expected_cents,
                            "sms_amount_cents": entry["sms_amount_cents"],
                            "reasons": reasons,
                        }
                    )
                else:
                    conn.execute(
                        """
                        UPDATE master_ledger
                        SET dual_reconciled_at = ?,
                            dual_reconciled_channel = ?,
                            dual_reconcile_note = ?
                        WHERE record_id = ?
                        """,
                        (now_iso, ch, f"Verified via {ch} ({expected_code})", rec_id),
                    )
                    matched.append(
                        {
                            "record_id": rec_id,
                            "therapist_name": row["therapist_name"],
                            "seq_no": row["seq_no"],
                            "verify_code": expected_code,
                            "amount_cents": expected_cents,
                        }
                    )

        return {
            "status": "success",
            "parsed_count": len(parsed),
            "matched_count": len(matched),
            "mismatched_count": len(mismatched),
            "missing_count": len(missing_in_ledger),
            "matched": matched,
            "mismatched": mismatched,
            "missing_in_ledger": missing_in_ledger,
        }

    @app.post("/api/node-b/pairing/claim-relay")
    def boss_claim_relay_pairing(req: ClaimRelayPairingRequest, request: Request) -> dict[str, Any]:
        """One-scan QR pairing for Boss against Android / LAN Node R Kiosk."""
        current: NodeBSettings = request.app.state.settings
        relay_url = (req.relay_url or "").strip().rstrip("/")
        pair_token = (req.pair_token or "").strip()
        qr_relay_pub = (req.relay_verify_pub_key or "").strip().lower()

        if req.qr_json:
            try:
                parsed = json.loads(req.qr_json)
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Invalid pairing QR JSON") from exc
            if not isinstance(parsed, dict):
                raise HTTPException(status_code=400, detail="Pairing QR must be a JSON object")
            if parsed.get("role") and str(parsed["role"]).upper() != "BOSS":
                raise HTTPException(status_code=400, detail="This QR is for Therapist, please scan the Boss QR")
            relay_url = str(parsed.get("relay_url") or relay_url).strip().rstrip("/")
            pair_token = str(parsed.get("pair_token") or pair_token).strip()
            qr_relay_pub = str(parsed.get("relay_verify_pub_key") or qr_relay_pub).strip().lower()

        if not relay_url or not pair_token:
            raise HTTPException(status_code=400, detail="relay_url and pair_token are required")

        with connect(current.db_path) as conn:
            boss_id = _get_cfg(conn, "boss_device_id")
            shop_name = _get_cfg(conn, "shop_name")
            v_pub = _get_cfg(conn, "verify_pub_hex")
            e_pub = _get_cfg(conn, "encrypt_pub_hex")

        try:
            with _make_client(current) as client:
                resp = client.post(
                    f"{relay_url}/api/v2/pairing/claim",
                    json={
                        "pair_token": pair_token,
                        "device_id": boss_id,
                        "display_name": shop_name,
                        "verify_pub_key": v_pub,
                        "encrypt_pub_key": e_pub,
                    },
                )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Cannot reach Node R: {exc}") from exc

        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Node R rejected pairing: {resp.text}",
            )
        data = resp.json()
        relay_pub = (data.get("relay_verify_pub_key") or qr_relay_pub or "").strip().lower()
        with connect(current.db_path) as conn:
            _set_cfg(conn, "relay_url", relay_url)
            if relay_pub:
                _set_cfg(conn, "relay_verify_pub_key", relay_pub)
        return {
            "status": "success",
            "relay_url": relay_url,
            "boss_device_id": boss_id,
            "relay_verify_pub_key": relay_pub,
        }

    # ------------------------------------------------------------------
    # Phase 0: Device Whitelist & Revocation
    # ------------------------------------------------------------------

    @app.post("/api/node-b/devices/register")
    def register_therapist(req: RegisterTherapistRequest, request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        dev_clean = req.device_id.strip()
        if not SAFE_ID_RE.match(dev_clean):
            raise HTTPException(
                status_code=400,
                detail="device_id may only contain letters, numbers, '.', '_', and '-'",
            )
        try:
            bytes.fromhex(req.verify_pub_key)
            bytes.fromhex(req.encrypt_pub_key)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid hex public key") from exc

        relay_synced = False
        relay_error = None
        with connect(current.db_path) as conn:
            conn.execute(
                """
                INSERT INTO therapist_chain_state (
                    device_id, therapist_name, verify_pub_key, encrypt_pub_key,
                    commission_override_bps, status, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 'ACTIVE', CURRENT_TIMESTAMP)
                ON CONFLICT(device_id) DO UPDATE SET
                    therapist_name = excluded.therapist_name,
                    verify_pub_key = excluded.verify_pub_key,
                    encrypt_pub_key = excluded.encrypt_pub_key,
                    commission_override_bps = excluded.commission_override_bps,
                    status = 'ACTIVE',
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    req.device_id.strip(),
                    req.display_name.strip(),
                    req.verify_pub_key.strip().lower(),
                    req.encrypt_pub_key.strip().lower(),
                    req.commission_override_bps,
                ),
            )
            if req.sync_to_relay:
                body = json.dumps(
                    {
                        "device_id": req.device_id.strip(),
                        "role": "THERAPIST",
                        "verify_pub_key": req.verify_pub_key.strip().lower(),
                        "encrypt_pub_key": req.encrypt_pub_key.strip().lower(),
                        "display_name": req.display_name.strip(),
                        "status": "ACTIVE",
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                try:
                    with _make_client(current) as client:
                        resp = _signed_relay_request(
                            client, conn, "POST", "/api/v2/admin/devices", body=body
                        )
                    if resp.status_code == 200:
                        relay_synced = True
                    else:
                        relay_error = f"Node R returned {resp.status_code}: {resp.text}"
                except Exception as exc:
                    relay_error = str(exc)

        return {"status": "success", "relay_synced": relay_synced, "relay_error": relay_error}

    @app.post("/api/node-b/devices/{device_id}/status")
    def set_device_status(
        device_id: str, req: DeviceStatusRequest, request: Request
    ) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        st = req.status.upper()
        if st not in {"ACTIVE", "REVOKED"}:
            raise HTTPException(status_code=400, detail="status must be ACTIVE or REVOKED")

        relay_synced = False
        relay_error = None
        with connect(current.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM therapist_chain_state WHERE device_id = ?", (device_id,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Therapist device not found")
            conn.execute(
                "UPDATE therapist_chain_state SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE device_id = ?",
                (st, device_id),
            )
            if req.sync_to_relay:
                body = json.dumps(
                    {
                        "device_id": device_id,
                        "role": "THERAPIST",
                        "verify_pub_key": row["verify_pub_key"],
                        "encrypt_pub_key": row["encrypt_pub_key"],
                        "display_name": row["therapist_name"],
                        "status": st,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                try:
                    with _make_client(current) as client:
                        resp = _signed_relay_request(
                            client, conn, "POST", "/api/v2/admin/devices", body=body
                        )
                    if resp.status_code == 200:
                        relay_synced = True
                    else:
                        relay_error = f"Node R returned {resp.status_code}: {resp.text}"
                except Exception as exc:
                    relay_error = str(exc)

        return {
            "status": "success",
            "device_id": device_id,
            "new_status": st,
            "relay_synced": relay_synced,
            "relay_error": relay_error,
        }

    # ------------------------------------------------------------------
    # Phase 2: Fetch, Decrypt, Verify, Audit & Purge
    # ------------------------------------------------------------------

    @app.post("/api/node-b/sync")
    def sync_from_relay(request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        report: dict[str, Any] = {
            "status": "success",
            "fetched": 0,
            "ingested": 0,
            "duplicates": 0,
            "purged": 0,
            "rejected": 0,
            "clock_offset": 0,
            "relay_clock_anomaly": False,
            "warnings": [],
            "errors": [],
        }

        with connect(current.db_path) as conn:
            relay_url = _get_cfg(conn, "relay_url").rstrip("/")
            boss_enc_sk = _get_cfg(conn, "encrypt_sk_hex")
            pinned_relay_pub = _get_cfg(conn, "relay_verify_pub_key")

            with _make_client(current) as client:
                # 1. Health & Node R clock anomaly detection (SSD v2.1 §3.3)
                try:
                    h_resp = client.get(f"{relay_url}/api/v2/health")
                    h_resp.raise_for_status()
                    h_data = h_resp.json()
                    offset = int(h_data["server_unix_ts"]) - int(time.time())
                    anomaly = abs(offset) > current.relay_clock_anomaly_threshold_sec
                    _set_cfg(conn, "clock_offset", str(offset))
                    _set_cfg(conn, "relay_clock_anomaly", "1" if anomaly else "0")
                    report["clock_offset"] = offset
                    report["relay_clock_anomaly"] = anomaly
                    if anomaly:
                        report["warnings"].append(
                            f"Node R system clock drift is {offset}s (>±{current.relay_clock_anomaly_threshold_sec}s)"
                        )
                    live_relay_pub = h_data.get("relay_verify_pub_key", "")
                    if live_relay_pub:
                        if not pinned_relay_pub:
                            _set_cfg(conn, "relay_verify_pub_key", live_relay_pub)
                            pinned_relay_pub = live_relay_pub
                        elif pinned_relay_pub != live_relay_pub:
                            report["warnings"].append("Node R relay_verify_pub_key changed!")
                except Exception as exc:
                    raise HTTPException(status_code=502, detail=f"Cannot reach Node R: {exc}") from exc

                # 1b. Auto-sync any QR-paired therapists registered on Node R
                try:
                    d_resp = _signed_relay_request(client, conn, "GET", "/api/v2/admin/devices")
                    if d_resp.status_code == 200:
                        for dev in d_resp.json().get("devices") or []:
                            if (
                                str(dev.get("role", "")).upper() == "THERAPIST"
                                and SAFE_ID_RE.match(str(dev.get("device_id", "")))
                                and len(str(dev.get("verify_pub_key", ""))) == 64
                            ):
                                conn.execute(
                                    """
                                    INSERT INTO therapist_chain_state (
                                        device_id, therapist_name, verify_pub_key, encrypt_pub_key, status
                                    )
                                    VALUES (?, ?, ?, ?, ?)
                                    ON CONFLICT(device_id) DO UPDATE SET
                                        therapist_name = CASE WHEN excluded.therapist_name != '' THEN excluded.therapist_name ELSE therapist_chain_state.therapist_name END,
                                        verify_pub_key = excluded.verify_pub_key,
                                        encrypt_pub_key = CASE WHEN excluded.encrypt_pub_key != '' THEN excluded.encrypt_pub_key ELSE therapist_chain_state.encrypt_pub_key END,
                                        status = excluded.status,
                                        updated_at = CURRENT_TIMESTAMP
                                    """,
                                    (
                                        dev["device_id"],
                                        dev.get("display_name") or dev["device_id"],
                                        str(dev["verify_pub_key"]).lower(),
                                        str(dev.get("encrypt_pub_key") or "").lower(),
                                        str(dev.get("status") or "ACTIVE").upper(),
                                    ),
                                )
                except Exception:
                    pass

                # 2. Fetch paginated ciphertexts
                all_items: list[dict[str, Any]] = []
                after_id = 0
                while True:
                    f_resp = _signed_relay_request(
                        client,
                        conn,
                        "GET",
                        "/api/v2/uplink/fetch",
                        query=f"?limit=200&after_id={after_id}",
                    )
                    if f_resp.status_code != 200:
                        raise HTTPException(
                            status_code=502,
                            detail=f"Node R fetch failed ({f_resp.status_code}): {f_resp.text}",
                        )
                    batch = f_resp.json().get("items") or []
                    if not batch:
                        break
                    all_items.extend(batch)
                    after_id = int(batch[-1]["relay_id"])
                    if len(batch) < 200:
                        break

                report["fetched"] = len(all_items)
                persisted_relay_ids: list[int] = []
                affected_devices: set[str] = set()

                # Preload catalog & therapists
                catalog_map = {
                    r["service_id"]: dict(r)
                    for r in conn.execute("SELECT * FROM catalog_items").fetchall()
                }
                therapist_map = {
                    r["device_id"]: dict(r)
                    for r in conn.execute("SELECT * FROM therapist_chain_state").fetchall()
                }

                # 3. Decrypt, verify, and persist idempotently BEFORE purging
                for item in all_items:
                    relay_id = int(item["relay_id"])
                    outer_dev = item["device_id"]
                    outer_rec_id = item["client_record_id"]
                    relay_received_at = str(item["relay_received_at"])
                    relay_sig = str(item.get("relay_sig", ""))

                    therapist = therapist_map.get(outer_dev)
                    if therapist is None:
                        report["rejected"] += 1
                        report["errors"].append(f"Unknown therapist {outer_dev} for relay_id={relay_id}")
                        continue

                    try:
                        env_bytes = base64.b64decode(item["encrypted_envelope"], validate=True)
                    except Exception:
                        report["rejected"] += 1
                        report["errors"].append(f"Corrupt base64 for relay_id={relay_id}")
                        continue

                    if pinned_relay_pub and relay_sig:
                        if not verify_relay_receipt(
                            pinned_relay_pub, outer_rec_id, env_bytes, relay_received_at, relay_sig
                        ):
                            report["warnings"].append(f"Invalid relay_sig on relay_id={relay_id}")

                    try:
                        payload, _, record_hash, _ = open_envelope(
                            env_bytes,
                            recipient_encrypt_sk_hex=boss_enc_sk,
                            sender_verify_pub_hex=therapist["verify_pub_key"],
                            expected_device_id=outer_dev,
                            expected_item_id=outer_rec_id,
                            inner_device_field="device_id",
                            inner_id_field="record_id",
                        )
                    except CryptoError as exc:
                        report["rejected"] += 1
                        report["errors"].append(f"Crypto verification failed relay_id={relay_id}: {exc}")
                        continue

                    # Authoritative commission calculation (integer cents, HALF_UP)
                    price_cents = int(payload["custom_price_cents"])
                    svc_id = str(payload.get("service_id") or "")
                    override_bps = therapist.get("commission_override_bps")
                    if override_bps is not None:
                        applied_bps = int(override_bps)
                        comm_due = calculate_commission_cents(price_cents, "PERCENTAGE_BPS", applied_bps)
                    elif svc_id in catalog_map:
                        svc = catalog_map[svc_id]
                        if svc["commission_type"] == "PERCENTAGE_BPS":
                            applied_bps = int(svc["commission_value"])
                        else:
                            applied_bps = 0
                        comm_due = calculate_commission_cents(
                            price_cents, svc["commission_type"], int(svc["commission_value"])
                        )
                    else:
                        applied_bps = 3000
                        comm_due = int(
                            payload.get(
                                "estimated_commission_cents",
                                calculate_commission_cents(price_cents, "PERCENTAGE_BPS", 3000),
                            )
                        )

                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO master_ledger (
                            record_id, device_id, therapist_name, seq_no, prev_hash, record_hash,
                            catalog_version, record_type, reversal_target_id, service_id,
                            service_name, duration_minutes, custom_price_cents,
                            applied_commission_bps, commission_due_cents, payment_method, note,
                            client_timestamp, customer_confirmed_at,
                            relay_id, relay_received_at, relay_sig, audit_flags
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]')
                        """,
                        (
                            payload["record_id"],
                            outer_dev,
                            therapist["therapist_name"],
                            int(payload["seq_no"]),
                            str(payload["prev_hash"]),
                            record_hash,
                            int(payload.get("catalog_version", 0)),
                            str(payload["record_type"]),
                            payload.get("reversal_target_id"),
                            svc_id,
                            str(payload["service_name"]),
                            int(payload["duration_minutes"]),
                            price_cents,
                            applied_bps,
                            comm_due,
                            str(payload.get("payment_method") or "CASH").upper()[:24],
                            str(payload.get("note", "")),
                            str(payload["client_timestamp"]),
                            payload.get("customer_confirmed_at"),
                            relay_id,
                            relay_received_at,
                            relay_sig,
                        ),
                    )
                    if cur.rowcount == 1:
                        report["ingested"] += 1
                    else:
                        report["duplicates"] += 1
                    persisted_relay_ids.append(relay_id)
                    affected_devices.add(outer_dev)

                # 4. Run ordered seq_no ASC audit for every updated therapist
                for dev_id in affected_devices:
                    recompute_audit_for_device(
                        conn, dev_id, clock_skew_threshold=current.clock_skew_record_threshold_sec
                    )

                # Commit SQLite durability BEFORE issuing purge to Node R!
                conn.commit()

                # 5. Purge only confirmed persisted relay_ids
                for i in range(0, len(persisted_relay_ids), 200):
                    chunk = persisted_relay_ids[i : i + 200]
                    purge_body = json.dumps({"relay_ids": chunk}, separators=(",", ":")).encode("utf-8")
                    p_resp = _signed_relay_request(
                        client, conn, "POST", "/api/v2/uplink/purge", body=purge_body
                    )
                    if p_resp.status_code == 200:
                        report["purged"] += int(p_resp.json().get("purged_count", 0))
                    else:
                        report["errors"].append(
                            f"Purge failed ({p_resp.status_code}): {p_resp.text}"
                        )

        if report["errors"]:
            report["status"] = "partial"
        return report

    # ------------------------------------------------------------------
    # Phase 3: Catalog Management & Signed Publishing
    # ------------------------------------------------------------------

    @app.post("/api/node-b/catalog/items")
    def upsert_catalog_item(req: CatalogItemRequest, request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        if req.commission_type not in {"PERCENTAGE_BPS", "FIXED_CENTS"}:
            raise HTTPException(status_code=400, detail="commission_type must be PERCENTAGE_BPS or FIXED_CENTS")
        sid = (req.service_id or f"SVC-{uuid.uuid4().hex[:8].upper()}").strip()
        with connect(current.db_path) as conn:
            conn.execute(
                """
                INSERT INTO catalog_items (
                    service_id, name, default_duration, suggested_price_cents,
                    commission_type, commission_value, is_active, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(service_id) DO UPDATE SET
                    name = excluded.name,
                    default_duration = excluded.default_duration,
                    suggested_price_cents = excluded.suggested_price_cents,
                    commission_type = excluded.commission_type,
                    commission_value = excluded.commission_value,
                    is_active = excluded.is_active,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    sid,
                    req.name.strip(),
                    int(req.default_duration),
                    int(req.suggested_price_cents),
                    req.commission_type,
                    int(req.commission_value),
                    1 if req.is_active else 0,
                ),
            )
        return {"status": "success", "service_id": sid}

    @app.delete("/api/node-b/catalog/items/{service_id}")
    def delete_catalog_item(service_id: str, request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            conn.execute("DELETE FROM catalog_items WHERE service_id = ?", (service_id,))
        return {"status": "success"}

    @app.post("/api/node-b/catalog/publish")
    def publish_catalog_to_relay(request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            sign_sk = _get_cfg(conn, "sign_sk_hex")
            new_ver = int(_get_cfg(conn, "catalog_version", "0")) + 1
            rows = conn.execute(
                "SELECT * FROM catalog_items WHERE is_active = 1 ORDER BY name ASC"
            ).fetchall()
            services = [
                {
                    "service_id": r["service_id"],
                    "name": r["name"],
                    "default_duration": int(r["default_duration"]),
                    "suggested_price_cents": int(r["suggested_price_cents"]),
                    "commission_type": r["commission_type"],
                    "commission_value": int(r["commission_value"]),
                    "is_active": bool(r["is_active"]),
                }
                for r in rows
            ]
            payload_obj = {
                "version": new_ver,
                "published_at": datetime.now(timezone.utc).isoformat(),
                "shop_name": _get_cfg(conn, "shop_name", ""),
                "boss_whatsapp": _get_cfg(conn, "boss_whatsapp", ""),
                "boss_wechat": _get_cfg(conn, "boss_wechat", ""),
                "services": services,
            }
            canonical_bytes = jcs_canonicalize(payload_obj)
            payload_json = canonical_bytes.decode("utf-8")
            boss_sig = ed25519_sign_hex(sign_sk, canonical_bytes)

            body = json.dumps(
                {
                    "version": new_ver,
                    "payload_json": payload_json,
                    "boss_signature": boss_sig,
                },
                separators=(",", ":"),
            ).encode("utf-8")

            try:
                with _make_client(current) as client:
                    resp = _signed_relay_request(
                        client, conn, "POST", "/api/v2/downlink/catalog", body=body
                    )
            except Exception as exc:
                raise HTTPException(status_code=502, detail=f"Cannot reach Node R: {exc}") from exc

            if resp.status_code != 200:
                raise HTTPException(
                    status_code=502, detail=f"Node R catalog publish failed: {resp.text}"
                )

            _set_cfg(conn, "catalog_version", str(new_ver))

        return {"status": "success", "version": new_ver, "service_count": len(services)}

    # ------------------------------------------------------------------
    # Phase 3: Encrypted Personal Settlement Receipts
    # ------------------------------------------------------------------

    @app.post("/api/node-b/settlements")
    def issue_settlement(req: IssueSettlementRequest, request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            therapist = conn.execute(
                "SELECT * FROM therapist_chain_state WHERE device_id = ?", (req.device_id,)
            ).fetchone()
            if therapist is None:
                raise HTTPException(status_code=404, detail="Therapist not found")
            if not therapist["encrypt_pub_key"]:
                raise HTTPException(
                    status_code=400,
                    detail="Therapist missing X25519 encrypt_pub_key; cannot encrypt settlement receipt",
                )

            fin = _therapist_financials(conn, req.device_id)
            up_to_seq = req.up_to_seq_no if req.up_to_seq_no is not None else fin["max_seq_no"]
            if up_to_seq < fin["last_settled_seq_no"]:
                raise HTTPException(
                    status_code=400,
                    detail=f"up_to_seq_no ({up_to_seq}) cannot be less than previous settled seq ({fin['last_settled_seq_no']})",
                )

            # Calculate commission earned up to up_to_seq
            row_sum = conn.execute(
                """
                SELECT COALESCE(SUM(commission_due_cents), 0) AS earned,
                       MIN(client_timestamp) AS p_start,
                       MAX(client_timestamp) AS p_end
                FROM master_ledger
                WHERE device_id = ? AND seq_no <= ?
                """,
                (req.device_id, up_to_seq),
            ).fetchone()
            earned_up_to = int(row_sum["earned"])
            prev_settled = fin["total_settled_cents"]
            remaining_balance = earned_up_to - prev_settled - int(req.amount_received_cents)

            receipt_id = f"SET-{req.device_id}-{up_to_seq:05d}-{uuid.uuid4().hex[:6].upper()}"
            settled_at = datetime.now(timezone.utc).isoformat()
            period_start = row_sum["p_start"] or settled_at
            period_end = row_sum["p_end"] or settled_at

            receipt_payload = {
                "receipt_id": receipt_id,
                "target_device_id": req.device_id,
                "up_to_seq_no": int(up_to_seq),
                "period_start": period_start,
                "period_end": period_end,
                "amount_settled_cents": int(req.amount_received_cents),
                "settled_balance_cents": int(remaining_balance),
                "payment_method": req.payment_method.strip().upper(),
                "note": req.note.strip(),
                "settled_at": settled_at,
            }

            sign_sk = _get_cfg(conn, "sign_sk_hex")
            _, _, boss_sig, encrypted_bytes = seal_envelope(
                receipt_payload,
                sender_sign_sk_hex=sign_sk,
                recipient_encrypt_pub_hex=therapist["encrypt_pub_key"],
                device_id=req.device_id,
                item_id=receipt_id,
            )

            published = 0
            relay_error = None
            if req.publish_to_relay:
                body = json.dumps(
                    {
                        "receipt_id": receipt_id,
                        "target_device_id": req.device_id,
                        "encrypted_receipt": base64.b64encode(encrypted_bytes).decode("ascii"),
                        "boss_signature": boss_sig,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                try:
                    with _make_client(current) as client:
                        resp = _signed_relay_request(
                            client, conn, "POST", "/api/v2/downlink/receipt", body=body
                        )
                    if resp.status_code == 200:
                        published = 1
                    else:
                        relay_error = f"Node R receipt publish failed ({resp.status_code}): {resp.text}"
                except Exception as exc:
                    relay_error = str(exc)

            conn.execute(
                """
                INSERT INTO boss_settlements (
                    receipt_id, device_id, up_to_seq_no, period_start, period_end,
                    amount_received_cents, remaining_balance_cents, payment_method,
                    note, boss_signature, published_to_relay, settled_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_id,
                    req.device_id,
                    int(up_to_seq),
                    period_start,
                    period_end,
                    int(req.amount_received_cents),
                    int(remaining_balance),
                    req.payment_method.strip().upper(),
                    req.note.strip(),
                    boss_sig,
                    published,
                    settled_at,
                ),
            )

        return {
            "status": "success",
            "receipt_id": receipt_id,
            "up_to_seq_no": int(up_to_seq),
            "remaining_balance_cents": int(remaining_balance),
            "published_to_relay": bool(published),
            "relay_error": relay_error,
        }

    # ------------------------------------------------------------------
    # Section 8: Local Analytics Reports & CSV Export
    # ------------------------------------------------------------------

    @app.get("/api/node-b/reports")
    def get_report(
        request: Request,
        period: str = Query(default="daily", pattern="^(daily|weekly|monthly|all)$"),
    ) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        now = datetime.now(timezone.utc)
        cutoff: datetime | None = None
        if period == "daily":
            cutoff = now.replace(hour=0, minute=0, second=0, microsecond=0)
        elif period == "weekly":
            cutoff = now - timedelta(days=7)
        elif period == "monthly":
            cutoff = now - timedelta(days=30)

        with connect(current.db_path) as conn:
            rows = conn.execute("SELECT * FROM master_ledger ORDER BY client_timestamp DESC").fetchall()
            settlements = conn.execute("SELECT * FROM boss_settlements").fetchall()

        filtered = []
        for r in rows:
            ts = _parse_iso_unix(r["client_timestamp"])
            if cutoff is None or (ts is not None and ts >= int(cutoff.timestamp())):
                filtered.append(r)

        by_service: dict[str, dict[str, Any]] = {}
        by_therapist: dict[str, dict[str, Any]] = {}
        audit_counts: dict[str, int] = defaultdict(int)

        for r in filtered:
            sname = r["service_name"]
            if sname not in by_service:
                by_service[sname] = {"service_name": sname, "count": 0, "revenue_cents": 0, "commission_cents": 0}
            by_service[sname]["count"] += 1
            by_service[sname]["revenue_cents"] += int(r["custom_price_cents"])
            by_service[sname]["commission_cents"] += int(r["commission_due_cents"])

            dev = r["device_id"]
            if dev not in by_therapist:
                by_therapist[dev] = {
                    "device_id": dev,
                    "therapist_name": r["therapist_name"],
                    "orders": 0,
                    "reversals": 0,
                    "revenue_cents": 0,
                    "commission_cents": 0,
                }
            if r["record_type"] == "REVERSAL":
                by_therapist[dev]["reversals"] += 1
            else:
                by_therapist[dev]["orders"] += 1
            by_therapist[dev]["revenue_cents"] += int(r["custom_price_cents"])
            by_therapist[dev]["commission_cents"] += int(r["commission_due_cents"])

            for flag in json.loads(r["audit_flags"] or "[]"):
                audit_counts[flag] += 1

        filtered_settlements = [
            s
            for s in settlements
            if cutoff is None
            or ((_parse_iso_unix(s["settled_at"]) or 0) >= int(cutoff.timestamp()))
        ]

        return {
            "period": period,
            "generated_at": now.isoformat(),
            "order_count": sum(1 for r in filtered if r["record_type"] == "SERVICE"),
            "reversal_count": sum(1 for r in filtered if r["record_type"] == "REVERSAL"),
            "revenue_cents": sum(int(r["custom_price_cents"]) for r in filtered),
            "commission_due_cents": sum(int(r["commission_due_cents"]) for r in filtered),
            "settled_cents": sum(int(s["amount_received_cents"]) for s in filtered_settlements),
            "audit_counts": dict(audit_counts),
            "by_service": sorted(by_service.values(), key=lambda x: x["revenue_cents"], reverse=True),
            "by_therapist": sorted(by_therapist.values(), key=lambda x: x["revenue_cents"], reverse=True),
        }

    @app.get("/api/node-b/reports/export.csv")
    def export_csv(request: Request) -> Response:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM master_ledger ORDER BY client_timestamp DESC, seq_no DESC"
            ).fetchall()

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "record_id", "device_id", "therapist_name", "seq_no", "record_type",
            "service_name", "duration_minutes", "price_cents", "commission_due_cents",
            "client_timestamp", "relay_received_at", "audit_flags", "note",
        ])
        for r in rows:
            writer.writerow([
                r["record_id"], r["device_id"], r["therapist_name"], r["seq_no"],
                r["record_type"], r["service_name"], r["duration_minutes"],
                r["custom_price_cents"], r["commission_due_cents"],
                r["client_timestamp"], r["relay_received_at"], r["audit_flags"], r["note"],
            ])
        csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=master_ledger_v21.csv"},
        )

    # ------------------------------------------------------------------
    # Phase 5: BIP-39 Recovery & Zero-Knowledge Encrypted Backup Snapshots
    # ------------------------------------------------------------------

    @app.get("/api/node-b/recovery/mnemonic")
    def reveal_mnemonic(request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            return {
                "mnemonic": _get_cfg(conn, "mnemonic"),
                "verify_pub_key": _get_cfg(conn, "verify_pub_hex"),
                "encrypt_pub_key": _get_cfg(conn, "encrypt_pub_hex"),
            }

    @app.post("/api/node-b/recovery/import-mnemonic")
    def import_mnemonic(req: ImportMnemonicRequest, request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        try:
            keys = derive_boss_keys_from_mnemonic(req.mnemonic)
        except CryptoError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        with connect(current.db_path) as conn:
            _apply_boss_keys(conn, keys.mnemonic)
        return {
            "status": "success",
            "verify_pub_key": keys.verify_pub_hex,
            "encrypt_pub_key": keys.encrypt_pub_hex,
        }

    @app.post("/api/node-b/backup/export")
    def export_encrypted_backup(request: Request) -> PlainTextResponse:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            backup_key = _get_cfg(conn, "backup_key_hex")
            snapshot = {
                "version": "2.1",
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "boss_device_id": _get_cfg(conn, "boss_device_id"),
                "shop_name": _get_cfg(conn, "shop_name"),
                "relay_url": _get_cfg(conn, "relay_url"),
                "relay_verify_pub_key": _get_cfg(conn, "relay_verify_pub_key"),
                "catalog_version": int(_get_cfg(conn, "catalog_version", "0")),
                "therapist_chain_state": [
                    dict(r) for r in conn.execute("SELECT * FROM therapist_chain_state").fetchall()
                ],
                "master_ledger": [
                    dict(r) for r in conn.execute("SELECT * FROM master_ledger").fetchall()
                ],
                "boss_settlements": [
                    dict(r) for r in conn.execute("SELECT * FROM boss_settlements").fetchall()
                ],
                "catalog_items": [
                    dict(r) for r in conn.execute("SELECT * FROM catalog_items").fetchall()
                ],
            }
        encrypted_blob = encrypt_backup_snapshot(snapshot, backup_key)
        return PlainTextResponse(
            content=encrypted_blob.decode("utf-8"),
            headers={"Content-Disposition": "attachment; filename=node_b_snapshot.p2pbackup"},
        )

    @app.post("/api/node-b/backup/restore")
    def restore_encrypted_backup(req: RestoreBackupRequest, request: Request) -> dict[str, Any]:
        current: NodeBSettings = request.app.state.settings
        with connect(current.db_path) as conn:
            backup_key = _get_cfg(conn, "backup_key_hex")
            try:
                snapshot = decrypt_backup_snapshot(req.backup_blob.encode("utf-8"), backup_key)
            except CryptoError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            if snapshot.get("shop_name"):
                _set_cfg(conn, "shop_name", str(snapshot["shop_name"]))
            if snapshot.get("boss_device_id"):
                _set_cfg(conn, "boss_device_id", str(snapshot["boss_device_id"]))
            if snapshot.get("relay_url"):
                _set_cfg(conn, "relay_url", str(snapshot["relay_url"]))
            if snapshot.get("relay_verify_pub_key"):
                _set_cfg(conn, "relay_verify_pub_key", str(snapshot["relay_verify_pub_key"]))
            if snapshot.get("catalog_version") is not None:
                _set_cfg(conn, "catalog_version", str(int(snapshot["catalog_version"])))

            for t_row in snapshot.get("therapist_chain_state", []):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO therapist_chain_state (
                        device_id, therapist_name, verify_pub_key, encrypt_pub_key,
                        verified_seq_no, verified_record_hash, commission_override_bps, status, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        t_row["device_id"], t_row["therapist_name"], t_row["verify_pub_key"],
                        t_row.get("encrypt_pub_key", ""), int(t_row.get("verified_seq_no", 0)),
                        t_row.get("verified_record_hash", GENESIS_HASH),
                        t_row.get("commission_override_bps"), t_row.get("status", "ACTIVE"),
                        t_row.get("updated_at", ""),
                    ),
                )

            for r in snapshot.get("master_ledger", []):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO master_ledger (
                        record_id, device_id, therapist_name, seq_no, prev_hash, record_hash,
                        catalog_version, record_type, reversal_target_id, service_id,
                        service_name, duration_minutes, custom_price_cents,
                        applied_commission_bps, commission_due_cents, note,
                        client_timestamp, customer_confirmed_at, relay_id,
                        relay_received_at, relay_sig, audit_flags, imported_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r["record_id"], r["device_id"], r["therapist_name"], int(r["seq_no"]),
                        r["prev_hash"], r["record_hash"], int(r["catalog_version"]),
                        r["record_type"], r.get("reversal_target_id"), r.get("service_id", ""),
                        r["service_name"], int(r["duration_minutes"]), int(r["custom_price_cents"]),
                        int(r["applied_commission_bps"]), int(r["commission_due_cents"]),
                        r.get("note", ""), r["client_timestamp"], r.get("customer_confirmed_at"),
                        r.get("relay_id"), r["relay_received_at"], r["relay_sig"],
                        r.get("audit_flags", "[]"), r.get("imported_at", ""),
                    ),
                )

            for s in snapshot.get("boss_settlements", []):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO boss_settlements (
                        receipt_id, device_id, up_to_seq_no, period_start, period_end,
                        amount_received_cents, remaining_balance_cents, payment_method,
                        note, boss_signature, published_to_relay, settled_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        s["receipt_id"], s["device_id"], int(s["up_to_seq_no"]),
                        s.get("period_start", ""), s.get("period_end", ""),
                        int(s["amount_received_cents"]), int(s["remaining_balance_cents"]),
                        s.get("payment_method", "CASH"), s.get("note", ""),
                        s["boss_signature"], int(s.get("published_to_relay", 1)),
                        s["settled_at"],
                    ),
                )

            for c in snapshot.get("catalog_items", []):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO catalog_items (
                        service_id, name, default_duration, suggested_price_cents,
                        commission_type, commission_value, is_active, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        c["service_id"], c["name"], int(c["default_duration"]),
                        int(c["suggested_price_cents"]), c["commission_type"],
                        int(c["commission_value"]), int(c.get("is_active", 1)),
                        c.get("updated_at", ""),
                    ),
                )

        return {
            "status": "success",
            "restored_ledger": len(snapshot.get("master_ledger", [])),
            "restored_therapists": len(snapshot.get("therapist_chain_state", [])),
            "restored_settlements": len(snapshot.get("boss_settlements", [])),
        }

    return app


app = create_app()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Node B Boss Site")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--db", default=None)
    parser.add_argument("--device-id", default=None)
    parser.add_argument("--shop-name", default=None)
    parser.add_argument("--relay-url", default=None)
    parser.add_argument("--pin", default=None, help="Boss access PIN (protects Boss UI/API on LAN)")
    args = parser.parse_args(argv)

    settings = NodeBSettings()
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    if args.db:
        settings.db_path = args.db
    if args.device_id:
        settings.default_device_id = args.device_id
    if args.shop_name:
        settings.default_shop_name = args.shop_name
    if args.relay_url:
        settings.default_relay_url = args.relay_url.strip().rstrip("/")
        settings.force_relay_url = True
    if args.pin:
        settings.boss_pin = args.pin.strip()

    import uvicorn

    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
