#!/usr/bin/env python3
"""Node A — Therapist Site Backend (FastAPI + SQLite WAL + SSD v2.1 E2E Crypto).

Provides:
- Offline-first append-only service & reversal recording with RFC 8785 JCS + SHA-256 hash chain
- Sign-then-Encrypt hybrid envelopes (Ed25519 + X25519 + HKDF-SHA256 + XChaCha20-Poly1305 with AAD)
- Automatic clock-skew compensation against Node R (/api/v2/health)
- Uplink push + delivery status polling (queued -> acked)
- Downlink catalog verification (Boss Ed25519) & personal encrypted settlement receipt decryption + ack
- Mobile-friendly bilingual (繁體中文 / English) web UI served from ./static
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sqlite3
import sys
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Generator
from urllib.parse import quote

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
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
    ed25519_verify_hex,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    make_qr_svg,
    open_envelope,
    seal_envelope,
    sha256_hex,
    verify_relay_receipt,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _env(name: str, default: str) -> str:
    v = os.environ.get(name)
    return default if v is None or v == "" else v


def _env_int(name: str, default: int) -> int:
    v = os.environ.get(name)
    return default if v is None or v == "" else int(v)


@dataclass
class NodeASettings:
    db_path: str = field(default_factory=lambda: _env("NODE_A_DB", "data/node_a.db"))
    host: str = field(default_factory=lambda: _env("NODE_A_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _env_int("NODE_A_PORT", 8001))
    default_device_id: str = field(default_factory=lambda: _env("NODE_A_DEVICE_ID", "T1001"))
    default_name: str = field(default_factory=lambda: _env("NODE_A_NAME", "技師小美 / Therapist May"))
    default_relay_url: str = field(default_factory=lambda: _env("NODE_R_URL", "http://192.168.1.10:8000"))
    force_relay_url: bool = False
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


def init_db(settings: NodeASettings) -> None:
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
            CREATE TABLE IF NOT EXISTS local_records (
                record_id TEXT PRIMARY KEY,
                seq_no INTEGER UNIQUE NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                catalog_version INTEGER NOT NULL,
                record_type TEXT NOT NULL,
                reversal_target_id TEXT,
                service_id TEXT,
                service_name TEXT NOT NULL,
                duration_minutes INTEGER NOT NULL,
                custom_price_cents INTEGER NOT NULL,
                estimated_commission_cents INTEGER NOT NULL,
                note TEXT,
                client_timestamp TEXT NOT NULL,
                customer_confirmed_at TEXT,
                canonical_bytes BLOB NOT NULL,
                encrypted_envelope BLOB NOT NULL,
                is_relayed INTEGER DEFAULT 0,
                relay_id INTEGER,
                relay_status TEXT DEFAULT 'local',
                relay_received_at TEXT,
                relay_receipt_sig TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settlement_receipts (
                receipt_id TEXT PRIMARY KEY,
                up_to_seq_no INTEGER NOT NULL,
                period_start TEXT NOT NULL,
                period_end TEXT NOT NULL,
                amount_settled_cents INTEGER NOT NULL,
                settled_balance_cents INTEGER NOT NULL,
                payment_method TEXT DEFAULT 'CASH',
                note TEXT DEFAULT '',
                boss_signature TEXT NOT NULL,
                settled_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS local_catalog (
                service_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                default_duration INTEGER,
                suggested_price_cents INTEGER,
                commission_type TEXT NOT NULL,
                commission_value INTEGER NOT NULL,
                is_active INTEGER DEFAULT 1,
                catalog_version INTEGER NOT NULL
            )
            """
        )

        cols = {row["name"] for row in conn.execute("PRAGMA table_info(local_records)").fetchall()}
        if "payment_method" not in cols:
            conn.execute("ALTER TABLE local_records ADD COLUMN payment_method TEXT DEFAULT 'CASH'")
        if "receipt_sent_channel" not in cols:
            conn.execute("ALTER TABLE local_records ADD COLUMN receipt_sent_channel TEXT DEFAULT ''")
        if "receipt_sent_at" not in cols:
            conn.execute("ALTER TABLE local_records ADD COLUMN receipt_sent_at TEXT")

        # Initialize identity keys if not present
        if not _get_cfg(conn, "sign_sk_hex"):
            sign_sk, verify_pub = generate_ed25519_keypair()
            enc_sk, enc_pub = generate_x25519_keypair()
            _set_cfg(conn, "device_id", settings.default_device_id)
            _set_cfg(conn, "therapist_name", settings.default_name)
            _set_cfg(conn, "sign_sk_hex", sign_sk)
            _set_cfg(conn, "verify_pub_hex", verify_pub)
            _set_cfg(conn, "encrypt_sk_hex", enc_sk)
            _set_cfg(conn, "encrypt_pub_hex", enc_pub)
            _set_cfg(conn, "relay_url", settings.default_relay_url)
            _set_cfg(conn, "relay_verify_pub_key", "")
            _set_cfg(conn, "boss_verify_pub_key", "")
            _set_cfg(conn, "boss_encrypt_pub_key", "")
            _set_cfg(conn, "catalog_version", "0")
            _set_cfg(conn, "clock_offset", "0")
        elif settings.force_relay_url and settings.default_relay_url:
            _set_cfg(conn, "relay_url", settings.default_relay_url.strip().rstrip("/"))


class ProfileUpdateRequest(BaseModel):
    device_id: str | None = Field(default=None, min_length=1, max_length=64)
    therapist_name: str | None = Field(default=None, min_length=1, max_length=120)
    relay_url: str | None = Field(default=None, min_length=4, max_length=256)
    allow_relay_url_change: bool = False
    boss_whatsapp: str | None = Field(default=None, max_length=40)
    boss_wechat: str | None = Field(default=None, max_length=80)
    preferred_notify_channel: str | None = Field(default=None, max_length=20)


class ImportBossPairingRequest(BaseModel):
    boss_verify_pub_key: str = Field(..., min_length=64, max_length=64)
    boss_encrypt_pub_key: str = Field(..., min_length=64, max_length=64)
    relay_url: str | None = None
    relay_verify_pub_key: str | None = None


class ClaimRelayPairingRequest(BaseModel):
    qr_json: str | None = None
    relay_url: str | None = None
    pair_token: str | None = None
    relay_verify_pub_key: str | None = None
    boss_verify_pub_key: str | None = None
    boss_encrypt_pub_key: str | None = None


class CreateRecordRequest(BaseModel):
    record_type: str = Field(default="SERVICE")  # SERVICE | REVERSAL
    reversal_target_id: str | None = None
    service_id: str | None = None
    service_name: str = Field(..., min_length=1, max_length=120)
    duration_minutes: int = Field(..., ge=0, le=1440)
    custom_price_cents: int
    estimated_commission_cents: int | None = None
    payment_method: str = Field(default="CASH", max_length=24)
    note: str = Field(default="", max_length=500)
    customer_confirmed: bool = False
    client_timestamp: str | None = None  # optional override for testing


class MarkNotifySentRequest(BaseModel):
    channel: str = Field(default="WHATSAPP", max_length=24)


PAYMENT_METHOD_LABELS = {
    "CASH": "現金 CASH",
    "FPS": "轉數快 FPS",
    "PAYME": "PayMe",
    "WECHAT_PAY": "微信支付 WeChat Pay",
    "ALIPAY": "支付寶 Alipay",
    "CARD": "刷卡 Card",
    "OTHER": "其他 Other",
}


def _clean_phone_digits(raw: str) -> str:
    return "".join(ch for ch in (raw or "") if ch.isdigit())


def _format_hkt(client_timestamp: str) -> str:
    raw = (client_timestamp or "").strip()
    if not raw:
        return ""
    try:
        iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        hkt = dt.astimezone(timezone(timedelta(hours=8)))
        return hkt.strftime("%Y-%m-%d %H:%M:%S (HKT)")
    except Exception:
        return raw[:19].replace("T", " ")


def _build_dual_receipt(
    *,
    record_id: str,
    seq_no: int,
    record_hash: str,
    record_type: str,
    service_name: str,
    custom_price_cents: int,
    payment_method: str,
    note: str,
    client_timestamp: str,
    therapist_name: str,
    device_id: str,
    boss_whatsapp: str,
    shop_name: str = "",
) -> tuple[str, str, str]:
    verify_code = f"CHK-{record_hash[:8].upper()}"
    amt = f"${custom_price_cents / 100:.2f}"
    pm_up = (payment_method or "CASH").upper()
    pm_label = PAYMENT_METHOD_LABELS.get(pm_up, pm_up)
    shop_clean = (shop_name or "").strip()
    prefix = f"{shop_clean} · " if shop_clean else ""
    header = (
        f"💰【{prefix}收款雙重對帳通知】"
        if record_type == "SERVICE"
        else f"↩️【{prefix}沖銷單雙重對帳通知】"
    )
    lines = [
        header,
        f"技師：{therapist_name} ({device_id})",
        f"項目：{service_name}",
        f"實收：{amt}（{pm_label}）",
        f"序號：#{seq_no}",
        f"單號：{record_id}",
        f"對帳碼：{verify_code}",
        f"時間：{_format_hkt(client_timestamp)}",
    ]
    if note:
        lines.append(f"備註：{note}")
    msg = "\n".join(lines)
    digits = _clean_phone_digits(boss_whatsapp)
    wa_base = f"https://wa.me/{digits}" if digits else "https://wa.me/"
    wa_url = f"{wa_base}?text={quote(msg, safe='')}"
    return verify_code, msg, wa_url


def _make_client(settings: NodeASettings) -> httpx.Client:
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
    device_id = _get_cfg(conn, "device_id")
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
    # SSD v2.1 §3.3: Automatic clock skew compensation on 401 TIMESTAMP_SKEW
    if resp.status_code == 401 and "timestamp" in resp.text.lower():
        health = client.get(f"{relay_url}/api/v2/health")
        if health.status_code == 200:
            data = health.json()
            new_offset = int(data["server_unix_ts"]) - int(time.time())
            _set_cfg(conn, "clock_offset", str(new_offset))
            resp = _do(new_offset)
    return resp


def get_pairing_payload(conn: sqlite3.Connection) -> dict[str, Any]:
    return {
        "type": "P2PServiceApp-Therapist-Pairing-v2.1",
        "device_id": _get_cfg(conn, "device_id"),
        "display_name": _get_cfg(conn, "therapist_name"),
        "role": "THERAPIST",
        "verify_pub_key": _get_cfg(conn, "verify_pub_hex"),
        "encrypt_pub_key": _get_cfg(conn, "encrypt_pub_hex"),
    }


def create_app(settings: NodeASettings | None = None) -> FastAPI:
    settings = settings or NodeASettings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings
        init_db(settings)
        yield

    app = FastAPI(title="Node A - Therapist Site (SSD v2.1)", version="2.1", lifespan=lifespan)
    app.state.settings = settings
    init_db(settings)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(STATIC_DIR / "index.html"))

    @app.get("/api/node-a/state")
    def get_state(request: Request) -> dict[str, Any]:
        current: NodeASettings = request.app.state.settings
        with connect(current.db_path) as conn:
            dev_id_cur = _get_cfg(conn, "device_id")
            t_name_cur = _get_cfg(conn, "therapist_name")
            shop_name_cur = _get_cfg(conn, "shop_name", "")
            boss_wa = _get_cfg(conn, "boss_whatsapp", "")
            boss_wc = _get_cfg(conn, "boss_wechat", "")
            pref_chan = _get_cfg(conn, "preferred_notify_channel", "WHATSAPP")

            records = []
            for r in conn.execute("SELECT * FROM local_records ORDER BY seq_no DESC").fetchall():
                pm = r["payment_method"] or "CASH"
                vcode, rmsg, wa_url = _build_dual_receipt(
                    record_id=r["record_id"],
                    seq_no=r["seq_no"],
                    record_hash=r["record_hash"],
                    record_type=r["record_type"],
                    service_name=r["service_name"],
                    custom_price_cents=r["custom_price_cents"],
                    payment_method=pm,
                    note=r["note"] or "",
                    client_timestamp=r["client_timestamp"],
                    therapist_name=t_name_cur,
                    device_id=dev_id_cur,
                    boss_whatsapp=boss_wa,
                    shop_name=shop_name_cur,
                )
                records.append(
                    {
                        "record_id": r["record_id"],
                        "seq_no": r["seq_no"],
                        "prev_hash": r["prev_hash"],
                        "record_hash": r["record_hash"],
                        "verify_code": vcode,
                        "catalog_version": r["catalog_version"],
                        "record_type": r["record_type"],
                        "reversal_target_id": r["reversal_target_id"],
                        "service_id": r["service_id"],
                        "service_name": r["service_name"],
                        "duration_minutes": r["duration_minutes"],
                        "custom_price_cents": r["custom_price_cents"],
                        "estimated_commission_cents": r["estimated_commission_cents"],
                        "payment_method": pm,
                        "note": r["note"],
                        "client_timestamp": r["client_timestamp"],
                        "customer_confirmed_at": r["customer_confirmed_at"],
                        "is_relayed": bool(r["is_relayed"]),
                        "relay_id": r["relay_id"],
                        "relay_status": r["relay_status"],
                        "relay_received_at": r["relay_received_at"],
                        "relay_receipt_sig": r["relay_receipt_sig"],
                        "receipt_sent_channel": r["receipt_sent_channel"] or "",
                        "receipt_sent_at": r["receipt_sent_at"],
                        "receipt_message": rmsg,
                        "whatsapp_url": wa_url,
                    }
                )
            catalog = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM local_catalog WHERE is_active = 1 ORDER BY name ASC"
                ).fetchall()
            ]
            receipts = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM settlement_receipts ORDER BY up_to_seq_no DESC, settled_at DESC"
                ).fetchall()
            ]

            pairing = get_pairing_payload(conn)
            pairing_json = json.dumps(pairing, ensure_ascii=False, separators=(",", ":"))
            boss_paired = bool(
                _get_cfg(conn, "boss_verify_pub_key") and _get_cfg(conn, "boss_encrypt_pub_key")
            )

            total_revenue = sum(r["custom_price_cents"] for r in records)
            total_commission = sum(r["estimated_commission_cents"] for r in records)
            total_settled = sum(rc["amount_settled_cents"] for rc in receipts)
            latest_settled_seq = max((rc["up_to_seq_no"] for rc in receipts), default=0)
            latest_settled_balance = receipts[0]["settled_balance_cents"] if receipts else 0
            commission_after_settlement = sum(
                r["estimated_commission_cents"]
                for r in records
                if r["seq_no"] > latest_settled_seq
            )
            estimated_outstanding = latest_settled_balance + commission_after_settlement

            return {
                "profile": {
                    "device_id": _get_cfg(conn, "device_id"),
                    "therapist_name": _get_cfg(conn, "therapist_name"),
                    "verify_pub_key": _get_cfg(conn, "verify_pub_hex"),
                    "encrypt_pub_key": _get_cfg(conn, "encrypt_pub_hex"),
                    "relay_url": _get_cfg(conn, "relay_url"),
                    "relay_verify_pub_key": _get_cfg(conn, "relay_verify_pub_key"),
                    "boss_verify_pub_key": _get_cfg(conn, "boss_verify_pub_key"),
                    "boss_encrypt_pub_key": _get_cfg(conn, "boss_encrypt_pub_key"),
                    "boss_paired": boss_paired,
                    "relay_url_locked": bool(boss_paired or _get_cfg(conn, "relay_verify_pub_key")),
                    "catalog_version": int(_get_cfg(conn, "catalog_version", "0")),
                    "clock_offset": int(_get_cfg(conn, "clock_offset", "0")),
                    "can_change_device_id": len(records) == 0,
                    "boss_whatsapp": boss_wa,
                    "boss_wechat": boss_wc,
                    "shop_name": shop_name_cur,
                    "preferred_notify_channel": pref_chan,
                },
                "pairing": {
                    "payload": pairing,
                    "json": pairing_json,
                    "qr_svg": make_qr_svg(pairing_json),
                },
                "summary": {
                    "total_records": len(records),
                    "pending_upload": sum(1 for r in records if not r["is_relayed"]),
                    "queued_count": sum(1 for r in records if r["relay_status"] == "queued"),
                    "acked_count": sum(1 for r in records if r["relay_status"] == "acked"),
                    "total_revenue_cents": total_revenue,
                    "total_commission_cents": total_commission,
                    "total_settled_cents": total_settled,
                    "latest_settled_seq_no": latest_settled_seq,
                    "estimated_outstanding_cents": estimated_outstanding,
                },
                "catalog": catalog,
                "records": records,
                "receipts": receipts,
            }

    @app.post("/api/node-a/config/profile")
    def update_profile(req: ProfileUpdateRequest, request: Request) -> dict[str, Any]:
        current: NodeASettings = request.app.state.settings
        with connect(current.db_path) as conn:
            if req.device_id is not None:
                dev_clean = req.device_id.strip()
                if not SAFE_ID_RE.match(dev_clean):
                    raise HTTPException(
                        status_code=400,
                        detail="device_id may only contain letters, numbers, '.', '_', and '-'",
                    )
                count = conn.execute("SELECT COUNT(*) AS n FROM local_records").fetchone()["n"]
                if count > 0 and dev_clean != _get_cfg(conn, "device_id"):
                    raise HTTPException(
                        status_code=400,
                        detail="Cannot change device_id after records exist (hash chain bound)",
                    )
                _set_cfg(conn, "device_id", dev_clean)
            if req.therapist_name is not None:
                _set_cfg(conn, "therapist_name", req.therapist_name.strip())
            if req.relay_url is not None:
                new_url = req.relay_url.strip().rstrip("/")
                cur_url = _get_cfg(conn, "relay_url").strip().rstrip("/")
                is_locked = bool(
                    (_get_cfg(conn, "boss_verify_pub_key") and _get_cfg(conn, "boss_encrypt_pub_key"))
                    or _get_cfg(conn, "relay_verify_pub_key")
                )
                if is_locked and new_url != cur_url and not req.allow_relay_url_change:
                    raise HTTPException(
                        status_code=400,
                        detail="Node R address is locked after pairing. Re-pair via QR or use Advanced Unlock.",
                    )
                _set_cfg(conn, "relay_url", new_url)
            if req.boss_whatsapp is not None:
                _set_cfg(conn, "boss_whatsapp", req.boss_whatsapp.strip())
            if req.boss_wechat is not None:
                _set_cfg(conn, "boss_wechat", req.boss_wechat.strip())
            if req.preferred_notify_channel is not None:
                ch = req.preferred_notify_channel.strip().upper()
                if ch in {"WHATSAPP", "WECHAT", "BOTH"}:
                    _set_cfg(conn, "preferred_notify_channel", ch)
        return {"status": "success"}

    @app.post("/api/node-a/pairing/import-boss")
    def import_boss_pairing(req: ImportBossPairingRequest, request: Request) -> dict[str, Any]:
        current: NodeASettings = request.app.state.settings
        try:
            bytes.fromhex(req.boss_verify_pub_key)
            bytes.fromhex(req.boss_encrypt_pub_key)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid hex public keys") from exc

        with connect(current.db_path) as conn:
            _set_cfg(conn, "boss_verify_pub_key", req.boss_verify_pub_key.strip().lower())
            _set_cfg(conn, "boss_encrypt_pub_key", req.boss_encrypt_pub_key.strip().lower())
            if req.relay_url:
                _set_cfg(conn, "relay_url", req.relay_url.strip().rstrip("/"))
            if req.relay_verify_pub_key:
                _set_cfg(conn, "relay_verify_pub_key", req.relay_verify_pub_key.strip().lower())
        return {"status": "success"}

    @app.post("/api/node-a/pairing/claim-relay")
    def claim_relay_pairing(req: ClaimRelayPairingRequest, request: Request) -> dict[str, Any]:
        """One-scan QR pairing with Android / LAN Node R Kiosk."""
        current: NodeASettings = request.app.state.settings
        relay_url = (req.relay_url or "").strip().rstrip("/")
        pair_token = (req.pair_token or "").strip()
        qr_boss_vp = (req.boss_verify_pub_key or "").strip().lower()
        qr_boss_ep = (req.boss_encrypt_pub_key or "").strip().lower()
        qr_relay_pub = (req.relay_verify_pub_key or "").strip().lower()

        if req.qr_json:
            try:
                parsed = json.loads(req.qr_json)
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Invalid pairing QR JSON") from exc
            if not isinstance(parsed, dict):
                raise HTTPException(status_code=400, detail="Pairing QR must be a JSON object")
            if parsed.get("role") and str(parsed["role"]).upper() != "THERAPIST":
                raise HTTPException(status_code=400, detail="This QR is for Boss, please scan the Therapist QR")
            relay_url = str(parsed.get("relay_url") or relay_url).strip().rstrip("/")
            pair_token = str(parsed.get("pair_token") or pair_token).strip()
            qr_relay_pub = str(parsed.get("relay_verify_pub_key") or qr_relay_pub).strip().lower()
            qr_boss_vp = str(parsed.get("boss_verify_pub_key") or qr_boss_vp).strip().lower()
            qr_boss_ep = str(parsed.get("boss_encrypt_pub_key") or qr_boss_ep).strip().lower()

        if not relay_url or not pair_token:
            raise HTTPException(status_code=400, detail="relay_url and pair_token are required")

        with connect(current.db_path) as conn:
            dev_id = _get_cfg(conn, "device_id")
            t_name = _get_cfg(conn, "therapist_name")
            v_pub = _get_cfg(conn, "verify_pub_hex")
            e_pub = _get_cfg(conn, "encrypt_pub_hex")

        try:
            with _make_client(current) as client:
                resp = client.post(
                    f"{relay_url}/api/v2/pairing/claim",
                    json={
                        "pair_token": pair_token,
                        "device_id": dev_id,
                        "display_name": t_name,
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
        boss_vp = (data.get("boss_verify_pub_key") or qr_boss_vp or "").strip().lower()
        boss_ep = (data.get("boss_encrypt_pub_key") or qr_boss_ep or "").strip().lower()

        with connect(current.db_path) as conn:
            _set_cfg(conn, "relay_url", relay_url)
            if relay_pub:
                _set_cfg(conn, "relay_verify_pub_key", relay_pub)
            if len(boss_vp) == 64:
                _set_cfg(conn, "boss_verify_pub_key", boss_vp)
            if len(boss_ep) == 64:
                _set_cfg(conn, "boss_encrypt_pub_key", boss_ep)

        return {
            "status": "success",
            "relay_url": relay_url,
            "device_id": dev_id,
            "boss_paired": len(boss_vp) == 64 and len(boss_ep) == 64,
            "shop_name": data.get("shop_name", ""),
        }

    @app.post("/api/node-a/records")
    def create_record(req: CreateRecordRequest, request: Request) -> dict[str, Any]:
        current: NodeASettings = request.app.state.settings
        rec_type = req.record_type.upper()
        if rec_type not in {"SERVICE", "REVERSAL"}:
            raise HTTPException(status_code=400, detail="record_type must be SERVICE or REVERSAL")

        with connect(current.db_path) as conn:
            boss_enc_pub = _get_cfg(conn, "boss_encrypt_pub_key")
            if not boss_enc_pub:
                raise HTTPException(
                    status_code=400,
                    detail="Boss public key not paired yet. Please pair with Boss in Setup tab first.",
                )

            device_id = _get_cfg(conn, "device_id")
            sign_sk = _get_cfg(conn, "sign_sk_hex")
            catalog_version = int(_get_cfg(conn, "catalog_version", "0"))

            if rec_type == "SERVICE":
                if req.custom_price_cents <= 0:
                    raise HTTPException(status_code=400, detail="Service price must be positive integer cents")
                price_cents = int(req.custom_price_cents)
                reversal_target = None
            else:
                if not req.reversal_target_id:
                    raise HTTPException(status_code=400, detail="Reversal requires reversal_target_id")
                target = conn.execute(
                    "SELECT record_id, record_type, custom_price_cents, service_id, service_name, duration_minutes FROM local_records WHERE record_id = ?",
                    (req.reversal_target_id,),
                ).fetchone()
                if target is None:
                    raise HTTPException(status_code=404, detail="Target record not found locally")
                if target["record_type"] != "SERVICE":
                    raise HTTPException(status_code=400, detail="Cannot reverse a reversal record")
                price_cents = -abs(int(req.custom_price_cents))
                if price_cents == 0:
                    price_cents = -abs(int(target["custom_price_cents"]))
                reversal_target = req.reversal_target_id

            # Compute estimated commission (integer cents, HALF_UP)
            est_comm = req.estimated_commission_cents
            if est_comm is None:
                cat_row = None
                if req.service_id:
                    cat_row = conn.execute(
                        "SELECT commission_type, commission_value FROM local_catalog WHERE service_id = ?",
                        (req.service_id,),
                    ).fetchone()
                if cat_row is not None:
                    est_comm = calculate_commission_cents(
                        price_cents, cat_row["commission_type"], int(cat_row["commission_value"])
                    )
                else:
                    # Default fallback 30% (3000 bps) if custom ad-hoc service
                    est_comm = calculate_commission_cents(price_cents, "PERCENTAGE_BPS", 3000)
            else:
                est_comm = int(est_comm)
                if rec_type == "REVERSAL" and est_comm > 0:
                    est_comm = -est_comm

            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute(
                "SELECT seq_no, record_hash FROM local_records ORDER BY seq_no DESC LIMIT 1"
            ).fetchone()
            seq_no = (int(last["seq_no"]) + 1) if last is not None else 1
            prev_hash = last["record_hash"] if last is not None else GENESIS_HASH

            record_id = f"REC-{device_id}-{seq_no:05d}-{uuid.uuid4().hex[:6].upper()}"
            now_iso = req.client_timestamp or datetime.now(timezone.utc).isoformat()
            confirmed_at = now_iso if req.customer_confirmed else None
            pm_clean = (req.payment_method or "CASH").strip().upper()[:24] or "CASH"

            payload = {
                "record_id": record_id,
                "device_id": device_id,
                "seq_no": seq_no,
                "prev_hash": prev_hash,
                "catalog_version": catalog_version,
                "record_type": rec_type,
                "reversal_target_id": reversal_target,
                "service_id": req.service_id or "",
                "service_name": req.service_name.strip(),
                "duration_minutes": int(req.duration_minutes),
                "custom_price_cents": price_cents,
                "estimated_commission_cents": est_comm,
                "payment_method": pm_clean,
                "note": req.note.strip(),
                "client_timestamp": now_iso,
                "customer_confirmed_at": confirmed_at,
            }

            try:
                canonical_bytes, record_hash, _, envelope_bytes = seal_envelope(
                    payload,
                    sender_sign_sk_hex=sign_sk,
                    recipient_encrypt_pub_hex=boss_enc_pub,
                    device_id=device_id,
                    item_id=record_id,
                )
            except CryptoError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            conn.execute(
                """
                INSERT INTO local_records (
                    record_id, seq_no, prev_hash, record_hash, catalog_version,
                    record_type, reversal_target_id, service_id, service_name,
                    duration_minutes, custom_price_cents, estimated_commission_cents,
                    payment_method, note, client_timestamp, customer_confirmed_at,
                    canonical_bytes, encrypted_envelope, is_relayed, relay_status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'local')
                """,
                (
                    record_id,
                    seq_no,
                    prev_hash,
                    record_hash,
                    catalog_version,
                    rec_type,
                    reversal_target,
                    req.service_id or "",
                    req.service_name.strip(),
                    int(req.duration_minutes),
                    price_cents,
                    est_comm,
                    pm_clean,
                    req.note.strip(),
                    now_iso,
                    confirmed_at,
                    canonical_bytes,
                    envelope_bytes,
                ),
            )
            boss_wa = _get_cfg(conn, "boss_whatsapp", "")
            boss_wc = _get_cfg(conn, "boss_wechat", "")
            shop_name_cur = _get_cfg(conn, "shop_name", "")
            t_name_cur = _get_cfg(conn, "therapist_name", device_id)

        verify_code, receipt_msg, wa_url = _build_dual_receipt(
            record_id=record_id,
            seq_no=seq_no,
            record_hash=record_hash,
            record_type=rec_type,
            service_name=req.service_name.strip(),
            custom_price_cents=price_cents,
            payment_method=pm_clean,
            note=req.note.strip(),
            client_timestamp=now_iso,
            therapist_name=t_name_cur,
            device_id=device_id,
            boss_whatsapp=boss_wa,
            shop_name=shop_name_cur,
        )

        return {
            "status": "success",
            "record_id": record_id,
            "seq_no": seq_no,
            "record_hash": record_hash,
            "verify_code": verify_code,
            "payment_method": pm_clean,
            "estimated_commission_cents": est_comm,
            "receipt_message": receipt_msg,
            "whatsapp_url": wa_url,
            "boss_whatsapp": boss_wa,
            "boss_wechat": boss_wc,
        }

    @app.post("/api/node-a/records/{record_id}/notify-sent")
    def mark_notify_sent(
        record_id: str, req: MarkNotifySentRequest, request: Request
    ) -> dict[str, Any]:
        current: NodeASettings = request.app.state.settings
        ch = (req.channel or "WHATSAPP").strip().upper()
        if ch not in {"WHATSAPP", "WECHAT", "SHARE"}:
            raise HTTPException(status_code=400, detail="channel must be WHATSAPP, WECHAT, or SHARE")
        now_iso = datetime.now(timezone.utc).isoformat()
        with connect(current.db_path) as conn:
            cur = conn.execute(
                "UPDATE local_records SET receipt_sent_channel = ?, receipt_sent_at = ? WHERE record_id = ?",
                (ch, now_iso, record_id),
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail="Record not found")
        return {"status": "success", "record_id": record_id, "channel": ch, "sent_at": now_iso}

    @app.get("/api/node-a/health-relay")
    def probe_relay(request: Request) -> dict[str, Any]:
        current: NodeASettings = request.app.state.settings
        with connect(current.db_path) as conn:
            relay_url = _get_cfg(conn, "relay_url").rstrip("/")
        t0 = time.time()
        try:
            with _make_client(current) as client:
                resp = client.get(f"{relay_url}/api/v2/health")
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            return {"reachable": False, "relay_url": relay_url, "error": str(exc)}
        latency_ms = int((time.time() - t0) * 1000)
        offset = int(data["server_unix_ts"]) - int(time.time())
        with connect(current.db_path) as conn:
            _set_cfg(conn, "clock_offset", str(offset))
            if not _get_cfg(conn, "relay_verify_pub_key") and data.get("relay_verify_pub_key"):
                _set_cfg(conn, "relay_verify_pub_key", data["relay_verify_pub_key"])
        return {
            "reachable": True,
            "relay_url": relay_url,
            "latency_ms": latency_ms,
            "server_unix_ts": data["server_unix_ts"],
            "clock_offset": offset,
            "relay_verify_pub_key": data.get("relay_verify_pub_key", ""),
        }

    @app.post("/api/node-a/sync")
    def sync_with_relay(request: Request) -> dict[str, Any]:
        current: NodeASettings = request.app.state.settings
        report: dict[str, Any] = {
            "status": "success",
            "uploaded": 0,
            "acked_updates": 0,
            "catalog_updated": False,
            "catalog_version": 0,
            "receipts_synced": 0,
            "clock_offset": 0,
            "warnings": [],
            "errors": [],
        }

        with connect(current.db_path) as conn:
            relay_url = _get_cfg(conn, "relay_url").rstrip("/")
            device_id = _get_cfg(conn, "device_id")
            enc_sk = _get_cfg(conn, "encrypt_sk_hex")
            boss_verify_pub = _get_cfg(conn, "boss_verify_pub_key")
            pinned_relay_pub = _get_cfg(conn, "relay_verify_pub_key")

            with _make_client(current) as client:
                # 1. Health check & clock offset
                try:
                    h_resp = client.get(f"{relay_url}/api/v2/health")
                    h_resp.raise_for_status()
                    h_data = h_resp.json()
                    offset = int(h_data["server_unix_ts"]) - int(time.time())
                    _set_cfg(conn, "clock_offset", str(offset))
                    report["clock_offset"] = offset
                    live_relay_pub = h_data.get("relay_verify_pub_key", "")
                    if live_relay_pub:
                        if not pinned_relay_pub:
                            _set_cfg(conn, "relay_verify_pub_key", live_relay_pub)
                            pinned_relay_pub = live_relay_pub
                        elif pinned_relay_pub != live_relay_pub:
                            report["warnings"].append("Node R relay_verify_pub_key mismatch with pinned key")
                except Exception as exc:
                    raise HTTPException(status_code=502, detail=f"Cannot reach Node R: {exc}") from exc

                # 2. Upload pending local records (strictly oldest seq_no first)
                pending_rows = conn.execute(
                    "SELECT record_id, encrypted_envelope FROM local_records WHERE is_relayed = 0 ORDER BY seq_no ASC"
                ).fetchall()
                for row in pending_rows:
                    env_bytes = bytes(row["encrypted_envelope"])
                    body = json.dumps(
                        {
                            "client_record_id": row["record_id"],
                            "encrypted_envelope": base64.b64encode(env_bytes).decode("ascii"),
                        },
                        separators=(",", ":"),
                    ).encode("utf-8")
                    resp = _signed_relay_request(client, conn, "POST", "/api/v2/uplink/records", body=body)
                    if resp.status_code != 200:
                        report["errors"].append(
                            f"Upload {row['record_id']} failed ({resp.status_code}): {resp.text}"
                        )
                        if resp.status_code in {401, 403}:
                            break
                        continue
                    data = resp.json()
                    relay_sig = data.get("relay_sig", "")
                    relay_received_at = str(data.get("relay_received_at", ""))
                    if pinned_relay_pub and relay_sig:
                        if not verify_relay_receipt(
                            pinned_relay_pub, row["record_id"], env_bytes, relay_received_at, relay_sig
                        ):
                            report["warnings"].append(f"Invalid relay_sig on {row['record_id']}")
                    conn.execute(
                        """
                        UPDATE local_records
                        SET is_relayed = 1,
                            relay_id = ?,
                            relay_status = 'queued',
                            relay_received_at = ?,
                            relay_receipt_sig = ?
                        WHERE record_id = ?
                        """,
                        (data["relay_id"], relay_received_at, relay_sig, row["record_id"]),
                    )
                    report["uploaded"] += 1

                # 3. Poll delivery status for queued records (queued -> acked)
                queued_rows = conn.execute(
                    "SELECT record_id FROM local_records WHERE relay_status = 'queued' ORDER BY seq_no ASC"
                ).fetchall()
                for row in queued_rows:
                    rec_id = row["record_id"]
                    resp = _signed_relay_request(
                        client,
                        conn,
                        "GET",
                        "/api/v2/uplink/status",
                        query=f"?client_record_id={quote(rec_id, safe='')}",
                    )
                    if resp.status_code == 200 and resp.json().get("state") == "acked":
                        conn.execute(
                            "UPDATE local_records SET relay_status = 'acked' WHERE record_id = ?",
                            (rec_id,),
                        )
                        report["acked_updates"] += 1

                # 4. Downlink sync (Catalog + Personal Encrypted Receipts)
                cur_cat_ver = int(_get_cfg(conn, "catalog_version", "0"))
                report["catalog_version"] = cur_cat_ver
                dl_resp = _signed_relay_request(
                    client,
                    conn,
                    "GET",
                    "/api/v2/downlink/sync",
                    query=f"?catalog_ver={cur_cat_ver}",
                )
                if dl_resp.status_code == 200:
                    dl_data = dl_resp.json()
                    cat_upd = dl_data.get("catalog_update")
                    if cat_upd is not None:
                        payload_json = cat_upd["payload_json"]
                        boss_sig = cat_upd["boss_signature"]
                        if not boss_verify_pub:
                            report["errors"].append(
                                "Rejected catalog update: Boss public key not paired (fail-closed)"
                            )
                        elif not ed25519_verify_hex(
                            boss_verify_pub, payload_json.encode("utf-8"), boss_sig
                        ):
                            report["errors"].append("Rejected catalog update: invalid Boss signature")
                        else:
                            cat_obj = json.loads(payload_json)
                            new_ver = int(cat_upd["version"])
                            services = cat_obj.get("services", [])
                            conn.execute("DELETE FROM local_catalog")
                            for svc in services:
                                conn.execute(
                                    """
                                    INSERT INTO local_catalog (
                                        service_id, name, default_duration, suggested_price_cents,
                                        commission_type, commission_value, is_active, catalog_version
                                    )
                                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        svc["service_id"],
                                        svc["name"],
                                        int(svc.get("default_duration", 60)),
                                        int(svc.get("suggested_price_cents", 0)),
                                        svc["commission_type"],
                                        int(svc["commission_value"]),
                                        1 if svc.get("is_active", True) else 0,
                                        new_ver,
                                    ),
                                )
                            _set_cfg(conn, "catalog_version", str(new_ver))
                            if cat_obj.get("boss_whatsapp"):
                                _set_cfg(conn, "boss_whatsapp", str(cat_obj["boss_whatsapp"]).strip())
                            if cat_obj.get("boss_wechat"):
                                _set_cfg(conn, "boss_wechat", str(cat_obj["boss_wechat"]).strip())
                            if cat_obj.get("shop_name"):
                                _set_cfg(conn, "shop_name", str(cat_obj["shop_name"]).strip())
                            report["catalog_updated"] = True
                            report["catalog_version"] = new_ver

                    ack_receipt_ids: list[str] = []
                    for item in dl_data.get("my_receipts", []):
                        rc_id = item["receipt_id"]
                        if not boss_verify_pub:
                            report["warnings"].append(f"Skipped receipt {rc_id}: Boss key not paired")
                            continue
                        try:
                            enc_bytes = base64.b64decode(item["encrypted_receipt"], validate=True)
                            payload, _, _, boss_sig = open_envelope(
                                enc_bytes,
                                recipient_encrypt_sk_hex=enc_sk,
                                sender_verify_pub_hex=boss_verify_pub,
                                expected_device_id=device_id,
                                expected_item_id=rc_id,
                                inner_device_field="target_device_id",
                                inner_id_field="receipt_id",
                            )
                        except CryptoError as exc:
                            report["errors"].append(f"Receipt {rc_id} failed verification: {exc}")
                            continue

                        conn.execute(
                            """
                            INSERT OR IGNORE INTO settlement_receipts (
                                receipt_id, up_to_seq_no, period_start, period_end,
                                amount_settled_cents, settled_balance_cents,
                                payment_method, note, boss_signature, settled_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                payload["receipt_id"],
                                int(payload["up_to_seq_no"]),
                                str(payload.get("period_start", "")),
                                str(payload.get("period_end", "")),
                                int(payload["amount_settled_cents"]),
                                int(payload["settled_balance_cents"]),
                                str(payload.get("payment_method", "CASH")),
                                str(payload.get("note", "")),
                                boss_sig,
                                str(payload["settled_at"]),
                            ),
                        )
                        ack_receipt_ids.append(rc_id)
                        report["receipts_synced"] += 1

                    if ack_receipt_ids:
                        ack_body = json.dumps(
                            {"receipt_ids": ack_receipt_ids}, separators=(",", ":")
                        ).encode("utf-8")
                        _signed_relay_request(
                            client, conn, "POST", "/api/v2/downlink/ack", body=ack_body
                        )
                else:
                    report["errors"].append(
                        f"Downlink sync failed ({dl_resp.status_code}): {dl_resp.text}"
                    )

        if report["errors"]:
            report["status"] = "partial"
        return report

    return app


app = create_app()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Node A Therapist Site")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--db", default=None)
    parser.add_argument("--device-id", default=None)
    parser.add_argument("--name", default=None)
    parser.add_argument("--relay-url", default=None)
    args = parser.parse_args(argv)

    settings = NodeASettings()
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    if args.db:
        settings.db_path = args.db
    if args.device_id:
        settings.default_device_id = args.device_id
    if args.name:
        settings.default_name = args.name
    if args.relay_url:
        settings.default_relay_url = args.relay_url.strip().rstrip("/")
        settings.force_relay_url = True

    import uvicorn

    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
