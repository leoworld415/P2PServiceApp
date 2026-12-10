//! Node A — Lightweight Native Rust Therapist Site (SSD v2.1).
//!
//! Embeds `node-a/static/*` directly into the executable and implements the exact
//! SSD v2.1 SQLite WAL schema, hash-chain signing/encryption, and sync protocol.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path as AxumPath, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, FixedOffset, Utc};
use p2p_crypto::{
    calculate_commission_cents, ed25519_verify_hex, generate_ed25519_keypair,
    generate_x25519_keypair, is_safe_id, make_qr_svg, open_envelope, seal_envelope,
    sign_http_request, validate_ed25519_pub_hex, validate_x25519_pub_hex, verify_relay_receipt,
    GENESIS_HASH,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("../../../../node-a/static/index.html");
const STYLES_CSS: &str = include_str!("../../../../node-a/static/styles.css");
const APP_JS: &str = include_str!("../../../../node-a/static/app.js");
const MANIFEST_JSON: &str = include_str!("../../../../node-a/static/manifest.json");

#[derive(Debug, Clone)]
pub struct NodeASettings {
    pub db_path: String,
    pub host: String,
    pub port: u16,
    pub default_device_id: String,
    pub default_name: String,
    pub default_relay_url: String,
    pub force_relay_url: bool,
}

impl Default for NodeASettings {
    fn default() -> Self {
        Self::from_env()
    }
}

impl NodeASettings {
    pub fn from_env() -> Self {
        Self {
            db_path: env_str("NODE_A_DB", "data/node_a.db"),
            host: env_str("NODE_A_HOST", "0.0.0.0"),
            port: env_u16("NODE_A_PORT", 8001),
            default_device_id: env_str("NODE_A_DEVICE_ID", "T1001"),
            default_name: env_str("NODE_A_NAME", "技師小美 / Therapist May"),
            default_relay_url: env_str("NODE_R_URL", "http://192.168.1.10:8000"),
            force_relay_url: false,
        }
    }
}

fn env_str(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn env_u16(name: &str, default: u16) -> u16 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn open_conn(db_path: &str) -> rusqlite::Result<Connection> {
    if let Some(parent) = Path::new(db_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout=5000;
         PRAGMA cache_size=-2000;
         PRAGMA foreign_keys=ON;",
    )?;
    Ok(conn)
}

pub fn get_cfg(conn: &Connection, key: &str, default: &str) -> String {
    conn.query_row("SELECT value FROM node_config WHERE key = ?1", params![key], |r| {
        r.get::<_, String>(0)
    })
    .optional()
    .ok()
    .flatten()
    .unwrap_or_else(|| default.to_string())
}

pub fn set_cfg(conn: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO node_config (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn ensure_column(conn: &Connection, table: &str, col: &str, def: &str) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let exists = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(|x| x.ok())
        .any(|c| c == col);
    if !exists {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {def}"), [])?;
    }
    Ok(())
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn pm_label(pm: &str) -> &str {
    match pm {
        "CASH" => "現金 CASH",
        "FPS" => "轉數快 FPS",
        "PAYME" => "PayMe",
        "WECHAT_PAY" => "微信支付 WeChat Pay",
        "ALIPAY" => "支付寶 Alipay",
        "CARD" => "刷卡 Card",
        "OTHER" => "其他 Other",
        other => other,
    }
}

fn format_hkt(client_timestamp: &str) -> String {
    let raw = client_timestamp.trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        if let Some(hkt) = FixedOffset::east_opt(8 * 3600) {
            return dt.with_timezone(&hkt).format("%Y-%m-%d %H:%M:%S (HKT)").to_string();
        }
    }
    raw.chars().take(19).collect::<String>().replace('T', " ")
}

fn build_dual_receipt(
    record_id: &str,
    seq_no: i64,
    record_hash: &str,
    record_type: &str,
    service_name: &str,
    custom_price_cents: i64,
    payment_method: &str,
    note: &str,
    client_timestamp: &str,
    therapist_name: &str,
    device_id: &str,
    boss_whatsapp: &str,
    shop_name: &str,
) -> (String, String, String) {
    let prefix: String = record_hash.chars().take(8).collect::<String>().to_ascii_uppercase();
    let verify_code = format!("CHK-{prefix}");
    let sign = if custom_price_cents < 0 { "-" } else { "" };
    let abs_c = custom_price_cents.abs();
    let amt = format!("{sign}${}.{:02}", abs_c / 100, abs_c % 100);
    let pm_up = if payment_method.is_empty() {
        "CASH".to_string()
    } else {
        payment_method.to_ascii_uppercase()
    };
    let shop_clean = shop_name.trim();
    let header = if record_type == "SERVICE" {
        if shop_clean.is_empty() {
            "💰【收款雙重對帳通知】".to_string()
        } else {
            format!("💰【{shop_clean} · 收款雙重對帳通知】")
        }
    } else if shop_clean.is_empty() {
        "↩️【沖銷單雙重對帳通知】".to_string()
    } else {
        format!("↩️【{shop_clean} · 沖銷單雙重對帳通知】")
    };
    let ts_hkt = format_hkt(client_timestamp);
    let mut lines = vec![
        header,
        format!("技師：{therapist_name} ({device_id})"),
        format!("項目：{service_name}"),
        format!("實收：{amt}（{}）", pm_label(&pm_up)),
        format!("序號：#{seq_no}"),
        format!("單號：{record_id}"),
        format!("對帳碼：{verify_code}"),
        format!("時間：{ts_hkt}"),
    ];
    if !note.is_empty() {
        lines.push(format!("備註：{note}"));
    }
    let msg = lines.join("\n");
    let digits: String = boss_whatsapp.chars().filter(|c| c.is_ascii_digit()).collect();
    let wa_base = if digits.is_empty() {
        "https://wa.me/".to_string()
    } else {
        format!("https://wa.me/{digits}")
    };
    let wa_url = format!("{wa_base}?text={}", pct_encode(&msg));
    (verify_code, msg, wa_url)
}

pub fn init_db(settings: &NodeASettings) -> rusqlite::Result<()> {
    let conn = open_conn(&settings.db_path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS node_config (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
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
        );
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
        );
        CREATE TABLE IF NOT EXISTS local_catalog (
            service_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            default_duration INTEGER,
            suggested_price_cents INTEGER,
            commission_type TEXT NOT NULL,
            commission_value INTEGER NOT NULL,
            is_active INTEGER DEFAULT 1,
            catalog_version INTEGER NOT NULL
        );",
    )?;

    ensure_column(&conn, "local_records", "payment_method", "TEXT DEFAULT 'CASH'")?;
    ensure_column(&conn, "local_records", "receipt_sent_channel", "TEXT DEFAULT ''")?;
    ensure_column(&conn, "local_records", "receipt_sent_at", "TEXT")?;

    if get_cfg(&conn, "sign_sk_hex", "").is_empty() {
        let (sign_sk, verify_pub) = generate_ed25519_keypair();
        let (enc_sk, enc_pub) = generate_x25519_keypair();
        set_cfg(&conn, "device_id", &settings.default_device_id)?;
        set_cfg(&conn, "therapist_name", &settings.default_name)?;
        set_cfg(&conn, "sign_sk_hex", &sign_sk)?;
        set_cfg(&conn, "verify_pub_hex", &verify_pub)?;
        set_cfg(&conn, "encrypt_sk_hex", &enc_sk)?;
        set_cfg(&conn, "encrypt_pub_hex", &enc_pub)?;
        set_cfg(&conn, "relay_url", settings.default_relay_url.trim_end_matches('/'))?;
        set_cfg(&conn, "relay_verify_pub_key", "")?;
        set_cfg(&conn, "boss_verify_pub_key", "")?;
        set_cfg(&conn, "boss_encrypt_pub_key", "")?;
        set_cfg(&conn, "catalog_version", "0")?;
        set_cfg(&conn, "clock_offset", "0")?;
    } else if settings.force_relay_url && !settings.default_relay_url.is_empty() {
        set_cfg(&conn, "relay_url", settings.default_relay_url.trim_end_matches('/'))?;
    }
    Ok(())
}

struct AppState {
    settings: NodeASettings,
    http: reqwest::Client,
}

fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "detail": msg.into() }))).into_response()
}

async fn send_signed_once(
    http: &reqwest::Client,
    relay_url: &str,
    device_id: &str,
    sign_sk: &str,
    method: &reqwest::Method,
    path: &str,
    query: &str,
    body: &[u8],
    ts_offset: i64,
) -> Result<reqwest::Response, reqwest::Error> {
    let ts = (unix_now() + ts_offset).to_string();
    let nonce = Uuid::new_v4().to_string();
    let sig = sign_http_request(sign_sk, method.as_str(), path, &ts, &nonce, body)
        .unwrap_or_default();
    let url = format!("{relay_url}{path}{query}");
    let mut req = http
        .request(method.clone(), url)
        .header("X-Device-Id", device_id)
        .header("X-Timestamp", ts)
        .header("X-Nonce", nonce)
        .header("X-Signature", sig);
    if !body.is_empty() {
        req = req
            .header("Content-Type", "application/json")
            .body(body.to_vec());
    }
    req.send().await
}

async fn signed_relay_request(
    http: &reqwest::Client,
    db_path: &str,
    method: reqwest::Method,
    path: &str,
    query: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response, String> {
    let (relay_url, device_id, sign_sk, offset) = {
        let conn = open_conn(db_path).map_err(|e| e.to_string())?;
        (
            get_cfg(&conn, "relay_url", "").trim_end_matches('/').to_string(),
            get_cfg(&conn, "device_id", ""),
            get_cfg(&conn, "sign_sk_hex", ""),
            get_cfg(&conn, "clock_offset", "0").parse::<i64>().unwrap_or(0),
        )
    };

    let resp = send_signed_once(http, &relay_url, &device_id, &sign_sk, &method, path, query, &body, offset)
        .await
        .map_err(|e| e.to_string())?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        let text = resp.text().await.unwrap_or_default();
        if text.to_ascii_lowercase().contains("timestamp") {
            if let Ok(h) = http.get(format!("{relay_url}/api/v2/health")).send().await {
                if let Ok(v) = h.json::<Value>().await {
                    if let Some(sts) = v.get("server_unix_ts").and_then(|x| x.as_i64()) {
                        let new_offset = sts - unix_now();
                        if let Ok(conn) = open_conn(db_path) {
                            let _ = set_cfg(&conn, "clock_offset", &new_offset.to_string());
                        }
                        return send_signed_once(
                            http, &relay_url, &device_id, &sign_sk, &method, path, query, &body, new_offset,
                        )
                        .await
                        .map_err(|e| e.to_string());
                    }
                }
            }
        }
        return Err(format!("401 Unauthorized: {text}"));
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Static Asset Handlers (Embedded in Binary)
// ---------------------------------------------------------------------------

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_css() -> Response {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], STYLES_CSS).into_response()
}

async fn serve_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        APP_JS,
    )
        .into_response()
}

async fn serve_manifest() -> Response {
    (
        [(header::CONTENT_TYPE, "application/manifest+json; charset=utf-8")],
        MANIFEST_JSON,
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// API Request Models
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ProfileUpdateReq {
    device_id: Option<String>,
    therapist_name: Option<String>,
    relay_url: Option<String>,
    #[serde(default)]
    allow_relay_url_change: bool,
    boss_whatsapp: Option<String>,
    boss_wechat: Option<String>,
    preferred_notify_channel: Option<String>,
}

#[derive(Deserialize)]
struct ImportBossPairingReq {
    boss_verify_pub_key: String,
    boss_encrypt_pub_key: String,
    relay_url: Option<String>,
    relay_verify_pub_key: Option<String>,
}

#[derive(Deserialize)]
struct ClaimRelayPairingReq {
    qr_json: Option<String>,
    relay_url: Option<String>,
    pair_token: Option<String>,
    relay_verify_pub_key: Option<String>,
    boss_verify_pub_key: Option<String>,
    boss_encrypt_pub_key: Option<String>,
}

#[derive(Deserialize)]
struct CreateRecordReq {
    #[serde(default = "default_service_type")]
    record_type: String,
    reversal_target_id: Option<String>,
    service_id: Option<String>,
    service_name: String,
    duration_minutes: i64,
    custom_price_cents: i64,
    estimated_commission_cents: Option<i64>,
    #[serde(default = "default_cash_pm")]
    payment_method: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    customer_confirmed: bool,
    client_timestamp: Option<String>,
}
fn default_service_type() -> String {
    "SERVICE".to_string()
}
fn default_cash_pm() -> String {
    "CASH".to_string()
}

#[derive(Deserialize)]
struct MarkNotifySentReq {
    #[serde(default = "default_wa_chan")]
    channel: String,
}
fn default_wa_chan() -> String {
    "WHATSAPP".to_string()
}

// ---------------------------------------------------------------------------
// API Handlers
// ---------------------------------------------------------------------------

async fn get_state(State(state): State<Arc<AppState>>) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let device_id_cur = get_cfg(&conn, "device_id", "");
    let therapist_name_cur = get_cfg(&conn, "therapist_name", "");
    let shop_name_cur = get_cfg(&conn, "shop_name", "");
    let boss_whatsapp = get_cfg(&conn, "boss_whatsapp", "");
    let boss_wechat = get_cfg(&conn, "boss_wechat", "");
    let preferred_notify_channel = get_cfg(&conn, "preferred_notify_channel", "WHATSAPP");

    let records: Vec<Value> = conn
        .prepare("SELECT record_id, seq_no, prev_hash, record_hash, catalog_version, record_type, reversal_target_id, service_id, service_name, duration_minutes, custom_price_cents, estimated_commission_cents, COALESCE(payment_method, 'CASH'), note, client_timestamp, customer_confirmed_at, is_relayed, relay_id, relay_status, relay_received_at, relay_receipt_sig, COALESCE(receipt_sent_channel, ''), receipt_sent_at FROM local_records ORDER BY seq_no DESC")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                let rec_id: String = r.get(0)?;
                let seq_no: i64 = r.get(1)?;
                let rec_hash: String = r.get(3)?;
                let rec_type: String = r.get(5)?;
                let svc_name: String = r.get(8)?;
                let price_cents: i64 = r.get(10)?;
                let pm: String = r.get(12)?;
                let note: String = r.get::<_, Option<String>>(13)?.unwrap_or_default();
                let client_ts: String = r.get(14)?;
                let (vcode, rmsg, wa_url) = build_dual_receipt(
                    &rec_id,
                    seq_no,
                    &rec_hash,
                    &rec_type,
                    &svc_name,
                    price_cents,
                    &pm,
                    &note,
                    &client_ts,
                    &therapist_name_cur,
                    &device_id_cur,
                    &boss_whatsapp,
                    &shop_name_cur,
                );
                Ok(json!({
                    "record_id": rec_id,
                    "seq_no": seq_no,
                    "prev_hash": r.get::<_, String>(2)?,
                    "record_hash": rec_hash,
                    "verify_code": vcode,
                    "catalog_version": r.get::<_, i64>(4)?,
                    "record_type": rec_type,
                    "reversal_target_id": r.get::<_, Option<String>>(6)?,
                    "service_id": r.get::<_, Option<String>>(7)?,
                    "service_name": svc_name,
                    "duration_minutes": r.get::<_, i64>(9)?,
                    "custom_price_cents": price_cents,
                    "estimated_commission_cents": r.get::<_, i64>(11)?,
                    "payment_method": pm,
                    "note": note,
                    "client_timestamp": client_ts,
                    "customer_confirmed_at": r.get::<_, Option<String>>(15)?,
                    "is_relayed": r.get::<_, i64>(16)? != 0,
                    "relay_id": r.get::<_, Option<i64>>(17)?,
                    "relay_status": r.get::<_, String>(18)?,
                    "relay_received_at": r.get::<_, Option<String>>(19)?,
                    "relay_receipt_sig": r.get::<_, Option<String>>(20)?,
                    "receipt_sent_channel": r.get::<_, String>(21)?,
                    "receipt_sent_at": r.get::<_, Option<String>>(22)?,
                    "receipt_message": rmsg,
                    "whatsapp_url": wa_url,
                }))
            })
            .ok()
            .map(|rows| rows.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();

    let catalog: Vec<Value> = conn
        .prepare("SELECT service_id, name, default_duration, suggested_price_cents, commission_type, commission_value, is_active, catalog_version FROM local_catalog WHERE is_active = 1 ORDER BY name ASC")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                Ok(json!({
                    "service_id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "default_duration": r.get::<_, i64>(2)?,
                    "suggested_price_cents": r.get::<_, i64>(3)?,
                    "commission_type": r.get::<_, String>(4)?,
                    "commission_value": r.get::<_, i64>(5)?,
                    "is_active": r.get::<_, i64>(6)?,
                    "catalog_version": r.get::<_, i64>(7)?,
                }))
            })
            .ok()
            .map(|rows| rows.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();

    let receipts: Vec<Value> = conn
        .prepare("SELECT receipt_id, up_to_seq_no, period_start, period_end, amount_settled_cents, settled_balance_cents, payment_method, note, boss_signature, settled_at FROM settlement_receipts ORDER BY up_to_seq_no DESC, settled_at DESC")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                Ok(json!({
                    "receipt_id": r.get::<_, String>(0)?,
                    "up_to_seq_no": r.get::<_, i64>(1)?,
                    "period_start": r.get::<_, String>(2)?,
                    "period_end": r.get::<_, String>(3)?,
                    "amount_settled_cents": r.get::<_, i64>(4)?,
                    "settled_balance_cents": r.get::<_, i64>(5)?,
                    "payment_method": r.get::<_, String>(6)?,
                    "note": r.get::<_, String>(7)?,
                    "boss_signature": r.get::<_, String>(8)?,
                    "settled_at": r.get::<_, String>(9)?,
                }))
            })
            .ok()
            .map(|rows| rows.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();

    let device_id = get_cfg(&conn, "device_id", "");
    let therapist_name = get_cfg(&conn, "therapist_name", "");
    let verify_pub = get_cfg(&conn, "verify_pub_hex", "");
    let encrypt_pub = get_cfg(&conn, "encrypt_pub_hex", "");
    let boss_verify = get_cfg(&conn, "boss_verify_pub_key", "");
    let boss_encrypt = get_cfg(&conn, "boss_encrypt_pub_key", "");
    let boss_paired = !boss_verify.is_empty() && !boss_encrypt.is_empty();

    let pairing_payload = json!({
        "type": "P2PServiceApp-Therapist-Pairing-v2.1",
        "device_id": device_id,
        "display_name": therapist_name,
        "role": "THERAPIST",
        "verify_pub_key": verify_pub,
        "encrypt_pub_key": encrypt_pub,
    });
    let pairing_json = serde_json::to_string(&pairing_payload).unwrap_or_default();

    let total_revenue: i64 = records
        .iter()
        .filter_map(|r| r["custom_price_cents"].as_i64())
        .sum();
    let total_commission: i64 = records
        .iter()
        .filter_map(|r| r["estimated_commission_cents"].as_i64())
        .sum();
    let total_settled: i64 = receipts
        .iter()
        .filter_map(|rc| rc["amount_settled_cents"].as_i64())
        .sum();
    let latest_settled_seq: i64 = receipts
        .iter()
        .filter_map(|rc| rc["up_to_seq_no"].as_i64())
        .max()
        .unwrap_or(0);
    let latest_settled_balance: i64 = receipts
        .first()
        .and_then(|rc| rc["settled_balance_cents"].as_i64())
        .unwrap_or(0);
    let comm_after: i64 = records
        .iter()
        .filter(|r| r["seq_no"].as_i64().unwrap_or(0) > latest_settled_seq)
        .filter_map(|r| r["estimated_commission_cents"].as_i64())
        .sum();

    Json(json!({
        "profile": {
            "device_id": device_id,
            "therapist_name": therapist_name,
            "verify_pub_key": verify_pub,
            "encrypt_pub_key": encrypt_pub,
            "relay_url": get_cfg(&conn, "relay_url", ""),
            "relay_verify_pub_key": get_cfg(&conn, "relay_verify_pub_key", ""),
            "boss_verify_pub_key": boss_verify,
            "boss_encrypt_pub_key": boss_encrypt,
            "boss_paired": boss_paired,
            "relay_url_locked": boss_paired || !get_cfg(&conn, "relay_verify_pub_key", "").is_empty(),
            "catalog_version": get_cfg(&conn, "catalog_version", "0").parse::<i64>().unwrap_or(0),
            "clock_offset": get_cfg(&conn, "clock_offset", "0").parse::<i64>().unwrap_or(0),
            "can_change_device_id": records.is_empty(),
            "boss_whatsapp": boss_whatsapp,
            "boss_wechat": boss_wechat,
            "shop_name": shop_name_cur,
            "preferred_notify_channel": preferred_notify_channel,
            "engine": "rust-core-2.1"
        },
        "pairing": {
            "payload": pairing_payload,
            "json": pairing_json,
            "qr_svg": make_qr_svg(&pairing_json)
        },
        "summary": {
            "total_records": records.len(),
            "pending_upload": records.iter().filter(|r| !r["is_relayed"].as_bool().unwrap_or(false)).count(),
            "queued_count": records.iter().filter(|r| r["relay_status"] == "queued").count(),
            "acked_count": records.iter().filter(|r| r["relay_status"] == "acked").count(),
            "total_revenue_cents": total_revenue,
            "total_commission_cents": total_commission,
            "total_settled_cents": total_settled,
            "latest_settled_seq_no": latest_settled_seq,
            "estimated_outstanding_cents": latest_settled_balance + comm_after,
        },
        "catalog": catalog,
        "records": records,
        "receipts": receipts,
    }))
    .into_response()
}

async fn update_profile(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProfileUpdateReq>,
) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Some(dev_id) = req.device_id {
        let dev_clean = dev_id.trim();
        if !is_safe_id(dev_clean) {
            return json_err(
                StatusCode::BAD_REQUEST,
                "device_id may only contain letters, numbers, '.', '_', and '-'",
            );
        }
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM local_records", [], |r| r.get(0))
            .unwrap_or(0);
        if count > 0 && dev_clean != get_cfg(&conn, "device_id", "") {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Cannot change device_id after records exist (hash chain bound)",
            );
        }
        let _ = set_cfg(&conn, "device_id", dev_clean);
    }
    if let Some(name) = req.therapist_name {
        let _ = set_cfg(&conn, "therapist_name", name.trim());
    }
    if let Some(url) = req.relay_url {
        let new_url = url.trim().trim_end_matches('/');
        let cur_url = get_cfg(&conn, "relay_url", "");
        let is_locked = (!get_cfg(&conn, "boss_verify_pub_key", "").is_empty()
            && !get_cfg(&conn, "boss_encrypt_pub_key", "").is_empty())
            || !get_cfg(&conn, "relay_verify_pub_key", "").is_empty();
        if is_locked && new_url != cur_url.trim().trim_end_matches('/') && !req.allow_relay_url_change {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Node R address is locked after pairing. Re-pair via QR or use Advanced Unlock.",
            );
        }
        let _ = set_cfg(&conn, "relay_url", new_url);
    }
    if let Some(wa) = req.boss_whatsapp {
        let _ = set_cfg(&conn, "boss_whatsapp", wa.trim());
    }
    if let Some(wc) = req.boss_wechat {
        let _ = set_cfg(&conn, "boss_wechat", wc.trim());
    }
    if let Some(ch) = req.preferred_notify_channel {
        let up = ch.trim().to_ascii_uppercase();
        if matches!(up.as_str(), "WHATSAPP" | "WECHAT" | "BOTH") {
            let _ = set_cfg(&conn, "preferred_notify_channel", &up);
        }
    }
    Json(json!({ "status": "success" })).into_response()
}

async fn import_boss_pairing(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportBossPairingReq>,
) -> Response {
    let bv = match validate_ed25519_pub_hex(&req.boss_verify_pub_key) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let be = match validate_x25519_pub_hex(&req.boss_encrypt_pub_key) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let _ = set_cfg(&conn, "boss_verify_pub_key", &bv);
    let _ = set_cfg(&conn, "boss_encrypt_pub_key", &be);
    if let Some(url) = req.relay_url {
        if !url.trim().is_empty() {
            let _ = set_cfg(&conn, "relay_url", url.trim().trim_end_matches('/'));
        }
    }
    if let Some(rp) = req.relay_verify_pub_key {
        if !rp.trim().is_empty() {
            let _ = set_cfg(&conn, "relay_verify_pub_key", &rp.trim().to_ascii_lowercase());
        }
    }
    Json(json!({ "status": "success" })).into_response()
}

async fn claim_relay_pairing(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ClaimRelayPairingReq>,
) -> Response {
    let mut relay_url = req.relay_url.unwrap_or_default().trim().trim_end_matches('/').to_string();
    let mut pair_token = req.pair_token.unwrap_or_default().trim().to_string();
    let mut qr_relay_pub = req.relay_verify_pub_key.unwrap_or_default().trim().to_ascii_lowercase();
    let mut qr_boss_vp = req.boss_verify_pub_key.unwrap_or_default().trim().to_ascii_lowercase();
    let mut qr_boss_ep = req.boss_encrypt_pub_key.unwrap_or_default().trim().to_ascii_lowercase();

    if let Some(ref raw) = req.qr_json {
        let parsed: Value = match serde_json::from_str::<Value>(raw) {
            Ok(v) if v.is_object() => v,
            _ => return json_err(StatusCode::BAD_REQUEST, "Invalid pairing QR JSON"),
        };
        if let Some(r) = parsed["role"].as_str() {
            if !r.eq_ignore_ascii_case("THERAPIST") {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "This QR is for Boss, please scan the Therapist QR",
                );
            }
        }
        if let Some(u) = parsed["relay_url"].as_str() {
            relay_url = u.trim().trim_end_matches('/').to_string();
        }
        if let Some(t) = parsed["pair_token"].as_str() {
            pair_token = t.trim().to_string();
        }
        if let Some(rp) = parsed["relay_verify_pub_key"].as_str() {
            qr_relay_pub = rp.trim().to_ascii_lowercase();
        }
        if let Some(bv) = parsed["boss_verify_pub_key"].as_str() {
            qr_boss_vp = bv.trim().to_ascii_lowercase();
        }
        if let Some(be) = parsed["boss_encrypt_pub_key"].as_str() {
            qr_boss_ep = be.trim().to_ascii_lowercase();
        }
    }

    if relay_url.is_empty() || pair_token.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "relay_url and pair_token are required");
    }

    let (dev_id, t_name, v_pub, e_pub) = {
        let conn = match open_conn(&state.settings.db_path) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        (
            get_cfg(&conn, "device_id", ""),
            get_cfg(&conn, "therapist_name", ""),
            get_cfg(&conn, "verify_pub_hex", ""),
            get_cfg(&conn, "encrypt_pub_hex", ""),
        )
    };

    let resp = match state
        .http
        .post(format!("{relay_url}/api/v2/pairing/claim"))
        .json(&json!({
            "pair_token": pair_token,
            "device_id": dev_id,
            "display_name": t_name,
            "verify_pub_key": v_pub,
            "encrypt_pub_key": e_pub,
        }))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, format!("Cannot reach Node R: {e}")),
    };

    let status = resp.status();
    if !status.is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return json_err(
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_REQUEST),
            format!("Node R rejected pairing: {txt}"),
        );
    }
    let data: Value = resp.json().await.unwrap_or_default();
    let relay_pub = data["relay_verify_pub_key"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or(qr_relay_pub);
    let boss_vp = data["boss_verify_pub_key"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or(qr_boss_vp);
    let boss_ep = data["boss_encrypt_pub_key"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or(qr_boss_ep);

    if let Ok(conn) = open_conn(&state.settings.db_path) {
        let _ = set_cfg(&conn, "relay_url", &relay_url);
        if !relay_pub.is_empty() {
            let _ = set_cfg(&conn, "relay_verify_pub_key", &relay_pub);
        }
        if boss_vp.len() == 64 {
            let _ = set_cfg(&conn, "boss_verify_pub_key", &boss_vp);
        }
        if boss_ep.len() == 64 {
            let _ = set_cfg(&conn, "boss_encrypt_pub_key", &boss_ep);
        }
    }

    Json(json!({
        "status": "success",
        "relay_url": relay_url,
        "device_id": dev_id,
        "boss_paired": boss_vp.len() == 64 && boss_ep.len() == 64,
        "shop_name": data["shop_name"].as_str().unwrap_or(""),
    }))
    .into_response()
}

async fn create_record(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateRecordReq>,
) -> Response {
    let rec_type = req.record_type.to_ascii_uppercase();
    if rec_type != "SERVICE" && rec_type != "REVERSAL" {
        return json_err(StatusCode::BAD_REQUEST, "record_type must be SERVICE or REVERSAL");
    }

    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let boss_enc_pub = get_cfg(&conn, "boss_encrypt_pub_key", "");
    if boss_enc_pub.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Boss public key not paired yet. Please pair with Boss in Setup tab first.",
        );
    }

    let device_id = get_cfg(&conn, "device_id", "");
    let sign_sk = get_cfg(&conn, "sign_sk_hex", "");
    let catalog_version = get_cfg(&conn, "catalog_version", "0")
        .parse::<i64>()
        .unwrap_or(0);

    let (price_cents, reversal_target) = if rec_type == "SERVICE" {
        if req.custom_price_cents <= 0 {
            return json_err(StatusCode::BAD_REQUEST, "Service price must be positive integer cents");
        }
        (req.custom_price_cents, None)
    } else {
        let Some(target_id) = req.reversal_target_id.clone() else {
            return json_err(StatusCode::BAD_REQUEST, "Reversal requires reversal_target_id");
        };
        let target: Option<(String, i64)> = conn
            .query_row(
                "SELECT record_type, custom_price_cents FROM local_records WHERE record_id = ?1",
                params![target_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or(None);
        let Some((t_type, t_price)) = target else {
            return json_err(StatusCode::NOT_FOUND, "Target record not found locally");
        };
        if t_type != "SERVICE" {
            return json_err(StatusCode::BAD_REQUEST, "Cannot reverse a reversal record");
        }
        let p = if req.custom_price_cents == 0 {
            -t_price.abs()
        } else {
            -req.custom_price_cents.abs()
        };
        (p, Some(target_id))
    };

    let est_comm = if let Some(c) = req.estimated_commission_cents {
        if rec_type == "REVERSAL" && c > 0 {
            -c
        } else {
            c
        }
    } else {
        let cat_rule: Option<(String, i64)> = req
            .service_id
            .as_deref()
            .and_then(|sid| {
                conn.query_row(
                    "SELECT commission_type, commission_value FROM local_catalog WHERE service_id = ?1",
                    params![sid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .ok()
                .flatten()
            });
        match cat_rule {
            Some((ctype, cval)) => calculate_commission_cents(price_cents, &ctype, cval).unwrap_or(0),
            None => calculate_commission_cents(price_cents, "PERCENTAGE_BPS", 3000).unwrap_or(0),
        }
    };

    let _ = conn.execute_batch("BEGIN IMMEDIATE");
    let last: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq_no, record_hash FROM local_records ORDER BY seq_no DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .unwrap_or(None);
    let seq_no = last.as_ref().map(|(s, _)| s + 1).unwrap_or(1);
    let prev_hash = last
        .map(|(_, h)| h)
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let short_uid = Uuid::new_v4().simple().to_string()[..6].to_ascii_uppercase();
    let record_id = format!("REC-{device_id}-{seq_no:05}-{short_uid}");
    let now_iso = req
        .client_timestamp
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    let confirmed_at: Option<String> = if req.customer_confirmed {
        Some(now_iso.clone())
    } else {
        None
    };
    let svc_id = req.service_id.unwrap_or_default();
    let pm_clean = {
        let s = req.payment_method.trim().to_ascii_uppercase();
        if s.is_empty() { "CASH".to_string() } else { s.chars().take(24).collect() }
    };

    let payload = json!({
        "record_id": record_id,
        "device_id": device_id,
        "seq_no": seq_no,
        "prev_hash": prev_hash,
        "catalog_version": catalog_version,
        "record_type": rec_type,
        "reversal_target_id": reversal_target,
        "service_id": svc_id,
        "service_name": req.service_name.trim(),
        "duration_minutes": req.duration_minutes,
        "custom_price_cents": price_cents,
        "estimated_commission_cents": est_comm,
        "payment_method": pm_clean,
        "note": req.note.trim(),
        "client_timestamp": now_iso,
        "customer_confirmed_at": confirmed_at,
    });

    let sealed = match seal_envelope(&payload, &sign_sk, &boss_enc_pub, &device_id, &record_id) {
        Ok(s) => s,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            return json_err(StatusCode::BAD_REQUEST, e.to_string());
        }
    };

    if let Err(e) = conn.execute(
        "INSERT INTO local_records (
            record_id, seq_no, prev_hash, record_hash, catalog_version,
            record_type, reversal_target_id, service_id, service_name,
            duration_minutes, custom_price_cents, estimated_commission_cents,
            payment_method, note, client_timestamp, customer_confirmed_at,
            canonical_bytes, encrypted_envelope, is_relayed, relay_status
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,0,'local')",
        params![
            record_id,
            seq_no,
            prev_hash,
            sealed.payload_hash_hex,
            catalog_version,
            rec_type,
            reversal_target,
            svc_id,
            req.service_name.trim(),
            req.duration_minutes,
            price_cents,
            est_comm,
            pm_clean,
            req.note.trim(),
            now_iso,
            confirmed_at,
            sealed.canonical_bytes,
            sealed.envelope_bytes,
        ],
    ) {
        let _ = conn.execute_batch("ROLLBACK");
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let _ = conn.execute_batch("COMMIT");

    let boss_wa = get_cfg(&conn, "boss_whatsapp", "");
    let boss_wc = get_cfg(&conn, "boss_wechat", "");
    let shop_name_cur = get_cfg(&conn, "shop_name", "");
    let t_name = get_cfg(&conn, "therapist_name", &device_id);
    let (vcode, rmsg, wa_url) = build_dual_receipt(
        &record_id,
        seq_no,
        &sealed.payload_hash_hex,
        &rec_type,
        req.service_name.trim(),
        price_cents,
        &pm_clean,
        req.note.trim(),
        &now_iso,
        &t_name,
        &device_id,
        &boss_wa,
        &shop_name_cur,
    );

    Json(json!({
        "status": "success",
        "record_id": record_id,
        "seq_no": seq_no,
        "record_hash": sealed.payload_hash_hex,
        "verify_code": vcode,
        "payment_method": pm_clean,
        "estimated_commission_cents": est_comm,
        "receipt_message": rmsg,
        "whatsapp_url": wa_url,
        "boss_whatsapp": boss_wa,
        "boss_wechat": boss_wc,
    }))
    .into_response()
}

async fn mark_notify_sent(
    State(state): State<Arc<AppState>>,
    AxumPath(record_id): AxumPath<String>,
    Json(req): Json<MarkNotifySentReq>,
) -> Response {
    let ch = req.channel.trim().to_ascii_uppercase();
    if !matches!(ch.as_str(), "WHATSAPP" | "WECHAT" | "SHARE") {
        return json_err(StatusCode::BAD_REQUEST, "channel must be WHATSAPP, WECHAT, or SHARE");
    }
    let now_iso = Utc::now().to_rfc3339();
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let updated = conn
        .execute(
            "UPDATE local_records SET receipt_sent_channel = ?1, receipt_sent_at = ?2 WHERE record_id = ?3",
            params![ch, now_iso, record_id],
        )
        .unwrap_or(0);
    if updated == 0 {
        return json_err(StatusCode::NOT_FOUND, "Record not found");
    }
    Json(json!({
        "status": "success",
        "record_id": record_id,
        "channel": ch,
        "sent_at": now_iso,
    }))
    .into_response()
}

async fn probe_relay(State(state): State<Arc<AppState>>) -> Response {
    let relay_url = match open_conn(&state.settings.db_path) {
        Ok(c) => get_cfg(&c, "relay_url", "").trim_end_matches('/').to_string(),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let t0 = Instant::now();
    match state.http.get(format!("{relay_url}/api/v2/health")).send().await {
        Ok(resp) if resp.status().is_success() => {
            let latency_ms = t0.elapsed().as_millis() as i64;
            let data: Value = resp.json().await.unwrap_or_default();
            let sts = data["server_unix_ts"].as_i64().unwrap_or_else(unix_now);
            let offset = sts - unix_now();
            let rpub = data["relay_verify_pub_key"].as_str().unwrap_or("").to_string();
            if let Ok(conn) = open_conn(&state.settings.db_path) {
                let _ = set_cfg(&conn, "clock_offset", &offset.to_string());
                if get_cfg(&conn, "relay_verify_pub_key", "").is_empty() && !rpub.is_empty() {
                    let _ = set_cfg(&conn, "relay_verify_pub_key", &rpub);
                }
            }
            Json(json!({
                "reachable": true,
                "relay_url": relay_url,
                "latency_ms": latency_ms,
                "server_unix_ts": sts,
                "clock_offset": offset,
                "relay_verify_pub_key": rpub,
            }))
            .into_response()
        }
        Ok(resp) => Json(json!({
            "reachable": false,
            "relay_url": relay_url,
            "error": format!("HTTP {}", resp.status())
        }))
        .into_response(),
        Err(e) => Json(json!({
            "reachable": false,
            "relay_url": relay_url,
            "error": e.to_string()
        }))
        .into_response(),
    }
}

async fn sync_with_relay(State(state): State<Arc<AppState>>) -> Response {
    let db = &state.settings.db_path;
    let (relay_url, device_id, enc_sk, boss_verify_pub, mut pinned_relay_pub) = {
        let conn = match open_conn(db) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        (
            get_cfg(&conn, "relay_url", "").trim_end_matches('/').to_string(),
            get_cfg(&conn, "device_id", ""),
            get_cfg(&conn, "encrypt_sk_hex", ""),
            get_cfg(&conn, "boss_verify_pub_key", ""),
            get_cfg(&conn, "relay_verify_pub_key", ""),
        )
    };

    let mut uploaded = 0i64;
    let mut acked_updates = 0i64;
    let mut catalog_updated = false;
    let mut receipts_synced = 0i64;
    let mut warnings: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    // 1. Health check & clock offset
    let h_resp = match state.http.get(format!("{relay_url}/api/v2/health")).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return json_err(StatusCode::BAD_GATEWAY, format!("Node R health failed: {}", r.status())),
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, format!("Cannot reach Node R: {e}")),
    };
    let h_data: Value = h_resp.json().await.unwrap_or_default();
    let clock_offset = h_data["server_unix_ts"].as_i64().unwrap_or_else(unix_now) - unix_now();
    if let Ok(conn) = open_conn(db) {
        let _ = set_cfg(&conn, "clock_offset", &clock_offset.to_string());
        let live_pub = h_data["relay_verify_pub_key"].as_str().unwrap_or("");
        if !live_pub.is_empty() {
            if pinned_relay_pub.is_empty() {
                let _ = set_cfg(&conn, "relay_verify_pub_key", live_pub);
                pinned_relay_pub = live_pub.to_string();
            } else if pinned_relay_pub != live_pub {
                warnings.push("Node R relay_verify_pub_key mismatch with pinned key".into());
            }
        }
    }

    // 2. Upload pending local records
    let pending: Vec<(String, Vec<u8>)> = open_conn(db)
        .ok()
        .and_then(|conn| {
            conn.prepare("SELECT record_id, encrypted_envelope FROM local_records WHERE is_relayed = 0 ORDER BY seq_no ASC")
                .ok()
                .and_then(|mut s| {
                    s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                        .ok()
                        .map(|rows| rows.filter_map(|x| x.ok()).collect())
                })
        })
        .unwrap_or_default();

    for (rec_id, env_bytes) in pending {
        let body = serde_json::to_vec(&json!({
            "client_record_id": rec_id,
            "encrypted_envelope": B64.encode(&env_bytes),
        }))
        .unwrap_or_default();
        match signed_relay_request(&state.http, db, reqwest::Method::POST, "/api/v2/uplink/records", "", body).await {
            Ok(resp) if resp.status().is_success() => {
                let data: Value = resp.json().await.unwrap_or_default();
                let relay_id = data["relay_id"].as_i64().unwrap_or(0);
                let relay_sig = data["relay_sig"].as_str().unwrap_or("").to_string();
                let rec_at = data["relay_received_at"].as_str().unwrap_or("").to_string();
                if !pinned_relay_pub.is_empty() && !relay_sig.is_empty()
                    && !verify_relay_receipt(&pinned_relay_pub, &rec_id, &env_bytes, &rec_at, &relay_sig)
                {
                    warnings.push(format!("Invalid relay_sig on {rec_id}"));
                }
                if let Ok(conn) = open_conn(db) {
                    let _ = conn.execute(
                        "UPDATE local_records SET is_relayed = 1, relay_id = ?1, relay_status = 'queued', relay_received_at = ?2, relay_receipt_sig = ?3 WHERE record_id = ?4",
                        params![relay_id, rec_at, relay_sig, rec_id],
                    );
                }
                uploaded += 1;
            }
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                errors.push(format!("Upload {rec_id} failed ({status}): {text}"));
                if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
                    break;
                }
            }
            Err(e) => {
                errors.push(format!("Upload {rec_id} failed: {e}"));
                break;
            }
        }
    }

    // 3. Poll delivery status for queued records
    let queued_ids: Vec<String> = open_conn(db)
        .ok()
        .and_then(|conn| {
            conn.prepare("SELECT record_id FROM local_records WHERE relay_status = 'queued' ORDER BY seq_no ASC")
                .ok()
                .and_then(|mut s| {
                    s.query_map([], |r| r.get::<_, String>(0))
                        .ok()
                        .map(|rows| rows.filter_map(|x| x.ok()).collect())
                })
        })
        .unwrap_or_default();

    for rec_id in queued_ids {
        if let Ok(resp) = signed_relay_request(
            &state.http,
            db,
            reqwest::Method::GET,
            "/api/v2/uplink/status",
            &format!("?client_record_id={rec_id}"),
            vec![],
        )
        .await
        {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<Value>().await {
                    if v["state"] == "acked" {
                        if let Ok(conn) = open_conn(db) {
                            let _ = conn.execute(
                                "UPDATE local_records SET relay_status = 'acked' WHERE record_id = ?1",
                                params![rec_id],
                            );
                        }
                        acked_updates += 1;
                    }
                }
            }
        }
    }

    // 4. Downlink sync (Catalog + Personal Encrypted Receipts)
    let mut cur_cat_ver: i64 = open_conn(db)
        .map(|c| get_cfg(&c, "catalog_version", "0").parse::<i64>().unwrap_or(0))
        .unwrap_or(0);

    match signed_relay_request(
        &state.http,
        db,
        reqwest::Method::GET,
        "/api/v2/downlink/sync",
        &format!("?catalog_ver={cur_cat_ver}"),
        vec![],
    )
    .await
    {
        Ok(resp) if resp.status().is_success() => {
            let dl: Value = resp.json().await.unwrap_or_default();
            if let Some(cat_upd) = dl.get("catalog_update").filter(|v| !v.is_null()) {
                let p_json = cat_upd["payload_json"].as_str().unwrap_or("");
                let b_sig = cat_upd["boss_signature"].as_str().unwrap_or("");
                if boss_verify_pub.is_empty() {
                    errors.push("Rejected catalog update: Boss public key not paired (fail-closed)".into());
                } else if !ed25519_verify_hex(&boss_verify_pub, p_json.as_bytes(), b_sig) {
                    errors.push("Rejected catalog update: invalid Boss signature".into());
                } else if let Ok(cat_obj) = serde_json::from_str::<Value>(p_json) {
                    let new_ver = cat_upd["version"].as_i64().unwrap_or(cur_cat_ver + 1);
                    if let Ok(conn) = open_conn(db) {
                        let _ = conn.execute("DELETE FROM local_catalog", []);
                        if let Some(svcs) = cat_obj["services"].as_array() {
                            for svc in svcs {
                                let _ = conn.execute(
                                    "INSERT INTO local_catalog (service_id, name, default_duration, suggested_price_cents, commission_type, commission_value, is_active, catalog_version)
                                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                                    params![
                                        svc["service_id"].as_str().unwrap_or(""),
                                        svc["name"].as_str().unwrap_or(""),
                                        svc["default_duration"].as_i64().unwrap_or(60),
                                        svc["suggested_price_cents"].as_i64().unwrap_or(0),
                                        svc["commission_type"].as_str().unwrap_or("PERCENTAGE_BPS"),
                                        svc["commission_value"].as_i64().unwrap_or(3000),
                                        if svc["is_active"].as_bool().unwrap_or(true) { 1 } else { 0 },
                                        new_ver
                                    ],
                                );
                            }
                        }
                        let _ = set_cfg(&conn, "catalog_version", &new_ver.to_string());
                        if let Some(wa) = cat_obj["boss_whatsapp"].as_str().filter(|s| !s.trim().is_empty()) {
                            let _ = set_cfg(&conn, "boss_whatsapp", wa.trim());
                        }
                        if let Some(wc) = cat_obj["boss_wechat"].as_str().filter(|s| !s.trim().is_empty()) {
                            let _ = set_cfg(&conn, "boss_wechat", wc.trim());
                        }
                        if let Some(sn) = cat_obj["shop_name"].as_str().filter(|s| !s.trim().is_empty()) {
                            let _ = set_cfg(&conn, "shop_name", sn.trim());
                        }
                        catalog_updated = true;
                        cur_cat_ver = new_ver;
                    }
                }
            }

            let mut ack_rcpt_ids: Vec<String> = Vec::new();
            if let Some(items) = dl["my_receipts"].as_array() {
                for item in items {
                    let rc_id = item["receipt_id"].as_str().unwrap_or("").to_string();
                    if boss_verify_pub.is_empty() {
                        warnings.push(format!("Skipped receipt {rc_id}: Boss key not paired"));
                        continue;
                    }
                    let Ok(enc_bytes) = B64.decode(item["encrypted_receipt"].as_str().unwrap_or("")) else {
                        errors.push(format!("Corrupt receipt base64 {rc_id}"));
                        continue;
                    };
                    match open_envelope(
                        &enc_bytes,
                        &enc_sk,
                        &boss_verify_pub,
                        &device_id,
                        &rc_id,
                        "target_device_id",
                        "receipt_id",
                    ) {
                        Ok(opened) => {
                            let p = opened.payload;
                            if let Ok(conn) = open_conn(db) {
                                let _ = conn.execute(
                                    "INSERT OR IGNORE INTO settlement_receipts (
                                        receipt_id, up_to_seq_no, period_start, period_end,
                                        amount_settled_cents, settled_balance_cents,
                                        payment_method, note, boss_signature, settled_at
                                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                                    params![
                                        p["receipt_id"].as_str().unwrap_or(&rc_id),
                                        p["up_to_seq_no"].as_i64().unwrap_or(0),
                                        p["period_start"].as_str().unwrap_or(""),
                                        p["period_end"].as_str().unwrap_or(""),
                                        p["amount_settled_cents"].as_i64().unwrap_or(0),
                                        p["settled_balance_cents"].as_i64().unwrap_or(0),
                                        p["payment_method"].as_str().unwrap_or("CASH"),
                                        p["note"].as_str().unwrap_or(""),
                                        opened.sender_signature_hex,
                                        p["settled_at"].as_str().unwrap_or(""),
                                    ],
                                );
                            }
                            ack_rcpt_ids.push(rc_id);
                            receipts_synced += 1;
                        }
                        Err(e) => errors.push(format!("Receipt {rc_id} failed verification: {e}")),
                    }
                }
            }

            if !ack_rcpt_ids.is_empty() {
                let ack_body = serde_json::to_vec(&json!({ "receipt_ids": ack_rcpt_ids })).unwrap_or_default();
                let _ = signed_relay_request(&state.http, db, reqwest::Method::POST, "/api/v2/downlink/ack", "", ack_body).await;
            }
        }
        Ok(resp) => {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            errors.push(format!("Downlink sync failed ({status}): {text}"));
        }
        Err(e) => errors.push(format!("Downlink sync failed: {e}")),
    }

    Json(json!({
        "status": if errors.is_empty() { "success" } else { "partial" },
        "uploaded": uploaded,
        "acked_updates": acked_updates,
        "catalog_updated": catalog_updated,
        "catalog_version": cur_cat_ver,
        "receipts_synced": receipts_synced,
        "clock_offset": clock_offset,
        "warnings": warnings,
        "errors": errors,
    }))
    .into_response()
}

pub fn create_router(settings: NodeASettings) -> Router {
    let _ = init_db(&settings);
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("reqwest client");
    let state = Arc::new(AppState { settings, http });

    Router::new()
        .route("/", get(serve_index))
        .route("/static/styles.css", get(serve_css))
        .route("/static/app.js", get(serve_js))
        .route("/static/manifest.json", get(serve_manifest))
        .route("/api/node-a/state", get(get_state))
        .route("/api/node-a/config/profile", post(update_profile))
        .route("/api/node-a/pairing/import-boss", post(import_boss_pairing))
        .route("/api/node-a/pairing/claim-relay", post(claim_relay_pairing))
        .route("/api/node-a/records", post(create_record))
        .route("/api/node-a/records/:record_id/notify-sent", post(mark_notify_sent))
        .route("/api/node-a/health-relay", get(probe_relay))
        .route("/api/node-a/sync", post(sync_with_relay))
        .with_state(state)
}

pub async fn serve(settings: NodeASettings) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    init_db(&settings)?;
    let addr: SocketAddr = format!("{}:{}", settings.host, settings.port).parse()?;
    tracing::info!("Node A (Rust Core) listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, create_router(settings)).await?;
    Ok(())
}
