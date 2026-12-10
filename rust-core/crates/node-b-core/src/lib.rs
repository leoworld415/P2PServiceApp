//! Node B — Lightweight Native Rust Boss Authority & Audit Site (SSD v2.1).
//!
//! Embeds `node-b/static/*` directly into the executable and implements the full
//! SSD v2.1 SQLite WAL schema, BIP-39 HKDF recovery, ordered hash-chain anti-cheat
//! audit engine, encrypted settlements, signed catalog, analytics, and `.p2pbackup`.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Duration, Timelike, Utc};
use p2p_crypto::{
    calculate_commission_cents, decrypt_backup_snapshot, derive_boss_keys_from_mnemonic,
    ed25519_sign_hex, encrypt_backup_snapshot, generate_boss_mnemonic, hash_pin, is_safe_id,
    jcs_canonicalize, make_qr_svg, open_envelope, seal_envelope, sign_http_request,
    validate_ed25519_pub_hex, validate_x25519_pub_hex, verify_pin, verify_relay_receipt,
    GENESIS_HASH,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("../../../../node-b/static/index.html");
const STYLES_CSS: &str = include_str!("../../../../node-b/static/styles.css");
const APP_JS: &str = include_str!("../../../../node-b/static/app.js");
const MANIFEST_JSON: &str = include_str!("../../../../node-b/static/manifest.json");

const DEFAULT_STARTER_CATALOG: &[(&str, &str, i64, i64, &str, i64)] = &[
    ("SVC-BODY-60", "全身指壓按摩 / Full Body Massage (60m)", 60, 12000, "PERCENTAGE_BPS", 3500),
    ("SVC-OIL-90", "精油舒壓療程 / Aroma Oil Therapy (90m)", 90, 18000, "PERCENTAGE_BPS", 4000),
    ("SVC-FOOT-45", "足底反射調理 / Foot Reflexology (45m)", 45, 7500, "PERCENTAGE_BPS", 3500),
    ("SVC-NECK-30", "肩頸深層放鬆 / Neck & Shoulder Relief (30m)", 30, 5500, "FIXED_CENTS", 2000),
];

#[derive(Debug, Clone)]
pub struct NodeBSettings {
    pub db_path: String,
    pub host: String,
    pub port: u16,
    pub default_device_id: String,
    pub default_shop_name: String,
    pub default_relay_url: String,
    pub force_relay_url: bool,
    pub boss_pin: Option<String>,
    pub clock_skew_record_threshold_sec: i64,
    pub relay_clock_anomaly_threshold_sec: i64,
}

impl Default for NodeBSettings {
    fn default() -> Self {
        Self::from_env()
    }
}

impl NodeBSettings {
    pub fn from_env() -> Self {
        Self {
            db_path: env_str("NODE_B_DB", "data/node_b.db"),
            host: env_str("NODE_B_HOST", "0.0.0.0"),
            port: env_u16("NODE_B_PORT", 8002),
            default_device_id: env_str("NODE_B_DEVICE_ID", "BOSS_01"),
            default_shop_name: env_str("NODE_B_SHOP_NAME", "禪意養生館 · Zen Salon"),
            default_relay_url: env_str("NODE_R_URL", "http://192.168.1.10:8000"),
            force_relay_url: false,
            boss_pin: std::env::var("NODE_B_PIN").ok().filter(|v| !v.trim().is_empty()),
            clock_skew_record_threshold_sec: 600,
            relay_clock_anomaly_threshold_sec: 120,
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

fn apply_boss_keys(conn: &Connection, phrase: &str) -> Result<(), String> {
    let keys = derive_boss_keys_from_mnemonic(phrase).map_err(|e| e.to_string())?;
    set_cfg(conn, "mnemonic", &keys.mnemonic).map_err(|e| e.to_string())?;
    set_cfg(conn, "sign_sk_hex", &keys.sign_sk_hex).map_err(|e| e.to_string())?;
    set_cfg(conn, "verify_pub_hex", &keys.verify_pub_hex).map_err(|e| e.to_string())?;
    set_cfg(conn, "encrypt_sk_hex", &keys.encrypt_sk_hex).map_err(|e| e.to_string())?;
    set_cfg(conn, "encrypt_pub_hex", &keys.encrypt_pub_hex).map_err(|e| e.to_string())?;
    set_cfg(conn, "backup_key_hex", &keys.backup_key_hex).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn init_db(settings: &NodeBSettings) -> rusqlite::Result<()> {
    let conn = open_conn(&settings.db_path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS node_config (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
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
        );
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
        );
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
        );
        CREATE TABLE IF NOT EXISTS catalog_items (
            service_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            default_duration INTEGER NOT NULL,
            suggested_price_cents INTEGER NOT NULL,
            commission_type TEXT NOT NULL,
            commission_value INTEGER NOT NULL,
            is_active INTEGER DEFAULT 1,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );",
    )?;

    ensure_column(&conn, "master_ledger", "payment_method", "TEXT DEFAULT 'CASH'")?;
    ensure_column(&conn, "master_ledger", "dual_reconciled_at", "TEXT")?;
    ensure_column(&conn, "master_ledger", "dual_reconciled_channel", "TEXT DEFAULT ''")?;
    ensure_column(&conn, "master_ledger", "dual_reconcile_note", "TEXT DEFAULT ''")?;

    if get_cfg(&conn, "mnemonic", "").is_empty() {
        let phrase = generate_boss_mnemonic();
        let _ = apply_boss_keys(&conn, &phrase);
        set_cfg(&conn, "boss_device_id", &settings.default_device_id)?;
        set_cfg(&conn, "shop_name", &settings.default_shop_name)?;
        set_cfg(&conn, "relay_url", settings.default_relay_url.trim_end_matches('/'))?;
        set_cfg(&conn, "relay_verify_pub_key", "")?;
        set_cfg(&conn, "clock_offset", "0")?;
        set_cfg(&conn, "relay_clock_anomaly", "0")?;
        set_cfg(&conn, "catalog_version", "0")?;
    } else if settings.force_relay_url && !settings.default_relay_url.is_empty() {
        set_cfg(&conn, "relay_url", settings.default_relay_url.trim_end_matches('/'))?;
    }

    if let Some(ref pin) = settings.boss_pin {
        if !pin.trim().is_empty() {
            set_cfg(&conn, "boss_pin_hash", &hash_pin(pin.trim()))?;
        }
    }

    let cat_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM catalog_items", [], |r| r.get(0))
        .unwrap_or(0);
    if cat_count == 0 {
        for (sid, name, dur, price, ctype, cval) in DEFAULT_STARTER_CATALOG {
            conn.execute(
                "INSERT OR IGNORE INTO catalog_items (service_id, name, default_duration, suggested_price_cents, commission_type, commission_value, is_active)
                 VALUES (?1,?2,?3,?4,?5,?6,1)",
                params![sid, name, dur, price, ctype, cval],
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Ordered Anti-Cheat Audit Engine (SSD v2.1 §3.4 & §8)
// ---------------------------------------------------------------------------

fn parse_iso_unix(iso: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(iso).ok().map(|dt| dt.timestamp())
}

pub fn recompute_audit_for_device(
    conn: &Connection,
    device_id: &str,
    clock_skew_threshold: i64,
) -> (i64, String, usize) {
    struct Row {
        record_id: String,
        seq_no: i64,
        prev_hash: String,
        record_hash: String,
        record_type: String,
        reversal_target_id: Option<String>,
        custom_price_cents: i64,
        client_timestamp: String,
        relay_received_at: String,
    }

    let rows: Vec<Row> = conn
        .prepare(
            "SELECT record_id, seq_no, prev_hash, record_hash, record_type, reversal_target_id,
                    custom_price_cents, client_timestamp, relay_received_at
             FROM master_ledger WHERE device_id = ?1 ORDER BY seq_no ASC",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map(params![device_id], |r| {
                Ok(Row {
                    record_id: r.get(0)?,
                    seq_no: r.get(1)?,
                    prev_hash: r.get(2)?,
                    record_hash: r.get(3)?,
                    record_type: r.get(4)?,
                    reversal_target_id: r.get(5)?,
                    custom_price_cents: r.get(6)?,
                    client_timestamp: r.get(7)?,
                    relay_received_at: r.get(8)?,
                })
            })
            .ok()
            .map(|iter| iter.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();

    let mut price_by_id: HashMap<String, i64> = HashMap::new();
    let mut day_totals: HashMap<String, usize> = HashMap::new();
    let mut day_reversals: HashMap<String, usize> = HashMap::new();

    for r in &rows {
        price_by_id.insert(r.record_id.clone(), r.custom_price_cents);
        let day: String = r.client_timestamp.chars().take(10).collect();
        *day_totals.entry(day.clone()).or_insert(0) += 1;
        if r.record_type == "REVERSAL" {
            *day_reversals.entry(day).or_insert(0) += 1;
        }
    }

    let mut expected_seq = 1i64;
    let mut expected_prev_hash = GENESIS_HASH.to_string();
    let mut verified_seq = 0i64;
    let mut verified_hash = GENESIS_HASH.to_string();
    let mut chain_continuous = true;

    let mut rev_count_by_target: HashMap<String, usize> = HashMap::new();
    let mut rev_sum_by_target: HashMap<String, i64> = HashMap::new();
    let mut flagged_count = 0usize;

    for r in &rows {
        let mut flags: Vec<&'static str> = Vec::new();
        if r.seq_no > expected_seq {
            flags.push("PENDING_GAP");
            chain_continuous = false;
        } else if r.seq_no == expected_seq {
            if r.prev_hash != expected_prev_hash {
                flags.push("HASH_BROKEN");
                chain_continuous = false;
            } else if chain_continuous {
                verified_seq = r.seq_no;
                verified_hash = r.record_hash.clone();
            }
        } else {
            flags.push("HASH_BROKEN");
            chain_continuous = false;
        }

        expected_seq = r.seq_no + 1;
        expected_prev_hash = r.record_hash.clone();

        if let (Some(c_ts), Ok(r_ts)) = (
            parse_iso_unix(&r.client_timestamp),
            r.relay_received_at.parse::<i64>(),
        ) {
            if (r_ts - c_ts).abs() > clock_skew_threshold {
                flags.push("CLOCK_SKEW");
            }
        }

        if r.record_type == "REVERSAL" {
            let target_id = r.reversal_target_id.clone().unwrap_or_default();
            let cnt = rev_count_by_target.entry(target_id.clone()).or_insert(0);
            *cnt += 1;
            let sum = rev_sum_by_target.entry(target_id.clone()).or_insert(0);
            *sum += r.custom_price_cents.abs();
            if *cnt > 1 {
                flags.push("DUPLICATE_REVERSAL");
            }
            if let Some(orig) = price_by_id.get(&target_id) {
                if *sum > orig.abs() {
                    flags.push("OVER_REVERSAL");
                }
            }
            let day: String = r.client_timestamp.chars().take(10).collect();
            let tot = *day_totals.get(&day).unwrap_or(&0);
            let revs = *day_reversals.get(&day).unwrap_or(&0);
            if tot >= 3 && (revs * 100) > (tot * 30) {
                flags.push("HIGH_REVERSAL");
            }
        }

        if !flags.is_empty() {
            flagged_count += 1;
        }
        let flags_json = serde_json::to_string(&flags).unwrap_or_else(|_| "[]".to_string());
        let _ = conn.execute(
            "UPDATE master_ledger SET audit_flags = ?1 WHERE record_id = ?2",
            params![flags_json, r.record_id],
        );
    }

    let _ = conn.execute(
        "UPDATE therapist_chain_state SET verified_seq_no = ?1, verified_record_hash = ?2, updated_at = CURRENT_TIMESTAMP WHERE device_id = ?3",
        params![verified_seq, verified_hash, device_id],
    );
    (verified_seq, verified_hash, flagged_count)
}

fn therapist_financials(conn: &Connection, device_id: &str) -> (i64, i64, i64, i64, i64, i64, i64) {
    let (rec_cnt, max_seq, total_rev, total_comm): (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(seq_no), 0), COALESCE(SUM(custom_price_cents), 0), COALESCE(SUM(commission_due_cents), 0)
             FROM master_ledger WHERE device_id = ?1",
            params![device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap_or((0, 0, 0, 0));

    let (last_settled_seq, total_settled): (i64, i64) = conn
        .query_row(
            "SELECT COALESCE(MAX(up_to_seq_no), 0), COALESCE(SUM(amount_received_cents), 0)
             FROM boss_settlements WHERE device_id = ?1",
            params![device_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0));

    (
        rec_cnt,
        max_seq,
        last_settled_seq,
        total_rev,
        total_comm,
        total_settled,
        total_comm - total_settled,
    )
}

// ---------------------------------------------------------------------------
// HTTP Helpers
// ---------------------------------------------------------------------------

const SESSION_COOKIE_NAME: &str = "node_b_session";
const SESSION_TTL_SECS: i64 = 12 * 3600;

struct AppState {
    settings: NodeBSettings,
    http: reqwest::Client,
    sessions: Mutex<HashMap<String, i64>>,
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
            if k.trim() == SESSION_COOKIE_NAME {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn is_session_valid(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(token) = extract_session_cookie(headers) else {
        return false;
    };
    let Ok(mut map) = state.sessions.lock() else {
        return false;
    };
    let now = unix_now();
    match map.get(&token).copied() {
        Some(exp) if exp >= now => true,
        Some(_) => {
            map.remove(&token);
            false
        }
        None => false,
    }
}

fn stored_pin_hash(db_path: &str) -> String {
    open_conn(db_path)
        .map(|c| get_cfg(&c, "boss_pin_hash", ""))
        .unwrap_or_default()
}

async fn boss_pin_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path.starts_with("/api/node-b/")
        && !matches!(
            path,
            "/api/node-b/auth/status" | "/api/node-b/auth/login" | "/api/node-b/auth/logout"
        )
    {
        let stored = stored_pin_hash(&state.settings.db_path);
        if !stored.is_empty() && !is_session_valid(&state, req.headers()) {
            return json_err(StatusCode::UNAUTHORIZED, "Boss PIN authentication required");
        }
    }
    next.run(req).await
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
            get_cfg(&conn, "boss_device_id", ""),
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
// Static Embedded UI Handlers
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
// Request Structs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct BossConfigReq {
    shop_name: Option<String>,
    relay_url: Option<String>,
    #[serde(default)]
    allow_relay_url_change: bool,
    boss_pin: Option<String>,
    boss_device_id: Option<String>,
    boss_whatsapp: Option<String>,
    boss_wechat: Option<String>,
}

#[derive(Deserialize)]
struct MarkReconcileReq {
    record_id: String,
    #[serde(default = "default_wa_channel")]
    channel: String,
    #[serde(default = "default_true")]
    reconciled: bool,
    #[serde(default)]
    note: String,
}
fn default_wa_channel() -> String {
    "WHATSAPP".to_string()
}

#[derive(Deserialize)]
struct SmsReconcileReq {
    text: String,
    #[serde(default = "default_wa_channel")]
    channel: String,
}

struct ParsedSmsItem {
    record_id: String,
    verify_code: String,
    sms_amount_cents: Option<i64>,
}

fn parse_amount_cents_from_chunk(chunk: &str) -> Option<i64> {
    let bytes = chunk.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            let start = j;
            if j < bytes.len() && bytes[j] == b'-' {
                j += 1;
            }
            let mut has_digit = false;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                if bytes[j].is_ascii_digit() {
                    has_digit = true;
                }
                j += 1;
            }
            if has_digit {
                if let Ok(val) = chunk[start..j].parse::<f64>() {
                    return Some((val * 100.0).round() as i64);
                }
            }
        }
    }
    None
}

fn parse_chk_from_chunk(chunk: &str) -> String {
    if let Some(pos) = chunk.find("CHK-") {
        let rest = &chunk[pos + 4..];
        let code: String = rest
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .take(16)
            .collect();
        if code.len() >= 6 {
            return format!("CHK-{}", code.to_ascii_uppercase());
        }
    }
    String::new()
}

fn parse_sms_receipts(raw: &str) -> Vec<ParsedSmsItem> {
    let mut positions: Vec<(usize, usize, String)> = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = raw[search_from..].find("REC-") {
        let start = search_from + rel;
        let rest = &raw[start..];
        let id: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .take(80)
            .collect();
        let end = start + id.len();
        if id.len() >= 7 {
            positions.push((start, end, id));
        }
        search_from = end.max(start + 4);
    }
    let mut out = Vec::new();
    for (idx, (start, end, rec_id)) in positions.iter().enumerate() {
        let min_bound = if idx == 0 { 0 } else { positions[idx - 1].1 };
        let max_bound = if idx + 1 == positions.len() { raw.len() } else { positions[idx + 1].0 };
        // Snap byte offsets safely to UTF-8 char boundaries
        let mut lo = start.saturating_sub(260).max(min_bound);
        while lo > 0 && !raw.is_char_boundary(lo) {
            lo -= 1;
        }
        let mut hi = (end + 220).min(max_bound);
        while hi < raw.len() && !raw.is_char_boundary(hi) {
            hi += 1;
        }
        let chunk = &raw[lo..hi];
        out.push(ParsedSmsItem {
            record_id: rec_id.clone(),
            verify_code: parse_chk_from_chunk(chunk),
            sms_amount_cents: parse_amount_cents_from_chunk(chunk),
        });
    }
    out
}

#[derive(Deserialize)]
struct RegisterTherapistReq {
    device_id: String,
    display_name: String,
    verify_pub_key: String,
    encrypt_pub_key: String,
    commission_override_bps: Option<i64>,
    #[serde(default = "default_true")]
    sync_to_relay: bool,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct DeviceStatusReq {
    status: String,
    #[serde(default = "default_true")]
    sync_to_relay: bool,
}

#[derive(Deserialize)]
struct CatalogItemReq {
    service_id: Option<String>,
    name: String,
    default_duration: i64,
    suggested_price_cents: i64,
    #[serde(default = "default_pct")]
    commission_type: String,
    commission_value: i64,
    #[serde(default = "default_true")]
    is_active: bool,
}
fn default_pct() -> String {
    "PERCENTAGE_BPS".to_string()
}

#[derive(Deserialize)]
struct IssueSettlementReq {
    device_id: String,
    up_to_seq_no: Option<i64>,
    amount_received_cents: i64,
    #[serde(default = "default_cash")]
    payment_method: String,
    #[serde(default)]
    note: String,
    #[serde(default = "default_true")]
    publish_to_relay: bool,
}
fn default_cash() -> String {
    "CASH".to_string()
}

#[derive(Deserialize)]
struct ReportQuery {
    #[serde(default = "default_daily")]
    period: String,
}
fn default_daily() -> String {
    "daily".to_string()
}

#[derive(Deserialize)]
struct ImportMnemonicReq {
    mnemonic: String,
}

#[derive(Deserialize)]
struct RestoreBackupReq {
    backup_blob: String,
}

#[derive(Deserialize)]
struct PinLoginReq {
    pin: String,
}

#[derive(Deserialize)]
struct SetPinReq {
    new_pin: String,
    current_pin: Option<String>,
}

#[derive(Deserialize)]
struct ClaimRelayPairingReq {
    qr_json: Option<String>,
    relay_url: Option<String>,
    pair_token: Option<String>,
    relay_verify_pub_key: Option<String>,
}

async fn auth_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let stored = stored_pin_hash(&state.settings.db_path);
    let pin_enabled = !stored.is_empty();
    Json(json!({
        "pin_enabled": pin_enabled,
        "authenticated": !pin_enabled || is_session_valid(&state, &headers),
    }))
    .into_response()
}

async fn auth_login(State(state): State<Arc<AppState>>, Json(req): Json<PinLoginReq>) -> Response {
    let stored = stored_pin_hash(&state.settings.db_path);
    if stored.is_empty() {
        return Json(json!({ "status": "success", "pin_enabled": false })).into_response();
    }
    if !verify_pin(req.pin.trim(), &stored) {
        return json_err(StatusCode::UNAUTHORIZED, "Invalid Boss PIN");
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    if let Ok(mut map) = state.sessions.lock() {
        map.insert(token.clone(), unix_now() + SESSION_TTL_SECS);
    }
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECS}"
    );
    (
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "status": "success", "authenticated": true })),
    )
        .into_response()
}

async fn auth_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_session_cookie(&headers) {
        if let Ok(mut map) = state.sessions.lock() {
            map.remove(&token);
        }
    }
    let cookie = format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    (
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "status": "success" })),
    )
        .into_response()
}

async fn auth_set_pin(State(state): State<Arc<AppState>>, Json(req): Json<SetPinReq>) -> Response {
    let new_pin = req.new_pin.trim();
    if new_pin.len() < 4 || new_pin.len() > 128 {
        return json_err(StatusCode::BAD_REQUEST, "PIN must be at least 4 characters");
    }
    let stored = stored_pin_hash(&state.settings.db_path);
    if !stored.is_empty() {
        let cur = req.current_pin.as_deref().unwrap_or("").trim();
        if cur.is_empty() || !verify_pin(cur, &stored) {
            return json_err(StatusCode::UNAUTHORIZED, "Current PIN is incorrect");
        }
    }
    if let Ok(conn) = open_conn(&state.settings.db_path) {
        let _ = set_cfg(&conn, "boss_pin_hash", &hash_pin(new_pin));
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    if let Ok(mut map) = state.sessions.lock() {
        map.clear();
        map.insert(token.clone(), unix_now() + SESSION_TTL_SECS);
    }
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECS}"
    );
    (
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "status": "success", "pin_enabled": true })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Route Handlers
// ---------------------------------------------------------------------------

async fn get_state(State(state): State<Arc<AppState>>) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let boss_device_id = get_cfg(&conn, "boss_device_id", "BOSS_01");
    let shop_name = get_cfg(&conn, "shop_name", "");
    let verify_pub = get_cfg(&conn, "verify_pub_hex", "");
    let encrypt_pub = get_cfg(&conn, "encrypt_pub_hex", "");
    let relay_url = get_cfg(&conn, "relay_url", "");
    let relay_pub = get_cfg(&conn, "relay_verify_pub_key", "");

    let pairing_payload = json!({
        "type": "P2PServiceApp-Boss-Pairing-v2.1",
        "boss_device_id": boss_device_id,
        "shop_name": shop_name,
        "boss_verify_pub_key": verify_pub,
        "boss_encrypt_pub_key": encrypt_pub,
        "relay_url": relay_url,
        "relay_verify_pub_key": relay_pub,
    });
    let pairing_json = serde_json::to_string(&pairing_payload).unwrap_or_default();

    let ledger: Vec<Value> = conn
        .prepare("SELECT record_id, device_id, therapist_name, seq_no, prev_hash, record_hash, catalog_version, record_type, reversal_target_id, service_id, service_name, duration_minutes, custom_price_cents, applied_commission_bps, commission_due_cents, note, client_timestamp, customer_confirmed_at, relay_id, relay_received_at, relay_sig, audit_flags, imported_at, COALESCE(payment_method, 'CASH'), dual_reconciled_at, COALESCE(dual_reconciled_channel, ''), COALESCE(dual_reconcile_note, '') FROM master_ledger ORDER BY imported_at DESC, seq_no DESC LIMIT 500")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                let flags_raw: String = r.get::<_, Option<String>>(21)?.unwrap_or_else(|| "[]".into());
                let flags: Vec<String> = serde_json::from_str(&flags_raw).unwrap_or_default();
                let rhash: String = r.get(5)?;
                let vcode = format!(
                    "CHK-{}",
                    rhash.chars().take(8).collect::<String>().to_ascii_uppercase()
                );
                Ok(json!({
                    "record_id": r.get::<_, String>(0)?,
                    "device_id": r.get::<_, String>(1)?,
                    "therapist_name": r.get::<_, String>(2)?,
                    "seq_no": r.get::<_, i64>(3)?,
                    "prev_hash": r.get::<_, String>(4)?,
                    "record_hash": rhash,
                    "verify_code": vcode,
                    "catalog_version": r.get::<_, i64>(6)?,
                    "record_type": r.get::<_, String>(7)?,
                    "reversal_target_id": r.get::<_, Option<String>>(8)?,
                    "service_id": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
                    "service_name": r.get::<_, String>(10)?,
                    "duration_minutes": r.get::<_, i64>(11)?,
                    "custom_price_cents": r.get::<_, i64>(12)?,
                    "applied_commission_bps": r.get::<_, i64>(13)?,
                    "commission_due_cents": r.get::<_, i64>(14)?,
                    "note": r.get::<_, Option<String>>(15)?.unwrap_or_default(),
                    "client_timestamp": r.get::<_, String>(16)?,
                    "customer_confirmed_at": r.get::<_, Option<String>>(17)?,
                    "relay_id": r.get::<_, Option<i64>>(18)?,
                    "relay_received_at": r.get::<_, String>(19)?,
                    "relay_sig": r.get::<_, String>(20)?,
                    "audit_flags": flags,
                    "imported_at": r.get::<_, String>(22)?,
                    "payment_method": r.get::<_, String>(23)?,
                    "dual_reconciled_at": r.get::<_, Option<String>>(24)?,
                    "dual_reconciled_channel": r.get::<_, String>(25)?,
                    "dual_reconcile_note": r.get::<_, String>(26)?,
                }))
            })
            .ok()
            .map(|iter| iter.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();

    // Full-table SQL aggregation (never truncated by UI LIMIT 500 / LIMIT 200)
    let (total_records_all, total_orders, total_rev, total_comm, reconciled_cnt, unreconciled_svc): (i64, i64, i64, i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN record_type = 'SERVICE' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(custom_price_cents), 0),
                    COALESCE(SUM(commission_due_cents), 0),
                    COALESCE(SUM(CASE WHEN dual_reconciled_at IS NOT NULL THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN record_type = 'SERVICE' AND dual_reconciled_at IS NULL THEN 1 ELSE 0 END), 0)
             FROM master_ledger",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap_or((0, 0, 0, 0, 0, 0));

    let mut audit_counts: HashMap<String, i64> = HashMap::new();
    if let Ok(mut s) = conn.prepare("SELECT audit_flags FROM master_ledger WHERE audit_flags IS NOT NULL AND audit_flags != '[]'") {
        if let Ok(iter) = s.query_map([], |r| r.get::<_, String>(0)) {
            for raw in iter.filter_map(|x| x.ok()) {
                for f in serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default() {
                    *audit_counts.entry(f).or_insert(0) += 1;
                }
            }
        }
    }

    let total_settled: i64 = conn
        .query_row("SELECT COALESCE(SUM(amount_received_cents), 0) FROM boss_settlements", [], |r| r.get(0))
        .unwrap_or(0);

    let therapists: Vec<Value> = conn
        .prepare("SELECT device_id, therapist_name, verify_pub_key, encrypt_pub_key, verified_seq_no, verified_record_hash, commission_override_bps, status, updated_at FROM therapist_chain_state ORDER BY status ASC, device_id ASC")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                let dev_id: String = r.get(0)?;
                Ok((
                    dev_id.clone(),
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .ok()
            .map(|iter| {
                iter.filter_map(|x| x.ok())
                    .map(|(dev_id, name, vpub, epub, vseq, vhash, ov, st, upd)| {
                        let (rcnt, mseq, lseq, trev, tcomm, tset, out_bal) =
                            therapist_financials(&conn, &dev_id);
                        json!({
                            "device_id": dev_id,
                            "therapist_name": name,
                            "verify_pub_key": vpub,
                            "encrypt_pub_key": epub,
                            "verified_seq_no": vseq,
                            "verified_record_hash": vhash,
                            "commission_override_bps": ov,
                            "status": st,
                            "updated_at": upd,
                            "record_count": rcnt,
                            "max_seq_no": mseq,
                            "last_settled_seq_no": lseq,
                            "total_revenue_cents": trev,
                            "total_commission_cents": tcomm,
                            "total_settled_cents": tset,
                            "outstanding_balance_cents": out_bal,
                        })
                    })
                    .collect()
            })
        })
        .unwrap_or_default();

    let settlements: Vec<Value> = conn
        .prepare("SELECT receipt_id, device_id, up_to_seq_no, period_start, period_end, amount_received_cents, remaining_balance_cents, payment_method, note, boss_signature, published_to_relay, settled_at FROM boss_settlements ORDER BY settled_at DESC LIMIT 200")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| {
                Ok(json!({
                    "receipt_id": r.get::<_, String>(0)?,
                    "device_id": r.get::<_, String>(1)?,
                    "up_to_seq_no": r.get::<_, i64>(2)?,
                    "period_start": r.get::<_, String>(3)?,
                    "period_end": r.get::<_, String>(4)?,
                    "amount_received_cents": r.get::<_, i64>(5)?,
                    "remaining_balance_cents": r.get::<_, i64>(6)?,
                    "payment_method": r.get::<_, String>(7)?,
                    "note": r.get::<_, String>(8)?,
                    "boss_signature": r.get::<_, String>(9)?,
                    "published_to_relay": r.get::<_, i64>(10)?,
                    "settled_at": r.get::<_, String>(11)?,
                }))
            })
            .ok()
            .map(|iter| iter.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();

    let catalog: Vec<Value> = conn
        .prepare("SELECT service_id, name, default_duration, suggested_price_cents, commission_type, commission_value, is_active, updated_at FROM catalog_items ORDER BY is_active DESC, name ASC")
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
                    "updated_at": r.get::<_, String>(7)?,
                }))
            })
            .ok()
            .map(|iter| iter.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default();

    let total_alerts: i64 = audit_counts.values().sum();
    let active_therapists = therapists.iter().filter(|t| t["status"] == "ACTIVE").count();
    let pin_enabled = !get_cfg(&conn, "boss_pin_hash", "").is_empty();

    let bootstrap_cmd = format!(
        "p2p-service node-r register --device-id {boss_device_id} --role BOSS --pubkey {verify_pub} --encrypt-pubkey {encrypt_pub}"
    );

    Json(json!({
        "profile": {
            "boss_device_id": boss_device_id,
            "shop_name": shop_name,
            "verify_pub_key": verify_pub,
            "encrypt_pub_key": encrypt_pub,
            "relay_url": relay_url,
            "relay_verify_pub_key": relay_pub,
            "relay_url_locked": !relay_pub.is_empty(),
            "catalog_version": get_cfg(&conn, "catalog_version", "0").parse::<i64>().unwrap_or(0),
            "clock_offset": get_cfg(&conn, "clock_offset", "0").parse::<i64>().unwrap_or(0),
            "relay_clock_anomaly": get_cfg(&conn, "relay_clock_anomaly", "0") == "1",
            "pin_enabled": pin_enabled,
            "boss_whatsapp": get_cfg(&conn, "boss_whatsapp", ""),
            "boss_wechat": get_cfg(&conn, "boss_wechat", ""),
            "bootstrap_cli": bootstrap_cmd,
            "engine": "rust-core-2.1"
        },
        "pairing": {
            "payload": pairing_payload,
            "json": pairing_json,
            "qr_svg": make_qr_svg(&pairing_json),
        },
        "summary": {
            "total_records": total_records_all,
            "total_service_orders": total_orders,
            "total_revenue_cents": total_rev,
            "total_commission_due_cents": total_comm,
            "total_settled_cents": total_settled,
            "outstanding_balance_cents": total_comm - total_settled,
            "active_therapists": active_therapists,
            "audit_counts": audit_counts,
            "total_alerts": total_alerts,
            "dual_reconciled_count": reconciled_cnt,
            "unreconciled_service_count": unreconciled_svc,
        },
        "therapists": therapists,
        "ledger": ledger,
        "settlements": settlements,
        "catalog": catalog,
    }))
    .into_response()
}

async fn update_config(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BossConfigReq>,
) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Some(s) = req.shop_name {
        let _ = set_cfg(&conn, "shop_name", s.trim());
    }
    if let Some(u) = req.relay_url {
        let new_url = u.trim().trim_end_matches('/');
        let cur_url = get_cfg(&conn, "relay_url", "");
        if !get_cfg(&conn, "relay_verify_pub_key", "").is_empty()
            && new_url != cur_url.trim().trim_end_matches('/')
        {
            if !req.allow_relay_url_change {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Node R address is locked after pairing. Re-pair via QR or use Advanced Unlock.",
                );
            }
            let pin_hash = get_cfg(&conn, "boss_pin_hash", "");
            if !pin_hash.is_empty() {
                let provided = req.boss_pin.as_deref().unwrap_or("").trim();
                if !verify_pin(provided, &pin_hash) {
                    return json_err(
                        StatusCode::UNAUTHORIZED,
                        "Valid Boss PIN is required to unlock and change Node R address.",
                    );
                }
            }
        }
        let _ = set_cfg(&conn, "relay_url", new_url);
    }
    if let Some(d) = req.boss_device_id {
        let _ = set_cfg(&conn, "boss_device_id", d.trim());
    }
    if let Some(wa) = req.boss_whatsapp {
        let _ = set_cfg(&conn, "boss_whatsapp", wa.trim());
    }
    if let Some(wc) = req.boss_wechat {
        let _ = set_cfg(&conn, "boss_wechat", wc.trim());
    }
    Json(json!({ "status": "success" })).into_response()
}

async fn mark_dual_reconcile(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MarkReconcileReq>,
) -> Response {
    let ch = req.channel.trim().to_ascii_uppercase();
    if !matches!(ch.as_str(), "WHATSAPP" | "WECHAT" | "MANUAL") {
        return json_err(StatusCode::BAD_REQUEST, "channel must be WHATSAPP, WECHAT, or MANUAL");
    }
    let now_iso: Option<String> = if req.reconciled { Some(Utc::now().to_rfc3339()) } else { None };
    let ch_val = if req.reconciled { ch.clone() } else { String::new() };
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let updated = conn
        .execute(
            "UPDATE master_ledger SET dual_reconciled_at = ?1, dual_reconciled_channel = ?2, dual_reconcile_note = ?3 WHERE record_id = ?4",
            params![now_iso, ch_val, req.note.trim(), req.record_id.trim()],
        )
        .unwrap_or(0);
    if updated == 0 {
        return json_err(StatusCode::NOT_FOUND, "Record not found in master_ledger");
    }
    Json(json!({
        "status": "success",
        "record_id": req.record_id.trim(),
        "reconciled": req.reconciled,
        "channel": ch_val,
    }))
    .into_response()
}

async fn reconcile_sms_batch(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SmsReconcileReq>,
) -> Response {
    let ch_raw = req.channel.trim().to_ascii_uppercase();
    let ch = if ch_raw == "WECHAT" { "WECHAT" } else { "WHATSAPP" };
    let parsed = parse_sms_receipts(&req.text);
    if parsed.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "No receipt records (REC-...) found in pasted WhatsApp/WeChat message",
        );
    }
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let now_iso = Utc::now().to_rfc3339();
    let mut matched: Vec<Value> = Vec::new();
    let mut mismatched: Vec<Value> = Vec::new();
    let mut missing_in_ledger: Vec<Value> = Vec::new();

    for entry in &parsed {
        let row: Option<(String, i64, String, i64)> = conn
            .query_row(
                "SELECT therapist_name, seq_no, record_hash, custom_price_cents FROM master_ledger WHERE record_id = ?1",
                params![entry.record_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .unwrap_or(None);

        let Some((t_name, seq_no, rhash, expected_cents)) = row else {
            missing_in_ledger.push(json!({
                "record_id": entry.record_id,
                "verify_code": entry.verify_code,
                "sms_amount_cents": entry.sms_amount_cents,
                "reason": "NOT_SYNCED_OR_MISSING",
            }));
            continue;
        };

        let expected_code = format!(
            "CHK-{}",
            rhash.chars().take(8).collect::<String>().to_ascii_uppercase()
        );
        let mut reasons: Vec<String> = Vec::new();
        if !entry.verify_code.is_empty() && entry.verify_code != expected_code {
            reasons.push(format!(
                "verify_code mismatch (SMS={} vs Ledger={})",
                entry.verify_code, expected_code
            ));
        }
        if let Some(sms_c) = entry.sms_amount_cents {
            if sms_c != expected_cents {
                reasons.push(format!(
                    "amount mismatch (SMS=${:.2} vs Ledger=${:.2})",
                    sms_c as f64 / 100.0,
                    expected_cents as f64 / 100.0
                ));
            }
        }
        if !reasons.is_empty() {
            mismatched.push(json!({
                "record_id": entry.record_id,
                "therapist_name": t_name,
                "seq_no": seq_no,
                "expected_code": expected_code,
                "sms_code": entry.verify_code,
                "expected_amount_cents": expected_cents,
                "sms_amount_cents": entry.sms_amount_cents,
                "reasons": reasons,
            }));
        } else {
            let note = format!("Verified via {ch} ({expected_code})");
            let _ = conn.execute(
                "UPDATE master_ledger SET dual_reconciled_at = ?1, dual_reconciled_channel = ?2, dual_reconcile_note = ?3 WHERE record_id = ?4",
                params![now_iso, ch, note, entry.record_id],
            );
            matched.push(json!({
                "record_id": entry.record_id,
                "therapist_name": t_name,
                "seq_no": seq_no,
                "verify_code": expected_code,
                "amount_cents": expected_cents,
            }));
        }
    }

    Json(json!({
        "status": "success",
        "parsed_count": parsed.len(),
        "matched_count": matched.len(),
        "mismatched_count": mismatched.len(),
        "missing_count": missing_in_ledger.len(),
        "matched": matched,
        "mismatched": mismatched,
        "missing_in_ledger": missing_in_ledger,
    }))
    .into_response()
}

async fn boss_claim_relay_pairing(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ClaimRelayPairingReq>,
) -> Response {
    let mut relay_url = req.relay_url.unwrap_or_default().trim().trim_end_matches('/').to_string();
    let mut pair_token = req.pair_token.unwrap_or_default().trim().to_string();
    let mut qr_relay_pub = req.relay_verify_pub_key.unwrap_or_default().trim().to_ascii_lowercase();

    if let Some(ref raw) = req.qr_json {
        let parsed: Value = match serde_json::from_str::<Value>(raw) {
            Ok(v) if v.is_object() => v,
            _ => return json_err(StatusCode::BAD_REQUEST, "Invalid pairing QR JSON"),
        };
        if let Some(r) = parsed["role"].as_str() {
            if !r.eq_ignore_ascii_case("BOSS") {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "This QR is for Therapist, please scan the Boss QR",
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
    }

    if relay_url.is_empty() || pair_token.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "relay_url and pair_token are required");
    }

    let (boss_id, shop_name, v_pub, e_pub) = {
        let conn = match open_conn(&state.settings.db_path) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        (
            get_cfg(&conn, "boss_device_id", "BOSS_01"),
            get_cfg(&conn, "shop_name", ""),
            get_cfg(&conn, "verify_pub_hex", ""),
            get_cfg(&conn, "encrypt_pub_hex", ""),
        )
    };

    let resp = match state
        .http
        .post(format!("{relay_url}/api/v2/pairing/claim"))
        .json(&json!({
            "pair_token": pair_token,
            "device_id": boss_id,
            "display_name": shop_name,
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

    if let Ok(conn) = open_conn(&state.settings.db_path) {
        let _ = set_cfg(&conn, "relay_url", &relay_url);
        if !relay_pub.is_empty() {
            let _ = set_cfg(&conn, "relay_verify_pub_key", &relay_pub);
        }
    }

    Json(json!({
        "status": "success",
        "relay_url": relay_url,
        "boss_device_id": boss_id,
        "relay_verify_pub_key": relay_pub,
    }))
    .into_response()
}

async fn register_therapist(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterTherapistReq>,
) -> Response {
    let dev_id = req.device_id.trim().to_string();
    if !is_safe_id(&dev_id) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "device_id may only contain letters, numbers, '.', '_', and '-'",
        );
    }
    let vpub = match validate_ed25519_pub_hex(&req.verify_pub_key) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let epub = match validate_x25519_pub_hex(&req.encrypt_pub_key) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let d_name = req.display_name.trim().to_string();

    {
        let conn = match open_conn(&state.settings.db_path) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        if let Err(e) = conn.execute(
            "INSERT INTO therapist_chain_state (device_id, therapist_name, verify_pub_key, encrypt_pub_key, commission_override_bps, status, updated_at)
             VALUES (?1,?2,?3,?4,?5,'ACTIVE',CURRENT_TIMESTAMP)
             ON CONFLICT(device_id) DO UPDATE SET
                therapist_name = excluded.therapist_name,
                verify_pub_key = excluded.verify_pub_key,
                encrypt_pub_key = excluded.encrypt_pub_key,
                commission_override_bps = excluded.commission_override_bps,
                status = 'ACTIVE',
                updated_at = CURRENT_TIMESTAMP",
            params![dev_id, d_name, vpub, epub, req.commission_override_bps],
        ) {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    }

    let mut relay_synced = false;
    let mut relay_error: Option<String> = None;
    if req.sync_to_relay {
        let body = serde_json::to_vec(&json!({
            "device_id": dev_id,
            "role": "THERAPIST",
            "verify_pub_key": vpub,
            "encrypt_pub_key": epub,
            "display_name": d_name,
            "status": "ACTIVE",
        }))
        .unwrap_or_default();
        match signed_relay_request(&state.http, &state.settings.db_path, reqwest::Method::POST, "/api/v2/admin/devices", "", body).await {
            Ok(r) if r.status().is_success() => relay_synced = true,
            Ok(r) => relay_error = Some(format!("Node R returned {}: {}", r.status(), r.text().await.unwrap_or_default())),
            Err(e) => relay_error = Some(e),
        }
    }

    Json(json!({
        "status": "success",
        "relay_synced": relay_synced,
        "relay_error": relay_error
    }))
    .into_response()
}

async fn set_device_status(
    State(state): State<Arc<AppState>>,
    AxumPath(device_id): AxumPath<String>,
    Json(req): Json<DeviceStatusReq>,
) -> Response {
    let st = req.status.to_ascii_uppercase();
    if st != "ACTIVE" && st != "REVOKED" {
        return json_err(StatusCode::BAD_REQUEST, "status must be ACTIVE or REVOKED");
    }

    let (t_name, vpub, epub) = {
        let conn = match open_conn(&state.settings.db_path) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT therapist_name, verify_pub_key, encrypt_pub_key FROM therapist_chain_state WHERE device_id = ?1",
                params![device_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .unwrap_or(None);
        let Some(found) = row else {
            return json_err(StatusCode::NOT_FOUND, "Therapist device not found");
        };
        let _ = conn.execute(
            "UPDATE therapist_chain_state SET status = ?1, updated_at = CURRENT_TIMESTAMP WHERE device_id = ?2",
            params![st, device_id],
        );
        found
    };

    let mut relay_synced = false;
    let mut relay_error: Option<String> = None;
    if req.sync_to_relay {
        let body = serde_json::to_vec(&json!({
            "device_id": device_id,
            "role": "THERAPIST",
            "verify_pub_key": vpub,
            "encrypt_pub_key": epub,
            "display_name": t_name,
            "status": st,
        }))
        .unwrap_or_default();
        match signed_relay_request(&state.http, &state.settings.db_path, reqwest::Method::POST, "/api/v2/admin/devices", "", body).await {
            Ok(r) if r.status().is_success() => relay_synced = true,
            Ok(r) => relay_error = Some(format!("Node R returned {}: {}", r.status(), r.text().await.unwrap_or_default())),
            Err(e) => relay_error = Some(e),
        }
    }

    Json(json!({
        "status": "success",
        "device_id": device_id,
        "new_status": st,
        "relay_synced": relay_synced,
        "relay_error": relay_error,
    }))
    .into_response()
}

async fn sync_from_relay(State(state): State<Arc<AppState>>) -> Response {
    let db = &state.settings.db_path;
    let (relay_url, boss_enc_sk, mut pinned_relay_pub) = {
        let conn = match open_conn(db) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        (
            get_cfg(&conn, "relay_url", "").trim_end_matches('/').to_string(),
            get_cfg(&conn, "encrypt_sk_hex", ""),
            get_cfg(&conn, "relay_verify_pub_key", ""),
        )
    };

    let mut warnings: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    // 1. Health & Node R clock anomaly alert (>±120s)
    let h_resp = match state.http.get(format!("{relay_url}/api/v2/health")).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return json_err(StatusCode::BAD_GATEWAY, format!("Node R health failed: {}", r.status())),
        Err(e) => return json_err(StatusCode::BAD_GATEWAY, format!("Cannot reach Node R: {e}")),
    };
    let h_data: Value = h_resp.json().await.unwrap_or_default();
    let offset = h_data["server_unix_ts"].as_i64().unwrap_or_else(unix_now) - unix_now();
    let anomaly = offset.abs() > state.settings.relay_clock_anomaly_threshold_sec;
    if anomaly {
        warnings.push(format!(
            "Node R system clock drift is {offset}s (>±{}s)",
            state.settings.relay_clock_anomaly_threshold_sec
        ));
    }
    if let Ok(conn) = open_conn(db) {
        let _ = set_cfg(&conn, "clock_offset", &offset.to_string());
        let _ = set_cfg(&conn, "relay_clock_anomaly", if anomaly { "1" } else { "0" });
        let live_pub = h_data["relay_verify_pub_key"].as_str().unwrap_or("");
        if !live_pub.is_empty() {
            if pinned_relay_pub.is_empty() {
                let _ = set_cfg(&conn, "relay_verify_pub_key", live_pub);
                pinned_relay_pub = live_pub.to_string();
            } else if pinned_relay_pub != live_pub {
                warnings.push("Node R relay_verify_pub_key changed!".into());
            }
        }
    }

    // 1b. Auto-sync any QR-paired therapists registered on Node R
    if let Ok(d_resp) = signed_relay_request(
        &state.http,
        db,
        reqwest::Method::GET,
        "/api/v2/admin/devices",
        "",
        vec![],
    )
    .await
    {
        if d_resp.status().is_success() {
            if let Ok(dv) = d_resp.json::<Value>().await {
                if let (Some(devs), Ok(conn)) = (dv["devices"].as_array(), open_conn(db)) {
                    for dev in devs {
                        let role = dev["role"].as_str().unwrap_or("");
                        let did = dev["device_id"].as_str().unwrap_or("");
                        let vp = dev["verify_pub_key"].as_str().unwrap_or("");
                        let ep = dev["encrypt_pub_key"].as_str().unwrap_or("");
                        let dn = dev["display_name"].as_str().unwrap_or("");
                        let st = dev["status"].as_str().unwrap_or("ACTIVE");
                        if role.eq_ignore_ascii_case("THERAPIST") && is_safe_id(did) && vp.len() == 64 {
                            let name_val = if dn.is_empty() { did } else { dn };
                            let _ = conn.execute(
                                "INSERT INTO therapist_chain_state (device_id, therapist_name, verify_pub_key, encrypt_pub_key, status)
                                 VALUES (?1,?2,?3,?4,?5)
                                 ON CONFLICT(device_id) DO UPDATE SET
                                    therapist_name = CASE WHEN excluded.therapist_name != '' THEN excluded.therapist_name ELSE therapist_chain_state.therapist_name END,
                                    verify_pub_key = excluded.verify_pub_key,
                                    encrypt_pub_key = CASE WHEN excluded.encrypt_pub_key != '' THEN excluded.encrypt_pub_key ELSE therapist_chain_state.encrypt_pub_key END,
                                    status = excluded.status,
                                    updated_at = CURRENT_TIMESTAMP",
                                params![did, name_val, vp.to_ascii_lowercase(), ep.to_ascii_lowercase(), st.to_ascii_uppercase()],
                            );
                        }
                    }
                }
            }
        }
    }

    // 2. Paginated fetch
    let mut all_items: Vec<Value> = Vec::new();
    let mut after_id = 0i64;
    loop {
        let f_resp = match signed_relay_request(
            &state.http,
            db,
            reqwest::Method::GET,
            "/api/v2/uplink/fetch",
            &format!("?limit=200&after_id={after_id}"),
            vec![],
        )
        .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                return json_err(
                    StatusCode::BAD_GATEWAY,
                    format!("Node R fetch failed ({}): {}", r.status(), r.text().await.unwrap_or_default()),
                )
            }
            Err(e) => return json_err(StatusCode::BAD_GATEWAY, format!("Node R fetch failed: {e}")),
        };
        let f_data: Value = f_resp.json().await.unwrap_or_default();
        let batch = f_data["items"].as_array().cloned().unwrap_or_default();
        if batch.is_empty() {
            break;
        }
        after_id = batch.last().and_then(|x| x["relay_id"].as_i64()).unwrap_or(after_id);
        let len = batch.len();
        all_items.extend(batch);
        if len < 200 {
            break;
        }
    }

    let fetched = all_items.len() as i64;
    let mut ingested = 0i64;
    let mut duplicates = 0i64;
    let mut rejected = 0i64;
    let mut persisted_relay_ids: Vec<i64> = Vec::new();
    let mut affected_devices: HashSet<String> = HashSet::new();

    // 3. Decrypt, verify, and persist BEFORE purging
    {
        let conn = match open_conn(db) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };

        let mut catalog_map: HashMap<String, (String, i64)> = HashMap::new();
        if let Ok(mut s) = conn.prepare("SELECT service_id, commission_type, commission_value FROM catalog_items") {
            if let Ok(iter) = s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))) {
                for (sid, ctype, cval) in iter.filter_map(|x| x.ok()) {
                    catalog_map.insert(sid, (ctype, cval));
                }
            }
        }

        let mut therapist_map: HashMap<String, (String, String, Option<i64>)> = HashMap::new();
        if let Ok(mut s) = conn.prepare("SELECT device_id, therapist_name, verify_pub_key, commission_override_bps FROM therapist_chain_state") {
            if let Ok(iter) = s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<i64>>(3)?))) {
                for (did, name, vpub, ov) in iter.filter_map(|x| x.ok()) {
                    therapist_map.insert(did, (name, vpub, ov));
                }
            }
        }

        let _ = conn.execute_batch("BEGIN IMMEDIATE");
        for item in &all_items {
            let relay_id = item["relay_id"].as_i64().unwrap_or(0);
            let outer_dev = item["device_id"].as_str().unwrap_or("");
            let outer_rec_id = item["client_record_id"].as_str().unwrap_or("");
            let relay_received_at = item["relay_received_at"].as_str().unwrap_or("");
            let relay_sig = item["relay_sig"].as_str().unwrap_or("");

            let Some((t_name, t_vpub, override_bps)) = therapist_map.get(outer_dev) else {
                rejected += 1;
                errors.push(format!("Unknown therapist {outer_dev} for relay_id={relay_id}"));
                continue;
            };

            let Ok(env_bytes) = B64.decode(item["encrypted_envelope"].as_str().unwrap_or("")) else {
                rejected += 1;
                errors.push(format!("Corrupt base64 for relay_id={relay_id}"));
                continue;
            };

            if !pinned_relay_pub.is_empty() && !relay_sig.is_empty()
                && !verify_relay_receipt(&pinned_relay_pub, outer_rec_id, &env_bytes, relay_received_at, relay_sig)
            {
                warnings.push(format!("Invalid relay_sig on relay_id={relay_id}"));
            }

            let opened = match open_envelope(
                &env_bytes,
                &boss_enc_sk,
                t_vpub,
                outer_dev,
                outer_rec_id,
                "device_id",
                "record_id",
            ) {
                Ok(o) => o,
                Err(e) => {
                    rejected += 1;
                    errors.push(format!("Crypto verification failed relay_id={relay_id}: {e}"));
                    continue;
                }
            };

            let p = opened.payload;
            let price_cents = p["custom_price_cents"].as_i64().unwrap_or(0);
            let svc_id = p["service_id"].as_str().unwrap_or("");
            let (applied_bps, comm_due) = if let Some(ov) = override_bps {
                (*ov, calculate_commission_cents(price_cents, "PERCENTAGE_BPS", *ov).unwrap_or(0))
            } else if let Some((ctype, cval)) = catalog_map.get(svc_id) {
                let bps = if ctype == "PERCENTAGE_BPS" { *cval } else { 0 };
                (bps, calculate_commission_cents(price_cents, ctype, *cval).unwrap_or(0))
            } else {
                let fallback = p["estimated_commission_cents"]
                    .as_i64()
                    .unwrap_or_else(|| calculate_commission_cents(price_cents, "PERCENTAGE_BPS", 3000).unwrap_or(0));
                (3000, fallback)
            };

            let pm_in = p["payment_method"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_ascii_uppercase())
                .unwrap_or_else(|| "CASH".to_string());

            let rows_inserted = conn
                .execute(
                    "INSERT OR IGNORE INTO master_ledger (
                        record_id, device_id, therapist_name, seq_no, prev_hash, record_hash,
                        catalog_version, record_type, reversal_target_id, service_id,
                        service_name, duration_minutes, custom_price_cents,
                        applied_commission_bps, commission_due_cents, payment_method, note,
                        client_timestamp, customer_confirmed_at,
                        relay_id, relay_received_at, relay_sig, audit_flags
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,'[]')",
                    params![
                        p["record_id"].as_str().unwrap_or(outer_rec_id),
                        outer_dev,
                        t_name,
                        p["seq_no"].as_i64().unwrap_or(0),
                        p["prev_hash"].as_str().unwrap_or(""),
                        opened.payload_hash_hex,
                        p["catalog_version"].as_i64().unwrap_or(0),
                        p["record_type"].as_str().unwrap_or("SERVICE"),
                        p["reversal_target_id"].as_str(),
                        svc_id,
                        p["service_name"].as_str().unwrap_or(""),
                        p["duration_minutes"].as_i64().unwrap_or(0),
                        price_cents,
                        applied_bps,
                        comm_due,
                        pm_in,
                        p["note"].as_str().unwrap_or(""),
                        p["client_timestamp"].as_str().unwrap_or(""),
                        p["customer_confirmed_at"].as_str(),
                        relay_id,
                        relay_received_at,
                        relay_sig,
                    ],
                )
                .unwrap_or(0);
            if rows_inserted == 1 {
                ingested += 1;
            } else {
                duplicates += 1;
            }
            persisted_relay_ids.push(relay_id);
            affected_devices.insert(outer_dev.to_string());
        }

        for dev_id in &affected_devices {
            recompute_audit_for_device(&conn, dev_id, state.settings.clock_skew_record_threshold_sec);
        }
        let _ = conn.execute_batch("COMMIT");
    }

    // 4. Purge confirmed persisted relay_ids
    let mut purged = 0i64;
    for chunk in persisted_relay_ids.chunks(200) {
        let purge_body = serde_json::to_vec(&json!({ "relay_ids": chunk })).unwrap_or_default();
        match signed_relay_request(&state.http, db, reqwest::Method::POST, "/api/v2/uplink/purge", "", purge_body).await {
            Ok(r) if r.status().is_success() => {
                let v: Value = r.json().await.unwrap_or_default();
                purged += v["purged_count"].as_i64().unwrap_or(0);
            }
            Ok(r) => errors.push(format!("Purge failed ({}): {}", r.status(), r.text().await.unwrap_or_default())),
            Err(e) => errors.push(format!("Purge failed: {e}")),
        }
    }

    Json(json!({
        "status": if errors.is_empty() { "success" } else { "partial" },
        "fetched": fetched,
        "ingested": ingested,
        "duplicates": duplicates,
        "purged": purged,
        "rejected": rejected,
        "clock_offset": offset,
        "relay_clock_anomaly": anomaly,
        "warnings": warnings,
        "errors": errors,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Catalog & Settlements
// ---------------------------------------------------------------------------

async fn upsert_catalog_item(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CatalogItemReq>,
) -> Response {
    if req.commission_type != "PERCENTAGE_BPS" && req.commission_type != "FIXED_CENTS" {
        return json_err(StatusCode::BAD_REQUEST, "commission_type must be PERCENTAGE_BPS or FIXED_CENTS");
    }
    let sid = req
        .service_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SVC-{}", Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase()));
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let _ = conn.execute(
        "INSERT INTO catalog_items (service_id, name, default_duration, suggested_price_cents, commission_type, commission_value, is_active, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,CURRENT_TIMESTAMP)
         ON CONFLICT(service_id) DO UPDATE SET
            name = excluded.name,
            default_duration = excluded.default_duration,
            suggested_price_cents = excluded.suggested_price_cents,
            commission_type = excluded.commission_type,
            commission_value = excluded.commission_value,
            is_active = excluded.is_active,
            updated_at = CURRENT_TIMESTAMP",
        params![
            sid,
            req.name.trim(),
            req.default_duration,
            req.suggested_price_cents,
            req.commission_type,
            req.commission_value,
            if req.is_active { 1 } else { 0 }
        ],
    );
    Json(json!({ "status": "success", "service_id": sid })).into_response()
}

async fn delete_catalog_item(
    State(state): State<Arc<AppState>>,
    AxumPath(service_id): AxumPath<String>,
) -> Response {
    if let Ok(conn) = open_conn(&state.settings.db_path) {
        let _ = conn.execute("DELETE FROM catalog_items WHERE service_id = ?1", params![service_id]);
    }
    Json(json!({ "status": "success" })).into_response()
}

async fn publish_catalog(State(state): State<Arc<AppState>>) -> Response {
    let db = &state.settings.db_path;
    let (new_ver, service_count, body) = {
        let conn = match open_conn(db) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let sign_sk = get_cfg(&conn, "sign_sk_hex", "");
        let new_ver = get_cfg(&conn, "catalog_version", "0").parse::<i64>().unwrap_or(0) + 1;
        let services: Vec<Value> = conn
            .prepare("SELECT service_id, name, default_duration, suggested_price_cents, commission_type, commission_value, is_active FROM catalog_items WHERE is_active = 1 ORDER BY name ASC")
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
                        "is_active": r.get::<_, i64>(6)? != 0,
                    }))
                })
                .ok()
                .map(|iter| iter.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        let payload_obj = json!({
            "version": new_ver,
            "published_at": Utc::now().to_rfc3339(),
            "shop_name": get_cfg(&conn, "shop_name", ""),
            "boss_whatsapp": get_cfg(&conn, "boss_whatsapp", ""),
            "boss_wechat": get_cfg(&conn, "boss_wechat", ""),
            "services": services,
        });
        let canonical = match jcs_canonicalize(&payload_obj) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let boss_sig = match ed25519_sign_hex(&sign_sk, &canonical) {
            Ok(s) => s,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let payload_json = String::from_utf8(canonical).unwrap_or_default();
        let body = serde_json::to_vec(&json!({
            "version": new_ver,
            "payload_json": payload_json,
            "boss_signature": boss_sig,
        }))
        .unwrap_or_default();
        (new_ver, services.len(), body)
    };

    match signed_relay_request(&state.http, db, reqwest::Method::POST, "/api/v2/downlink/catalog", "", body).await {
        Ok(r) if r.status().is_success() => {
            if let Ok(conn) = open_conn(db) {
                let _ = set_cfg(&conn, "catalog_version", &new_ver.to_string());
            }
            Json(json!({
                "status": "success",
                "version": new_ver,
                "service_count": service_count
            }))
            .into_response()
        }
        Ok(r) => json_err(StatusCode::BAD_GATEWAY, format!("Node R catalog publish failed: {}", r.text().await.unwrap_or_default())),
        Err(e) => json_err(StatusCode::BAD_GATEWAY, format!("Cannot reach Node R: {e}")),
    }
}

async fn issue_settlement(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IssueSettlementReq>,
) -> Response {
    let db = &state.settings.db_path;
    let (receipt_id, up_to_seq, period_start, period_end, remaining_balance, boss_sig, settled_at, relay_body) = {
        let conn = match open_conn(db) {
            Ok(c) => c,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let encrypt_pub: Option<String> = conn
            .query_row(
                "SELECT encrypt_pub_key FROM therapist_chain_state WHERE device_id = ?1",
                params![req.device_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        let Some(t_enc_pub) = encrypt_pub else {
            return json_err(StatusCode::NOT_FOUND, "Therapist not found");
        };
        if t_enc_pub.is_empty() {
            return json_err(StatusCode::BAD_REQUEST, "Therapist missing X25519 encrypt_pub_key");
        }

        let (_, max_seq, last_settled_seq, _, _, prev_settled, _) =
            therapist_financials(&conn, &req.device_id);
        let up_to_seq = req.up_to_seq_no.unwrap_or(max_seq);
        if up_to_seq < last_settled_seq {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("up_to_seq_no ({up_to_seq}) cannot be less than previous settled seq ({last_settled_seq})"),
            );
        }

        let (earned_up_to, p_start_opt, p_end_opt): (i64, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT COALESCE(SUM(commission_due_cents), 0), MIN(client_timestamp), MAX(client_timestamp)
                 FROM master_ledger WHERE device_id = ?1 AND seq_no <= ?2",
                params![req.device_id, up_to_seq],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, None, None));

        let remaining = earned_up_to - prev_settled - req.amount_received_cents;
        let short_uid = Uuid::new_v4().simple().to_string()[..6].to_ascii_uppercase();
        let receipt_id = format!("SET-{}-{up_to_seq:05}-{short_uid}", req.device_id);
        let settled_at = Utc::now().to_rfc3339();
        let p_start = p_start_opt.unwrap_or_else(|| settled_at.clone());
        let p_end = p_end_opt.unwrap_or_else(|| settled_at.clone());
        let method = req.payment_method.trim().to_ascii_uppercase();

        let payload = json!({
            "receipt_id": receipt_id,
            "target_device_id": req.device_id,
            "up_to_seq_no": up_to_seq,
            "period_start": p_start,
            "period_end": p_end,
            "amount_settled_cents": req.amount_received_cents,
            "settled_balance_cents": remaining,
            "payment_method": method,
            "note": req.note.trim(),
            "settled_at": settled_at,
        });

        let sign_sk = get_cfg(&conn, "sign_sk_hex", "");
        let sealed = match seal_envelope(&payload, &sign_sk, &t_enc_pub, &req.device_id, &receipt_id) {
            Ok(s) => s,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };

        let relay_body = serde_json::to_vec(&json!({
            "receipt_id": receipt_id,
            "target_device_id": req.device_id,
            "encrypted_receipt": B64.encode(&sealed.envelope_bytes),
            "boss_signature": sealed.sender_signature_hex,
        }))
        .unwrap_or_default();

        (
            receipt_id,
            up_to_seq,
            p_start,
            p_end,
            remaining,
            sealed.sender_signature_hex,
            settled_at,
            relay_body,
        )
    };

    let mut published = 0i64;
    let mut relay_error: Option<String> = None;
    if req.publish_to_relay {
        match signed_relay_request(&state.http, db, reqwest::Method::POST, "/api/v2/downlink/receipt", "", relay_body).await {
            Ok(r) if r.status().is_success() => published = 1,
            Ok(r) => relay_error = Some(format!("Node R receipt publish failed ({}): {}", r.status(), r.text().await.unwrap_or_default())),
            Err(e) => relay_error = Some(e),
        }
    }

    if let Ok(conn) = open_conn(db) {
        let _ = conn.execute(
            "INSERT INTO boss_settlements (receipt_id, device_id, up_to_seq_no, period_start, period_end, amount_received_cents, remaining_balance_cents, payment_method, note, boss_signature, published_to_relay, settled_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                receipt_id,
                req.device_id,
                up_to_seq,
                period_start,
                period_end,
                req.amount_received_cents,
                remaining_balance,
                req.payment_method.trim().to_ascii_uppercase(),
                req.note.trim(),
                boss_sig,
                published,
                settled_at,
            ],
        );
    }

    Json(json!({
        "status": "success",
        "receipt_id": receipt_id,
        "up_to_seq_no": up_to_seq,
        "remaining_balance_cents": remaining_balance,
        "published_to_relay": published == 1,
        "relay_error": relay_error,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Reports & CSV Export
// ---------------------------------------------------------------------------

async fn get_report(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ReportQuery>,
) -> Response {
    let now = Utc::now();
    let cutoff: Option<i64> = match q.period.as_str() {
        "daily" => Some(
            now.with_hour(0)
                .and_then(|d| d.with_minute(0))
                .and_then(|d| d.with_second(0))
                .unwrap_or(now)
                .timestamp(),
        ),
        "weekly" => Some((now - Duration::days(7)).timestamp()),
        "monthly" => Some((now - Duration::days(30)).timestamp()),
        _ => None,
    };

    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let mut order_count = 0i64;
    let mut reversal_count = 0i64;
    let mut revenue_cents = 0i64;
    let mut commission_due_cents = 0i64;
    let mut by_service: HashMap<String, (i64, i64, i64)> = HashMap::new();
    let mut by_therapist: HashMap<String, (String, i64, i64, i64, i64)> = HashMap::new();
    let mut audit_counts: HashMap<String, i64> = HashMap::new();

    if let Ok(mut stmt) = conn.prepare("SELECT device_id, therapist_name, record_type, service_name, custom_price_cents, commission_due_cents, client_timestamp, audit_flags FROM master_ledger") {
        if let Ok(iter) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<String>>(7)?.unwrap_or_else(|| "[]".into()),
            ))
        }) {
            for (dev, tname, rtype, sname, price, comm, ts_str, flags_raw) in iter.filter_map(|x| x.ok()) {
                if let Some(cut) = cutoff {
                    if parse_iso_unix(&ts_str).unwrap_or(0) < cut {
                        continue;
                    }
                }
                if rtype == "REVERSAL" {
                    reversal_count += 1;
                } else {
                    order_count += 1;
                }
                revenue_cents += price;
                commission_due_cents += comm;

                let se = by_service.entry(sname).or_insert((0, 0, 0));
                se.0 += 1;
                se.1 += price;
                se.2 += comm;

                let te = by_therapist.entry(dev).or_insert((tname, 0, 0, 0, 0));
                if rtype == "REVERSAL" {
                    te.2 += 1;
                } else {
                    te.1 += 1;
                }
                te.3 += price;
                te.4 += comm;

                let flags: Vec<String> = serde_json::from_str(&flags_raw).unwrap_or_default();
                for f in flags {
                    *audit_counts.entry(f).or_insert(0) += 1;
                }
            }
        }
    }

    let mut settled_cents = 0i64;
    if let Ok(mut stmt) = conn.prepare("SELECT amount_received_cents, settled_at FROM boss_settlements") {
        if let Ok(iter) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
            for (amt, sat) in iter.filter_map(|x| x.ok()) {
                if let Some(cut) = cutoff {
                    if parse_iso_unix(&sat).unwrap_or(0) < cut {
                        continue;
                    }
                }
                settled_cents += amt;
            }
        }
    }

    let mut svc_vec: Vec<Value> = by_service
        .into_iter()
        .map(|(name, (cnt, rev, comm))| json!({"service_name": name, "count": cnt, "revenue_cents": rev, "commission_cents": comm}))
        .collect();
    svc_vec.sort_by(|a, b| b["revenue_cents"].as_i64().cmp(&a["revenue_cents"].as_i64()));

    let mut th_vec: Vec<Value> = by_therapist
        .into_iter()
        .map(|(dev, (name, ord, revc, rev, comm))| json!({"device_id": dev, "therapist_name": name, "orders": ord, "reversals": revc, "revenue_cents": rev, "commission_cents": comm}))
        .collect();
    th_vec.sort_by(|a, b| b["revenue_cents"].as_i64().cmp(&a["revenue_cents"].as_i64()));

    Json(json!({
        "period": q.period,
        "generated_at": now.to_rfc3339(),
        "order_count": order_count,
        "reversal_count": reversal_count,
        "revenue_cents": revenue_cents,
        "commission_due_cents": commission_due_cents,
        "settled_cents": settled_cents,
        "audit_counts": audit_counts,
        "by_service": svc_vec,
        "by_therapist": th_vec,
    }))
    .into_response()
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

async fn export_csv(State(state): State<Arc<AppState>>) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut out = String::from("\u{feff}record_id,device_id,therapist_name,seq_no,record_type,service_name,duration_minutes,price_cents,commission_due_cents,client_timestamp,relay_received_at,audit_flags,note\r\n");
    if let Ok(mut stmt) = conn.prepare("SELECT record_id, device_id, therapist_name, seq_no, record_type, service_name, duration_minutes, custom_price_cents, commission_due_cents, client_timestamp, relay_received_at, audit_flags, note FROM master_ledger ORDER BY client_timestamp DESC, seq_no DESC") {
        if let Ok(iter) = stmt.query_map([], |r| {
            Ok(format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{}\r\n",
                csv_escape(&r.get::<_, String>(0)?),
                csv_escape(&r.get::<_, String>(1)?),
                csv_escape(&r.get::<_, String>(2)?),
                r.get::<_, i64>(3)?,
                csv_escape(&r.get::<_, String>(4)?),
                csv_escape(&r.get::<_, String>(5)?),
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                csv_escape(&r.get::<_, String>(9)?),
                csv_escape(&r.get::<_, String>(10)?),
                csv_escape(&r.get::<_, Option<String>>(11)?.unwrap_or_default()),
                csv_escape(&r.get::<_, Option<String>>(12)?.unwrap_or_default()),
            ))
        }) {
            for line in iter.filter_map(|x| x.ok()) {
                out.push_str(&line);
            }
        }
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=master_ledger_v21.csv",
            ),
        ],
        out,
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// BIP-39 Recovery & Zero-Knowledge Backup Snapshots
// ---------------------------------------------------------------------------

async fn reveal_mnemonic(State(state): State<Arc<AppState>>) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    Json(json!({
        "mnemonic": get_cfg(&conn, "mnemonic", ""),
        "verify_pub_key": get_cfg(&conn, "verify_pub_hex", ""),
        "encrypt_pub_key": get_cfg(&conn, "encrypt_pub_hex", ""),
    }))
    .into_response()
}

async fn import_mnemonic(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportMnemonicReq>,
) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = apply_boss_keys(&conn, &req.mnemonic) {
        return json_err(StatusCode::BAD_REQUEST, e);
    }
    Json(json!({
        "status": "success",
        "verify_pub_key": get_cfg(&conn, "verify_pub_hex", ""),
        "encrypt_pub_key": get_cfg(&conn, "encrypt_pub_hex", ""),
    }))
    .into_response()
}

async fn export_backup(State(state): State<Arc<AppState>>) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let backup_key = get_cfg(&conn, "backup_key_hex", "");

    let therapists: Vec<Value> = conn
        .prepare("SELECT device_id, therapist_name, verify_pub_key, encrypt_pub_key, verified_seq_no, verified_record_hash, commission_override_bps, status, updated_at FROM therapist_chain_state")
        .ok()
        .and_then(|mut s| s.query_map([], |r| Ok(json!({
            "device_id": r.get::<_, String>(0)?, "therapist_name": r.get::<_, String>(1)?,
            "verify_pub_key": r.get::<_, String>(2)?, "encrypt_pub_key": r.get::<_, String>(3)?,
            "verified_seq_no": r.get::<_, i64>(4)?, "verified_record_hash": r.get::<_, String>(5)?,
            "commission_override_bps": r.get::<_, Option<i64>>(6)?, "status": r.get::<_, String>(7)?,
            "updated_at": r.get::<_, String>(8)?
        }))).ok().map(|i| i.filter_map(|x| x.ok()).collect()))
        .unwrap_or_default();

    let ledger: Vec<Value> = conn
        .prepare("SELECT record_id, device_id, therapist_name, seq_no, prev_hash, record_hash, catalog_version, record_type, reversal_target_id, service_id, service_name, duration_minutes, custom_price_cents, applied_commission_bps, commission_due_cents, note, client_timestamp, customer_confirmed_at, relay_id, relay_received_at, relay_sig, audit_flags, imported_at FROM master_ledger")
        .ok()
        .and_then(|mut s| s.query_map([], |r| Ok(json!({
            "record_id": r.get::<_, String>(0)?, "device_id": r.get::<_, String>(1)?,
            "therapist_name": r.get::<_, String>(2)?, "seq_no": r.get::<_, i64>(3)?,
            "prev_hash": r.get::<_, String>(4)?, "record_hash": r.get::<_, String>(5)?,
            "catalog_version": r.get::<_, i64>(6)?, "record_type": r.get::<_, String>(7)?,
            "reversal_target_id": r.get::<_, Option<String>>(8)?, "service_id": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            "service_name": r.get::<_, String>(10)?, "duration_minutes": r.get::<_, i64>(11)?,
            "custom_price_cents": r.get::<_, i64>(12)?, "applied_commission_bps": r.get::<_, i64>(13)?,
            "commission_due_cents": r.get::<_, i64>(14)?, "note": r.get::<_, Option<String>>(15)?.unwrap_or_default(),
            "client_timestamp": r.get::<_, String>(16)?, "customer_confirmed_at": r.get::<_, Option<String>>(17)?,
            "relay_id": r.get::<_, Option<i64>>(18)?, "relay_received_at": r.get::<_, String>(19)?,
            "relay_sig": r.get::<_, String>(20)?, "audit_flags": r.get::<_, Option<String>>(21)?.unwrap_or_else(|| "[]".into()),
            "imported_at": r.get::<_, Option<String>>(22)?.unwrap_or_default()
        }))).ok().map(|i| i.filter_map(|x| x.ok()).collect()))
        .unwrap_or_default();

    let settlements: Vec<Value> = conn
        .prepare("SELECT receipt_id, device_id, up_to_seq_no, period_start, period_end, amount_received_cents, remaining_balance_cents, payment_method, note, boss_signature, published_to_relay, settled_at FROM boss_settlements")
        .ok()
        .and_then(|mut s| s.query_map([], |r| Ok(json!({
            "receipt_id": r.get::<_, String>(0)?, "device_id": r.get::<_, String>(1)?,
            "up_to_seq_no": r.get::<_, i64>(2)?, "period_start": r.get::<_, String>(3)?,
            "period_end": r.get::<_, String>(4)?, "amount_received_cents": r.get::<_, i64>(5)?,
            "remaining_balance_cents": r.get::<_, i64>(6)?, "payment_method": r.get::<_, String>(7)?,
            "note": r.get::<_, String>(8)?, "boss_signature": r.get::<_, String>(9)?,
            "published_to_relay": r.get::<_, i64>(10)?, "settled_at": r.get::<_, String>(11)?
        }))).ok().map(|i| i.filter_map(|x| x.ok()).collect()))
        .unwrap_or_default();

    let catalog: Vec<Value> = conn
        .prepare("SELECT service_id, name, default_duration, suggested_price_cents, commission_type, commission_value, is_active, updated_at FROM catalog_items")
        .ok()
        .and_then(|mut s| s.query_map([], |r| Ok(json!({
            "service_id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?,
            "default_duration": r.get::<_, i64>(2)?, "suggested_price_cents": r.get::<_, i64>(3)?,
            "commission_type": r.get::<_, String>(4)?, "commission_value": r.get::<_, i64>(5)?,
            "is_active": r.get::<_, i64>(6)?, "updated_at": r.get::<_, String>(7)?
        }))).ok().map(|i| i.filter_map(|x| x.ok()).collect()))
        .unwrap_or_default();

    let snapshot = json!({
        "version": "2.1",
        "exported_at": Utc::now().to_rfc3339(),
        "boss_device_id": get_cfg(&conn, "boss_device_id", "BOSS_01"),
        "shop_name": get_cfg(&conn, "shop_name", ""),
        "relay_url": get_cfg(&conn, "relay_url", ""),
        "relay_verify_pub_key": get_cfg(&conn, "relay_verify_pub_key", ""),
        "catalog_version": get_cfg(&conn, "catalog_version", "0").parse::<i64>().unwrap_or(0),
        "therapist_chain_state": therapists,
        "master_ledger": ledger,
        "boss_settlements": settlements,
        "catalog_items": catalog,
    });

    match encrypt_backup_snapshot(&snapshot, &backup_key) {
        Ok(blob) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=node_b_snapshot.p2pbackup",
                ),
            ],
            String::from_utf8(blob).unwrap_or_default(),
        )
            .into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn restore_backup(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RestoreBackupReq>,
) -> Response {
    let conn = match open_conn(&state.settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let backup_key = get_cfg(&conn, "backup_key_hex", "");
    let snapshot = match decrypt_backup_snapshot(req.backup_blob.as_bytes(), &backup_key) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    if let Some(s) = snapshot["shop_name"].as_str() {
        let _ = set_cfg(&conn, "shop_name", s);
    }
    if let Some(d) = snapshot["boss_device_id"].as_str() {
        let _ = set_cfg(&conn, "boss_device_id", d);
    }
    if let Some(u) = snapshot["relay_url"].as_str() {
        let _ = set_cfg(&conn, "relay_url", u);
    }
    if let Some(rp) = snapshot["relay_verify_pub_key"].as_str() {
        let _ = set_cfg(&conn, "relay_verify_pub_key", rp);
    }
    if let Some(cv) = snapshot["catalog_version"].as_i64() {
        let _ = set_cfg(&conn, "catalog_version", &cv.to_string());
    }

    let therapists = snapshot["therapist_chain_state"].as_array().cloned().unwrap_or_default();
    for t in &therapists {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO therapist_chain_state (device_id, therapist_name, verify_pub_key, encrypt_pub_key, verified_seq_no, verified_record_hash, commission_override_bps, status, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                t["device_id"].as_str().unwrap_or(""),
                t["therapist_name"].as_str().unwrap_or(""),
                t["verify_pub_key"].as_str().unwrap_or(""),
                t["encrypt_pub_key"].as_str().unwrap_or(""),
                t["verified_seq_no"].as_i64().unwrap_or(0),
                t["verified_record_hash"].as_str().unwrap_or(GENESIS_HASH),
                t["commission_override_bps"].as_i64(),
                t["status"].as_str().unwrap_or("ACTIVE"),
                t["updated_at"].as_str().unwrap_or(""),
            ],
        );
    }

    let ledger = snapshot["master_ledger"].as_array().cloned().unwrap_or_default();
    for r in &ledger {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO master_ledger (record_id, device_id, therapist_name, seq_no, prev_hash, record_hash, catalog_version, record_type, reversal_target_id, service_id, service_name, duration_minutes, custom_price_cents, applied_commission_bps, commission_due_cents, note, client_timestamp, customer_confirmed_at, relay_id, relay_received_at, relay_sig, audit_flags, imported_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)",
            params![
                r["record_id"].as_str().unwrap_or(""),
                r["device_id"].as_str().unwrap_or(""),
                r["therapist_name"].as_str().unwrap_or(""),
                r["seq_no"].as_i64().unwrap_or(0),
                r["prev_hash"].as_str().unwrap_or(""),
                r["record_hash"].as_str().unwrap_or(""),
                r["catalog_version"].as_i64().unwrap_or(0),
                r["record_type"].as_str().unwrap_or("SERVICE"),
                r["reversal_target_id"].as_str(),
                r["service_id"].as_str().unwrap_or(""),
                r["service_name"].as_str().unwrap_or(""),
                r["duration_minutes"].as_i64().unwrap_or(0),
                r["custom_price_cents"].as_i64().unwrap_or(0),
                r["applied_commission_bps"].as_i64().unwrap_or(0),
                r["commission_due_cents"].as_i64().unwrap_or(0),
                r["note"].as_str().unwrap_or(""),
                r["client_timestamp"].as_str().unwrap_or(""),
                r["customer_confirmed_at"].as_str(),
                r["relay_id"].as_i64(),
                r["relay_received_at"].as_str().unwrap_or(""),
                r["relay_sig"].as_str().unwrap_or(""),
                r["audit_flags"].as_str().unwrap_or("[]"),
                r["imported_at"].as_str().unwrap_or(""),
            ],
        );
    }

    let settlements = snapshot["boss_settlements"].as_array().cloned().unwrap_or_default();
    for s in &settlements {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO boss_settlements (receipt_id, device_id, up_to_seq_no, period_start, period_end, amount_received_cents, remaining_balance_cents, payment_method, note, boss_signature, published_to_relay, settled_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                s["receipt_id"].as_str().unwrap_or(""),
                s["device_id"].as_str().unwrap_or(""),
                s["up_to_seq_no"].as_i64().unwrap_or(0),
                s["period_start"].as_str().unwrap_or(""),
                s["period_end"].as_str().unwrap_or(""),
                s["amount_received_cents"].as_i64().unwrap_or(0),
                s["remaining_balance_cents"].as_i64().unwrap_or(0),
                s["payment_method"].as_str().unwrap_or("CASH"),
                s["note"].as_str().unwrap_or(""),
                s["boss_signature"].as_str().unwrap_or(""),
                s["published_to_relay"].as_i64().unwrap_or(1),
                s["settled_at"].as_str().unwrap_or(""),
            ],
        );
    }

    let catalog = snapshot["catalog_items"].as_array().cloned().unwrap_or_default();
    for c in &catalog {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO catalog_items (service_id, name, default_duration, suggested_price_cents, commission_type, commission_value, is_active, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                c["service_id"].as_str().unwrap_or(""),
                c["name"].as_str().unwrap_or(""),
                c["default_duration"].as_i64().unwrap_or(60),
                c["suggested_price_cents"].as_i64().unwrap_or(0),
                c["commission_type"].as_str().unwrap_or("PERCENTAGE_BPS"),
                c["commission_value"].as_i64().unwrap_or(3500),
                c["is_active"].as_i64().unwrap_or(1),
                c["updated_at"].as_str().unwrap_or(""),
            ],
        );
    }

    Json(json!({
        "status": "success",
        "restored_ledger": ledger.len(),
        "restored_therapists": therapists.len(),
        "restored_settlements": settlements.len(),
    }))
    .into_response()
}

pub fn create_router(settings: NodeBSettings) -> Router {
    let _ = init_db(&settings);
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("reqwest client");
    let state = Arc::new(AppState {
        settings,
        http,
        sessions: Mutex::new(HashMap::new()),
    });

    Router::new()
        .route("/", get(serve_index))
        .route("/static/styles.css", get(serve_css))
        .route("/static/app.js", get(serve_js))
        .route("/static/manifest.json", get(serve_manifest))
        .route("/api/node-b/auth/status", get(auth_status))
        .route("/api/node-b/auth/login", post(auth_login))
        .route("/api/node-b/auth/logout", post(auth_logout))
        .route("/api/node-b/auth/set-pin", post(auth_set_pin))
        .route("/api/node-b/state", get(get_state))
        .route("/api/node-b/config", post(update_config))
        .route("/api/node-b/reconcile/mark", post(mark_dual_reconcile))
        .route("/api/node-b/reconcile/sms", post(reconcile_sms_batch))
        .route("/api/node-b/pairing/claim-relay", post(boss_claim_relay_pairing))
        .route("/api/node-b/devices/register", post(register_therapist))
        .route("/api/node-b/devices/:device_id/status", post(set_device_status))
        .route("/api/node-b/sync", post(sync_from_relay))
        .route("/api/node-b/catalog/items", post(upsert_catalog_item))
        .route("/api/node-b/catalog/items/:service_id", delete(delete_catalog_item))
        .route("/api/node-b/catalog/publish", post(publish_catalog))
        .route("/api/node-b/settlements", post(issue_settlement))
        .route("/api/node-b/reports", get(get_report))
        .route("/api/node-b/reports/export.csv", get(export_csv))
        .route("/api/node-b/recovery/mnemonic", get(reveal_mnemonic))
        .route("/api/node-b/recovery/import-mnemonic", post(import_mnemonic))
        .route("/api/node-b/backup/export", post(export_backup))
        .route("/api/node-b/backup/restore", post(restore_backup))
        .layer(middleware::from_fn_with_state(state.clone(), boss_pin_auth_middleware))
        .with_state(state)
}

pub async fn serve(settings: NodeBSettings) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    init_db(&settings)?;
    let addr: SocketAddr = format!("{}:{}", settings.host, settings.port).parse()?;
    tracing::info!("Node B (Rust Core) listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, create_router(settings)).await?;
    Ok(())
}
