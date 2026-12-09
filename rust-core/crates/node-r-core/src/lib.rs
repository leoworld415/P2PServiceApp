//! Node R — Ultra-Lightweight Native Rust Blind Relay (SSD v2.1).
//!
//! 100% API and SQLite WAL schema compatible with `node-r/node_r.py`, engineered
//! for low-RAM / dual-core old store laptops (~5 MB RSS).

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{ConnectInfo, Query, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ipnet::IpNet;
use p2p_crypto::{
    canonical_request_message, ed25519_verify_hex, generate_ed25519_keypair, make_qr_svg,
    sha256_hex, sign_relay_receipt, validate_ed25519_pub_hex, validate_x25519_pub_hex,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

pub const ACTIVE: &str = "ACTIVE";
pub const REVOKED: &str = "REVOKED";
const MAX_DEVICE_ID_LEN: usize = 128;
const MAX_NONCE_LEN: usize = 128;
const MAX_RECORD_ID_LEN: usize = 128;

pub const DEFAULT_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
];

#[derive(Debug, Clone)]
pub struct NodeRSettings {
    pub db_path: String,
    pub host: String,
    pub port: u16,
    pub clock_skew: i64,
    pub max_envelope: usize,
    pub pending_cap: i64,
    pub min_free_bytes: u64,
    pub max_body: usize,
    pub fetch_limit_max: i64,
    pub allowed_cidrs: Vec<IpNet>,
    pub enforce_cidr: bool,
    pub ssl_cert: Option<String>,
    pub ssl_key: Option<String>,
    pub node_a_port: u16,
    pub node_b_port: u16,
}

impl Default for NodeRSettings {
    fn default() -> Self {
        Self::from_env()
    }
}

impl NodeRSettings {
    pub fn from_env() -> Self {
        let cidr_raw = std::env::var("NODE_R_ALLOWED_CIDRS").ok();
        let allowed_cidrs: Vec<IpNet> = match cidr_raw {
            Some(ref s) if !s.trim().is_empty() => s
                .split(',')
                .filter_map(|p| p.trim().parse::<IpNet>().ok())
                .collect(),
            _ => DEFAULT_CIDRS
                .iter()
                .filter_map(|c| c.parse::<IpNet>().ok())
                .collect(),
        };
        let enforce_cidr = std::env::var("NODE_R_ENFORCE_CIDR")
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);

        Self {
            db_path: env_str("NODE_R_DB", "data/node_r.db"),
            host: env_str("NODE_R_HOST", "0.0.0.0"),
            port: env_u16("NODE_R_PORT", 8000),
            clock_skew: env_i64("NODE_R_CLOCK_SKEW", 300),
            max_envelope: env_usize("NODE_R_MAX_ENVELOPE", 64 * 1024),
            pending_cap: env_i64("NODE_R_PENDING_CAP", 5000),
            min_free_bytes: env_u64("NODE_R_DISK_MIN_FREE", 200 * 1024 * 1024),
            max_body: env_usize("NODE_R_MAX_BODY", 128 * 1024),
            fetch_limit_max: 200,
            allowed_cidrs,
            enforce_cidr,
            ssl_cert: std::env::var("NODE_R_SSL_CERT").ok().filter(|v| !v.is_empty()),
            ssl_key: std::env::var("NODE_R_SSL_KEY").ok().filter(|v| !v.is_empty()),
            node_a_port: env_u16("NODE_A_PORT", 8001),
            node_b_port: env_u16("NODE_B_PORT", 8002),
        }
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn disk_free_bytes(db_path: &str) -> u64 {
    let dir = Path::new(db_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let _ = std::fs::create_dir_all(dir);
    fs2::available_space(dir).unwrap_or(u64::MAX)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn is_valid_host_token(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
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

fn env_i64(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn detect_lan_ip() -> String {
    let rfc1918: Vec<IpNet> = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let mut found: Vec<String> = Vec::new();
    for probe in ["192.168.1.1:80", "10.0.0.1:80", "172.16.0.1:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if rfc1918.iter().any(|n| n.contains(&ip)) {
                        let s = ip.to_string();
                        if !found.contains(&s) {
                            found.push(s);
                        }
                    }
                }
            }
        }
    }
    for prefix in ["192.168.", "10.", "172."] {
        if let Some(ip) = found.iter().find(|s| s.starts_with(prefix)) {
            return ip.clone();
        }
    }
    found.into_iter().next().unwrap_or_else(|| "127.0.0.1".to_string())
}

// ---------------------------------------------------------------------------
// SQLite WAL Setup (Low-RAM cache_size=-2000 = 2MB cap)
// ---------------------------------------------------------------------------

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

fn ensure_column(conn: &Connection, table: &str, col: &str, def: &str) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(|r| r.ok())
        .collect();
    if !cols.contains(col) {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {def}"), [])?;
    }
    Ok(())
}

fn ensure_relay_identity(conn: &Connection) -> rusqlite::Result<(String, String)> {
    let existing: Option<(String, String)> = conn
        .query_row(
            "SELECT sign_sk_hex, verify_pub_hex FROM relay_identity WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some(pair) = existing {
        return Ok(pair);
    }
    let (sk, pubk) = generate_ed25519_keypair();
    conn.execute(
        "INSERT INTO relay_identity (id, sign_sk_hex, verify_pub_hex) VALUES (1, ?1, ?2)",
        params![sk, pubk],
    )?;
    Ok((sk, pubk))
}

pub fn init_db(db_path: &str) -> rusqlite::Result<()> {
    let conn = open_conn(db_path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS relay_identity (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            sign_sk_hex TEXT NOT NULL,
            verify_pub_hex TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS device_registry (
            device_id TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            verify_pub_key TEXT NOT NULL,
            encrypt_pub_key TEXT NOT NULL DEFAULT '',
            display_name TEXT NOT NULL DEFAULT '',
            status TEXT DEFAULT 'ACTIVE',
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS uplink_queue (
            relay_id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_record_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            encrypted_envelope BLOB NOT NULL,
            relay_received_at TEXT NOT NULL,
            relay_sig TEXT NOT NULL DEFAULT '',
            UNIQUE (device_id, client_record_id)
        );
        CREATE TABLE IF NOT EXISTS used_nonces (
            device_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            ts INTEGER NOT NULL,
            PRIMARY KEY (device_id, nonce)
        );
        CREATE TABLE IF NOT EXISTS ack_log (
            ack_id INTEGER PRIMARY KEY AUTOINCREMENT,
            boss_device_id TEXT NOT NULL,
            relay_ids TEXT NOT NULL,
            body_sha256 TEXT NOT NULL,
            signature TEXT NOT NULL,
            ts INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS acked_records (
            device_id TEXT NOT NULL,
            client_record_id TEXT NOT NULL,
            relay_id INTEGER,
            acked_at INTEGER NOT NULL,
            PRIMARY KEY (device_id, client_record_id)
        );
        CREATE TABLE IF NOT EXISTS downlink_catalog (
            version INTEGER PRIMARY KEY,
            payload_json TEXT NOT NULL,
            boss_signature TEXT NOT NULL,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS downlink_receipts (
            receipt_id TEXT PRIMARY KEY,
            target_device_id TEXT NOT NULL,
            encrypted_receipt BLOB NOT NULL,
            boss_signature TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );",
    )?;
    ensure_column(&conn, "device_registry", "encrypt_pub_key", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(&conn, "device_registry", "display_name", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(&conn, "uplink_queue", "relay_sig", "TEXT NOT NULL DEFAULT ''")?;
    ensure_relay_identity(&conn)?;
    Ok(())
}

pub fn get_relay_identity(db_path: &str) -> rusqlite::Result<(String, String)> {
    init_db(db_path)?;
    let conn = open_conn(db_path)?;
    ensure_relay_identity(&conn)
}

pub fn register_device(
    db_path: &str,
    device_id: &str,
    role: &str,
    verify_pub_hex: &str,
    encrypt_pub_hex: &str,
    display_name: &str,
    status_val: &str,
) -> Result<(), String> {
    if device_id.is_empty() || device_id.len() > MAX_DEVICE_ID_LEN {
        return Err("invalid device_id".into());
    }
    let role_up = role.to_ascii_uppercase();
    if role_up != "THERAPIST" && role_up != "BOSS" {
        return Err("role must be THERAPIST or BOSS".into());
    }
    let status_up = status_val.to_ascii_uppercase();
    if status_up != ACTIVE && status_up != REVOKED {
        return Err("status must be ACTIVE or REVOKED".into());
    }
    let v_hex = validate_ed25519_pub_hex(verify_pub_hex).map_err(|e| e.to_string())?;
    let e_hex = validate_x25519_pub_hex(encrypt_pub_hex).map_err(|e| e.to_string())?;

    init_db(db_path).map_err(|e| e.to_string())?;
    let conn = open_conn(db_path).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO device_registry (
            device_id, role, verify_pub_key, encrypt_pub_key, display_name, status, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, CURRENT_TIMESTAMP)
         ON CONFLICT(device_id) DO UPDATE SET
            role = excluded.role,
            verify_pub_key = excluded.verify_pub_key,
            encrypt_pub_key = CASE WHEN excluded.encrypt_pub_key != '' THEN excluded.encrypt_pub_key ELSE device_registry.encrypt_pub_key END,
            display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE device_registry.display_name END,
            status = excluded.status,
            updated_at = CURRENT_TIMESTAMP",
        params![device_id, role_up, v_hex, e_hex, display_name.trim(), status_up],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn revoke_device(db_path: &str, device_id: &str) -> Result<bool, String> {
    if device_id.is_empty() {
        return Err("invalid device_id".into());
    }
    init_db(db_path).map_err(|e| e.to_string())?;
    let conn = open_conn(db_path).map_err(|e| e.to_string())?;
    let n = conn
        .execute(
            "UPDATE device_registry SET status = ?1, updated_at = CURRENT_TIMESTAMP WHERE device_id = ?2",
            params![REVOKED, device_id],
        )
        .map_err(|e| e.to_string())?;
    Ok(n > 0)
}

// ---------------------------------------------------------------------------
// Auth & HTTP Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AuthContext {
    device_id: String,
    #[allow(dead_code)]
    role: String,
    verify_pub_key: String,
    signature_hex: String,
}

fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "detail": msg.into() }))).into_response()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn authenticate_request(
    settings: &NodeRSettings,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    raw_body: &[u8],
    required_role: &str,
) -> Result<AuthContext, Response> {
    if raw_body.len() > settings.max_body {
        return Err(json_err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"));
    }

    let device_id = header_str(headers, "x-device-id")
        .ok_or_else(|| json_err(StatusCode::UNPROCESSABLE_ENTITY, "missing X-Device-Id"))?;
    let ts_str = header_str(headers, "x-timestamp")
        .ok_or_else(|| json_err(StatusCode::UNPROCESSABLE_ENTITY, "missing X-Timestamp"))?;
    let nonce = header_str(headers, "x-nonce")
        .ok_or_else(|| json_err(StatusCode::UNPROCESSABLE_ENTITY, "missing X-Nonce"))?;
    let sig_hex = header_str(headers, "x-signature")
        .ok_or_else(|| json_err(StatusCode::UNPROCESSABLE_ENTITY, "missing X-Signature"))?;

    if device_id.is_empty() || device_id.len() > MAX_DEVICE_ID_LEN {
        return Err(json_err(StatusCode::BAD_REQUEST, "invalid device id"));
    }
    if nonce.is_empty() || nonce.len() > MAX_NONCE_LEN {
        return Err(json_err(StatusCode::BAD_REQUEST, "invalid nonce"));
    }
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| json_err(StatusCode::BAD_REQUEST, "invalid timestamp"))?;

    let now = unix_now();
    if (now - ts).abs() > settings.clock_skew {
        return Err(json_err(
            StatusCode::UNAUTHORIZED,
            "TIMESTAMP_SKEW: timestamp out of sync",
        ));
    }

    let conn = open_conn(&settings.db_path)
        .map_err(|e| json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let cutoff = now - (settings.clock_skew * 2).max(600);
    let _ = conn.execute("DELETE FROM used_nonces WHERE ts < ?1", params![cutoff]);

    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT verify_pub_key, status, role FROM device_registry WHERE device_id = ?1",
            params![device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let Some((verify_pub_key, status, role)) = row else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "device not registered"));
    };
    if status != ACTIVE {
        return Err(json_err(StatusCode::FORBIDDEN, "device revoked"));
    }

    let msg = canonical_request_message(method.as_str(), path, ts_str, nonce, raw_body);
    if !ed25519_verify_hex(&verify_pub_key, &msg, sig_hex) {
        return Err(json_err(StatusCode::UNAUTHORIZED, "invalid signature"));
    }

    if let Err(err) = conn.execute(
        "INSERT INTO used_nonces (device_id, nonce, ts) VALUES (?1, ?2, ?3)",
        params![device_id, nonce, ts],
    ) {
        let msg = err.to_string();
        if msg.contains("UNIQUE") || msg.contains("PRIMARY KEY") {
            return Err(json_err(StatusCode::UNAUTHORIZED, "nonce replayed"));
        }
        return Err(json_err(StatusCode::INTERNAL_SERVER_ERROR, msg));
    }

    if role != required_role {
        return Err(json_err(StatusCode::FORBIDDEN, "forbidden role"));
    }

    Ok(AuthContext {
        device_id: device_id.to_string(),
        role,
        verify_pub_key,
        signature_hex: sig_hex.to_string(),
    })
}

async fn cidr_gate(
    State(settings): State<Arc<NodeRSettings>>,
    req: Request,
    next: Next,
) -> Response {
    if settings.enforce_cidr {
        if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
            let ip: IpAddr = match addr.ip() {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            if !settings.allowed_cidrs.iter().any(|net| net.contains(&ip)) {
                return json_err(StatusCode::FORBIDDEN, "client address not allowed");
            }
        }
    }
    if let Some(cl) = req.headers().get("content-length").and_then(|v| v.to_str().ok()) {
        match cl.parse::<usize>() {
            Ok(len) if len > settings.max_body => {
                return json_err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }
            Err(_) => return json_err(StatusCode::BAD_REQUEST, "invalid content-length"),
            _ => {}
        }
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Request / Query Models
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct UplinkRecordReq {
    client_record_id: String,
    encrypted_envelope: String,
}

#[derive(Deserialize)]
struct StatusQuery {
    client_record_id: String,
}

#[derive(Deserialize)]
struct FetchQuery {
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    after_id: i64,
}
fn default_limit() -> i64 {
    200
}

#[derive(Deserialize)]
struct AckReq {
    #[serde(default)]
    relay_ids: Vec<i64>,
}

#[derive(Deserialize)]
struct CatalogPublishReq {
    version: Option<i64>,
    payload_json: String,
    boss_signature: String,
}

#[derive(Deserialize)]
struct ReceiptPublishReq {
    receipt_id: String,
    target_device_id: String,
    encrypted_receipt: String,
    boss_signature: String,
}

#[derive(Deserialize)]
struct SyncQuery {
    #[serde(default)]
    catalog_ver: i64,
}

#[derive(Deserialize)]
struct DownlinkAckReq {
    #[serde(default)]
    receipt_ids: Vec<String>,
}

#[derive(Deserialize)]
struct AdminDeviceReq {
    device_id: String,
    #[serde(default = "default_role")]
    role: String,
    verify_pub_key: Option<String>,
    #[serde(default)]
    encrypt_pub_key: String,
    #[serde(default)]
    display_name: String,
    #[serde(default = "default_active")]
    status: String,
}
fn default_role() -> String {
    "THERAPIST".to_string()
}
fn default_active() -> String {
    ACTIVE.to_string()
}

// ---------------------------------------------------------------------------
// Route Handlers
// ---------------------------------------------------------------------------

async fn store_portal(
    State(settings): State<Arc<NodeRSettings>>,
    headers: HeaderMap,
) -> Html<String> {
    let host_hdr = header_str(&headers, "host").unwrap_or("");
    let host_only = host_hdr.split(':').next().unwrap_or("").trim();
    let host_ip = if is_valid_host_token(host_only)
        && !matches!(host_only, "127.0.0.1" | "localhost" | "0.0.0.0" | "::1")
    {
        host_only.to_string()
    } else {
        detect_lan_ip()
    };

    let scheme = if settings.ssl_cert.is_some() && settings.ssl_key.is_some() {
        "https"
    } else {
        "http"
    };
    let relay_url = html_escape(&format!("{scheme}://{}:{}", host_ip, settings.port));
    let node_a_raw = format!("http://{}:{}", host_ip, settings.node_a_port);
    let node_b_raw = format!("http://{}:{}", host_ip, settings.node_b_port);
    let node_a_url = html_escape(&node_a_raw);
    let node_b_url = html_escape(&node_b_raw);
    let qr_a = make_qr_svg(&node_a_raw);
    let qr_b = make_qr_svg(&node_b_raw);

    Html(format!(
        r#"<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>P2PServiceApp · 門市掃碼連線首頁 (Rust Core)</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang TC", "Microsoft JhengHei", sans-serif; background: #f1f5f9; color: #0f172a; }}
  .wrap {{ max-width: 920px; margin: 0 auto; padding: 28px 18px 48px; }}
  .hero {{ background: linear-gradient(135deg, #0f172a 0%, #0f766e 100%); color: #fff; padding: 24px; border-radius: 18px; margin-bottom: 20px; }}
  .hero h1 {{ margin: 0 0 6px; font-size: 1.45rem; }}
  .hero p {{ margin: 0; opacity: 0.92; font-size: 0.95rem; }}
  .pills {{ display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }}
  .ip-pill {{ background: rgba(255,255,255,0.16); padding: 6px 14px; border-radius: 999px; font-family: monospace; font-size: 0.88rem; }}
  .rust-pill {{ background: rgba(245,158,11,0.28); border: 1px solid rgba(251,191,36,0.5); padding: 6px 14px; border-radius: 999px; font-size: 0.84rem; font-weight: 700; }}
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
      <div class="pills">
        <span class="ip-pill">Node R 區網位址：{relay_url}</span>
        <span class="rust-pill">⚡ Rust Native Core v2.1 (Low-RAM Mode)</span>
      </div>
    </div>
    <div class="grid">
      <div class="card">
        <span class="tag tag-a">NODE A · 技師手機</span>
        <h2>技師工作台 / Therapist Site</h2>
        <p>離線記帳、客戶核對螢幕、沖銷單與個人回佣對帳</p>
        <div class="qr">{qr_a}</div>
        <a class="url" href="{node_a_url}" target="_blank">{node_a_url}</a>
        <a class="btn" href="{node_a_url}" target="_blank">直接開啟 Node A</a>
      </div>
      <div class="card">
        <span class="tag tag-b">NODE B · 老闆手機</span>
        <h2>老闆總控台 / Boss Site</h2>
        <p>拉取對帳、防弊稽核、發放結算收據、目錄與報表</p>
        <div class="qr">{qr_b}</div>
        <a class="url" href="{node_b_url}" target="_blank">{node_b_url}</a>
        <a class="btn btn-b" href="{node_b_url}" target="_blank">直接開啟 Node B</a>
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
</html>"#
    ))
}

async fn health_check(State(settings): State<Arc<NodeRSettings>>) -> Response {
    match get_relay_identity(&settings.db_path) {
        Ok((_, pub_hex)) => Json(json!({
            "status": "ok",
            "server_unix_ts": unix_now(),
            "relay_verify_pub_key": pub_hex,
            "engine": "rust-core-2.1"
        }))
        .into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn uplink_records(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Response {
    let auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/uplink/records",
        &headers,
        &raw_body,
        "THERAPIST",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let req: UplinkRecordReq = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid json: {e}")),
    };
    if req.client_record_id.is_empty() || req.client_record_id.len() > MAX_RECORD_ID_LEN {
        return json_err(StatusCode::UNPROCESSABLE_ENTITY, "invalid client_record_id");
    }
    let envelope = match B64.decode(req.encrypted_envelope.as_bytes()) {
        Ok(b) => b,
        Err(_) => return json_err(StatusCode::UNPROCESSABLE_ENTITY, "invalid base64"),
    };
    if envelope.len() > settings.max_envelope {
        return json_err(StatusCode::PAYLOAD_TOO_LARGE, "envelope too large");
    }
    if settings.min_free_bytes > 0 && disk_free_bytes(&settings.db_path) < settings.min_free_bytes {
        return json_err(StatusCode::INSUFFICIENT_STORAGE, "insufficient storage");
    }

    let received_at = unix_now().to_string();
    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let (relay_sk, _) = match ensure_relay_identity(&conn) {
        Ok(id) => id,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    let existing: Option<(i64, Vec<u8>, String, String)> = conn
        .query_row(
            "SELECT relay_id, encrypted_envelope, relay_received_at, relay_sig
             FROM uplink_queue WHERE device_id = ?1 AND client_record_id = ?2",
            params![auth.device_id, req.client_record_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap_or(None);

    if let Some((relay_id, existing_env, rec_at, r_sig)) = existing {
        let _ = conn.execute_batch("COMMIT");
        if existing_env == envelope {
            return Json(json!({
                "status": "success",
                "relay_id": relay_id,
                "relay_received_at": rec_at,
                "relay_sig": r_sig
            }))
            .into_response();
        }
        return json_err(StatusCode::CONFLICT, "record conflict");
    }

    let pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM uplink_queue WHERE device_id = ?1",
            params![auth.device_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if pending >= settings.pending_cap {
        let _ = conn.execute_batch("ROLLBACK");
        return json_err(StatusCode::TOO_MANY_REQUESTS, "pending cap exceeded");
    }

    let relay_sig = match sign_relay_receipt(&relay_sk, &req.client_record_id, &envelope, &received_at) {
        Ok(s) => s,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    };

    if let Err(e) = conn.execute(
        "INSERT INTO uplink_queue (client_record_id, device_id, encrypted_envelope, relay_received_at, relay_sig)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![req.client_record_id, auth.device_id, envelope, received_at, relay_sig],
    ) {
        let _ = conn.execute_batch("ROLLBACK");
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let relay_id = conn.last_insert_rowid();
    let _ = conn.execute_batch("COMMIT");

    Json(json!({
        "status": "success",
        "relay_id": relay_id,
        "relay_received_at": received_at,
        "relay_sig": relay_sig
    }))
    .into_response()
}

async fn uplink_status(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<StatusQuery>,
) -> Response {
    let auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/uplink/status",
        &headers,
        &[],
        "THERAPIST",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    if q.client_record_id.is_empty() || q.client_record_id.len() > MAX_RECORD_ID_LEN {
        return json_err(StatusCode::UNPROCESSABLE_ENTITY, "invalid client_record_id");
    }

    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let queued: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM uplink_queue WHERE device_id = ?1 AND client_record_id = ?2",
            params![auth.device_id, q.client_record_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);

    let state = if queued.is_some() {
        "queued"
    } else {
        let acked: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM acked_records WHERE device_id = ?1 AND client_record_id = ?2",
                params![auth.device_id, q.client_record_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if acked.is_some() {
            "acked"
        } else {
            "unknown"
        }
    };

    Json(json!({
        "status": "success",
        "client_record_id": q.client_record_id,
        "state": state
    }))
    .into_response()
}

async fn fetch_uplink(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<FetchQuery>,
) -> Response {
    let _auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/uplink/fetch",
        &headers,
        &[],
        "BOSS",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let limit = q.limit.clamp(1, settings.fetch_limit_max);
    let after_id = q.after_id.max(0);
    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let mut stmt = match conn.prepare(
        "SELECT relay_id, client_record_id, device_id, encrypted_envelope, relay_received_at, relay_sig
         FROM uplink_queue WHERE relay_id > ?1 ORDER BY relay_id ASC LIMIT ?2",
    ) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let items: Vec<Value> = stmt
        .query_map(params![after_id, limit], |r| {
            let env: Vec<u8> = r.get(3)?;
            Ok(json!({
                "relay_id": r.get::<_, i64>(0)?,
                "client_record_id": r.get::<_, String>(1)?,
                "device_id": r.get::<_, String>(2)?,
                "encrypted_envelope": B64.encode(env),
                "relay_received_at": r.get::<_, String>(4)?,
                "relay_sig": r.get::<_, String>(5)?,
            }))
        })
        .ok()
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default();

    Json(json!({ "status": "success", "items": items })).into_response()
}

async fn ack_or_purge_impl(
    settings: Arc<NodeRSettings>,
    method: Method,
    path: &str,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Response {
    let auth = match authenticate_request(&settings, &method, path, &headers, &raw_body, "BOSS") {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let req: AckReq = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid json: {e}")),
    };
    if req.relay_ids.len() > 200 {
        return json_err(StatusCode::UNPROCESSABLE_ENTITY, "too many relay_ids (max 200)");
    }

    let mut unique_ids: Vec<i64> = Vec::new();
    let mut seen = HashSet::new();
    for id in req.relay_ids {
        if seen.insert(id) {
            unique_ids.push(id);
        }
    }

    let now = unix_now();
    let body_hash = sha256_hex(&raw_body);
    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    let ids_json = serde_json::to_string(&unique_ids).unwrap_or_else(|_| "[]".to_string());
    let _ = conn.execute(
        "INSERT INTO ack_log (boss_device_id, relay_ids, body_sha256, signature, ts)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![auth.device_id, ids_json, body_hash, auth.signature_hex, now],
    );

    let mut purged: Vec<i64> = Vec::new();
    for rid in &unique_ids {
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT device_id, client_record_id FROM uplink_queue WHERE relay_id = ?1",
                params![rid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or(None);
        if let Some((dev_id, client_rec_id)) = row {
            let _ = conn.execute(
                "INSERT INTO acked_records (device_id, client_record_id, relay_id, acked_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(device_id, client_record_id) DO UPDATE SET
                    relay_id = excluded.relay_id,
                    acked_at = excluded.acked_at",
                params![dev_id, client_rec_id, rid, now],
            );
            let _ = conn.execute("DELETE FROM uplink_queue WHERE relay_id = ?1", params![rid]);
            purged.push(*rid);
        }
    }
    let _ = conn.execute_batch("COMMIT");

    Json(json!({
        "status": "success",
        "purged_ids": purged,
        "purged_count": purged.len()
    }))
    .into_response()
}

async fn ack_uplink(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Response {
    ack_or_purge_impl(settings, method, "/api/v2/uplink/ack", headers, raw_body).await
}

async fn purge_uplink(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Response {
    ack_or_purge_impl(settings, method, "/api/v2/uplink/purge", headers, raw_body).await
}

// ---------------------------------------------------------------------------
// SSD v2.1 Downlink Endpoints
// ---------------------------------------------------------------------------

async fn publish_catalog(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Response {
    let auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/downlink/catalog",
        &headers,
        &raw_body,
        "BOSS",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let req: CatalogPublishReq = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid json: {e}")),
    };

    if !ed25519_verify_hex(
        &auth.verify_pub_key,
        req.payload_json.as_bytes(),
        &req.boss_signature,
    ) {
        return json_err(StatusCode::BAD_REQUEST, "invalid catalog boss_signature");
    }

    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let _ = conn.execute_batch("BEGIN IMMEDIATE");
    let current_v: i64 = conn
        .query_row("SELECT COALESCE(MAX(version), 0) FROM downlink_catalog", [], |r| r.get(0))
        .unwrap_or(0);
    let version = req.version.unwrap_or(current_v + 1);
    if version <= current_v {
        let _ = conn.execute_batch("ROLLBACK");
        return json_err(
            StatusCode::CONFLICT,
            format!("catalog version {version} must be greater than current {current_v}"),
        );
    }

    if let Err(e) = conn.execute(
        "INSERT INTO downlink_catalog (version, payload_json, boss_signature, updated_at)
         VALUES (?1, ?2, ?3, CURRENT_TIMESTAMP)",
        params![version, req.payload_json, req.boss_signature.to_ascii_lowercase()],
    ) {
        let _ = conn.execute_batch("ROLLBACK");
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let _ = conn.execute_batch("COMMIT");

    Json(json!({ "status": "success", "version": version })).into_response()
}

async fn publish_receipt(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Response {
    let _auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/downlink/receipt",
        &headers,
        &raw_body,
        "BOSS",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let req: ReceiptPublishReq = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid json: {e}")),
    };
    let enc_bytes = match B64.decode(req.encrypted_receipt.as_bytes()) {
        Ok(b) => b,
        Err(_) => return json_err(StatusCode::UNPROCESSABLE_ENTITY, "invalid base64 encrypted_receipt"),
    };
    if enc_bytes.len() > settings.max_envelope {
        return json_err(StatusCode::PAYLOAD_TOO_LARGE, "receipt envelope too large");
    }

    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let _ = conn.execute_batch("BEGIN IMMEDIATE");
    let target_role: Option<String> = conn
        .query_row(
            "SELECT role FROM device_registry WHERE device_id = ?1",
            params![req.target_device_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    if target_role.as_deref() != Some("THERAPIST") {
        let _ = conn.execute_batch("ROLLBACK");
        return json_err(StatusCode::NOT_FOUND, "target therapist device not found");
    }

    let existing: Option<Vec<u8>> = conn
        .query_row(
            "SELECT encrypted_receipt FROM downlink_receipts WHERE receipt_id = ?1",
            params![req.receipt_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    if let Some(prev) = existing {
        let _ = conn.execute_batch("COMMIT");
        if prev == enc_bytes {
            return Json(json!({ "status": "success", "receipt_id": req.receipt_id })).into_response();
        }
        return json_err(StatusCode::CONFLICT, "receipt_id conflict");
    }

    if let Err(e) = conn.execute(
        "INSERT INTO downlink_receipts (receipt_id, target_device_id, encrypted_receipt, boss_signature)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            req.receipt_id,
            req.target_device_id,
            enc_bytes,
            req.boss_signature.to_ascii_lowercase()
        ],
    ) {
        let _ = conn.execute_batch("ROLLBACK");
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let _ = conn.execute_batch("COMMIT");

    Json(json!({ "status": "success", "receipt_id": req.receipt_id })).into_response()
}

async fn sync_downlink(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<SyncQuery>,
) -> Response {
    let auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/downlink/sync",
        &headers,
        &[],
        "THERAPIST",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let cat_update: Option<Value> = conn
        .query_row(
            "SELECT version, payload_json, boss_signature, updated_at
             FROM downlink_catalog WHERE version > ?1 ORDER BY version DESC LIMIT 1",
            params![q.catalog_ver],
            |r| {
                Ok(json!({
                    "version": r.get::<_, i64>(0)?,
                    "payload_json": r.get::<_, String>(1)?,
                    "boss_signature": r.get::<_, String>(2)?,
                    "updated_at": r.get::<_, String>(3)?,
                }))
            },
        )
        .optional()
        .unwrap_or(None);

    let mut stmt = match conn.prepare(
        "SELECT receipt_id, target_device_id, encrypted_receipt, boss_signature, created_at
         FROM downlink_receipts WHERE target_device_id = ?1 ORDER BY created_at ASC",
    ) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let my_receipts: Vec<Value> = stmt
        .query_map(params![auth.device_id], |r| {
            let blob: Vec<u8> = r.get(2)?;
            Ok(json!({
                "receipt_id": r.get::<_, String>(0)?,
                "target_device_id": r.get::<_, String>(1)?,
                "encrypted_receipt": B64.encode(blob),
                "boss_signature": r.get::<_, String>(3)?,
                "created_at": r.get::<_, String>(4)?,
            }))
        })
        .ok()
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default();

    Json(json!({
        "status": "success",
        "catalog_update": cat_update,
        "my_receipts": my_receipts
    }))
    .into_response()
}

async fn ack_downlink(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Response {
    let auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/downlink/ack",
        &headers,
        &raw_body,
        "THERAPIST",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let req: DownlinkAckReq = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid json: {e}")),
    };

    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let _ = conn.execute_batch("BEGIN IMMEDIATE");
    let mut acked: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for rid in req.receipt_ids {
        if !seen.insert(rid.clone()) {
            continue;
        }
        let deleted = conn
            .execute(
                "DELETE FROM downlink_receipts WHERE target_device_id = ?1 AND receipt_id = ?2",
                params![auth.device_id, rid],
            )
            .unwrap_or(0);
        if deleted > 0 {
            acked.push(rid);
        }
    }
    let _ = conn.execute_batch("COMMIT");

    Json(json!({
        "status": "success",
        "acked_ids": acked,
        "acked_count": acked.len()
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Admin Devices API (BOSS only)
// ---------------------------------------------------------------------------

async fn list_devices(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let _auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/admin/devices",
        &headers,
        &[],
        "BOSS",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut stmt = match conn.prepare(
        "SELECT device_id, role, verify_pub_key, encrypt_pub_key, display_name, status, updated_at
         FROM device_registry ORDER BY role ASC, device_id ASC",
    ) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let devices: Vec<Value> = stmt
        .query_map([], |r| {
            Ok(json!({
                "device_id": r.get::<_, String>(0)?,
                "role": r.get::<_, String>(1)?,
                "verify_pub_key": r.get::<_, String>(2)?,
                "encrypt_pub_key": r.get::<_, String>(3)?,
                "display_name": r.get::<_, String>(4)?,
                "status": r.get::<_, String>(5)?,
                "updated_at": r.get::<_, String>(6)?,
            }))
        })
        .ok()
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default();

    Json(json!({ "status": "success", "devices": devices })).into_response()
}

async fn admin_upsert_device(
    State(settings): State<Arc<NodeRSettings>>,
    method: Method,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Response {
    let auth = match authenticate_request(
        &settings,
        &method,
        "/api/v2/admin/devices",
        &headers,
        &raw_body,
        "BOSS",
    ) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let req: AdminDeviceReq = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(e) => return json_err(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid json: {e}")),
    };

    let status_up = req.status.to_ascii_uppercase();
    if status_up != ACTIVE && status_up != REVOKED {
        return json_err(StatusCode::BAD_REQUEST, "status must be ACTIVE or REVOKED");
    }
    if req.device_id == auth.device_id && status_up == REVOKED {
        return json_err(StatusCode::BAD_REQUEST, "cannot revoke active boss device");
    }

    let conn = match open_conn(&settings.db_path) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let existing: Option<(String, String, String, String)> = conn
        .query_row(
            "SELECT verify_pub_key, encrypt_pub_key, role, display_name FROM device_registry WHERE device_id = ?1",
            params![req.device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap_or(None);

    let verify_pub = match req.verify_pub_key.clone() {
        Some(v) if !v.is_empty() => v,
        _ => match &existing {
            Some((v, _, _, _)) => v.clone(),
            None => return json_err(StatusCode::BAD_REQUEST, "verify_pub_key is required for new device"),
        },
    };
    let encrypt_pub = if !req.encrypt_pub_key.is_empty() {
        req.encrypt_pub_key.clone()
    } else {
        existing.as_ref().map(|e| e.1.clone()).unwrap_or_default()
    };
    let role = if !req.role.is_empty() {
        req.role.to_ascii_uppercase()
    } else {
        existing.as_ref().map(|e| e.2.clone()).unwrap_or_else(|| "THERAPIST".to_string())
    };
    let display_name = if !req.display_name.is_empty() {
        req.display_name.clone()
    } else {
        existing.as_ref().map(|e| e.3.clone()).unwrap_or_default()
    };

    if let Err(e) = register_device(
        &settings.db_path,
        &req.device_id,
        &role,
        &verify_pub,
        &encrypt_pub,
        &display_name,
        &status_up,
    ) {
        return json_err(StatusCode::BAD_REQUEST, e);
    }

    Json(json!({
        "status": "success",
        "device": {
            "device_id": req.device_id,
            "role": role,
            "verify_pub_key": verify_pub.to_ascii_lowercase(),
            "encrypt_pub_key": encrypt_pub.to_ascii_lowercase(),
            "display_name": display_name,
            "status": status_up,
        }
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Router Factory & Server Runner
// ---------------------------------------------------------------------------

pub fn create_router(settings: NodeRSettings) -> Router {
    let _ = init_db(&settings.db_path);
    let shared = Arc::new(settings);
    Router::new()
        .route("/", get(store_portal))
        .route("/api/v2/health", get(health_check))
        .route("/api/v2/uplink/records", post(uplink_records))
        .route("/api/v2/uplink/status", get(uplink_status))
        .route("/api/v2/uplink/fetch", get(fetch_uplink))
        .route("/api/v2/uplink/ack", post(ack_uplink))
        .route("/api/v2/uplink/purge", post(purge_uplink).delete(purge_uplink))
        .route("/api/v2/downlink/catalog", post(publish_catalog))
        .route("/api/v2/downlink/receipt", post(publish_receipt))
        .route("/api/v2/downlink/sync", get(sync_downlink))
        .route("/api/v2/downlink/ack", post(ack_downlink))
        .route("/api/v2/admin/devices", get(list_devices).post(admin_upsert_device))
        .layer(middleware::from_fn_with_state(shared.clone(), cidr_gate))
        .with_state(shared)
}

pub async fn serve(settings: NodeRSettings) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    init_db(&settings.db_path)?;
    let (_, relay_pub) = get_relay_identity(&settings.db_path)?;
    let addr: SocketAddr = format!("{}:{}", settings.host, settings.port).parse()?;
    let ssl_cert = settings.ssl_cert.clone();
    let ssl_key = settings.ssl_key.clone();
    let app = create_router(settings);

    match (ssl_cert, ssl_key) {
        (Some(cert), Some(key)) => {
            tracing::info!(
                "Node R (Rust Core TLS) listening on https://{} (relay_pub={}...)",
                addr,
                &relay_pub[..16]
            );
            let tls_cfg = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
            axum_server::bind_rustls(addr, tls_cfg)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await?;
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err("both --ssl-cert and --ssl-key are required".into());
        }
        (None, None) => {
            tracing::info!(
                "Node R (Rust Core) listening on http://{} (relay_pub={}...)",
                addr,
                &relay_pub[..16]
            );
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use http_body_util::BodyExt;
    use p2p_crypto::sign_http_request;
    use tower::ServiceExt;

    fn signed_req(
        sk: &str,
        dev_id: &str,
        method: &str,
        uri: &str,
        body: Vec<u8>,
    ) -> HttpRequest<Body> {
        let path = uri.split('?').next().unwrap();
        let ts = unix_now().to_string();
        let nonce = uuid_like();
        let sig = sign_http_request(sk, method, path, &ts, &nonce, &body).unwrap();
        let mut b = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header("X-Device-Id", dev_id)
            .header("X-Timestamp", ts)
            .header("X-Nonce", nonce)
            .header("X-Signature", sig);
        if !body.is_empty() {
            b = b.header("Content-Type", "application/json");
        }
        b.body(Body::from(body)).unwrap()
    }

    fn uuid_like() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static CTR: AtomicU64 = AtomicU64::new(1);
        format!("n-{}-{}", unix_now(), CTR.fetch_add(1, Ordering::Relaxed))
    }

    #[tokio::test]
    async fn test_node_r_uplink_fetch_purge_and_downlink_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("node_r.db").to_string_lossy().to_string();
        let mut settings = NodeRSettings::from_env();
        settings.db_path = db.clone();
        settings.enforce_cidr = false;
        settings.min_free_bytes = 0;

        let (t1_sk, t1_pub) = generate_ed25519_keypair();
        let (t2_sk, t2_pub) = generate_ed25519_keypair();
        let (b_sk, b_pub) = generate_ed25519_keypair();
        register_device(&db, "T1", "THERAPIST", &t1_pub, "", "May", ACTIVE).unwrap();
        register_device(&db, "T2", "THERAPIST", &t2_pub, "", "Lin", ACTIVE).unwrap();
        register_device(&db, "B1", "BOSS", &b_pub, "", "Boss", ACTIVE).unwrap();

        let app = create_router(settings);

        // Health + Portal
        let h = app
            .clone()
            .oneshot(HttpRequest::builder().uri("/api/v2/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(h.status(), StatusCode::OK);

        let p = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/")
                    .header("host", "<script>alert(1)</script>:8000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p.status(), StatusCode::OK);
        let p_html = String::from_utf8(p.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(!p_html.contains("<script>"));

        // Uplink record
        let body = serde_json::to_vec(&json!({
            "client_record_id": "rec-1",
            "encrypted_envelope": B64.encode(b"opaque-ciphertext")
        }))
        .unwrap();
        let up = app
            .clone()
            .oneshot(signed_req(&t1_sk, "T1", "POST", "/api/v2/uplink/records", body))
            .await
            .unwrap();
        assert_eq!(up.status(), StatusCode::OK);
        let up_json: Value =
            serde_json::from_slice(&up.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let relay_id = up_json["relay_id"].as_i64().unwrap();
        assert!(!up_json["relay_sig"].as_str().unwrap().is_empty());

        // Fetch by Boss
        let ft = app
            .clone()
            .oneshot(signed_req(&b_sk, "B1", "GET", "/api/v2/uplink/fetch?limit=50&after_id=0", vec![]))
            .await
            .unwrap();
        assert_eq!(ft.status(), StatusCode::OK);
        let ft_json: Value =
            serde_json::from_slice(&ft.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(ft_json["items"].as_array().unwrap().len(), 1);

        // Purge by Boss
        let purge_body = serde_json::to_vec(&json!({"relay_ids": [relay_id]})).unwrap();
        let pg = app
            .clone()
            .oneshot(signed_req(&b_sk, "B1", "POST", "/api/v2/uplink/purge", purge_body))
            .await
            .unwrap();
        assert_eq!(pg.status(), StatusCode::OK);

        // Status transitions to acked
        let st = app
            .clone()
            .oneshot(signed_req(&t1_sk, "T1", "GET", "/api/v2/uplink/status?client_record_id=rec-1", vec![]))
            .await
            .unwrap();
        let st_json: Value =
            serde_json::from_slice(&st.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(st_json["state"], "acked");

        // Downlink receipt isolation: T2 cannot see T1's receipt
        let rc_body = serde_json::to_vec(&json!({
            "receipt_id": "SET-1",
            "target_device_id": "T1",
            "encrypted_receipt": B64.encode(b"secret-for-t1"),
            "boss_signature": "00".repeat(64)
        }))
        .unwrap();
        let pub_rc = app
            .clone()
            .oneshot(signed_req(&b_sk, "B1", "POST", "/api/v2/downlink/receipt", rc_body))
            .await
            .unwrap();
        assert_eq!(pub_rc.status(), StatusCode::OK);

        let sync_t2 = app
            .clone()
            .oneshot(signed_req(&t2_sk, "T2", "GET", "/api/v2/downlink/sync?catalog_ver=0", vec![]))
            .await
            .unwrap();
        let sync_t2_json: Value =
            serde_json::from_slice(&sync_t2.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(sync_t2_json["my_receipts"].as_array().unwrap().len(), 0);

        let sync_t1 = app
            .clone()
            .oneshot(signed_req(&t1_sk, "T1", "GET", "/api/v2/downlink/sync?catalog_ver=0", vec![]))
            .await
            .unwrap();
        let sync_t1_json: Value =
            serde_json::from_slice(&sync_t1.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(sync_t1_json["my_receipts"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_node_r_disk_space_guard_returns_507() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("node_r_lowdisk.db").to_string_lossy().to_string();
        let mut settings = NodeRSettings::from_env();
        settings.db_path = db.clone();
        settings.enforce_cidr = false;
        settings.min_free_bytes = u64::MAX;

        let (t1_sk, t1_pub) = generate_ed25519_keypair();
        register_device(&db, "T1", "THERAPIST", &t1_pub, "", "May", ACTIVE).unwrap();

        let app = create_router(settings);
        let body = serde_json::to_vec(&json!({
            "client_record_id": "rec-lowdisk",
            "encrypted_envelope": B64.encode(b"opaque")
        }))
        .unwrap();
        let up = app
            .oneshot(signed_req(&t1_sk, "T1", "POST", "/api/v2/uplink/records", body))
            .await
            .unwrap();
        assert_eq!(up.status(), StatusCode::INSUFFICIENT_STORAGE);
    }
}
