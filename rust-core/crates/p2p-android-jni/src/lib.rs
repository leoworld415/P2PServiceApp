//! Android JNI Bridge for P2PServiceApp Node R (and optional All-in-One mode).
//!
//! Runs the ultra-lightweight Rust Tokio server directly inside an Android
//! Foreground Service (~5-15 MB RAM, 2 worker threads, zero root, works on
//! Android 7.0 through Android 15+ without W^X execve restrictions).

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use node_a_core::NodeASettings;
use node_b_core::NodeBSettings;
use node_r_core::{detect_lan_ip, NodeRSettings, ACTIVE};
use rusqlite::params;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

struct ServerSlot {
    rt: Runtime,
    handles: Vec<JoinHandle<()>>,
}

static SERVER: OnceLock<Mutex<Option<ServerSlot>>> = OnceLock::new();

fn server_lock() -> &'static Mutex<Option<ServerSlot>> {
    SERVER.get_or_init(|| Mutex::new(None))
}

fn bootstrap_all_mode(data_dir: &PathBuf, relay_url: &str, boss_pin: Option<&str>) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let r_db = data_dir.join("node_r.db").to_string_lossy().to_string();
    let a_db = data_dir.join("node_a.db").to_string_lossy().to_string();
    let b_db = data_dir.join("node_b.db").to_string_lossy().to_string();

    node_r_core::init_db(&r_db).map_err(|e| e.to_string())?;
    let (_, relay_pub) = node_r_core::get_relay_identity(&r_db).map_err(|e| e.to_string())?;

    let mut b_set = NodeBSettings::from_env();
    b_set.db_path = b_db.clone();
    b_set.default_relay_url = relay_url.to_string();
    b_set.force_relay_url = true;
    b_set.boss_pin = boss_pin.filter(|p| !p.trim().is_empty()).map(|s| s.to_string());
    node_b_core::init_db(&b_set).map_err(|e| e.to_string())?;

    let mut a_set = NodeASettings::from_env();
    a_set.db_path = a_db.clone();
    a_set.default_relay_url = relay_url.to_string();
    a_set.force_relay_url = true;
    node_a_core::init_db(&a_set).map_err(|e| e.to_string())?;

    let (boss_id, boss_vp, boss_ep) = {
        let bconn = node_b_core::open_conn(&b_db).map_err(|e| e.to_string())?;
        let id = node_b_core::get_cfg(&bconn, "boss_device_id", "BOSS_01");
        let vp = node_b_core::get_cfg(&bconn, "verify_pub_hex", "");
        let ep = node_b_core::get_cfg(&bconn, "encrypt_pub_hex", "");
        let _ = node_b_core::set_cfg(&bconn, "relay_url", relay_url);
        let _ = node_b_core::set_cfg(&bconn, "relay_verify_pub_key", &relay_pub);
        (id, vp, ep)
    };
    let (t_id, t_name, t_vp, t_ep) = {
        let aconn = node_a_core::open_conn(&a_db).map_err(|e| e.to_string())?;
        let id = node_a_core::get_cfg(&aconn, "device_id", "T1001");
        let nm = node_a_core::get_cfg(&aconn, "therapist_name", "技師小美 / Therapist May");
        let vp = node_a_core::get_cfg(&aconn, "verify_pub_hex", "");
        let ep = node_a_core::get_cfg(&aconn, "encrypt_pub_hex", "");
        let _ = node_a_core::set_cfg(&aconn, "boss_verify_pub_key", &boss_vp);
        let _ = node_a_core::set_cfg(&aconn, "boss_encrypt_pub_key", &boss_ep);
        let _ = node_a_core::set_cfg(&aconn, "relay_url", relay_url);
        let _ = node_a_core::set_cfg(&aconn, "relay_verify_pub_key", &relay_pub);
        (id, nm, vp, ep)
    };

    node_r_core::register_device(&r_db, &boss_id, "BOSS", &boss_vp, &boss_ep, "Boss", ACTIVE)?;
    node_r_core::register_device(&r_db, &t_id, "THERAPIST", &t_vp, &t_ep, &t_name, ACTIVE)?;

    let bconn = node_b_core::open_conn(&b_db).map_err(|e| e.to_string())?;
    let _ = bconn.execute(
        "INSERT INTO therapist_chain_state (device_id, therapist_name, verify_pub_key, encrypt_pub_key, status)
         VALUES (?1,?2,?3,?4,'ACTIVE')
         ON CONFLICT(device_id) DO UPDATE SET
            therapist_name = excluded.therapist_name,
            verify_pub_key = excluded.verify_pub_key,
            encrypt_pub_key = excluded.encrypt_pub_key,
            status = 'ACTIVE'",
        params![t_id, t_name, t_vp, t_ep],
    );
    Ok(())
}

pub fn start_embedded_server(
    data_dir: &str,
    lan_ip: &str,
    mode: &str,
    boss_pin: &str,
) -> Result<String, String> {
    let mut guard = server_lock().lock().map_err(|_| "mutex poisoned".to_string())?;
    if let Some(prev) = guard.take() {
        for h in prev.handles {
            h.abort();
        }
        prev.rt.shutdown_background();
    }

    let dir = PathBuf::from(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir failed: {e}"))?;

    let effective_ip = if lan_ip.trim().is_empty() {
        detect_lan_ip()
    } else {
        lan_ip.trim().to_string()
    };
    let relay_url = format!("http://{effective_ip}:8000");
    let run_all = mode.eq_ignore_ascii_case("all");

    let mut r_set = NodeRSettings::from_env();
    r_set.db_path = dir.join("node_r.db").to_string_lossy().to_string();
    r_set.host = "0.0.0.0".to_string();
    r_set.port = 8000;
    r_set.node_a_port = 8001;
    r_set.node_b_port = 8002;
    r_set.lan_ip_override = Some(effective_ip.clone());
    r_set.kiosk_mode = if run_all { "all".to_string() } else { "relay".to_string() };
    node_r_core::init_db(&r_set.db_path).map_err(|e| format!("node_r init: {e}"))?;

    let pin_opt = if boss_pin.trim().is_empty() {
        None
    } else {
        Some(boss_pin.trim())
    };
    if run_all {
        bootstrap_all_mode(&dir, &relay_url, pin_opt)?;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("tokio build: {e}"))?;

    let mut handles = Vec::new();
    handles.push(rt.spawn(async move {
        if let Err(e) = node_r_core::serve(r_set).await {
            tracing::error!("Android Node R stopped: {e}");
        }
    }));

    if run_all {
        let mut a_set = NodeASettings::from_env();
        a_set.db_path = dir.join("node_a.db").to_string_lossy().to_string();
        a_set.host = "0.0.0.0".to_string();
        a_set.port = 8001;
        a_set.default_relay_url = relay_url.clone();
        a_set.force_relay_url = true;

        let mut b_set = NodeBSettings::from_env();
        b_set.db_path = dir.join("node_b.db").to_string_lossy().to_string();
        b_set.host = "0.0.0.0".to_string();
        b_set.port = 8002;
        b_set.default_relay_url = relay_url.clone();
        b_set.force_relay_url = true;
        b_set.boss_pin = pin_opt.map(|s| s.to_string());

        handles.push(rt.spawn(async move {
            if let Err(e) = node_a_core::serve(a_set).await {
                tracing::error!("Android Node A stopped: {e}");
            }
        }));
        handles.push(rt.spawn(async move {
            if let Err(e) = node_b_core::serve(b_set).await {
                tracing::error!("Android Node B stopped: {e}");
            }
        }));
    }

    *guard = Some(ServerSlot { rt, handles });
    Ok(relay_url)
}

pub fn stop_embedded_server() {
    if let Ok(mut guard) = server_lock().lock() {
        if let Some(prev) = guard.take() {
            for h in prev.handles {
                h.abort();
            }
            prev.rt.shutdown_background();
        }
    }
}

fn jstr_to_string(env: &mut JNIEnv, s: JString) -> String {
    env.get_string(&s)
        .map(|js| js.into())
        .unwrap_or_default()
}

fn string_to_jstr(env: &JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_p2pservice_noder_RustCore_startServer(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    lan_ip: JString,
    mode: JString,
    boss_pin: JString,
) -> jstring {
    let dir = jstr_to_string(&mut env, data_dir);
    let ip = jstr_to_string(&mut env, lan_ip);
    let m = jstr_to_string(&mut env, mode);
    let pin = jstr_to_string(&mut env, boss_pin);

    let msg = match start_embedded_server(&dir, &ip, &m, &pin) {
        Ok(url) => format!("OK:{url}"),
        Err(e) => format!("ERR:{e}"),
    };
    string_to_jstr(&env, &msg)
}

#[no_mangle]
pub extern "system" fn Java_com_p2pservice_noder_RustCore_stopServer(
    _env: JNIEnv,
    _class: JClass,
) {
    stop_embedded_server();
}

#[no_mangle]
pub extern "system" fn Java_com_p2pservice_noder_RustCore_detectLanIp(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let ip = detect_lan_ip();
    string_to_jstr(&env, &ip)
}
