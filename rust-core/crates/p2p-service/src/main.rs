//! P2PServiceApp — Unified Low-Resource Native Rust Executable (`p2p-service`).
//!
//! Designed for old store laptops (e.g. 2 GB RAM, dual-core CPU):
//! - Runs Node R, Node A, and Node B in ONE compact Tokio runtime (~2 worker threads)
//! - Zero Python runtime overhead, zero GC pauses, embedded Web UIs, SQLite WAL (2 MB cache cap)
//! - 100% wire & SQLite schema compatible with SSD v2.1 and the Python reference implementation

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use node_a_core::NodeASettings;
use node_b_core::NodeBSettings;
use node_r_core::{detect_lan_ip, NodeRSettings, ACTIVE};
use p2p_crypto::derive_boss_keys_from_mnemonic;
use rusqlite::params;
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "p2p-service",
    version = "2.1.0",
    about = "P2PServiceApp SSD v2.1 Native Rust Core (Low-RAM / Old-Hardware Edition)"
)]
struct Cli {
    /// Worker threads for Tokio runtime (default: 2 to keep RAM & CPU low on old laptops)
    #[arg(long, env = "P2P_THREADS", default_value_t = 2)]
    threads: usize,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run Node R (8000), Node A (8001), and Node B (8002) in ONE lightweight process
    All {
        /// Node R LAN IP advertised to Node A & Node B (auto-detected if omitted)
        #[arg(long)]
        relay_ip: Option<String>,
        #[arg(long, default_value = "data")]
        data_dir: PathBuf,
        #[arg(long, default_value_t = 8000)]
        relay_port: u16,
        #[arg(long, default_value_t = 8001)]
        node_a_port: u16,
        #[arg(long, default_value_t = 8002)]
        node_b_port: u16,
        /// Skip automatic Phase 0 bootstrap pairing
        #[arg(long, default_value_t = false)]
        no_bootstrap: bool,
        /// Boss access PIN protecting Node B UI/API on LAN
        #[arg(long, env = "NODE_B_PIN")]
        pin: Option<String>,
    },
    /// Run or administer Node R (Blind Relay) standalone
    NodeR {
        #[command(subcommand)]
        action: NodeRAction,
    },
    /// Run Node A (Therapist Site) standalone
    NodeA {
        #[arg(long, default_value = "0.0.0.0")]
        host: String,
        #[arg(long, default_value_t = 8001)]
        port: u16,
        #[arg(long, default_value = "data/node_a.db")]
        db: String,
        #[arg(long, default_value = "T1001")]
        device_id: String,
        #[arg(long, default_value = "技師小美 / Therapist May")]
        name: String,
        #[arg(long)]
        relay_url: Option<String>,
    },
    /// Run Node B (Boss Authority Site) standalone
    NodeB {
        #[arg(long, default_value = "0.0.0.0")]
        host: String,
        #[arg(long, default_value_t = 8002)]
        port: u16,
        #[arg(long, default_value = "data/node_b.db")]
        db: String,
        #[arg(long, default_value = "BOSS_01")]
        device_id: String,
        #[arg(long, default_value = "禪意養生館 · Zen Salon")]
        shop_name: String,
        #[arg(long)]
        relay_url: Option<String>,
        /// Boss access PIN protecting Node B UI/API on LAN
        #[arg(long, env = "NODE_B_PIN")]
        pin: Option<String>,
    },
    /// Initialize databases and perform Phase 0 public-key pairing
    Bootstrap {
        #[arg(long, default_value = "data")]
        data_dir: PathBuf,
        #[arg(long)]
        relay_url: Option<String>,
    },
    /// Print auto-detected RFC 1918 LAN IP
    PrintIp,
    /// Derive keys from a BIP-39 mnemonic (for Python<->Rust cross-language verification)
    VerifyMnemonic {
        #[arg(long)]
        mnemonic: String,
    },
}

#[derive(Subcommand)]
enum NodeRAction {
    Serve {
        #[arg(long, default_value = "0.0.0.0")]
        host: String,
        #[arg(long, default_value_t = 8000)]
        port: u16,
        #[arg(long, default_value = "data/node_r.db")]
        db: String,
        #[arg(long)]
        ssl_cert: Option<String>,
        #[arg(long)]
        ssl_key: Option<String>,
    },
    Register {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        pubkey: String,
        #[arg(long, default_value = "")]
        encrypt_pubkey: String,
        #[arg(long, default_value = "")]
        display_name: String,
        #[arg(long, default_value = "data/node_r.db")]
        db: String,
    },
    Revoke {
        #[arg(long)]
        device_id: String,
        #[arg(long, default_value = "data/node_r.db")]
        db: String,
    },
}

fn run_bootstrap(data_dir: &PathBuf, relay_url: &str) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    let r_db = data_dir.join("node_r.db").to_string_lossy().to_string();
    let a_db = data_dir.join("node_a.db").to_string_lossy().to_string();
    let b_db = data_dir.join("node_b.db").to_string_lossy().to_string();

    node_r_core::init_db(&r_db)?;
    let (_, relay_pub) = node_r_core::get_relay_identity(&r_db)?;

    let mut b_settings = NodeBSettings::from_env();
    b_settings.db_path = b_db.clone();
    b_settings.default_relay_url = relay_url.to_string();
    b_settings.force_relay_url = true;
    node_b_core::init_db(&b_settings)?;

    let mut a_settings = NodeASettings::from_env();
    a_settings.db_path = a_db.clone();
    a_settings.default_relay_url = relay_url.to_string();
    a_settings.force_relay_url = true;
    node_a_core::init_db(&a_settings)?;

    let (boss_id, boss_verify, boss_encrypt) = {
        let bconn = node_b_core::open_conn(&b_db)?;
        let id = node_b_core::get_cfg(&bconn, "boss_device_id", "BOSS_01");
        let vp = node_b_core::get_cfg(&bconn, "verify_pub_hex", "");
        let ep = node_b_core::get_cfg(&bconn, "encrypt_pub_hex", "");
        node_b_core::set_cfg(&bconn, "relay_url", relay_url)?;
        node_b_core::set_cfg(&bconn, "relay_verify_pub_key", &relay_pub)?;
        (id, vp, ep)
    };

    let (t_id, t_name, t_verify, t_encrypt) = {
        let aconn = node_a_core::open_conn(&a_db)?;
        let id = node_a_core::get_cfg(&aconn, "device_id", "T1001");
        let nm = node_a_core::get_cfg(&aconn, "therapist_name", "技師小美 / Therapist May");
        let vp = node_a_core::get_cfg(&aconn, "verify_pub_hex", "");
        let ep = node_a_core::get_cfg(&aconn, "encrypt_pub_hex", "");
        node_a_core::set_cfg(&aconn, "boss_verify_pub_key", &boss_verify)?;
        node_a_core::set_cfg(&aconn, "boss_encrypt_pub_key", &boss_encrypt)?;
        node_a_core::set_cfg(&aconn, "relay_url", relay_url)?;
        node_a_core::set_cfg(&aconn, "relay_verify_pub_key", &relay_pub)?;
        (id, nm, vp, ep)
    };

    node_r_core::register_device(&r_db, &boss_id, "BOSS", &boss_verify, &boss_encrypt, "Boss", ACTIVE)
        .map_err(|e| format!("register boss: {e}"))?;
    node_r_core::register_device(&r_db, &t_id, "THERAPIST", &t_verify, &t_encrypt, &t_name, ACTIVE)
        .map_err(|e| format!("register therapist: {e}"))?;

    let bconn = node_b_core::open_conn(&b_db)?;
    bconn.execute(
        "INSERT INTO therapist_chain_state (device_id, therapist_name, verify_pub_key, encrypt_pub_key, status)
         VALUES (?1,?2,?3,?4,'ACTIVE')
         ON CONFLICT(device_id) DO UPDATE SET
            therapist_name = excluded.therapist_name,
            verify_pub_key = excluded.verify_pub_key,
            encrypt_pub_key = excluded.encrypt_pub_key,
            status = 'ACTIVE'",
        params![t_id, t_name, t_verify, t_encrypt],
    )?;

    println!("Phase 0 Bootstrap Complete (Rust Core):");
    println!("  Node R URL : {relay_url}");
    println!("  Node R DB  : {r_db} (relay_pub={}...)", &relay_pub[..16]);
    println!("  Node B DB  : {b_db} (boss={boss_id})");
    println!("  Node A DB  : {a_db} (therapist={t_id})");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    // Non-async CLI commands
    match &cli.command {
        Commands::PrintIp => {
            println!("{}", detect_lan_ip());
            return Ok(());
        }
        Commands::VerifyMnemonic { mnemonic } => {
            let keys = derive_boss_keys_from_mnemonic(mnemonic)?;
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "verify_pub_hex": keys.verify_pub_hex,
                    "encrypt_pub_hex": keys.encrypt_pub_hex,
                    "backup_key_hex": keys.backup_key_hex,
                }))?
            );
            return Ok(());
        }
        Commands::Bootstrap { data_dir, relay_url } => {
            let url = relay_url
                .clone()
                .unwrap_or_else(|| format!("http://{}:8000", detect_lan_ip()));
            run_bootstrap(data_dir, &url)?;
            return Ok(());
        }
        Commands::NodeR {
            action:
                NodeRAction::Register {
                    device_id,
                    role,
                    pubkey,
                    encrypt_pubkey,
                    display_name,
                    db,
                },
        } => {
            node_r_core::register_device(db, device_id, role, pubkey, encrypt_pubkey, display_name, ACTIVE)
                .map_err(|e| format!("register failed: {e}"))?;
            println!("registered {device_id} as {}", role.to_ascii_uppercase());
            return Ok(());
        }
        Commands::NodeR {
            action: NodeRAction::Revoke { device_id, db },
        } => {
            if !node_r_core::revoke_device(db, device_id).map_err(|e| format!("revoke failed: {e}"))? {
                eprintln!("error: device {device_id} not found");
                std::process::exit(1);
            }
            println!("revoked {device_id}");
            return Ok(());
        }
        _ => {}
    }

    // Tuned low-memory Tokio runtime for old laptops
    let threads = cli.threads.clamp(1, 8);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()?;

    rt.block_on(async move {
        match cli.command {
            Commands::All {
                relay_ip,
                data_dir,
                relay_port,
                node_a_port,
                node_b_port,
                no_bootstrap,
                pin,
            } => {
                let ip = relay_ip.unwrap_or_else(detect_lan_ip);
                let relay_url = format!("http://{ip}:{relay_port}");
                if !no_bootstrap {
                    if let Err(e) = run_bootstrap(&data_dir, &relay_url) {
                        eprintln!("Bootstrap error: {e}");
                        std::process::exit(1);
                    }
                }

                let mut r_settings = NodeRSettings::from_env();
                r_settings.db_path = data_dir.join("node_r.db").to_string_lossy().to_string();
                r_settings.host = "0.0.0.0".to_string();
                r_settings.port = relay_port;
                r_settings.node_a_port = node_a_port;
                r_settings.node_b_port = node_b_port;

                let mut a_settings = NodeASettings::from_env();
                a_settings.db_path = data_dir.join("node_a.db").to_string_lossy().to_string();
                a_settings.host = "0.0.0.0".to_string();
                a_settings.port = node_a_port;
                a_settings.default_relay_url = relay_url.clone();
                a_settings.force_relay_url = true;

                let mut b_settings = NodeBSettings::from_env();
                b_settings.db_path = data_dir.join("node_b.db").to_string_lossy().to_string();
                b_settings.host = "0.0.0.0".to_string();
                b_settings.port = node_b_port;
                b_settings.default_relay_url = relay_url.clone();
                b_settings.force_relay_url = true;
                if let Some(p) = pin {
                    b_settings.boss_pin = Some(p);
                }

                println!("\n============================================================");
                println!("  P2PServiceApp Rust Core v2.1 (Single-Binary Low-RAM Mode)");
                println!("  Worker Threads           : {threads}");
                println!("  Store QR Portal (Node R) : http://{ip}:{relay_port}/");
                println!("  Node A (Therapist Site)  : http://{ip}:{node_a_port}");
                println!("  Node B (Boss Site)       : http://{ip}:{node_b_port}");
                println!("============================================================\n");

                let r_task = tokio::spawn(async move {
                    if let Err(e) = node_r_core::serve(r_settings).await {
                        tracing::error!("Node R stopped: {e}");
                    }
                });
                let a_task = tokio::spawn(async move {
                    if let Err(e) = node_a_core::serve(a_settings).await {
                        tracing::error!("Node A stopped: {e}");
                    }
                });
                let b_task = tokio::spawn(async move {
                    if let Err(e) = node_b_core::serve(b_settings).await {
                        tracing::error!("Node B stopped: {e}");
                    }
                });

                let _ = tokio::signal::ctrl_c().await;
                tracing::info!("Shutting down P2PServiceApp Rust Core...");
                r_task.abort();
                a_task.abort();
                b_task.abort();
            }
            Commands::NodeR {
                action: NodeRAction::Serve { host, port, db, ssl_cert, ssl_key },
            } => {
                let mut s = NodeRSettings::from_env();
                s.host = host;
                s.port = port;
                s.db_path = db;
                if ssl_cert.is_some() {
                    s.ssl_cert = ssl_cert;
                }
                if ssl_key.is_some() {
                    s.ssl_key = ssl_key;
                }
                if let Err(e) = node_r_core::serve(s).await {
                    eprintln!("Node R error: {e}");
                    std::process::exit(1);
                }
            }
            Commands::NodeA {
                host,
                port,
                db,
                device_id,
                name,
                relay_url,
            } => {
                let mut s = NodeASettings::from_env();
                s.host = host;
                s.port = port;
                s.db_path = db;
                s.default_device_id = device_id;
                s.default_name = name;
                if let Some(u) = relay_url {
                    s.default_relay_url = u;
                    s.force_relay_url = true;
                }
                if let Err(e) = node_a_core::serve(s).await {
                    eprintln!("Node A error: {e}");
                    std::process::exit(1);
                }
            }
            Commands::NodeB {
                host,
                port,
                db,
                device_id,
                shop_name,
                relay_url,
                pin,
            } => {
                let mut s = NodeBSettings::from_env();
                s.host = host;
                s.port = port;
                s.db_path = db;
                s.default_device_id = device_id;
                s.default_shop_name = shop_name;
                if let Some(u) = relay_url {
                    s.default_relay_url = u;
                    s.force_relay_url = true;
                }
                if let Some(p) = pin {
                    s.boss_pin = Some(p);
                }
                if let Err(e) = node_b_core::serve(s).await {
                    eprintln!("Node B error: {e}");
                    std::process::exit(1);
                }
            }
            _ => {}
        }
    });

    Ok(())
}
