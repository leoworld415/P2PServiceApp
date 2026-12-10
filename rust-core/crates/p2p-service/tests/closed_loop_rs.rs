//! Full 5-Closed-Loop End-to-End Integration Test for the Native Rust Core.
//! Spins up real ephemeral TCP ports for Node R, Node A1, Node A2, and Node B in-process!

use std::net::SocketAddr;

use node_a_core::NodeASettings;
use node_b_core::NodeBSettings;
use node_r_core::{NodeRSettings, ACTIVE};
use serde_json::{json, Value};

async fn spawn_router(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    format!("http://127.0.0.1:{}", addr.port())
}

#[tokio::test]
async fn test_rust_core_full_five_closed_loops() {
    let dir = tempfile::tempdir().unwrap();
    let r_db = dir.path().join("node_r.db").to_string_lossy().to_string();
    let b_db = dir.path().join("node_b.db").to_string_lossy().to_string();
    let a1_db = dir.path().join("node_a1.db").to_string_lossy().to_string();
    let a2_db = dir.path().join("node_a2.db").to_string_lossy().to_string();

    let mut r_set = NodeRSettings::from_env();
    r_set.db_path = r_db.clone();
    r_set.enforce_cidr = true; // 127.0.0.1 is in DEFAULT_CIDRS!
    let r_url = spawn_router(node_r_core::create_router(r_set)).await;

    let mut b_set = NodeBSettings::from_env();
    b_set.db_path = b_db.clone();
    b_set.default_relay_url = r_url.clone();
    b_set.force_relay_url = true;
    let b_url = spawn_router(node_b_core::create_router(b_set)).await;

    let mut a1_set = NodeASettings::from_env();
    a1_set.db_path = a1_db.clone();
    a1_set.default_device_id = "T1001".to_string();
    a1_set.default_name = "May".to_string();
    a1_set.default_relay_url = r_url.clone();
    a1_set.force_relay_url = true;
    let a1_url = spawn_router(node_a_core::create_router(a1_set)).await;

    let mut a2_set = NodeASettings::from_env();
    a2_set.db_path = a2_db.clone();
    a2_set.default_device_id = "T1002".to_string();
    a2_set.default_name = "Lin".to_string();
    a2_set.default_relay_url = r_url.clone();
    a2_set.force_relay_url = true;
    let a2_url = spawn_router(node_a_core::create_router(a2_set)).await;

    let http = reqwest::Client::new();

    // Verify Store QR Portal & Embedded UIs
    let portal = http.get(format!("{r_url}/")).send().await.unwrap();
    assert_eq!(portal.status(), 200);
    assert!(portal.text().await.unwrap().contains("Rust Native Core"));

    assert_eq!(http.get(format!("{a1_url}/")).send().await.unwrap().status(), 200);
    assert_eq!(http.get(format!("{b_url}/")).send().await.unwrap().status(), 200);

    // Phase 0: Bootstrap Boss on Node R
    let b_state: Value = http.get(format!("{b_url}/api/node-b/state")).send().await.unwrap().json().await.unwrap();
    let boss_pub = b_state["profile"]["verify_pub_key"].as_str().unwrap();
    let boss_enc = b_state["profile"]["encrypt_pub_key"].as_str().unwrap();
    node_r_core::register_device(&r_db, "BOSS_01", "BOSS", boss_pub, boss_enc, "Boss", ACTIVE).unwrap();

    let health: Value = http.get(format!("{r_url}/api/v2/health")).send().await.unwrap().json().await.unwrap();
    let boss_pairing = json!({
        "boss_verify_pub_key": boss_pub,
        "boss_encrypt_pub_key": boss_enc,
        "relay_url": r_url,
        "relay_verify_pub_key": health["relay_verify_pub_key"].as_str().unwrap(),
    });
    assert_eq!(
        http.post(format!("{a1_url}/api/node-a/pairing/import-boss")).json(&boss_pairing).send().await.unwrap().status(),
        200
    );
    assert_eq!(
        http.post(format!("{a2_url}/api/node-a/pairing/import-boss")).json(&boss_pairing).send().await.unwrap().status(),
        200
    );

    // Boss registers A1 & A2 via Node R /api/v2/admin/devices
    for au in [&a1_url, &a2_url] {
        let st: Value = http.get(format!("{au}/api/node-a/state")).send().await.unwrap().json().await.unwrap();
        let p = &st["pairing"]["payload"];
        let reg: Value = http
            .post(format!("{b_url}/api/node-b/devices/register"))
            .json(&json!({
                "device_id": p["device_id"],
                "display_name": p["display_name"],
                "verify_pub_key": p["verify_pub_key"],
                "encrypt_pub_key": p["encrypt_pub_key"],
                "sync_to_relay": true,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reg["relay_synced"], true);
    }

    // Phase 1: Boss publishes Catalog v1 -> A1 syncs -> A1 records 2 services -> pushes
    let cat_pub: Value = http.post(format!("{b_url}/api/node-b/catalog/publish")).send().await.unwrap().json().await.unwrap();
    assert_eq!(cat_pub["version"], 1);

    let a1_s0: Value = http.post(format!("{a1_url}/api/node-a/sync")).send().await.unwrap().json().await.unwrap();
    assert_eq!(a1_s0["catalog_updated"], true);
    assert_eq!(a1_s0["catalog_version"], 1);

    let rec1: Value = http
        .post(format!("{a1_url}/api/node-a/records"))
        .json(&json!({
            "service_id": "SVC-BODY-60",
            "service_name": "Full Body (60m)",
            "duration_minutes": 60,
            "custom_price_cents": 12000,
            "customer_confirmed": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rec1_id = rec1["record_id"].as_str().unwrap().to_string();

    http.post(format!("{a1_url}/api/node-a/records"))
        .json(&json!({
            "service_id": "SVC-OIL-90",
            "service_name": "Aroma Oil (90m)",
            "duration_minutes": 90,
            "custom_price_cents": 18000,
            "customer_confirmed": false
        }))
        .send()
        .await
        .unwrap();

    let up: Value = http.post(format!("{a1_url}/api/node-a/sync")).send().await.unwrap().json().await.unwrap();
    assert_eq!(up["uploaded"], 2);

    // Phase 2: Boss fetches, decrypts, audits, persists, purges
    let b_sync: Value = http.post(format!("{b_url}/api/node-b/sync")).send().await.unwrap().json().await.unwrap();
    assert_eq!(b_sync["fetched"], 2);
    assert_eq!(b_sync["ingested"], 2);
    assert_eq!(b_sync["purged"], 2);
    assert_eq!(b_sync["rejected"], 0);

    let b_st2: Value = http.get(format!("{b_url}/api/node-b/state")).send().await.unwrap().json().await.unwrap();
    assert_eq!(b_st2["summary"]["total_revenue_cents"], 30000);
    assert_eq!(b_st2["summary"]["total_commission_due_cents"], 11400);
    assert_eq!(b_st2["summary"]["total_alerts"], 0);

    // A1 polls status -> acked
    let poll: Value = http.post(format!("{a1_url}/api/node-a/sync")).send().await.unwrap().json().await.unwrap();
    assert_eq!(poll["acked_updates"], 2);

    // Phase 3: Boss issues encrypted settlement receipt -> A2 gets 0, A1 decrypts & acks
    let settle: Value = http
        .post(format!("{b_url}/api/node-b/settlements"))
        .json(&json!({
            "device_id": "T1001",
            "up_to_seq_no": 2,
            "amount_received_cents": 10000,
            "payment_method": "CASH",
            "publish_to_relay": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(settle["published_to_relay"], true);
    assert_eq!(settle["remaining_balance_cents"], 1400);

    let a2_sync: Value = http.post(format!("{a2_url}/api/node-a/sync")).send().await.unwrap().json().await.unwrap();
    assert_eq!(a2_sync["receipts_synced"], 0);

    let a1_rcpt: Value = http.post(format!("{a1_url}/api/node-a/sync")).send().await.unwrap().json().await.unwrap();
    assert_eq!(a1_rcpt["receipts_synced"], 1);

    // Anti-cheat: Duplicate reversal + Over-reversal
    for amt in [-12000, -5000] {
        http.post(format!("{a1_url}/api/node-a/records"))
            .json(&json!({
                "record_type": "REVERSAL",
                "reversal_target_id": rec1_id,
                "service_id": "SVC-BODY-60",
                "service_name": "[REVERSAL]",
                "duration_minutes": 60,
                "custom_price_cents": amt,
                "note": "test"
            }))
            .send()
            .await
            .unwrap();
    }
    http.post(format!("{a1_url}/api/node-a/sync")).send().await.unwrap();
    http.post(format!("{b_url}/api/node-b/sync")).send().await.unwrap();
    let b_audit: Value = http.get(format!("{b_url}/api/node-b/state")).send().await.unwrap().json().await.unwrap();
    assert!(b_audit["summary"]["audit_counts"]["DUPLICATE_REVERSAL"].as_i64().unwrap_or(0) >= 1);
    assert!(b_audit["summary"]["audit_counts"]["OVER_REVERSAL"].as_i64().unwrap_or(0) >= 1);

    // Immediate revocation of T1002
    http.post(format!("{b_url}/api/node-b/devices/T1002/status"))
        .json(&json!({"status": "REVOKED", "sync_to_relay": true}))
        .send()
        .await
        .unwrap();
    http.post(format!("{a2_url}/api/node-a/records"))
        .json(&json!({"service_name": "Blocked", "duration_minutes": 30, "custom_price_cents": 5000}))
        .send()
        .await
        .unwrap();
    let a2_rev: Value = http.post(format!("{a2_url}/api/node-a/sync")).send().await.unwrap().json().await.unwrap();
    assert_eq!(a2_rev["uploaded"], 0);
    assert!(!a2_rev["errors"].as_array().unwrap().is_empty());

    // Phase 5: BIP-39 Disaster Recovery + Zero-Knowledge Backup Restore
    let mn_json: Value = http.get(format!("{b_url}/api/node-b/recovery/mnemonic")).send().await.unwrap().json().await.unwrap();
    let mnemonic = mn_json["mnemonic"].as_str().unwrap();
    let backup_blob = http.post(format!("{b_url}/api/node-b/backup/export")).send().await.unwrap().text().await.unwrap();

    let mut b2_set = NodeBSettings::from_env();
    b2_set.db_path = dir.path().join("node_b_recovered.db").to_string_lossy().to_string();
    let b2_url = spawn_router(node_b_core::create_router(b2_set)).await;

    // Fails before importing mnemonic
    assert_eq!(
        http.post(format!("{b2_url}/api/node-b/backup/restore")).json(&json!({"backup_blob": backup_blob})).send().await.unwrap().status(),
        400
    );
    // Succeeds after importing 24-word mnemonic
    let rec: Value = http.post(format!("{b2_url}/api/node-b/recovery/import-mnemonic")).json(&json!({"mnemonic": mnemonic})).send().await.unwrap().json().await.unwrap();
    assert_eq!(rec["verify_pub_key"], boss_pub);

    let ok_res: Value = http.post(format!("{b2_url}/api/node-b/backup/restore")).json(&json!({"backup_blob": backup_blob})).send().await.unwrap().json().await.unwrap();
    assert_eq!(ok_res["restored_ledger"], 4);
    assert_eq!(ok_res["restored_settlements"], 1);
}

#[tokio::test]
async fn test_rust_boss_pin_auth_and_hardening() {
    let dir = tempfile::tempdir().unwrap();
    let mut b_set = NodeBSettings::from_env();
    b_set.db_path = dir.path().join("node_b_pin.db").to_string_lossy().to_string();
    b_set.boss_pin = Some("246810".to_string());
    let b_url = spawn_router(node_b_core::create_router(b_set)).await;

    let http = reqwest::Client::new();

    // Unauthenticated status
    let st: Value = http.get(format!("{b_url}/api/node-b/auth/status")).send().await.unwrap().json().await.unwrap();
    assert_eq!(st["pin_enabled"], true);
    assert_eq!(st["authenticated"], false);

    // Protected endpoints return 401 before login
    assert_eq!(http.get(format!("{b_url}/api/node-b/state")).send().await.unwrap().status(), 401);
    assert_eq!(http.get(format!("{b_url}/api/node-b/recovery/mnemonic")).send().await.unwrap().status(), 401);

    // Wrong PIN returns 401
    assert_eq!(
        http.post(format!("{b_url}/api/node-b/auth/login")).json(&json!({"pin": "000000"})).send().await.unwrap().status(),
        401
    );

    // Correct PIN sets HttpOnly cookie
    let login = http.post(format!("{b_url}/api/node-b/auth/login")).json(&json!({"pin": "246810"})).send().await.unwrap();
    assert_eq!(login.status(), 200);
    let set_cookie = login.headers().get("set-cookie").unwrap().to_str().unwrap().to_string();
    assert!(set_cookie.contains("node_b_session="));
    assert!(set_cookie.to_ascii_lowercase().contains("httponly"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // Authenticated request succeeds
    let ok_state = http
        .get(format!("{b_url}/api/node-b/state"))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_state.status(), 200);
    let ok_json: Value = ok_state.json().await.unwrap();
    assert_eq!(ok_json["profile"]["pin_enabled"], true);

    // Unsafe device_id rejected
    let bad_dev = http
        .post(format!("{b_url}/api/node-b/devices/register"))
        .header("Cookie", &cookie_pair)
        .json(&json!({
            "device_id": "T1' OR 1=1",
            "display_name": "Bad",
            "verify_pub_key": "00".repeat(32),
            "encrypt_pub_key": "11".repeat(32),
            "sync_to_relay": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_dev.status(), 400);

    // Logout revokes session
    let logout = http
        .post(format!("{b_url}/api/node-b/auth/logout"))
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), 200);
    assert_eq!(
        http.get(format!("{b_url}/api/node-b/state")).header("Cookie", &cookie_pair).send().await.unwrap().status(),
        401
    );

    // Node A rejects unsafe device_id
    let mut a_set = NodeASettings::from_env();
    a_set.db_path = dir.path().join("node_a_hard.db").to_string_lossy().to_string();
    let a_url = spawn_router(node_a_core::create_router(a_set)).await;
    let bad_a = http
        .post(format!("{a_url}/api/node-a/config/profile"))
        .json(&json!({"device_id": "T1<script>"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_a.status(), 400);
}

#[tokio::test]
async fn test_rust_android_node_r_one_scan_qr_pairing_closed_loop() {
    let dir = tempfile::tempdir().unwrap();
    let r_db = dir.path().join("android_r.db").to_string_lossy().to_string();
    let b_db = dir.path().join("boss_qr.db").to_string_lossy().to_string();
    let a_db = dir.path().join("therapist_qr.db").to_string_lossy().to_string();

    let mut r_set = NodeRSettings::from_env();
    r_set.db_path = r_db;
    r_set.enforce_cidr = false;
    r_set.min_free_bytes = 0;

    // Bind Node R on ephemeral localhost port and set matching port/lan_ip for QR URLs
    let r_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    r_set.port = r_addr.port();
    r_set.lan_ip_override = Some("127.0.0.1".to_string());
    let r_router = node_r_core::create_router(r_set);
    tokio::spawn(async move {
        let _ = axum::serve(
            r_listener,
            r_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let r_url = format!("http://127.0.0.1:{}", r_addr.port());

    let mut b_set = NodeBSettings::from_env();
    b_set.db_path = b_db;
    let b_url = spawn_router(node_b_core::create_router(b_set)).await;

    let mut a_set = NodeASettings::from_env();
    a_set.db_path = a_db;
    a_set.default_device_id = "T2001".to_string();
    a_set.default_name = "Therapist Jen".to_string();
    let a_url = spawn_router(node_a_core::create_router(a_set)).await;

    let http = reqwest::Client::new();

    // 1. Android Kiosk screen renders Boss QR
    let k1: Value = http
        .get(format!("{r_url}/api/v2/pairing/kiosk-state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(k1["boss_paired"], false);
    let boss_qr_json = k1["boss_qr"]["payload_json"].as_str().unwrap().to_string();

    // 2. Boss scans Boss QR -> paired in 1 call
    let b_claim = http
        .post(format!("{b_url}/api/node-b/pairing/claim-relay"))
        .json(&json!({ "qr_json": boss_qr_json }))
        .send()
        .await
        .unwrap();
    assert_eq!(b_claim.status(), 200);

    // Replaying same token fails with 409
    let b_replay = http
        .post(format!("{b_url}/api/node-b/pairing/claim-relay"))
        .json(&json!({ "qr_json": boss_qr_json }))
        .send()
        .await
        .unwrap();
    assert_eq!(b_replay.status(), 409);

    // 3. Kiosk refreshes -> boss_paired = true, Therapist QR embeds Boss public keys
    let k2: Value = http
        .get(format!("{r_url}/api/v2/pairing/kiosk-state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(k2["boss_paired"], true);
    let th_qr_json = k2["therapist_qr"]["payload_json"].as_str().unwrap().to_string();

    // 4. Therapist scans Therapist QR -> paired with Node R + Boss in 1 call
    let a_claim: Value = http
        .post(format!("{a_url}/api/node-a/pairing/claim-relay"))
        .json(&json!({ "qr_json": th_qr_json }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a_claim["boss_paired"], true);

    // Once paired, Node R address is LOCKED on both Node A and Node B until re-pairing!
    assert_eq!(
        http.post(format!("{a_url}/api/node-a/config/profile"))
            .json(&json!({ "relay_url": "http://192.168.99.99:8000" }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        http.post(format!("{b_url}/api/node-b/config"))
            .json(&json!({ "relay_url": "http://192.168.99.99:8000" }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 5. Therapist creates service record & uploads encrypted envelope
    let rec = http
        .post(format!("{a_url}/api/node-a/records"))
        .json(&json!({
            "service_id": "SVC-BODY-60",
            "service_name": "Full Body (60m)",
            "duration_minutes": 60,
            "custom_price_cents": 12000,
            "customer_confirmed": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rec.status(), 200);

    let a_up: Value = http
        .post(format!("{a_url}/api/node-a/sync"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a_up["uploaded"], 1);

    // 6. Boss hits Sync -> auto-imports QR-paired therapist and decrypts/audits/purges!
    let b_sync: Value = http
        .post(format!("{b_url}/api/node-b/sync"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(b_sync["ingested"], 1);
    assert_eq!(b_sync["purged"], 1);
    assert_eq!(b_sync["rejected"], 0);

    let b_st: Value = http
        .get(format!("{b_url}/api/node-b/state"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(b_st["summary"]["total_revenue_cents"], 12000);

    // 7. Dual-Channel WhatsApp / WeChat Reconciliation:
    // Boss configures shop_name + WhatsApp + publishes catalog -> Therapist syncs -> collects FPS payment -> Boss verifies SMS
    http.post(format!("{b_url}/api/node-b/config"))
        .json(&json!({
            "shop_name": "LEO 養生旗艦店",
            "boss_whatsapp": "+852 9123-4567",
            "boss_wechat": "boss_wx_888"
        }))
        .send()
        .await
        .unwrap();
    http.post(format!("{b_url}/api/node-b/catalog/publish"))
        .send()
        .await
        .unwrap();
    http.post(format!("{a_url}/api/node-a/sync"))
        .send()
        .await
        .unwrap();

    let r_pay: Value = http
        .post(format!("{a_url}/api/node-a/records"))
        .json(&json!({
            "service_id": "SVC-OIL-90",
            "service_name": "Aroma Oil (90m)",
            "duration_minutes": 90,
            "custom_price_cents": 18000,
            "payment_method": "FPS",
            "customer_confirmed": true,
            "client_timestamp": "2026-12-10T09:15:30+00:00"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rec_id = r_pay["record_id"].as_str().unwrap().to_string();
    let r_msg = r_pay["receipt_message"].as_str().unwrap().to_string();
    assert!(r_pay["whatsapp_url"].as_str().unwrap().starts_with("https://wa.me/85291234567?text="));
    assert!(r_msg.contains("【LEO 養生旗艦店 · 收款雙重對帳通知】"));
    assert!(r_msg.contains("2026-12-10 17:15:30 (HKT)"));

    http.post(format!("{a_url}/api/node-a/records/{rec_id}/notify-sent"))
        .json(&json!({ "channel": "WHATSAPP" }))
        .send()
        .await
        .unwrap();
    http.post(format!("{a_url}/api/node-a/sync")).send().await.unwrap();
    http.post(format!("{b_url}/api/node-b/sync")).send().await.unwrap();

    // Unsynced 3rd record to verify MISSING_IN_LEDGER detection
    let r_unsynced: Value = http
        .post(format!("{a_url}/api/node-a/records"))
        .json(&json!({
            "service_id": "SVC-FOOT-45",
            "service_name": "Foot (45m)",
            "duration_minutes": 45,
            "custom_price_cents": 7500,
            "payment_method": "CASH"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let tampered_msg = r_msg.replace("$180.00", "$100.00");
    let combined_chat = format!(
        "{}\n\n{}\n\n{}",
        r_msg,
        tampered_msg,
        r_unsynced["receipt_message"].as_str().unwrap()
    );
    let rec_chk: Value = http
        .post(format!("{b_url}/api/node-b/reconcile/sms"))
        .json(&json!({ "text": combined_chat, "channel": "WHATSAPP" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rec_chk["parsed_count"], 3);
    assert_eq!(rec_chk["matched_count"], 1);
    assert_eq!(rec_chk["mismatched_count"], 1);
    assert_eq!(rec_chk["missing_count"], 1);

    // 8. Router IP change recovery: explicit allow_relay_url_change unlocks relay_url without losing pairing
    assert_eq!(
        http.post(format!("{b_url}/api/node-b/config"))
            .json(&json!({ "relay_url": "http://192.168.1.25:8000", "allow_relay_url_change": true }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.post(format!("{a_url}/api/node-a/config/profile"))
            .json(&json!({ "relay_url": "http://192.168.1.25:8000", "allow_relay_url_change": true }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}
