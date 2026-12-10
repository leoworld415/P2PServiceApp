"""End-to-end SSD v2.1 Closed-Loop Integration Tests (Crypto + Node R + Node A + Node B)."""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from shared.crypto_v21 import (  # noqa: E402
    CryptoError,
    calculate_commission_cents,
    decrypt_backup_snapshot,
    derive_boss_keys_from_mnemonic,
    encrypt_backup_snapshot,
    generate_boss_mnemonic,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    jcs_canonicalize,
    open_envelope,
    seal_envelope,
    verify_relay_receipt,
)


def _load_module(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, str(file_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


node_r_mod = _load_module("test_node_r_mod", ROOT / "node-r" / "node_r.py")
node_a_mod = _load_module("test_node_a_mod", ROOT / "node-a" / "app.py")
node_b_mod = _load_module("test_node_b_mod", ROOT / "node-b" / "app.py")


class _TestClientBridgeTransport(httpx.BaseTransport):
    """Routes httpx requests from Node A / Node B directly into an in-process Node R TestClient."""

    def __init__(self, relay_client: TestClient) -> None:
        self.relay_client = relay_client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path_with_query = request.url.raw_path.decode("ascii")
        resp = self.relay_client.request(
            request.method,
            path_with_query,
            content=request.content,
            headers=dict(request.headers),
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=resp.headers,
            content=resp.content,
            request=request,
        )


# ---------------------------------------------------------------------------
# Unit tests for SSD v2.1 Cryptography
# ---------------------------------------------------------------------------


def test_jcs_canonicalize_sorting_and_float_rejection():
    a = jcs_canonicalize({"b": 1, "a": 2, "z": {"d": 4, "c": 3}})
    assert a == b'{"a":2,"b":1,"z":{"c":3,"d":4}}'
    with pytest.raises(CryptoError):
        jcs_canonicalize({"price": 12.5})


def test_commission_half_up_rounding():
    # 1235 cents * 3333 bps = 411.6255 -> 412
    assert calculate_commission_cents(1235, "PERCENTAGE_BPS", 3333) == 412
    # Exact .5 rounds HALF_UP: 100 * 50 bps = 0.5 -> 1
    assert calculate_commission_cents(100, "PERCENTAGE_BPS", 50) == 1
    assert calculate_commission_cents(-100, "PERCENTAGE_BPS", 50) == -1
    assert calculate_commission_cents(10000, "FIXED_CENTS", 2500) == 2500
    assert calculate_commission_cents(-10000, "FIXED_CENTS", 2500) == -2500


def test_bip39_deterministic_derivation_and_backup_aead():
    phrase = generate_boss_mnemonic()
    assert len(phrase.split()) == 24
    k1 = derive_boss_keys_from_mnemonic(phrase)
    k2 = derive_boss_keys_from_mnemonic(phrase)
    assert k1 == k2

    blob = encrypt_backup_snapshot({"ledger": [1, 2, 3]}, k1.backup_key_hex)
    assert decrypt_backup_snapshot(blob, k2.backup_key_hex) == {"ledger": [1, 2, 3]}

    other = derive_boss_keys_from_mnemonic(generate_boss_mnemonic())
    with pytest.raises(CryptoError):
        decrypt_backup_snapshot(blob, other.backup_key_hex)


def test_envelope_aad_and_device_binding():
    t_sk, t_pub = generate_ed25519_keypair()
    b_enc_sk, b_enc_pub = generate_x25519_keypair()

    payload = {"device_id": "T1001", "record_id": "REC-1", "custom_price_cents": 12000}
    _, _, _, env = seal_envelope(
        payload,
        sender_sign_sk_hex=t_sk,
        recipient_encrypt_pub_hex=b_enc_pub,
        device_id="T1001",
        item_id="REC-1",
    )

    opened, _, _, _ = open_envelope(
        env,
        recipient_encrypt_sk_hex=b_enc_sk,
        sender_verify_pub_hex=t_pub,
        expected_device_id="T1001",
        expected_item_id="REC-1",
    )
    assert opened["custom_price_cents"] == 12000

    # Wrong outer device_id fails AAD verification
    with pytest.raises(CryptoError):
        open_envelope(
            env,
            recipient_encrypt_sk_hex=b_enc_sk,
            sender_verify_pub_hex=t_pub,
            expected_device_id="T9999",
            expected_item_id="REC-1",
        )


# ---------------------------------------------------------------------------
# Full 5-Closed-Loop Integration Test: Node A <-> Node R <-> Node B
# ---------------------------------------------------------------------------


@pytest.fixture
def network(tmp_path: Path):
    r_settings = node_r_mod.Settings(
        db_path=str(tmp_path / "node_r.db"),
        enforce_cidr=False,
        min_free_bytes=0,
        allow_testclient=True,
    )
    r_app = node_r_mod.create_app(r_settings)

    with TestClient(r_app) as r_client:
        bridge = _TestClientBridgeTransport(r_client)

        b_settings = node_b_mod.NodeBSettings(
            db_path=str(tmp_path / "node_b.db"),
            default_device_id="BOSS_01",
            default_relay_url="http://relay.local",
            http_transport=bridge,
        )
        a1_settings = node_a_mod.NodeASettings(
            db_path=str(tmp_path / "node_a1.db"),
            default_device_id="T1001",
            default_name="May",
            default_relay_url="http://relay.local",
            http_transport=bridge,
        )
        a2_settings = node_a_mod.NodeASettings(
            db_path=str(tmp_path / "node_a2.db"),
            default_device_id="T1002",
            default_name="Lin",
            default_relay_url="http://relay.local",
            http_transport=bridge,
        )

        b_app = node_b_mod.create_app(b_settings)
        a1_app = node_a_mod.create_app(a1_settings)
        a2_app = node_a_mod.create_app(a2_settings)

        with TestClient(b_app) as b_client, TestClient(a1_app) as a1_client, TestClient(a2_app) as a2_client:
            # Phase 0: Bootstrap Boss on Node R
            b_state = b_client.get("/api/node-b/state").json()
            boss_pub = b_state["profile"]["verify_pub_key"]
            boss_enc = b_state["profile"]["encrypt_pub_key"]
            node_r_mod.register_device(
                r_settings, "BOSS_01", "BOSS", boss_pub, encrypt_pubkey_hex=boss_enc
            )

            # Pair Boss -> Node A1 & A2
            health = r_client.get("/api/v2/health").json()
            boss_pairing = {
                "boss_verify_pub_key": boss_pub,
                "boss_encrypt_pub_key": boss_enc,
                "relay_url": "http://relay.local",
                "relay_verify_pub_key": health["relay_verify_pub_key"],
            }
            assert a1_client.post("/api/node-a/pairing/import-boss", json=boss_pairing).status_code == 200
            assert a2_client.post("/api/node-a/pairing/import-boss", json=boss_pairing).status_code == 200

            # Register A1 & A2 via Boss -> Node R /api/v2/admin/devices
            for ac in (a1_client, a2_client):
                ap = ac.get("/api/node-a/state").json()["pairing"]["payload"]
                reg_resp = b_client.post(
                    "/api/node-b/devices/register",
                    json={
                        "device_id": ap["device_id"],
                        "display_name": ap["display_name"],
                        "verify_pub_key": ap["verify_pub_key"],
                        "encrypt_pub_key": ap["encrypt_pub_key"],
                        "sync_to_relay": True,
                    },
                )
                assert reg_resp.status_code == 200
                assert reg_resp.json()["relay_synced"] is True

            yield {
                "r": r_client,
                "b": b_client,
                "a1": a1_client,
                "a2": a2_client,
                "r_settings": r_settings,
                "b_settings": b_settings,
                "a1_settings": a1_settings,
                "tmp_path": tmp_path,
                "bridge": bridge,
            }


def test_full_five_closed_loops(network):
    b = network["b"]
    a1 = network["a1"]
    a2 = network["a2"]
    r = network["r"]

    # 1. Boss signs & publishes Catalog v1
    pub = b.post("/api/node-b/catalog/publish")
    assert pub.status_code == 200
    assert pub.json()["version"] == 1

    # 2. Node A1 syncs downlink -> receives and verifies Catalog v1
    s1 = a1.post("/api/node-a/sync").json()
    assert s1["catalog_updated"] is True
    assert s1["catalog_version"] == 1
    a1_state = a1.get("/api/node-a/state").json()
    assert len(a1_state["catalog"]) >= 4

    # 3. Node A1 records two offline services (one with Customer Confirmation Screen)
    r1 = a1.post(
        "/api/node-a/records",
        json={
            "service_id": "SVC-BODY-60",
            "service_name": "全身指壓按摩 / Full Body Massage (60m)",
            "duration_minutes": 60,
            "custom_price_cents": 12000,
            "note": "Room 3",
            "customer_confirmed": True,
        },
    )
    assert r1.status_code == 200
    rec1_id = r1.json()["record_id"]

    r2 = a1.post(
        "/api/node-a/records",
        json={
            "service_id": "SVC-OIL-90",
            "service_name": "精油舒壓療程 / Aroma Oil Therapy (90m)",
            "duration_minutes": 90,
            "custom_price_cents": 18000,
            "customer_confirmed": False,
        },
    )
    assert r2.status_code == 200

    # Push encrypted envelopes to Node R
    sync_up = a1.post("/api/node-a/sync").json()
    assert sync_up["uploaded"] == 2
    assert sync_up["errors"] == []

    # Verify Node R stored opaque ciphertext + valid relay_sig
    a1_after_up = a1.get("/api/node-a/state").json()
    assert all(rec["relay_status"] == "queued" for rec in a1_after_up["records"])
    assert all(rec["relay_receipt_sig"] for rec in a1_after_up["records"])

    # 4. Boss fetches, decrypts, audits, persists, and purges Node R
    b_sync = b.post("/api/node-b/sync").json()
    assert b_sync["fetched"] == 2
    assert b_sync["ingested"] == 2
    assert b_sync["purged"] == 2
    assert b_sync["rejected"] == 0
    assert b_sync["relay_clock_anomaly"] is False

    b_state = b.get("/api/node-b/state").json()
    assert b_state["summary"]["total_revenue_cents"] == 30000
    # 12000*35% = 4200, 18000*40% = 7200 -> 11400
    assert b_state["summary"]["total_commission_due_cents"] == 11400
    assert b_state["summary"]["total_alerts"] == 0

    t1 = next(t for t in b_state["therapists"] if t["device_id"] == "T1001")
    assert t1["verified_seq_no"] == 2
    assert t1["outstanding_balance_cents"] == 11400

    # 5. Node A1 polls status -> transitions queued -> acked
    a1_poll = a1.post("/api/node-a/sync").json()
    assert a1_poll["acked_updates"] == 2
    assert all(
        rec["relay_status"] == "acked" for rec in a1.get("/api/node-a/state").json()["records"]
    )

    # 6. Phase 3: Boss issues encrypted personal settlement receipt bound to up_to_seq_no=2
    settle = b.post(
        "/api/node-b/settlements",
        json={
            "device_id": "T1001",
            "up_to_seq_no": 2,
            "amount_received_cents": 10000,
            "payment_method": "CASH",
            "note": "Partial cash settlement",
            "publish_to_relay": True,
        },
    ).json()
    assert settle["published_to_relay"] is True
    assert settle["remaining_balance_cents"] == 1400

    # Strict privacy check: Therapist 2 syncs and MUST NOT receive Therapist 1's receipt!
    s2 = a2.post("/api/node-a/sync").json()
    assert s2["receipts_synced"] == 0
    assert len(a2.get("/api/node-a/state").json()["receipts"]) == 0

    # Therapist 1 syncs -> decrypts with personal X25519 + verifies Boss Ed25519 + acks on Node R
    s1_rcpt = a1.post("/api/node-a/sync").json()
    assert s1_rcpt["receipts_synced"] == 1
    rcpts = a1.get("/api/node-a/state").json()["receipts"]
    assert len(rcpts) == 1
    assert rcpts[0]["up_to_seq_no"] == 2
    assert rcpts[0]["amount_settled_cents"] == 10000
    assert rcpts[0]["settled_balance_cents"] == 1400

    # Subsequent sync gets 0 receipts (already acked & deleted on Node R)
    assert a1.post("/api/node-a/sync").json()["receipts_synced"] == 0

    # 7. Anti-cheat: Duplicate reversal & Over-reversal detection
    rev1 = a1.post(
        "/api/node-a/records",
        json={
            "record_type": "REVERSAL",
            "reversal_target_id": rec1_id,
            "service_id": "SVC-BODY-60",
            "service_name": "[REVERSAL] Full Body",
            "duration_minutes": 60,
            "custom_price_cents": -12000,
            "note": "Mistake",
        },
    )
    assert rev1.status_code == 200
    rev2 = a1.post(
        "/api/node-a/records",
        json={
            "record_type": "REVERSAL",
            "reversal_target_id": rec1_id,
            "service_id": "SVC-BODY-60",
            "service_name": "[REVERSAL] Duplicate",
            "duration_minutes": 60,
            "custom_price_cents": -5000,
            "note": "Duplicate attempt",
        },
    )
    assert rev2.status_code == 200
    assert a1.post("/api/node-a/sync").json()["uploaded"] == 2
    assert b.post("/api/node-b/sync").json()["ingested"] == 2

    audit_counts = b.get("/api/node-b/state").json()["summary"]["audit_counts"]
    assert audit_counts.get("DUPLICATE_REVERSAL", 0) >= 1
    assert audit_counts.get("OVER_REVERSAL", 0) >= 1

    # 8. Immediate Revocation: Boss revokes T1002 -> T1002 cannot upload
    rev_dev = b.post(
        "/api/node-b/devices/T1002/status",
        json={"status": "REVOKED", "sync_to_relay": True},
    ).json()
    assert rev_dev["relay_synced"] is True

    a2.post(
        "/api/node-a/records",
        json={
            "service_name": "Unauthorized attempt",
            "duration_minutes": 30,
            "custom_price_cents": 5000,
        },
    )
    a2_sync = a2.post("/api/node-a/sync").json()
    assert a2_sync["uploaded"] == 0
    assert any("403" in err for err in a2_sync["errors"])

    # 9. Phase 5: Zero-Knowledge Encrypted Backup + BIP-39 Mnemonic Disaster Recovery
    mnemonic = b.get("/api/node-b/recovery/mnemonic").json()["mnemonic"]
    backup_blob = b.post("/api/node-b/backup/export").text

    # Fresh Node B device recovers identical keys from 24-word mnemonic and restores backup!
    b2_settings = node_b_mod.NodeBSettings(
        db_path=str(network["tmp_path"] / "node_b_recovered.db"),
        http_transport=network["bridge"],
    )
    with TestClient(node_b_mod.create_app(b2_settings)) as b2:
        # Before importing the mnemonic, restore MUST fail (wrong key)
        bad_restore = b2.post("/api/node-b/backup/restore", json={"backup_blob": backup_blob})
        assert bad_restore.status_code == 400

        # Import 24-word mnemonic -> derives identical keys
        rec_keys = b2.post("/api/node-b/recovery/import-mnemonic", json={"mnemonic": mnemonic}).json()
        assert rec_keys["verify_pub_key"] == b.get("/api/node-b/state").json()["profile"]["verify_pub_key"]

        # Restore succeeds completely
        ok_restore = b2.post("/api/node-b/backup/restore", json={"backup_blob": backup_blob}).json()
        assert ok_restore["restored_ledger"] == 4
        assert ok_restore["restored_settlements"] == 1


def test_out_of_order_pending_gap_then_heals_and_hash_broken(network):
    """SSD v2.1 §3.4: Out-of-order seq_no=2 marks PENDING_GAP; seq_no=1 arriving clears it."""
    b_settings = network["b_settings"]
    with node_b_mod.connect(b_settings.db_path) as conn:
        now_iso = "2026-12-03T01:00:00+00:00"
        relay_ts = str(int(time.time()))
        # Insert seq_no=2 FIRST (missing seq_no=1)
        conn.execute(
            """
            INSERT INTO master_ledger (
                record_id, device_id, therapist_name, seq_no, prev_hash, record_hash,
                catalog_version, record_type, service_name, duration_minutes,
                custom_price_cents, applied_commission_bps, commission_due_cents,
                client_timestamp, relay_received_at, relay_sig
            )
            VALUES ('R2', 'T1001', 'May', 2, 'HASH_OF_R1', 'HASH_OF_R2', 1, 'SERVICE',
                    'Massage', 60, 10000, 3500, 3500, ?, ?, 'sig')
            """,
            (now_iso, relay_ts),
        )
        node_b_mod.recompute_audit_for_device(conn, "T1001", clock_skew_threshold=99999999)
        flags_r2 = json.loads(
            conn.execute("SELECT audit_flags FROM master_ledger WHERE record_id='R2'").fetchone()["audit_flags"]
        )
        assert "PENDING_GAP" in flags_r2
        assert "HASH_BROKEN" not in flags_r2

        # Now seq_no=1 arrives with matching record_hash = 'HASH_OF_R1'
        conn.execute(
            """
            INSERT INTO master_ledger (
                record_id, device_id, therapist_name, seq_no, prev_hash, record_hash,
                catalog_version, record_type, service_name, duration_minutes,
                custom_price_cents, applied_commission_bps, commission_due_cents,
                client_timestamp, relay_received_at, relay_sig
            )
            VALUES ('R1', 'T1001', 'May', 1, 'GENESIS', 'HASH_OF_R1', 1, 'SERVICE',
                    'Massage', 60, 10000, 3500, 3500, ?, ?, 'sig')
            """,
            (now_iso, relay_ts),
        )
        res = node_b_mod.recompute_audit_for_device(conn, "T1001", clock_skew_threshold=99999999)
        assert res["verified_seq_no"] == 2
        flags_r2_after = json.loads(
            conn.execute("SELECT audit_flags FROM master_ledger WHERE record_id='R2'").fetchone()["audit_flags"]
        )
        assert flags_r2_after == []

        # Insert seq_no=3 with tampered prev_hash -> HASH_BROKEN!
        conn.execute(
            """
            INSERT INTO master_ledger (
                record_id, device_id, therapist_name, seq_no, prev_hash, record_hash,
                catalog_version, record_type, service_name, duration_minutes,
                custom_price_cents, applied_commission_bps, commission_due_cents,
                client_timestamp, relay_received_at, relay_sig
            )
            VALUES ('R3', 'T1001', 'May', 3, 'TAMPERED_PREV', 'HASH_OF_R3', 1, 'SERVICE',
                    'Massage', 60, 10000, 3500, 3500, ?, ?, 'sig')
            """,
            (now_iso, relay_ts),
        )
        res3 = node_b_mod.recompute_audit_for_device(conn, "T1001", clock_skew_threshold=99999999)
        assert res3["verified_seq_no"] == 2
        flags_r3 = json.loads(
            conn.execute("SELECT audit_flags FROM master_ledger WHERE record_id='R3'").fetchone()["audit_flags"]
        )
        assert "HASH_BROKEN" in flags_r3


def test_node_r_store_qr_portal_and_pwa_manifests(network):
    r_portal = network["r"].get("/")
    assert r_portal.status_code == 200
    assert "P2PServiceApp" in r_portal.text
    assert ":8001" in r_portal.text
    assert ":8002" in r_portal.text
    assert "<svg" in r_portal.text

    m_a = network["a1"].get("/static/manifest.json")
    assert m_a.status_code == 200
    assert m_a.json()["display"] == "standalone"

    m_b = network["b"].get("/static/manifest.json")
    assert m_b.status_code == 200
    assert m_b.json()["display"] == "standalone"

    # P1: Store QR Portal must escape/reject malicious Host header (no reflected XSS)
    xss_portal = network["r"].get("/", headers={"host": "<script>alert(1)</script>:8000"})
    assert xss_portal.status_code == 200
    assert "<script>" not in xss_portal.text


def test_boss_pin_auth_and_input_hardening(tmp_path):
    """P0 Boss PIN protection + P1 device_id validation + P1 Node A catalog fail-closed."""
    b_pin_settings = node_b_mod.NodeBSettings(
        db_path=str(tmp_path / "node_b_pin.db"),
        boss_pin="246810",
    )
    with TestClient(node_b_mod.create_app(b_pin_settings)) as b_client:
        # Unauthenticated status reports pin_enabled=True, authenticated=False
        st = b_client.get("/api/node-b/auth/status").json()
        assert st["pin_enabled"] is True
        assert st["authenticated"] is False

        # Protected APIs MUST return 401 before PIN login
        assert b_client.get("/api/node-b/state").status_code == 401
        assert b_client.get("/api/node-b/recovery/mnemonic").status_code == 401

        # Wrong PIN rejected
        assert b_client.post("/api/node-b/auth/login", json={"pin": "000000"}).status_code == 401

        # Correct PIN unlocks and sets HttpOnly session cookie
        login = b_client.post("/api/node-b/auth/login", json={"pin": "246810"})
        assert login.status_code == 200
        assert "node_b_session=" in login.headers.get("set-cookie", "")
        assert "httponly" in login.headers.get("set-cookie", "").lower()

        # Authenticated requests succeed
        state = b_client.get("/api/node-b/state")
        assert state.status_code == 200
        assert state.json()["profile"]["pin_enabled"] is True

        # Unsafe device_id rejected
        bad_dev = b_client.post(
            "/api/node-b/devices/register",
            json={
                "device_id": "T1' OR 1=1",
                "display_name": "Bad",
                "verify_pub_key": "00" * 32,
                "encrypt_pub_key": "11" * 32,
                "sync_to_relay": False,
            },
        )
        assert bad_dev.status_code == 400

        # Updating PIN requires current PIN
        assert (
            b_client.post(
                "/api/node-b/auth/set-pin",
                json={"current_pin": "wrong", "new_pin": "998877"},
            ).status_code
            == 401
        )
        assert (
            b_client.post(
                "/api/node-b/auth/set-pin",
                json={"current_pin": "246810", "new_pin": "998877"},
            ).status_code
            == 200
        )

        # Logout revokes session -> 401 again
        assert b_client.post("/api/node-b/auth/logout").status_code == 200
        assert b_client.get("/api/node-b/state").status_code == 401

        # New PIN works
        assert b_client.post("/api/node-b/auth/login", json={"pin": "998877"}).status_code == 200
        assert b_client.get("/api/node-b/state").status_code == 200

    # P1: Node A rejects unsafe device_id
    a_settings = node_a_mod.NodeASettings(db_path=str(tmp_path / "node_a_hardened.db"))
    with TestClient(node_a_mod.create_app(a_settings)) as a_client:
        bad_a = a_client.post(
            "/api/node-a/config/profile",
            json={"device_id": "T1<script>"},
        )
        assert bad_a.status_code == 400


def test_boss_pin_hash_format():
    """Verify PBKDF2-HMAC-SHA256 PIN hashing & constant-time verification."""
    h = node_b_mod.hash_pin("123456")
    assert h.startswith("pbkdf2_sha256$")
    assert node_b_mod.verify_pin("123456", h) is True
    assert node_b_mod.verify_pin("654321", h) is False


def test_android_node_r_one_scan_qr_pairing_closed_loop(tmp_path):
    """Android Node R Kiosk: Boss scans Boss QR -> Therapist scans Therapist QR -> E2E encrypted sync with zero manual copy-paste."""
    r_settings = node_r_mod.Settings(
        db_path=str(tmp_path / "android_node_r.db"),
        enforce_cidr=False,
        min_free_bytes=0,
    )
    r_app = node_r_mod.create_app(r_settings)

    with TestClient(r_app) as r_client:
        bridge = _TestClientBridgeTransport(r_client)
        b_settings = node_b_mod.NodeBSettings(
            db_path=str(tmp_path / "boss_scan.db"),
            default_relay_url="http://192.168.1.50:8000",
            http_transport=bridge,
        )
        a_settings = node_a_mod.NodeASettings(
            db_path=str(tmp_path / "therapist_scan.db"),
            default_device_id="T2001",
            default_name="技師阿珍",
            default_relay_url="http://192.168.1.50:8000",
            http_transport=bridge,
        )
        with (
            TestClient(node_b_mod.create_app(b_settings)) as b_client,
            TestClient(node_a_mod.create_app(a_settings)) as a_client,
        ):
            # 1. Old Android phone Kiosk screen fetches Boss QR
            kiosk1 = r_client.get("/api/v2/pairing/kiosk-state")
            assert kiosk1.status_code == 200
            k1 = kiosk1.json()
            assert k1["boss_paired"] is False
            boss_qr_json = k1["boss_qr"]["payload_json"]
            assert "<svg" in k1["boss_qr"]["qr_svg"]

            # 2. Boss scans Boss QR -> paired with Node R in 1 call!
            b_pair = b_client.post("/api/node-b/pairing/claim-relay", json={"qr_json": boss_qr_json})
            assert b_pair.status_code == 200
            assert b_pair.json()["status"] == "success"

            # Single-use token replay MUST be rejected (409)
            replay = b_client.post("/api/node-b/pairing/claim-relay", json={"qr_json": boss_qr_json})
            assert replay.status_code == 409

            # 3. Android Kiosk refreshes -> boss_paired=True, Therapist QR now embeds Boss public keys!
            k2 = r_client.get("/api/v2/pairing/kiosk-state").json()
            assert k2["boss_paired"] is True
            th_qr_json = k2["therapist_qr"]["payload_json"]
            th_payload = json.loads(th_qr_json)
            assert len(th_payload["boss_verify_pub_key"]) == 64
            assert len(th_payload["boss_encrypt_pub_key"]) == 64

            # 4. Therapist scans Therapist QR -> paired with BOTH Node R and Boss in 1 call!
            a_pair = a_client.post("/api/node-a/pairing/claim-relay", json={"qr_json": th_qr_json})
            assert a_pair.status_code == 200
            assert a_pair.json()["boss_paired"] is True

            # Once paired, Node R address is LOCKED on both Node A and Node B until re-pairing!
            assert a_client.get("/api/node-a/state").json()["profile"]["relay_url_locked"] is True
            assert (
                a_client.post(
                    "/api/node-a/config/profile",
                    json={"relay_url": "http://192.168.99.99:8000"},
                ).status_code
                == 400
            )
            assert b_client.get("/api/node-b/state").json()["profile"]["relay_url_locked"] is True
            assert (
                b_client.post(
                    "/api/node-b/config",
                    json={"relay_url": "http://192.168.99.99:8000"},
                ).status_code
                == 400
            )

            # 5. Therapist immediately records a service & uploads encrypted envelope to Android Node R
            rec = a_client.post(
                "/api/node-a/records",
                json={
                    "service_id": "SVC-BODY-60",
                    "service_name": "全身指壓按摩 (60m)",
                    "duration_minutes": 60,
                    "custom_price_cents": 12000,
                    "customer_confirmed": True,
                },
            )
            assert rec.status_code == 200
            up = a_client.post("/api/node-a/sync").json()
            assert up["uploaded"] == 1
            assert up["errors"] == []

            # 6. Boss hits Sync -> auto-imports QR-paired therapist AND decrypts/audits/purges the record!
            b_sync = b_client.post("/api/node-b/sync").json()
            assert b_sync["ingested"] == 1
            assert b_sync["purged"] == 1
            assert b_sync["rejected"] == 0
            b_state = b_client.get("/api/node-b/state").json()
            assert b_state["summary"]["total_revenue_cents"] == 12000
            assert any(t["device_id"] == "T2001" for t in b_state["therapists"])


def test_whatsapp_wechat_dual_channel_reconciliation(network):
    """Therapist collects payment -> WhatsApp/WeChat receipt -> Boss dual-reconcile catches MATCH, MISMATCH & MISSING."""
    a1, b = network["a1"], network["b"]

    # 1. Boss configures shop_name + WhatsApp + WeChat and publishes signed catalog -> auto-propagates to Therapist!
    assert (
        b.post(
            "/api/node-b/config",
            json={
                "shop_name": "LEO 養生旗艦店",
                "boss_whatsapp": "+852 9123-4567",
                "boss_wechat": "boss_wx_888",
            },
        ).status_code
        == 200
    )
    assert b.post("/api/node-b/catalog/publish").status_code == 200
    assert a1.post("/api/node-a/sync").json()["catalog_updated"] is True

    a_prof = a1.get("/api/node-a/state").json()["profile"]
    assert a_prof["boss_whatsapp"] == "+852 9123-4567"
    assert a_prof["boss_wechat"] == "boss_wx_888"
    assert a_prof["shop_name"] == "LEO 養生旗艦店"

    # 2. Therapist collects FPS payment $120.00 -> gets WhatsApp deep link + CHK code + HKT + white-label shop name
    r1 = a1.post(
        "/api/node-a/records",
        json={
            "service_id": "SVC-BODY-60",
            "service_name": "全身指壓按摩 (60m)",
            "duration_minutes": 60,
            "custom_price_cents": 12000,
            "payment_method": "FPS",
            "customer_confirmed": True,
            "client_timestamp": "2026-12-10T09:15:30+00:00",
        },
    ).json()
    assert r1["verify_code"].startswith("CHK-")
    assert r1["whatsapp_url"].startswith("https://wa.me/85291234567?text=")
    assert "【LEO 養生旗艦店 · 收款雙重對帳通知】" in r1["receipt_message"]
    assert "2026-12-10 17:15:30 (HKT)" in r1["receipt_message"]
    assert r1["record_id"] in r1["receipt_message"]
    assert r1["verify_code"] in r1["receipt_message"]

    # Therapist marks WhatsApp sent
    sent = a1.post(f"/api/node-a/records/{r1['record_id']}/notify-sent", json={"channel": "WHATSAPP"})
    assert sent.status_code == 200

    # Sync only r1 to Boss
    assert a1.post("/api/node-a/sync").json()["uploaded"] == 1
    assert b.post("/api/node-b/sync").json()["ingested"] == 1

    # 3. Therapist creates a 2nd service ($180.00) and sends SMS, but does NOT sync it yet!
    r2 = a1.post(
        "/api/node-a/records",
        json={
            "service_id": "SVC-OIL-90",
            "service_name": "精油舒壓 (90m)",
            "duration_minutes": 90,
            "custom_price_cents": 18000,
            "payment_method": "CASH",
        },
    ).json()

    # 4. Boss pastes combined WhatsApp chat:
    #    (a) Genuine r1 receipt -> MATCHED
    #    (b) Tampered r1 receipt ($90.00 instead of $120.00) -> MISMATCHED
    #    (c) Unsynced r2 receipt -> MISSING_IN_LEDGER
    tampered_r1 = r1["receipt_message"].replace("$120.00", "$90.00")
    chat_dump = "\n\n".join([r1["receipt_message"], tampered_r1, r2["receipt_message"]])
    rec_res = b.post(
        "/api/node-b/reconcile/sms",
        json={"text": chat_dump, "channel": "WHATSAPP"},
    )
    assert rec_res.status_code == 200
    d = rec_res.json()
    assert d["parsed_count"] == 3
    assert d["matched_count"] == 1
    assert d["mismatched_count"] == 1
    assert d["missing_count"] == 1
    assert d["matched"][0]["record_id"] == r1["record_id"]
    assert d["missing_in_ledger"][0]["record_id"] == r2["record_id"]

    # Verify r1 is marked dual_reconciled in Node B state
    b_state = b.get("/api/node-b/state").json()
    assert b_state["summary"]["dual_reconciled_count"] == 1
    assert b_state["summary"]["unreconciled_service_count"] == 0
    row1 = next(x for x in b_state["ledger"] if x["record_id"] == r1["record_id"])
    assert row1["dual_reconciled_channel"] == "WHATSAPP"
    assert row1["payment_method"] == "FPS"


def test_relay_url_advanced_unlock_with_boss_pin(tmp_path):
    """Router IP change recovery: locked relay_url requires explicit unlock (and Boss PIN on Node B when PIN is set)."""
    r_settings = node_r_mod.Settings(
        db_path=str(tmp_path / "unlock_r.db"),
        enforce_cidr=False,
        min_free_bytes=0,
    )
    with TestClient(node_r_mod.create_app(r_settings)) as r_client:
        bridge = _TestClientBridgeTransport(r_client)
        b_settings = node_b_mod.NodeBSettings(
            db_path=str(tmp_path / "unlock_b.db"),
            default_relay_url="http://192.168.1.10:8000",
            boss_pin="246810",
            http_transport=bridge,
        )
        a_settings = node_a_mod.NodeASettings(
            db_path=str(tmp_path / "unlock_a.db"),
            default_device_id="T3001",
            default_relay_url="http://192.168.1.10:8000",
            http_transport=bridge,
        )
        with TestClient(node_b_mod.create_app(b_settings)) as b_client, TestClient(
            node_a_mod.create_app(a_settings)
        ) as a_client:
            assert b_client.post("/api/node-b/auth/login", json={"pin": "246810"}).status_code == 200
            k1 = r_client.get("/api/v2/pairing/kiosk-state").json()
            assert b_client.post(
                "/api/node-b/pairing/claim-relay", json={"qr_json": k1["boss_qr"]["payload_json"]}
            ).status_code == 200
            k2 = r_client.get("/api/v2/pairing/kiosk-state").json()
            assert a_client.post(
                "/api/node-a/pairing/claim-relay", json={"qr_json": k2["therapist_qr"]["payload_json"]}
            ).status_code == 200

            # Silent change still blocked (400)
            assert b_client.post("/api/node-b/config", json={"relay_url": "http://192.168.1.25:8000"}).status_code == 400
            assert a_client.post("/api/node-a/config/profile", json={"relay_url": "http://192.168.1.25:8000"}).status_code == 400

            # Node B unlock with wrong/missing Boss PIN -> 401
            assert b_client.post(
                "/api/node-b/config",
                json={"relay_url": "http://192.168.1.25:8000", "allow_relay_url_change": True, "boss_pin": "000000"},
            ).status_code == 401

            # Node B unlock with valid Boss PIN -> 200, URL updated while relay_url_locked stays True
            assert b_client.post(
                "/api/node-b/config",
                json={"relay_url": "http://192.168.1.25:8000", "allow_relay_url_change": True, "boss_pin": "246810"},
            ).status_code == 200
            b_prof = b_client.get("/api/node-b/state").json()["profile"]
            assert b_prof["relay_url"] == "http://192.168.1.25:8000"
            assert b_prof["relay_url_locked"] is True

            # Node A explicit advanced unlock -> 200, URL updated while relay_url_locked stays True
            assert a_client.post(
                "/api/node-a/config/profile",
                json={"relay_url": "http://192.168.1.25:8000", "allow_relay_url_change": True},
            ).status_code == 200
            a_prof = a_client.get("/api/node-a/state").json()["profile"]
            assert a_prof["relay_url"] == "http://192.168.1.25:8000"
            assert a_prof["relay_url_locked"] is True
