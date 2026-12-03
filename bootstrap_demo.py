#!/usr/bin/env python3
"""Phase 0 Bootstrap helper for local Node R + Node A + Node B demo setup.

Initializes local SQLite WAL databases under ./data/ and performs Phase 0 pairing:
1. Initializes Node R (generates relay Ed25519 identity)
2. Initializes Node B (generates 24-word BIP-39 mnemonic -> HKDF Boss keys)
3. Registers Boss (BOSS_01) in Node R device_registry
4. Initializes Node A (generates Therapist Ed25519 + X25519 keys)
5. Exchanges public keys between Node A & Node B and registers Therapist in Node R
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_module(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, str(file_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def init_and_pair(data_dir: Path | None = None, relay_url: str = "http://127.0.0.1:8000") -> dict:
    data = data_dir or (ROOT / "data")
    data.mkdir(parents=True, exist_ok=True)

    node_r = _load_module("node_r_mod", ROOT / "node-r" / "node_r.py")
    node_a = _load_module("node_a_mod", ROOT / "node-a" / "app.py")
    node_b = _load_module("node_b_mod", ROOT / "node-b" / "app.py")

    r_settings = node_r.Settings(db_path=str(data / "node_r.db"))
    a_settings = node_a.NodeASettings(db_path=str(data / "node_a.db"), default_relay_url=relay_url)
    b_settings = node_b.NodeBSettings(db_path=str(data / "node_b.db"), default_relay_url=relay_url)

    node_r.init_db(r_settings)
    _, relay_pub = node_r.get_relay_identity(r_settings)
    node_b.init_db(b_settings)
    node_a.init_db(a_settings)

    with node_b.connect(b_settings.db_path) as bconn:
        boss_id = node_b._get_cfg(bconn, "boss_device_id")
        boss_verify = node_b._get_cfg(bconn, "verify_pub_hex")
        boss_encrypt = node_b._get_cfg(bconn, "encrypt_pub_hex")
        node_b._set_cfg(bconn, "relay_url", relay_url)
        node_b._set_cfg(bconn, "relay_verify_pub_key", relay_pub)

    with node_a.connect(a_settings.db_path) as aconn:
        t_id = node_a._get_cfg(aconn, "device_id")
        t_name = node_a._get_cfg(aconn, "therapist_name")
        t_verify = node_a._get_cfg(aconn, "verify_pub_hex")
        t_encrypt = node_a._get_cfg(aconn, "encrypt_pub_hex")
        node_a._set_cfg(aconn, "boss_verify_pub_key", boss_verify)
        node_a._set_cfg(aconn, "boss_encrypt_pub_key", boss_encrypt)
        node_a._set_cfg(aconn, "relay_url", relay_url)
        node_a._set_cfg(aconn, "relay_verify_pub_key", relay_pub)

    node_r.register_device(
        r_settings, boss_id, "BOSS", boss_verify, encrypt_pubkey_hex=boss_encrypt, display_name="Boss"
    )
    node_r.register_device(
        r_settings, t_id, "THERAPIST", t_verify, encrypt_pubkey_hex=t_encrypt, display_name=t_name
    )

    with node_b.connect(b_settings.db_path) as bconn:
        bconn.execute(
            """
            INSERT INTO therapist_chain_state (
                device_id, therapist_name, verify_pub_key, encrypt_pub_key, status
            )
            VALUES (?, ?, ?, ?, 'ACTIVE')
            ON CONFLICT(device_id) DO UPDATE SET
                therapist_name = excluded.therapist_name,
                verify_pub_key = excluded.verify_pub_key,
                encrypt_pub_key = excluded.encrypt_pub_key,
                status = 'ACTIVE'
            """,
            (t_id, t_name, t_verify, t_encrypt),
        )

    print("Bootstrap & Phase 0 Pairing Complete:")
    print(f"  Node R DB : {r_settings.db_path} (relay_pub={relay_pub[:16]}...)")
    print(f"  Node B DB : {b_settings.db_path} (boss={boss_id})")
    print(f"  Node A DB : {a_settings.db_path} (therapist={t_id})")
    return {"relay_pub": relay_pub, "boss_id": boss_id, "therapist_id": t_id}


if __name__ == "__main__":
    init_and_pair()
