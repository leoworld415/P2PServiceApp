#!/usr/bin/env python3
"""Phase 0 Bootstrap helper for Node R + Node A + Node B setup.

Auto-detects this machine's LAN IP (or accepts --relay-url / NODE_R_URL) so Node A
and Node B connect to Node R via its LAN IP (e.g. http://192.168.1.10:8000) rather
than 127.0.0.1.
"""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import os
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_RFC1918_NETWORKS = (
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
)


def _is_rfc1918(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def detect_lan_ip() -> str:
    """Return this host's primary RFC 1918 private LAN IPv4 address (avoiding VPN/CGNAT 100.64/10)."""
    candidates: list[str] = []
    for probe in ("192.168.1.1", "10.0.0.1", "172.16.0.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((probe, 80))
            ip = sock.getsockname()[0]
            if ip and _is_rfc1918(ip) and ip not in candidates:
                candidates.append(ip)
        except OSError:
            continue
        finally:
            sock.close()

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and _is_rfc1918(ip) and ip not in candidates:
                candidates.append(ip)
    except OSError:
        pass

    # Prefer 192.168.x.x first, then 10.x.x.x, then 172.16-31.x.x
    for prefix in ("192.168.", "10.", "172."):
        for ip in candidates:
            if ip.startswith(prefix):
                return ip
    return candidates[0] if candidates else "127.0.0.1"


def _load_module(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, str(file_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def init_and_pair(data_dir: Path | None = None, relay_url: str | None = None) -> dict:
    data = data_dir or (ROOT / "data")
    data.mkdir(parents=True, exist_ok=True)

    resolved_relay_url = (
        relay_url
        or os.environ.get("NODE_R_URL")
        or f"http://{detect_lan_ip()}:8000"
    ).strip().rstrip("/")

    node_r = _load_module("node_r_mod", ROOT / "node-r" / "node_r.py")
    node_a = _load_module("node_a_mod", ROOT / "node-a" / "app.py")
    node_b = _load_module("node_b_mod", ROOT / "node-b" / "app.py")

    r_settings = node_r.Settings(db_path=str(data / "node_r.db"))
    a_settings = node_a.NodeASettings(
        db_path=str(data / "node_a.db"),
        default_relay_url=resolved_relay_url,
        force_relay_url=True,
    )
    b_settings = node_b.NodeBSettings(
        db_path=str(data / "node_b.db"),
        default_relay_url=resolved_relay_url,
        force_relay_url=True,
    )

    node_r.init_db(r_settings)
    _, relay_pub = node_r.get_relay_identity(r_settings)
    node_b.init_db(b_settings)
    node_a.init_db(a_settings)

    with node_b.connect(b_settings.db_path) as bconn:
        boss_id = node_b._get_cfg(bconn, "boss_device_id")
        boss_verify = node_b._get_cfg(bconn, "verify_pub_hex")
        boss_encrypt = node_b._get_cfg(bconn, "encrypt_pub_hex")
        node_b._set_cfg(bconn, "relay_url", resolved_relay_url)
        node_b._set_cfg(bconn, "relay_verify_pub_key", relay_pub)

    with node_a.connect(a_settings.db_path) as aconn:
        t_id = node_a._get_cfg(aconn, "device_id")
        t_name = node_a._get_cfg(aconn, "therapist_name")
        t_verify = node_a._get_cfg(aconn, "verify_pub_hex")
        t_encrypt = node_a._get_cfg(aconn, "encrypt_pub_hex")
        node_a._set_cfg(aconn, "boss_verify_pub_key", boss_verify)
        node_a._set_cfg(aconn, "boss_encrypt_pub_key", boss_encrypt)
        node_a._set_cfg(aconn, "relay_url", resolved_relay_url)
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
    print(f"  Node R URL : {resolved_relay_url}")
    print(f"  Node R DB  : {r_settings.db_path} (relay_pub={relay_pub[:16]}...)")
    print(f"  Node B DB  : {b_settings.db_path} (boss={boss_id})")
    print(f"  Node A DB  : {a_settings.db_path} (therapist={t_id})")
    return {
        "relay_url": resolved_relay_url,
        "relay_pub": relay_pub,
        "boss_id": boss_id,
        "therapist_id": t_id,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bootstrap Node R, Node A, and Node B")
    parser.add_argument(
        "--relay-url",
        default=None,
        help="Node R base URL (default: auto-detected LAN IP, e.g. http://192.168.1.10:8000)",
    )
    parser.add_argument(
        "--print-ip",
        action="store_true",
        help="Print auto-detected LAN IP and exit",
    )
    args = parser.parse_args(argv)
    if args.print_ip:
        print(detect_lan_ip())
        return 0
    init_and_pair(relay_url=args.relay_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
