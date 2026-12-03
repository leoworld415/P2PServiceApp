# Changelog

All notable changes to **P2PServiceApp** are documented in this file.

## [v2.1.0] - 2026-12-03

### Added
- **Shared SSD v2.1 Cryptography Module (`shared/crypto_v21.py`)**:
  - RFC 8785 (JCS) deterministic JSON canonicalization with strict integer-only `*_cents` validation.
  - `ROUND_HALF_UP` integer commission calculation (`PERCENTAGE_BPS` and `FIXED_CENTS`).
  - BIP-39 24-word mnemonic generation & `HKDF-SHA256(salt="P2PServiceApp-v2.1")` deterministic Boss key derivation (`Ed25519`, `X25519`, `XChaCha20-Poly1305` backup key).
  - Sign-then-Encrypt hybrid envelopes (`Ed25519` + ephemeral `X25519` ECDH + `HKDF-SHA256` + `zlib` + `XChaCha20-Poly1305` with `AAD = device_id|item_id|v2.1`) and strict outer/inner `device_id` & `record_id` checks.
  - Zero-knowledge encrypted backup snapshot helpers (`.p2pbackup`) and offline SVG QR code generation.
- **Node A — Therapist Site (`node-a/`)**:
  - Local FastAPI + SQLite WAL backend (`Port 8001`) implementing SSD v2.1 §7.1 schema (`local_records`, `settlement_receipts`, `local_catalog`, `node_config`).
  - Mobile-friendly bilingual web UI (**繁體中文 / English** toggle) with catalog quick-pick, offline append-only hash-chain recording, Customer On-Screen Confirmation modal, Append-Only Reversal workflow, automatic `401 TIMESTAMP_SKEW` clock compensation, delivery state tracking (`LOCAL` → `QUEUED` → `ACKED`), Boss-signed catalog verification, personal `X25519` receipt decryption, and QR/JSON pairing.
- **Node B — Boss Authority Site (`node-b/`)**:
  - Local FastAPI + SQLite WAL backend (`Port 8002`) implementing SSD v2.1 §7.3 schema (`master_ledger`, `therapist_chain_state`, `boss_settlements`, `catalog_items`).
  - Executive bilingual dashboard (**繁體中文 / English** toggle) with Fetch → Decrypt → Verify → Audit → Purge workflow, ordered `(device_id, seq_no ASC)` anti-cheat engine (`PENDING_GAP`, `HASH_BROKEN`, `CLOCK_SKEW`, `DUPLICATE_REVERSAL`, `OVER_REVERSAL`, `HIGH_REVERSAL`), Node R clock anomaly alert (`> ±120s`), signed catalog publishing, encrypted personal settlement receipts bound to `up_to_seq_no`, therapist whitelist & instant revocation, daily/weekly/monthly reports + CSV export, BIP-39 mnemonic recovery, and zero-knowledge encrypted backup export/restore.
- **Launchers, Documentation & Integration Suite**:
  - `docs/INSTALLATION.md` full step-by-step installation, manual pairing, LAN/TLS deployment, and troubleshooting guide.
  - `bootstrap_demo.py`, `start_all.bat`, `start_all.ps1`, and unified root `requirements.txt`.
  - `tests/test_closed_loop.py` verifying all 5 SSD v2.1 closed loops and anti-cheat scenarios.

### Changed
- **Node R Blind Relay (`node-r/node_r.py`)** upgraded backward-compatibly (all 19 original tests pass untouched):
  - Added persistent Node R Ed25519 signing identity (`relay_sig` on uplink & fetch, `relay_verify_pub_key` in `/api/v2/health`).
  - Added `encrypt_pub_key` & `display_name` to `device_registry`, `after_id` pagination on `/api/v2/uplink/fetch`, and `POST /api/v2/uplink/purge`.
  - Added SSD v2.1 downlink endpoints (`POST /api/v2/downlink/catalog`, `POST /api/v2/downlink/receipt`, `GET /api/v2/downlink/sync`, `POST /api/v2/downlink/ack`) and Boss device management endpoints (`GET/POST /api/v2/admin/devices`).
- Updated root `README.md` homepage with full architecture, feature guide, API reference, quick start, and security checklist.
