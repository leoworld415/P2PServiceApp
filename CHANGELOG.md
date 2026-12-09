# Changelog

All notable changes to **P2PServiceApp** are documented in this file.

## [v2.2.0] - 2026-12-09

### Added
- **Rust Native Low-Resource Core (`rust-core/`, single executable `p2p-service`)**:
  - 5-crate Rust workspace (`p2p-crypto`, `node-r-core`, `node-a-core`, `node-b-core`, `p2p-service`) consolidating Node R (`:8000`), Node A (`:8001`), and Node B (`:8002`) into one compact ~2.7 MB executable (~10–18 MB total RAM, `--threads 2`, SQLite `cache_size=-2000` WAL, embedded bilingual Web UIs, zero Python dependency).
  - 100% wire, cryptographic (BIP-39 HKDF byte-for-byte verified in CI), and SQLite schema compatibility with the Python reference implementation and `docs/SSD_v2.1.md`.
  - GitHub Actions CI & automated Release pipeline (`.github/workflows/rust-core.yml`) publishing `p2p-service-windows-portable.zip`, `p2p-service-windows-x86_64.exe`, `p2p-service-linux-x86_64`, and `SHA256SUMS.txt`.
- **Zero-IT Ultra-Simple Installers**:
  - `start_rust_core.bat` (Windows single-binary portable launcher with first-run Boss PIN prompt & Store QR Portal auto-launch).
  - `install_rust_ubuntu.sh` (Ubuntu/Debian old-laptop one-line installer: downloads prebuilt binary, configures Boss PIN with `chmod 600`, opens UFW private LAN rules, registers `MemoryMax=64M` `systemd` service).
  - Upgraded `install_and_start_all.bat`, `start_node_a.bat` (port selection + Rust auto-detect), and `start_node_b.bat` (first-run Boss PIN + Rust auto-detect).

### Security & Bug Fixes (Triple-Check P0 + P1 Audit — Python & Rust)
- **P0 Boss Access PIN Protection**: Added PBKDF2-HMAC-SHA256 (100,000 rounds, constant-time verify) PIN authentication (`NODE_B_PIN` / `--pin`) with `HttpOnly; SameSite=Strict` session cookies, UI lock screen, lock button, and PIN management endpoints (`/api/node-b/auth/*`) protecting Node B ledger & 24-word mnemonic on store Wi-Fi.
- **P1 Store QR Portal Reflected XSS**: Strict `Host` header validation and HTML escaping in both Python `node-r` and Rust `node-r-core`.
- **P1 Frontend DOM Hardening & Input Validation**: Replaced dynamic inline `onclick="..."` handlers with `data-action`/`data-id` event delegation across Node A & Node B UIs; added strict `device_id` allowlist (`^[A-Za-z0-9._-]{1,64}$`) and URL query encoding.
- **P1 Catalog Signature Fail-Closed**: Node A now rejects catalog updates when `boss_verify_pub_key` is not paired.
- **P1 Node B Full-Table KPI Aggregation**: Dashboard KPIs and audit counts now aggregate across the full `master_ledger` and `boss_settlements` tables rather than truncating at the 500-row UI slice.
- **P1 Node R Disk Space Guard & Optional TLS**: Added 200 MB low-disk `507 Insufficient Storage` check (`fs2`) and `--ssl-cert`/`--ssl-key` Rustls TLS support to `node-r-core`.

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
