# P2PServiceApp — Rust Native Core (`feat/rust-core`)

為實體門市**老舊筆電（例如雙核心 CPU、2 GB 記憶體）**打造的原生 Rust 輕量核心：將原本需要 3 個 Python + FastAPI + Uvicorn 行程與完整 Python 執行環境的架構，整合為**單一靜態原生執行檔 `p2p-service`**，達成極低記憶體佔用、零 GC 停頓、毫秒級加解密，且**免安裝 Python**。

## 為什麼改用 Rust 核心？（老機資源對比）

| 項目 | Python 版（`main`） | Rust 原生核心（`feat/rust-core`） |
| :--- | :--- | :--- |
| **行程數（全開三端）** | 3 個 Python / Uvicorn 行程 | **1 個原生行程**（內建 Node R + A + B） |
| **預估常駐記憶體 (RSS)** | ~150–200 MB | **~10–18 MB**（單開 Node R 約 ~5 MB） |
| **老機執行環境需求** | 需安裝 Python 3.10+ 與 pip 依賴 | **零依賴單一執行檔**（內嵌 SQLite 與網頁 UI） |
| **背景執行緒控制** | 預設多執行緒／背景池 | 預設 `--threads 2`（低耗電、低 CPU 切換） |
| **SQLite 記憶體快取** | 預設快取 | 限制 `cache_size=-2000`（每庫上限 2 MB）+ WAL |
| **與 Python 版相容性** | 基準 | **100% 協定、金鑰、信封與 SQLite 資料庫相容** |

## Cargo Workspace 結構

```text
rust-core/
├── Cargo.toml                  # Release 採 opt-level="z", lto=true, strip=true 極致瘦身
└── crates/
    ├── p2p-crypto/             # 純 Rust SSD v2.1 密碼學（JCS、BIP-39 HKDF、Ed25519、X25519+XChaCha20-Poly1305、HALF_UP）
    ├── node-r-core/            # Node R 盲遞中繼（Axum + rusqlite WAL + 門市 QR 首頁）
    ├── node-a-core/            # Node A 技師端（Axum + rusqlite WAL + 內嵌 node-a/static UI）
    ├── node-b-core/            # Node B 老闆端（Axum + rusqlite WAL + 防弊稽核 + 報表 + 加密快照 + 內嵌 UI）
    └── p2p-service/            # 統一單一執行檔（subcommands: all / node-r / node-a / node-b / bootstrap）
```

## 超簡易安裝方式（完全免裝 Python！）

### 方式一：Windows 懶人包雙擊啟動（無 IT 背景推薦）
1. 前往 GitHub **[Releases 最新版本](https://github.com/leoworld415/P2PServiceApp/releases/latest)** 下載 **`p2p-service-windows-portable.zip`**（約 2.7 MB）並解壓縮。
2. 直接**雙擊 [`start_rust_core.bat`](../start_rust_core.bat)**，首次啟動輸入一組 **4 碼以上老闆密碼 (Boss PIN)**，就會自動啟動全部三端並開啟門市 QR 連線首頁！

### 方式二：Ubuntu / Debian 老舊筆電一行全自動安裝（免編譯秒裝 · 開機自動常駐）
```bash
curl -fsSL https://raw.githubusercontent.com/leoworld415/P2PServiceApp/main/install_rust_ubuntu.sh | bash
```
腳本會自動完成：安裝執行檔、引導設定老闆密碼（權限 `600`）、僅對私有區網開放 `8000-8002` UFW 防火牆、並註冊 `MemoryMax=64M` 的 `systemd` 常駐服務。

### 方式三：自行編譯（進階開發者）

```bash
cd rust-core
cargo test --workspace
cargo build --release --bin p2p-service
```

編譯完成後的執行檔位於 `rust-core/target/release/p2p-service`（Windows 為 `.exe`）：

```bash
# 單一輕量行程同時啟動 Node R (:8000)、Node A (:8001)、Node B (:8002)，並啟用老闆密碼保護
NODE_B_PIN=246810 ./rust-core/target/release/p2p-service all --threads 2

# 或在舊筆電上只跑超低記憶體 Node R 盲遞中繼（支援可選 TLS HTTPS）
./rust-core/target/release/p2p-service node-r serve --host 0.0.0.0 --port 8000 --db data/node_r.db

# 獨立啟動 Node A / Node B（指向 Node R 區網 IP）
./rust-core/target/release/p2p-service node-a --relay-url http://192.168.1.10:8000 --device-id T1001 --name "技師小美"
NODE_B_PIN=246810 ./rust-core/target/release/p2p-service node-b --relay-url http://192.168.1.10:8000
```

## Ubuntu 舊筆電 systemd 常駐服務範例（超省電 24/7）

```ini
[Unit]
Description=P2PServiceApp Rust Core (Low-RAM Mode)
After=network.target

[Service]
Type=simple
User=node-r
WorkingDirectory=/opt/p2pservice
ExecStart=/opt/p2pservice/p2p-service all --threads 2 --data-dir /var/lib/p2pservice
Restart=on-failure
RestartSec=3
MemoryMax=64M
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```
