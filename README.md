# P2PServiceApp — Zero-Trust Closed-Loop System (Node R + Node A + Node B)

離線優先的單店回佣與帳務系統（依 [`docs/SSD_v2.1.md`](docs/SSD_v2.1.md) 實作完整五大閉環）：以店內電腦 **Node R** 作為盲遞中繼，連接 **Node A（技師端網站）** 與 **Node B（老闆端網站）**，在無外網與零雲端成本前提下完成端到端加密記帳、雜湊鏈防弊稽核、結算對帳、裝置白名單撤銷與零知識災難復原。

## 系統架構與目錄

```text
P2P Service System/
├── docs/
│   └── SSD_v2.1.md              # 系統規格書 v2.1
├── shared/
│   └── crypto_v21.py            # RFC 8785 JCS、BIP-39 HKDF、Ed25519、X25519+XChaCha20-Poly1305、HALF_UP
├── node-r/                      # Node R：店內盲遞中繼 (Port 8000)
│   ├── node_r.py                # FastAPI + SQLite WAL（相容原 19 項測試 + v2.1 下行、relay_sig、admin/devices）
│   └── test_node_r.py           # 原 19 項單元測試
├── node-a/                      # Node A：技師端網站 (Port 8001，繁體中文 / English 切換)
│   ├── app.py                   # 本地 FastAPI + SQLite WAL 雜湊鏈與 E2E 加解密
│   └── static/                  # 行動友善介面（記帳、客戶核對螢幕、沖銷單、結算收據、配對 QR）
├── node-b/                      # Node B：老闆總控台網站 (Port 8002，繁體中文 / English 切換)
│   ├── app.py                   # 本地 FastAPI + SQLite WAL 總帳、防弊稽核、目錄、結算與加密快照
│   └── static/                  # 總覽稽核看板、技師結算、目錄發佈、白名單撤銷、報表與 BIP-39 復原
├── tests/
│   └── test_closed_loop.py      # 完整五大閉環與防弊整合測試
├── bootstrap_demo.py            # 一鍵完成 Phase 0 初始化與公鑰配對（寫入 ./data/）
├── start_all.ps1                # 一鍵啟動 Node R (8000)、Node A (8001)、Node B (8002)
└── requirements.txt
```

## 快速開始 (Windows PowerShell)

### 1. 安裝依賴

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. 一鍵啟動三端（含自動 Phase 0 配對）

```powershell
.\start_all.bat
```

（若使用 PowerShell `.ps1` 且系統停用指令碼執行，可改用 `powershell -ExecutionPolicy Bypass -File .\start_all.ps1`）

啟動後開啟瀏覽器：

- **Node A（技師端網站 / Therapist Site）**：`http://127.0.0.1:8001`
- **Node B（老闆總控台 / Boss Site）**：`http://127.0.0.1:8002`
- **Node R（中繼健康檢查 / Relay Health）**：`http://127.0.0.1:8000/api/v2/health`

> 若要手動體驗面對面 QR / JSON 配對流程，可使用 `.\start_all.ps1 -NoBootstrap`，或另外啟動第二位技師（`--port 8003 --db data/node_a2.db --device-id T1002 --name "技師小琳"`）並在 Node B「裝置與配對」頁貼上其配對 JSON。

### 3. 執行完整自動化測試

```powershell
.\.venv\Scripts\python.exe -m pytest -v node-r\test_node_r.py tests\test_closed_loop.py
```

## 已落地的 SSD v2.1 核心規格

1. **密碼學與防弊（`shared/crypto_v21.py`）**
   - RFC 8785 (JCS) 規範化序列化，嚴格禁止浮點數，金額全採整數分（`*_cents`）與 `ROUND_HALF_UP`。
   - BIP-39 24 字助記詞 → 64-byte Seed → `HKDF-SHA256(salt="P2PServiceApp-v2.1")` 決定性衍生老闆 `Ed25519`、`X25519` 與備份 `XChaCha20-Poly1305` 金鑰。
   - Sign-then-Encrypt 混合加密信封（`Ed25519` + 一次性 `X25519` ECDH + `HKDF-SHA256` + `zlib` + `XChaCha20-Poly1305` 含 `AAD = device_id|item_id|v2.1`），解密後強制比對內外 `device_id`。
2. **Node R（`node-r/node_r.py`）**
   - 保留原強化中繼所有安全檢核與 19 項單元測試 100% 相容。
   - 新增 `relay_sig` 收件簽章、`encrypt_pub_key` 欄位、`after_id` 分頁、`POST /api/v2/uplink/purge`、下行目錄與個人加密收據隔離（`/api/v2/downlink/*`）以及老闆裝置管理端點（`/api/v2/admin/devices`）。
3. **Node A 技師端（`node-a/`）**
   - 離線記帳、雜湊鏈（`seq_no`、`prev_hash`）、客戶當面核對螢幕、Append-Only 沖銷單、自動時鐘補償（`401 TIMESTAMP_SKEW`）、上行狀態追蹤（`LOCAL` → `QUEUED` → `ACKED`）、目錄驗簽與個人收據解密對帳。
4. **Node B 老闆端（`node-b/`）**
   - 拉取密文 → 解密驗簽 → 冪等入帳 → 依 `(device_id, seq_no ASC)` 掃描稽核（`PENDING_GAP`、`HASH_BROKEN`、`CLOCK_SKEW`、`DUPLICATE_REVERSAL`、`OVER_REVERSAL`、`HIGH_REVERSAL`）→ 精準銷毀佇列。
   - Node R 時鐘偏差 >±120 秒紅燈告警、簽章目錄發佈、綁定 `up_to_seq_no` 的加密結算收據、即時撤銷技師權限、日/週/月報表與 CSV 匯出、BIP-39 助記詞換機還原與零知識 `.p2pbackup` 加密快照。
