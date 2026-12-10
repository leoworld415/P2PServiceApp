# P2PServiceApp

> **Zero-Trust Closed-Loop Edge-Relay Service Management System (`SSD v2.1`)**  
> 離線優先、零雲端成本的單店回佣與帳務系統：以店內電腦 **Node R** 作為盲遞中繼，串聯 **Node A（技師端網站）** 與 **Node B（老闆總控台）**，完成端到端加密記帳、雜湊鏈防弊稽核、個人加密結算對帳、即時裝置撤銷與零知識災難復原。

[![Release](https://img.shields.io/badge/release-v2.4.1-0f766e?style=flat-square)](https://github.com/leoworld415/P2PServiceApp/releases/tag/v2.4.1)
[![Spec](https://img.shields.io/badge/spec-SSD%20v2.1-1e40af?style=flat-square)](docs/SSD_v2.1.md)
[![Android APK](https://img.shields.io/badge/Android%20Node%20R-APK%20%2B%20Install%20Guide-16a34a?style=flat-square)](android-node-r/README.md)
[![Rust Core](https://img.shields.io/badge/Rust%20Core-~15%20MB%20RAM-ea580c?style=flat-square)](rust-core/README.md)
[![Install Guide](https://img.shields.io/badge/docs-Installation%20Guide-0284c7?style=flat-square)](docs/INSTALLATION.md)
[![Tests](https://img.shields.io/badge/tests-Python%2031%20%2B%20Rust%20%2B%20Android%20CI-16a34a?style=flat-square)](#installation-guide超簡易安裝--免裝-python-3-分鐘上手)

---

> **🚀 v2.4.1 正式發佈**：新增 **無鏡頭桌機／路由器換 IP 補救解鎖**（Node B 需驗證 Boss PIN 解除中繼位址鎖定，儲存後自動重新鎖定）、**WhatsApp / WeChat 收款短訊香港時區 (`UTC+8 / HKT`) 與白標店名自動連動**、**Node A 服務項目強制下拉選單**、**友善中文連線狀態與隱藏機密公鑰**，以及完整 **[Android APK 安裝與防休眠設定指南](android-node-r/README.md)**！
>
> **📱 舊 Android 手機變身 Node R 掃碼配對站**：把抽屜裡的舊 Android 7.0+ 手機安裝 **[`P2PServiceApp-NodeR-Android.apk`](https://github.com/leoworld415/P2PServiceApp/releases/latest)**，螢幕立刻變身門市 QR 配對立牌 — **老闆與技師各掃一次手機上的 QR Code 就完成零信任配對！** 詳見 **[Android APK 完整安裝教學 (`android-node-r/README.md`)](android-node-r/README.md)**。
>
> **⚡ 同時內建全平台 Rust 原生輕量核心（[`rust-core/`](rust-core/README.md)）+ 老闆密碼保護（Boss PIN）**：支援 Windows 懶人包（`p2p-service-windows-portable.zip`）與 Ubuntu 老舊筆電一行安裝，全開僅 **~10–18 MB RAM**、免裝 Python！

## 五大閉環現況（SSD v2.1 全數落地）

本專案依 [`docs/SSD_v2.1.md`](docs/SSD_v2.1.md) 完成全部五個閉環，並附完整自動化驗證：

| 閉環 | 說明 | 狀態 |
| :--- | :--- | :---: |
| **1. 信任建立與撤銷** | BIP-39 24 字助記詞衍生老闆主金鑰、Node R 本機 Bootstrap、QR / JSON 公鑰配對、老闆即時撤銷技師白名單 | ✅ 已實作 |
| **2. 服務紀錄上行** | Node A 離線建檔（含客戶當面核對螢幕與 Append-Only 沖銷單）→ RFC 8785 JCS 雜湊鏈 → `Ed25519` 簽章 + `X25519`/`XChaCha20-Poly1305` (AAD) 加密 → 推送 Node R 取得 `relay_sig` | ✅ 已實作 |
| **3. 提領、稽核與安全銷毀** | Node B 分頁拉取密文 → 解密驗簽與內外 `device_id` 校對 → 冪等寫入總帳 → `(device_id, seq_no ASC)` 驗鏈防弊 → 精準銷毀佇列並回報 `acked` | ✅ 已實作 |
| **4. 回佣結算與目錄下行** | 老闆簽章發佈新版服務目錄；收現後簽發綁定 `up_to_seq_no` 之個人加密結算收據；技師同步解密驗簽並簽收清除 | ✅ 已實作 |
| **5. 零知識災難復原** | 24 字 BIP-39 助記詞換機決定性重建全部老闆金鑰；總帳、技師鏈與結算紀錄以 `XChaCha20-Poly1305` 打包為 `.p2pbackup` 加密快照匯出與還原 | ✅ 已實作 |

中繼機 **Node R** 全程維持「盲目存儲（Blind Relay）」：不持有任何解密私鑰，不處理明文金額或客戶紀錄。

---

## 系統架構總覽

```mermaid
flowchart LR
    A["Node A · 技師端網站<br/>FastAPI + SQLite WAL<br/>Port 8001 (繁中 / EN)"]
    R["Node R · 店內盲遞中繼<br/>FastAPI + SQLite WAL<br/>Port 8000 (Blind Relay)"]
    B["Node B · 老闆總控台<br/>FastAPI + SQLite WAL<br/>Port 8002 (繁中 / EN)"]
    S["零知識加密快照<br/>.p2pbackup (XChaCha20-Poly1305)"]

    A -->|"1. 上傳加密信封 (POST /uplink/records)"| R
    R -->|"2. 分頁提領密文 + relay_sig (GET /uplink/fetch)"| B
    B -->|"3. 落盤稽核後精準銷毀 (POST /uplink/purge)"| R
    B -->|"4. 發佈簽章目錄與個人加密收據 (POST /downlink/*)"| R
    R -->|"5. 下行同步並簽收 (GET /downlink/sync, POST /ack)"| A
    B -.->|"BIP-39 衍生備份金鑰加密"| S
```

| 節點 | 區網位址範例 | 本地資料庫 | 持有金鑰與權限邊界 |
| :--- | :--- | :--- | :--- |
| **Node A（技師端）** | `http://<NODE_R_IP>:8001` *(連線至 `http://<NODE_R_IP>:8000`)* | `data/node_a.db` (WAL) | 持有個人 `Ed25519` 簽章私鑰與 `X25519` 解密私鑰；僅能上傳本人加密紀錄、查詢本人狀態、同步目錄及解密「收件人為本人」的結算收據。 |
| **Node R（盲遞中繼）** | `http://<NODE_R_IP>:8000` *(例：`192.168.1.10:8000`)* | `data/node_r.db` (WAL) | 僅持有中繼 `Ed25519` 收件簽章金鑰與裝置公鑰白名單；驗證請求簽章、時間窗與持久化 Nonce；無解密私鑰。 |
| **Node B（老闆端）** | `http://<NODE_R_IP>:8002` *(連線至 `http://<NODE_R_IP>:8000`)* | `data/node_b.db` (WAL) | 由 24 字 BIP-39 助記詞衍生 `Ed25519`、`X25519` 與備份 AEAD 金鑰；負責拉取解密、防弊稽核、銷毀佇列、目錄與收據簽發、裝置權限管理、報表與加密備份。 |

---

## 三端介面與核心能力

### Node A — 技師工作台（行動友善 · 繁體中文 / English 切換）
- **記帳建檔**：點選已同步之服務目錄（自動帶入時長、建議價格與 `ROUND_HALF_UP` 整數分預估回佣），選擇收款方式（現金 / 轉數快 FPS / PayMe / 微信支付 / 支付寶 / 刷卡），支援離線建檔、**客戶當面核對螢幕**，並於收款後**一鍵發送含防偽對帳碼（`CHK-XXXXXXXX`）之 WhatsApp / WeChat 收款短訊給老闆**。
- **個人紀錄（Append-Only）**：顯示每筆 `seq_no`、雜湊鏈指紋、交付狀態（`本機未傳` → `已交中繼` → `老闆已入帳`），輸錯時可建立負數**沖銷單（Reversal）**。
- **回佣對帳**：自動解密並驗證老闆簽章之個人結算收據，清晰呈現累計預估回佣、已結算金額與核銷截止序號（`up_to_seq_no`）。
- **裝置配對**：內建離線 SVG QR Code 與配對 JSON 複製／匯入，並支援 Node R 健康檢查與 `401 TIMESTAMP_SKEW` 自動時鐘補償。

### Node B — 老闆總控台（繁體中文 / English 切換）
- **總覽與防弊稽核看板**：一鍵拉取、解密、驗簽、入帳並銷毀佇列；依 `(device_id, seq_no ASC)` 自動偵測：
  - `PENDING_GAP`（亂序缺號，補齊後自動消除）
  - `HASH_BROKEN`（雜湊鏈斷裂／篡改紅燈）
  - `DUPLICATE_REVERSAL` / `OVER_REVERSAL` / `HIGH_REVERSAL`（重複沖銷、超額沖銷、高沖銷比告警）
  - `CLOCK_SKEW`（單筆時差異常）與 **Node R 系統時鐘偏差 > ±120 秒紅燈警示**
- **💬 WhatsApp / WeChat 雙重對帳核銷**：老闆設定收款對帳 WhatsApp / WeChat 後發佈目錄即可自動同步至全店技師手機；老闆可直接貼上單筆或多筆 WhatsApp / WeChat 收款短訊，系統自動逐筆比對單號、實收金額與防偽對帳碼（`CHK-XXXXXXXX`），即時標記吻合並抓出**金額篡改**或**有收短訊但總帳漏單**！
- **技師與結算**：即時查看各技師驗證進度與未結欠款，簽發綁定 `up_to_seq_no` 之 `X25519` 個人加密結算收據並推播至 Node R。
- **服務目錄管理**：新增／編輯／停用服務項目（支援百分比基點 `PERCENTAGE_BPS` 或固定金額 `FIXED_CENTS`），一鍵 `Ed25519` 簽章發佈。
- **裝置權限與配對**：產出老闆配對 QR / JSON 與 Node R Bootstrap 指令；貼上技師配對 JSON 即可核准入白名單，並支援一鍵即時撤銷或恢復啟用。
- **報表與災難復原**：每日／每週／每月營運統計與 UTF-8 CSV 匯出；檢視或匯入 24 字 BIP-39 助記詞換機還原金鑰；下載與還原零知識 `.p2pbackup` 加密快照。

---

## Installation Guide（超簡易安裝 — 免裝 Python · 3 分鐘上手！）

> 無 IT 背景也能直接上手！詳細圖文步驟、多電腦安裝與防火牆開埠 Q&A 請參閱 **[完整安裝指南 `docs/INSTALLATION.md`](docs/INSTALLATION.md)**。

### 📱 方案 0（最省錢 · 零電腦！）：用抽屜裡的舊 Android 手機當 Node R 掃碼配對站

1. 在舊 Android 7.0+ 手機前往 **[Releases 最新版本](https://github.com/leoworld415/P2PServiceApp/releases/latest)** 下載 **`P2PServiceApp-NodeR-Android.apk`**（~5.5 MB），依手機提示允許「安裝未知來源應用程式」完成安裝。
2. 開啟 **「P2P Node R 配對站」**，允許通知並將電池省電策略設為 **「不受限制」**，插上充電器連上店內 Wi-Fi。
3. 舊手機螢幕立即顯示 **「👔 老闆配對 QR」** 與 **「💆 技師配對 QR」** —— 老闆與技師各掃一次就完成零信任配對（或點右上角切換「全開 R+A+B 模式」，手機免裝 App 掃碼直開網頁）！
4. 👉 **[查看完整 Android APK 安裝、防休眠與常見排錯指南 (`android-node-r/README.md`)](android-node-r/README.md)**。

### ⚡ 方案 A（店內電腦最簡單）：Rust 單檔免裝版（免裝 Python · 老機省資源）

- **🖥️ Windows 店內電腦（3 步驟免打指令）**：
  1. 前往 **[Releases 最新版本](https://github.com/leoworld415/P2PServiceApp/releases/latest)** 下載 **`p2p-service-windows-portable.zip`** 並解壓縮。
  2. 直接**雙擊 [`start_rust_core.bat`](start_rust_core.bat)** → 首次設定 4 碼以上 **老闆密碼 (Boss PIN)** → 自動啟動三端並開啟 **「門市掃碼連線首頁」**（`http://<NODE_R_IP>:8000/`）！
  3. 員工與老闆手機連上店內 Wi-Fi 後掃描畫面上的 QR Code，點「加入主畫面」即可像 App 一樣使用（手機免裝任何程式）！
- **🐧 Ubuntu / Debian 老舊筆電（一行安裝、開機自啟、64 MB 記憶體上限）**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/leoworld415/P2PServiceApp/main/install_rust_ubuntu.sh | bash
  ```

> **若手機掃碼後連不上**：Windows 請對 **[`open_firewall_ports.bat`](open_firewall_ports.bat)** 點右鍵 →「以系統管理員身分執行」一次即可。

### 🐍 方案 B：Python 原始碼一鍵安裝版（Windows 雙擊啟動）

1. **安裝 Python 3.10+**：前往 [python.org](https://www.python.org/downloads/windows/) 下載安裝（畫面下方務必勾選 **`Add python.exe to PATH`**）。
2. **一鍵安裝並啟動**：下載並解壓原始碼後，直接**雙擊 [`install_and_start_all.bat`](install_and_start_all.bat)**（首次設定老闆密碼並自動開啟門市掃碼首頁）。

> **獨立安裝在其他 Windows 電腦**：直接雙擊 **[`start_node_a.bat`](start_node_a.bat)**（技師電腦）或 **[`start_node_b.bat`](start_node_b.bat)**（老闆電腦），依畫面輸入店內電腦 Node R 的 IP 即可（若資料夾內有 `p2p-service.exe` 會自動優先使用免 Python 模式）。

<details>
<summary>開發者 / Linux / macOS 手動指令與自動化測試（Python 28 項 + Rust CI）</summary>

```bash
# 1. 建立虛擬環境並安裝依賴
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. 完成 Phase 0 初始化並指向 Node R 區網 IP（例如 192.168.1.10）
python bootstrap_demo.py --relay-url http://192.168.1.10:8000

# 3. 分別啟動三端
python node-r/node_r.py serve --host 0.0.0.0 --port 8000 --db data/node_r.db
python node-a/app.py --host 0.0.0.0 --port 8001 --db data/node_a.db --relay-url http://192.168.1.10:8000
python node-b/app.py --host 0.0.0.0 --port 8002 --db data/node_b.db --relay-url http://192.168.1.10:8000

# 4. 執行完整自動化測試（25 passed）
pytest -v node-r/test_node_r.py tests/test_closed_loop.py
```

</details>

---

## Node R RESTful API 一覽（v2.1）

除 `/api/v2/health` 外，所有端點皆強制驗證 `X-Device-Id`、`X-Timestamp`、`X-Nonce` 與 `X-Signature`（`Ed25519` 簽署 `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256_HEX(raw_body)`）：

| 方法 | 路徑 | 允許角色 | 功能說明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v2/health` | 公開 | 心跳、伺服器 Unix 時間（時鐘補償）與 `relay_verify_pub_key` |
| `POST` | `/api/v2/uplink/records` | `THERAPIST` | 冪等上傳加密信封並回傳 Node R 收件簽章 `relay_sig` |
| `GET` | `/api/v2/uplink/status` | `THERAPIST` | 查詢本人紀錄狀態（`queued` / `acked` / `unknown`） |
| `GET` | `/api/v2/downlink/sync` | `THERAPIST` | 拉取新版簽章服務目錄與「僅限本人」之加密結算收據 |
| `POST` | `/api/v2/downlink/ack` | `THERAPIST` | 簽收並清除屬於本人的已下載結算收據 |
| `GET` | `/api/v2/uplink/fetch` | `BOSS` | 依 `relay_id` 由舊到新分頁提取密文與 `relay_sig`（`?limit=200&after_id=0`） |
| `POST` | `/api/v2/uplink/purge` | `BOSS` | 記錄簽章 `ack_log` 後精準刪除已落盤之 `relay_ids`（亦支援 `/uplink/ack` 與 `DELETE /uplink/purge`） |
| `POST` | `/api/v2/downlink/catalog` | `BOSS` | 驗簽並發佈新版服務目錄快照 |
| `POST` | `/api/v2/downlink/receipt` | `BOSS` | 發佈指定技師之 `X25519` 加密結算收據 |
| `GET` | `/api/v2/admin/devices` | `BOSS` | 查詢中繼白名單裝置清單 |
| `POST` | `/api/v2/admin/devices` | `BOSS` | 登記／更新技師雙公鑰（`Ed25519` + `X25519`）或即時撤銷權限 |

---

## 倉庫目錄

```text
P2PServiceApp/
├── README.md                    # 專案首頁與完整操作指南
├── CHANGELOG.md                 # 版本更新紀錄（v2.1.0）
├── docs/
│   ├── SSD_v2.1.md              # 系統規格與時序文件 v2.1
│   └── INSTALLATION.md          # 完整安裝、配對、區網部署與排錯指南
├── shared/
│   ├── __init__.py
│   └── crypto_v21.py            # JCS、BIP-39 HKDF、Ed25519、X25519+XChaCha20-Poly1305、HALF_UP
├── node-r/                      # Node R：盲遞中繼服務
│   ├── node_r.py                # FastAPI 服務與 CLI（register / revoke / serve）
│   ├── client_demo.py           # 上行示範腳本
│   ├── test_node_r.py           # Node R 單元測試（19 項）
│   ├── README.md                # Node R 詳細參數與 systemd 部署示例
│   └── requirements.txt
├── node-a/                      # Node A：技師端網站 (Port 8001)
│   ├── app.py
│   └── static/                  # index.html, styles.css, app.js
├── node-b/                      # Node B：老闆總控台網站 (Port 8002)
│   ├── app.py
│   └── static/                  # index.html, styles.css, app.js
├── tests/
│   └── test_closed_loop.py      # 五大閉環與防弊整合測試（6 項）
├── bootstrap_demo.py            # Phase 0 初始化與自動偵測區網 IP 配對工具
├── install_and_start_all.bat    # Windows 一鍵全自動安裝＋啟動＋開啟掃碼首頁（新手首選）
├── start_node_a.bat             # Windows 技師端獨立雙擊啟動器（免打指令）
├── start_node_b.bat             # Windows 老闆端獨立雙擊啟動器（免打指令）
├── open_firewall_ports.bat      # Windows 右鍵管理員一鍵開放私人區網防火牆埠號
├── start_all.bat                # Windows 進階啟動器（可指定 IP 與 --no-bootstrap）
├── start_all.ps1                # PowerShell 啟動器
└── requirements.txt             # 統一 Python 依賴清單
```

---

## 安全設計與正式部署前檢查清單

本系統防範「已輸入紀錄遭到篡改、重放、冒充或中繼窺探」；**無法防止「完全不開單」的漏單**，實務上應搭配前台排班或收銀對數基準。正式部署至門市環境前，請一併落實：

- 以 LUKS／BitLocker 等全碟加密保護 Node R 與本地端硬碟（SQLite 檔案本體預設未套用 SQLCipher）。
- 啟用 TLS（`--ssl-cert` / `--ssl-key`）搭配內網 CA 或 SPKI 公鑰指紋釘選，並以店內防火牆限制來源網段。
- 紙本抄寫並離線妥善保存 Node B 的 **24 字 BIP-39 助記詞**，定期下載 `.p2pbackup` 加密快照並演練換機還原。
- 切勿將 `data/`、`*.db`、私鑰或憑證提交至版本庫（已於 `.gitignore` 排除）。

## 相關文件

- [完整安裝與部署指南 Installation Guide](docs/INSTALLATION.md)
- [Android APK 完整安裝與排錯指南](android-node-r/README.md)
- [系統規格書 SSD v2.1](docs/SSD_v2.1.md)
- [版本更新紀錄 CHANGELOG](CHANGELOG.md)
- [Node R 詳細安裝與部署說明](node-r/README.md)
