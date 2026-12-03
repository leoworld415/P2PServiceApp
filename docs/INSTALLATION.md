# Installation Guide（完整安裝與部署指南）

本指南涵蓋 **Windows**、**macOS / Linux（Ubuntu）** 本機驗證安裝、**店內區網多裝置部署**、**手動配對流程**與**常見問題排解**。

---

## 1. 系統需求 (Prerequisites)

- **Python 3.10 或以上**（建議 Python 3.12）
  - Windows 下載：https://www.python.org/downloads/windows/（安裝時務必勾選 **Add python.exe to PATH**）
  - Ubuntu / Debian：`sudo apt update && sudo apt install -y python3 python3-venv python3-pip git`
  - macOS：`brew install python@3.12 git`
- **Git**（選用，用於 clone 專案；也可直接從 GitHub 下載 ZIP）
- **瀏覽器**：Chrome / Edge / Safari / Firefox（支援手機與電腦瀏覽器開啟 Node A / Node B）

驗證 Python 版本：

```powershell
python --version
# 應顯示 Python 3.10.x 或以上
```

---

## 2. 取得程式碼 (Download / Clone)

### 方法 A：使用 Git Clone（推薦）

```powershell
git clone https://github.com/leoworld415/P2PServiceApp.git
cd P2PServiceApp
```

### 方法 B：下載 Release ZIP

1. 前往 [Releases](https://github.com/leoworld415/P2PServiceApp/releases) 下載最新版本（如 `v2.1.0`）原始碼壓縮檔。
2. 解壓縮至本機資料夾（例如 `D:\P2PServiceApp`）並開啟終端機切換至該資料夾。

---

## 3. 建立虛擬環境並安裝依賴 (Virtual Environment & Dependencies)

### Windows (PowerShell / CMD)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

> 安裝套件包含：`fastapi`、`uvicorn`、`pynacl`（libsodium 加解密）、`pydantic`、`httpx`、`mnemonic`（BIP-39 24 字助記詞）、`segno`（離線 QR SVG 產生）與 `pytest`。

---

## 4. 啟動系統 (Launch)

### 4.1 Windows 一鍵啟動（含自動 Phase 0 配對）

直接在專案根目錄執行（或在檔案總管雙擊 `start_all.bat`）：

```powershell
.\start_all.bat
```

這會自動完成：
1. 執行 `bootstrap_demo.py`：在 `data/` 下初始化 `node_r.db`、`node_a.db`、`node_b.db`，衍生老闆 BIP-39 主金鑰並完成預設技師 `T1001` 與老闆 `BOSS_01` 的公鑰配對。
2. 開啟三個獨立終端機視窗分別運行：
   - **Node R（盲遞中繼）**：`http://127.0.0.1:8000`
   - **Node A（技師端網站）**：`http://127.0.0.1:8001`
   - **Node B（老闆總控台）**：`http://127.0.0.1:8002`

> **PowerShell 備用啟動方式**：若想使用 `.ps1` 且遇到 ExecutionPolicy 限制，請執行：
> ```powershell
> powershell -ExecutionPolicy Bypass -File .\start_all.ps1
> ```
> 若不希望自動配對（想自行測試手動掃碼／貼上 JSON 配對），可加上參數：
> ```powershell
> .\start_all.bat --no-bootstrap
> ```

### 4.2 Linux / macOS 手動啟動

```bash
source .venv/bin/activate

# 1. （選用）一鍵完成 Phase 0 初始化與預設配對
python bootstrap_demo.py

# 2. 開啟三個終端機視窗分別啟動
python node-r/node_r.py serve --host 127.0.0.1 --port 8000 --db data/node_r.db
python node-a/app.py --host 127.0.0.1 --port 8001 --db data/node_a.db
python node-b/app.py --host 127.0.0.1 --port 8002 --db data/node_b.db
```

---

## 5. 首次操作完整閉環驗證（3 分鐘上手）

啟動後依序測試以下流程，即可驗證 SSD v2.1 全五大閉環：

1. **發佈服務目錄（Node B）**：開啟 `http://127.0.0.1:8002` → 切換至 **服務目錄 / Service Catalog** → 點選 **Ed25519 簽章並發佈至 Node R**（發佈 Catalog `v1`）。
2. **同步目錄並記帳（Node A）**：開啟 `http://127.0.0.1:8001` → 點右上角 **立即同步**（同步 Catalog `v1`）→ 點選服務項目 → 選擇 **客戶當面核對螢幕** 或 **簽章加密並寫入本地鏈** → 狀態變為 `已交中繼 (QUEUED)`。
3. **提領解密、稽核並銷毀（Node B）**：回到 `http://127.0.0.1:8002` → 點右上角 **拉取密文並稽核** → 總帳顯示該筆紀錄與應收回佣、雜湊鏈稽核為 `OK`，Node R 密文佇列自動銷毀。
4. **確認已入帳（Node A）**：回到 `http://127.0.0.1:8001` 點 **立即同步** → 紀錄狀態由 `已交中繼` 升級為 `老闆已入帳 (ACKED)`。
5. **發放個人加密結算收據（Node B → Node A）**：在 Node B **技師與結算** 頁點 **結算收現並發收據** → 回到 Node A 點 **立即同步** → 於 **回佣對帳** 頁可見已解密且通過老闆驗簽的結算收據。
6. **災難復原演練（Node B）**：於 **報表與復原** 頁備份 24 字 BIP-39 助記詞並下載 `.p2pbackup` 零知識加密快照。

---

## 6. 新增第二位技師與手動配對流程

若要模擬多位技師（驗證個人收據嚴格隔離與即時撤銷）：

```powershell
# 啟動第二位技師 Node A2（獨立資料庫與埠號 8003）
.\.venv\Scripts\python.exe node-a\app.py --host 127.0.0.1 --port 8003 --db data\node_a2.db --device-id T1002 --name "技師小琳"
```

手動配對步驟：
1. 開啟 Node B（`http://127.0.0.1:8002`）→ **裝置與配對** → 複製 **1. 老闆端配對 JSON**。
2. 開啟 Node A2（`http://127.0.0.1:8003`）→ **裝置配對** → 貼入 **2. 匯入老闆端配對碼** 並儲存；同時複製 **1. 技師配對 JSON**。
3. 回到 Node B → **裝置與配對** → 貼入技師配對 JSON → 點 **解析並填入欄位** → 點 **核准加入白名單並同步 Node R**。
4. 完成！之後可隨時在 Node B 對 `T1002` 點選 **撤銷權限**，立即阻斷其上傳。

---

## 7. 店內區網部署與 TLS 啟用 (LAN & Production Notes)

### 7.1 區網綁定（讓店內手機／平板連線）

將 Node R 綁定至店內筆電固定區網 IP（例如 `192.168.1.10`）：

```bash
python node-r/node_r.py serve --host 192.168.1.10 --port 8000 --db /var/lib/node-r/node_r.db
```

Node R 預設僅放行私有網段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`127.0.0.0/8`），可透過環境變數 `NODE_R_ALLOWED_CIDRS` 進一步收緊為店內單一子網（例如 `192.168.1.0/24`）。

### 7.2 啟用自簽或內網 CA TLS

```bash
openssl req -x509 -newkey rsa:2048 \
  -keyout node_r_key.pem -out node_r_cert.pem \
  -days 365 -nodes -subj "/CN=salon-relay.local"

python node-r/node_r.py serve \
  --host 192.168.1.10 --port 8443 \
  --ssl-cert node_r_cert.pem \
  --ssl-key node_r_key.pem
```

詳細 Ubuntu `systemd` 常駐服務設定請參閱 [`node-r/README.md`](../node-r/README.md)。

---

## 8. 執行自動化測試 (Verification)

```powershell
.\.venv\Scripts\python.exe -m pytest -v node-r\test_node_r.py tests\test_closed_loop.py
```

預期結果：`25 passed`。

---

## 9. 常見問題排解 (Troubleshooting)

| 問題 | 原因與解法 |
| :--- | :--- |
| Windows 執行 `.\start_all.ps1` 出現 `已停用指令碼執行` | 改用 `.\start_all.bat`，或執行 `powershell -ExecutionPolicy Bypass -File .\start_all.ps1`。 |
| 無法連線 Node R（`Connection refused`） | 確認 Node R 終端機視窗正在執行，且 `http://127.0.0.1:8000/api/v2/health` 回傳 `{"status":"ok",...}`。 |
| 上傳時回傳 `401 device not registered` | 該技師尚未在 Node R 白名單登記，請於 Node B「裝置與配對」頁核准並同步，或執行 `bootstrap_demo.py`。 |
| 上傳時回傳 `403 device revoked` | 該技師已被老闆撤銷權限；如需恢復請於 Node B 點選「恢復啟用」。 |
| 埠號 `8000 / 8001 / 8002` 被佔用 | 啟動時以 `--port` 指定其他埠號，並在 Node A / Node B 設定頁更新 Node R 位址。 |
| 想要完全重置示範資料 | 關閉三個伺服器視窗，刪除 `data/` 資料夾後重新執行 `.\start_all.bat`。 |
