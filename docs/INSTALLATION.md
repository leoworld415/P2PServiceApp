# Installation Guide（完整安裝與部署指南）

本指南涵蓋 **Windows**、**macOS / Linux（Ubuntu）** 安裝步驟、**店內區網多裝置部署（Node A / Node B 指向 Node R IP）**、**手動配對流程**與**常見問題排解**。

> **網路位址重要說明**：實務運作時，**Node R** 架設在店內固定 IP 的中繼電腦（下文以 `<NODE_R_IP>`，例如 `192.168.1.10` 為例）；**Node A（技師端）** 與 **Node B（老闆端）** 必須透過 `--relay-url http://<NODE_R_IP>:8000`（或啟用 TLS 後的 `https://<NODE_R_IP>:8443`）**指向 Node R 的區網 IP**，**不應寫死為 `127.0.0.1`**。

---

## 1. 系統需求 (Prerequisites)

- **Python 3.10 或以上**（建議 Python 3.12）
  - Windows 下載：https://www.python.org/downloads/windows/（安裝時務必勾選 **Add python.exe to PATH**）
  - Ubuntu / Debian：`sudo apt update && sudo apt install -y python3 python3-venv python3-pip git`
  - macOS：`brew install python@3.12 git`
- **Git**（選用，用於 clone 專案；也可直接從 GitHub 下載 ZIP）
- **區網 Wi-Fi 與固定 IP**：建議於店內路由器以 MAC 靜態配發將 Node R 筆電固定為單一內網 IP（例如 `192.168.1.10`）
- **瀏覽器**：Chrome / Edge / Safari / Firefox（支援手機與電腦瀏覽器開啟 Node A / Node B）

驗證 Python 版本與查詢 Node R 區網 IP：

```powershell
python --version
# Windows 查詢本機區網 IP（找無線網卡或乙太網路的 IPv4 位址，例如 192.168.1.10）：
ipconfig
```

```bash
# Linux / macOS 查詢區網 IP：
hostname -I    # Linux
ipconfig getifaddr en0   # macOS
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

### 4.1 正式／多機區網架構（推薦：Node A / Node B 指向 Node R IP）

假設店內中繼機 **Node R** 的區網 IP 為 **`192.168.1.10`**（請依實際 IP 替換）：

#### Step A：在店內中繼機啟動 Node R（綁定區網介面）

```bash
# 綁定 0.0.0.0:8000（Node R 內建私有網段 CIDR 白名單，只允許區網連線）
python node-r/node_r.py serve --host 0.0.0.0 --port 8000 --db data/node_r.db
```

可透過環境變數 `NODE_R_ALLOWED_CIDRS="192.168.1.0/24,127.0.0.0/8"` 進一步鎖定僅限店內單一子網。

#### Step B：啟動 Node B（老闆端），指向 Node R IP

```bash
python node-b/app.py --host 0.0.0.0 --port 8002 --db data/node_b.db --relay-url http://192.168.1.10:8000
```

> 首次部署時，請依 Node B「裝置與配對」頁顯示的 **Node R 首次 Bootstrap 指令**，於 Node R 主控台執行一次 `node_r.py register --role BOSS ...` 完成老闆公鑰綁定。

#### Step C：啟動 Node A（技師端），指向 Node R IP

```bash
python node-a/app.py --host 0.0.0.0 --port 8001 --db data/node_a.db --device-id T1001 --name "技師小美" --relay-url http://192.168.1.10:8000
```

> 之後同 Wi-Fi 下的手機或平板即可直接透過瀏覽器開啟：
> - **Node R 健康檢查**：`http://<NODE_R_IP>:8000/api/v2/health`
> - **Node A（技師端網站）**：`http://<NODE_A_HOST_IP>:8001`（若與 Node R 同機即為 `http://<NODE_R_IP>:8001`）
> - **Node B（老闆總控台）**：`http://<NODE_B_HOST_IP>:8002`（若與 Node R 同機即為 `http://<NODE_R_IP>:8002`）

---

### 4.2 Windows 一鍵啟動（自動偵測區網 IP 並指向 Node R）

若您先在單台 Windows 電腦快速啟動三端（同時允許同 Wi-Fi 的手機連進來操作），請直接執行 [`start_all.bat`](../start_all.bat)：

```powershell
# 自動偵測本機區網 IP 作為 Node R 位址，並完成 Phase 0 配對
.\start_all.bat

# 或明確指定 Node R 的區網 IP（例如 192.168.1.10）：
.\start_all.bat 192.168.1.10
```

這會自動完成：
1. 執行 `bootstrap_demo.py --relay-url http://<NODE_R_IP>:8000`：在 `data/` 下初始化 `node_r.db`、`node_a.db`、`node_b.db`，將 Node A 與 Node B 的 `relay_url` 指向 `http://<NODE_R_IP>:8000`，並完成預設 `BOSS_01` 與 `T1001` 公鑰配對。
2. 開啟三個獨立視窗並綁定 `0.0.0.0`：
   - **Node R（盲遞中繼）**：`http://<NODE_R_IP>:8000/api/v2/health`
   - **Node A（技師端網站）**：`http://<NODE_R_IP>:8001`（指向 `http://<NODE_R_IP>:8000`）
   - **Node B（老闆總控台）**：`http://<NODE_R_IP>:8002`（指向 `http://<NODE_R_IP>:8000`）

> **PowerShell 備用啟動方式**：
> ```powershell
> powershell -ExecutionPolicy Bypass -File .\start_all.ps1 -RelayIp 192.168.1.10
> ```
> 若想體驗手動配對（不自動執行 `bootstrap_demo.py`）：
> ```powershell
> .\start_all.bat 192.168.1.10 --no-bootstrap
> ```

---

## 5. 首次操作完整閉環驗證（3 分鐘上手）

以下網址請將 `<NODE_R_IP>` 替換為實際 Node R IP（例如 `192.168.1.10`）：

1. **發佈服務目錄（Node B）**：開啟 `http://<NODE_R_IP>:8002` → 切換至 **服務目錄 / Service Catalog** → 點選 **Ed25519 簽章並發佈至 Node R**（發佈 Catalog `v1`）。
2. **同步目錄並記帳（Node A）**：開啟 `http://<NODE_R_IP>:8001` → 點右上角 **立即同步**（同步 Catalog `v1`）→ 點選服務項目 → 選擇 **客戶當面核對螢幕** 或 **簽章加密並寫入本地鏈** → 狀態變為 `已交中繼 (QUEUED)`。
3. **提領解密、稽核並銷毀（Node B）**：回到 `http://<NODE_R_IP>:8002` → 點右上角 **拉取密文並稽核** → 總帳顯示該筆紀錄與應收回佣、雜湊鏈稽核為 `OK`，Node R 密文佇列自動銷毀。
4. **確認已入帳（Node A）**：回到 `http://<NODE_R_IP>:8001` 點 **立即同步** → 紀錄狀態由 `已交中繼` 升級為 `老闆已入帳 (ACKED)`。
5. **發放個人加密結算收據（Node B → Node A）**：在 Node B **技師與結算** 頁點 **結算收現並發收據** → 回到 Node A 點 **立即同步** → 於 **回佣對帳** 頁可見已解密且通過老闆驗簽的結算收據。
6. **災難復原演練（Node B）**：於 **報表與復原** 頁備份 24 字 BIP-39 助記詞並下載 `.p2pbackup` 零知識加密快照。

---

## 6. 新增第二位技師與手動配對流程

若要模擬多位技師（驗證個人收據嚴格隔離與即時撤銷），同樣需將 `--relay-url` 指向 Node R 的 IP：

```powershell
# 啟動第二位技師 Node A2（獨立資料庫與埠號 8003，指向 Node R IP）
.\.venv\Scripts\python.exe node-a\app.py --host 0.0.0.0 --port 8003 --db data\node_a2.db --device-id T1002 --name "技師小琳" --relay-url http://192.168.1.10:8000
```

手動配對步驟：
1. 開啟 Node B（`http://<NODE_R_IP>:8002`）→ **裝置與配對** → 複製 **1. 老闆端配對 JSON**（其中已內含正確的 `relay_url: http://<NODE_R_IP>:8000`）。
2. 開啟 Node A2（`http://<NODE_R_IP>:8003`）→ **裝置配對** → 貼入 **2. 匯入老闆端配對碼** 並儲存；同時複製 **1. 技師配對 JSON**。
3. 回到 Node B → **裝置與配對** → 貼入技師配對 JSON → 點 **解析並填入欄位** → 點 **核准加入白名單並同步 Node R**。
4. 完成！之後可隨時在 Node B 對 `T1002` 點選 **撤銷權限**，立即阻斷其上傳。

---

## 7. 啟用 TLS（HTTPS）與防火牆放行 (LAN Production Notes)

### 7.1 啟用自簽或內網 CA TLS

```bash
openssl req -x509 -newkey rsa:2048 \
  -keyout node_r_key.pem -out node_r_cert.pem \
  -days 365 -nodes -subj "/CN=salon-relay.local"

python node-r/node_r.py serve \
  --host 0.0.0.0 --port 8443 \
  --ssl-cert node_r_cert.pem \
  --ssl-key node_r_key.pem
```

啟用 TLS 後，將 Node A 與 Node B 的 `--relay-url` 改為 `https://<NODE_R_IP>:8443`。詳細 Ubuntu `systemd` 常駐服務設定請參閱 [`node-r/README.md`](../node-r/README.md)。

### 7.2 Windows 防火牆放行店內區網埠號（若手機連不上電腦）

以系統管理員身分開啟 PowerShell，僅對「私人網路（Private）」放行店內中繼與網站埠號：

```powershell
New-NetFirewallRule -DisplayName "P2PServiceApp LAN (8000-8002)" -Direction Inbound -Protocol TCP -LocalPort 8000-8002 -Profile Private -Action Allow
```

---

## 8. 執行自動化測試 (Verification)

```powershell
.\.venv\Scripts\python.exe -m pytest -v node-r\test_node_r.py tests\test_closed_loop.py
```

預期結果：`25 passed`。

---

## 9. 常見問題排解與 Q&A (Troubleshooting & Q&A)

### Q1：如何開放本機埠號（Open Local Machine Ports：`8000`、`8001`、`8002` / `8443`）讓店內手機與其他電腦連線？

> **安全提醒**：本系統為純店內區網架構，**切勿在路由器設定外網 Port Forwarding**；只需在執行 Node R / Node A / Node B 的電腦上，對 **私人區網（Private Network）** 開放對應埠號即可。

#### Windows 10 / 11

**第一步：確認 Wi-Fi / 網路設定檔為「私人網路（Private）」**
1. 開啟 **設定（Settings）** → **網路和網際網路（Network & internet）** → 點選目前連線的 **Wi-Fi / 乙太網路**。
2. 將網路設定檔類型設為 **私人網路（Private network）**（若維持在「公用網路」，下列私人規則不會生效）。

**第二步（方法 A — 推薦）：以系統管理員身分開啟 PowerShell 執行一行指令**

```powershell
# 僅對私人區網放行 Node R (8000)、Node A (8001)、Node B (8002) 與 TLS (8443)
New-NetFirewallRule -DisplayName "P2PServiceApp LAN Ports" `
  -Direction Inbound -Protocol TCP -LocalPort 8000,8001,8002,8443 `
  -Profile Private -Action Allow

# （選用）若要多開其他技師端埠號（例如 8003-8010）：
New-NetFirewallRule -DisplayName "P2PServiceApp Extra Therapists" `
  -Direction Inbound -Protocol TCP -LocalPort 8003-8010 `
  -Profile Private -Action Allow
```

查看或移除已建立的規則：

```powershell
# 查看規則
Get-NetFirewallRule -DisplayName "P2PServiceApp*" | Format-Table DisplayName, Enabled, Profile, Action

# 如需移除規則
Remove-NetFirewallRule -DisplayName "P2PServiceApp LAN Ports"
```

**第二步（方法 B — 圖形介面 GUI）**
1. 按 `Win + R` 輸入 `wf.msc` 開啟 **Windows Defender 防火牆與進階安全性**。
2. 點選左側 **輸入規則（Inbound Rules）** → 右側 **新增規則（New Rule...）**。
3. 選擇 **連接埠（Port）** → 下一步 → 選 **TCP** → **特定本機連接埠** 輸入 `8000-8002, 8443` → 下一步。
4. 選擇 **允許連線（Allow the connection）** → 下一步。
5. 套用設定檔 **只勾選「私人（Private）」**（取消勾選「公用」）→ 下一步。
6. 名稱輸入 `P2PServiceApp LAN Ports` → 按 **完成**。

#### Ubuntu / Linux（UFW 防火牆）

建議限制僅允許店內子網（例如 `192.168.1.0/24`）存取：

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8000 proto tcp comment 'Node R HTTP'
sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp comment 'Node R HTTPS'
sudo ufw allow from 192.168.1.0/24 to any port 8001:8002 proto tcp comment 'Node A & B Sites'
sudo ufw status numbered
```

#### macOS

1. 前往 **系統設定（System Settings）** → **網路（Network）** → **防火牆（Firewall）**。
2. 若防火牆已開啟，點選 **選項（Options...）**，確認未勾選「封鎖所有連入連線」，並將 `python3` 設為 **允許連入連線（Allow incoming connections）**。

#### 驗證本機埠號是否成功監聽與開放

```powershell
# Windows：確認服務確實監聽在 0.0.0.0:8000/8001/8002（而非只監聽 127.0.0.1）
netstat -ano | findstr ":8000 :8001 :8002"

# 在店內另一台 Windows 電腦測試連線（將 192.168.1.10 換成實際 Node R IP）：
Test-NetConnection -ComputerName 192.168.1.10 -Port 8000
```

```bash
# Linux / macOS：確認監聽狀態與健康檢查
ss -tlnp | grep -E '8000|8001|8002'
curl http://192.168.1.10:8000/api/v2/health
```

---

### Q2：其他常見錯誤與排解

| 問題 | 原因與解法 |
| :--- | :--- |
| 手機或另一台電腦無法連到 Node R / Node A / Node B | 1) 確認啟動時 `--host` 為 `0.0.0.0`（不可只綁 `127.0.0.1`）<br>2) 確認 Node A/B 的 `Node R 位址` 為 `http://<NODE_R_IP>:8000`<br>3) 依上方 **Q1** 在私人網路放行本機埠號 `8000-8002`（並確認 Wi-Fi 不是「公用網路」）。 |
| 埠號 `8000 / 8001 / 8002` 已被其他程式佔用 | Windows 可用 `netstat -ano \| findstr ":8000"` 查出 PID 並關閉佔用程式，或改以 `--port` 指定其他埠號。 |
| 原本資料夾裡寫了舊的 `127.0.0.1` | 啟動時傳入 `--relay-url http://<NODE_R_IP>:8000` 會自動更新本地設定；也可直接在 Node A「裝置配對」或 Node B「裝置與配對」頁修改並儲存。 |
| Windows 執行 `.\start_all.ps1` 出現 `已停用指令碼執行` | 改用 `.\start_all.bat`，或執行 `powershell -ExecutionPolicy Bypass -File .\start_all.ps1`。 |
| 上傳時回傳 `401 device not registered` | 該技師尚未在 Node R 白名單登記，請於 Node B「裝置與配對」頁核准並同步，或執行 `bootstrap_demo.py --relay-url http://<NODE_R_IP>:8000`。 |
| 上傳時回傳 `403 client address not allowed` | 來源 IP 不在 `NODE_R_ALLOWED_CIDRS` 私有網段內，請確認手機已連線至店內同一個區域網路 Wi-Fi（若開啟 VPN 請關閉）。 |
| 上傳時回傳 `403 device revoked` | 該技師已被老闆撤銷權限；如需恢復請於 Node B 點選「恢復啟用」。 |
| 想要完全重置示範資料 | 關閉三個伺服器視窗，刪除 `data/` 資料夾後重新執行 `.\start_all.bat`。 |
