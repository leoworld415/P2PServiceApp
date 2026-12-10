# Installation Guide（新手超簡易安裝與使用指南）

本系統專為**無 IT 背景的門市人員與老闆**設計：**手機完全免安裝任何程式**，店內電腦也只需「點兩下滑鼠」或「貼上一行指令」即可在 3 分鐘內完成安裝與啟動！

---

## 📱 方案 0（免電腦 · 零硬體成本）：舊 Android 手機 APK 完整安裝教學

家裡或抽屜有淘汰的 **舊 Android 手機（Android 7.0 / API 24 以上即可）**？插上充電器、連上店內 Wi-Fi，3 分鐘變身 24/7 門市零信任中繼與掃碼配對立牌（支援 64 位元 `arm64-v8a` 與老舊 32 位元 `armeabi-v7a`，純中繼僅佔 ~5 MB RAM）：

### 第 1 步：下載並允許安裝未知來源 APK
1. 在舊 Android 手機打開瀏覽器（Chrome），前往 GitHub **[Releases 最新版本](https://github.com/leoworld415/P2PServiceApp/releases/latest)**。
2. 在頁面下方 **Assets** 點擊下載 **`P2PServiceApp-NodeR-Android.apk`**（若瀏覽器提示「檔案可能有害」，選 **「仍要下載」**）。
3. 點擊下載完成的 APK：
   - 若彈出「不允許安裝未知來源應用程式」→ 點 **「設定」** → 開啟 **「允許這個來源」** → 返回後點 **「安裝」**。
   - 若出現 Google Play 安全防護提示「未經辨識的開發者」，點 **「更多詳情 → 仍要安裝」**。

### 第 2 步：首次啟動與防休眠設定（重要！）
1. 打開桌面上的 **「P2P Node R 配對站」** App；Android 13+ 若詢問通知權限，請選 **「允許」**（維持前景常駐服務不被系統回收）。
2. **關閉此 App 的電池省電最佳化**，避免舊手機待機斷線：
   - **Samsung / Pixel / 一般 Android**：長按 App 圖示 → **應用程式資訊** → **電池** → 設為 **「不受限制」**。
   - **小米 / 紅米 / POCO**：應用程式資訊 → **省電策略** → 選 **「無限制」** 並開啟 **「自啟動」**。
   - **OPPO / Vivo / 華為**：設定 → 電池 → 應用程式啟動管理 → 改為 **手動管理（允許自啟動與背景運行）**。
3. 確認左上角已顯示店內 Wi-Fi 區網 IP（如 `Wi-Fi IP: 192.168.1.50:8000`），且畫面顯示 QR Code。

### 第 3 步：選擇運作模式與掃碼配對
- **預設模式「純中繼(Node R)」**（高安全性、舊手機不存私鑰）：
  1. 老闆在 Node B「裝置與配對」掃描舊手機螢幕左邊的 **「👔 老闆配對 QR」** → 舊手機亮綠燈並自動將老闆公鑰整合進技師 QR。
  2. 技師在 Node A「裝置配對」掃描舊手機螢幕右邊的 **「💆 技師配對 QR」** → 一次完成白名單加入並自動鎖定 Node R 位址與老闆公鑰。
- **或點右上角切換「全開(R+A+B)」**（店內完全免電腦、員工手機免裝 App）：
  1. 點右上角切換並設定 4 碼以上 **老闆密碼（Boss PIN）**。
  2. 畫面切到 **「🌐 免裝 App 網頁掃碼」**，老闆與技師直接用手機相機掃 QR 開網頁，再點「加入主畫面」即可！

> **升級新版 APK 不會遺失資料**：請**直接覆蓋安裝**新版 APK（勿先解除安裝舊版）。完整圖文排錯與路由器固定 IP 教學請見 **[`android-node-r/README.md`](../android-node-r/README.md)**。

---

## ⚡ 方案 A（最簡單 · 強烈推薦）：Rust 單檔免裝版（免裝 Python · 適合老舊電腦）

**只需要一個 ~2.5 MB 的執行檔，完全不需要安裝 Python，老舊雙核 2 GB 筆電也能流暢跑 24/7！**

### 🖥️ Windows 店內電腦（3 步驟，免打任何指令）
1. 前往 GitHub **[Releases 最新版本](https://github.com/leoworld415/P2PServiceApp/releases/latest)** 下載 **`p2p-service-windows-portable.zip`** 並解壓縮。
2. 滑鼠**點兩下 [`start_rust_core.bat`](../start_rust_core.bat)**：
   - 第一次啟動會請您輸入一組 **4 碼以上「老闆密碼（Boss PIN）」**，保護 Node B 總帳與 24 字助記詞不被店內其他人打開。
   - 程式會自動偵測店內電腦區網 IP、完成自動配對，並打開 **「門市掃碼連線首頁」**。
3. **技師與老闆手機直接掃 QR Code**（連上同一個 Wi-Fi 即可，手機免裝 App）！

> **若手機掃碼後顯示無法連線**：對 **[`open_firewall_ports.bat`](../open_firewall_ports.bat)** 點**滑鼠右鍵** → **「以系統管理員身分執行」** 一次，並確認 Windows Wi-Fi 設為「私人網路」。

### 🐧 Ubuntu / Debian 老舊筆電（一行全自動安裝，免編譯秒裝，開機自動常駐）
在老舊 Ubuntu 筆電打開終端機，貼上這一行按 Enter 即可全自動下載原生執行檔、設定老闆密碼、開放店內區網防火牆、並註冊開機自動啟動（限制記憶體上限 64 MB）：

```bash
curl -fsSL https://raw.githubusercontent.com/leoworld415/P2PServiceApp/main/install_rust_ubuntu.sh | bash
```
（或下載原始碼後執行 `bash install_rust_ubuntu.sh`）

安裝完成後畫面會直接印出 **門市 QR 連線首頁網址**（例如 `http://192.168.1.10:8000/`），手機直接開啟或掃碼就能用！

---

## 🐍 方案 B：Python 一鍵安裝版（Windows 雙擊啟動）

如果您想使用 Python 原始碼版，只需要在**店內一台 Windows 電腦（作為 Node R 中繼機）**完成一次設定：

### 第 1 步：在店內電腦安裝 Python（僅需一次）
1. 下載 Python：https://www.python.org/downloads/windows/ （點選 **Download Python 3.12.x**）。
2. 執行安裝檔，在第一個畫面**最下方務必勾選 `Add python.exe to PATH`**，再點 **Install Now** 完成。

### 第 2 步：下載並雙擊一鍵啟動
1. 前往本專案 [Releases](https://github.com/leoworld415/P2PServiceApp/releases) 下載最新原始碼 ZIP 並解壓縮（例如解壓到 `D:\P2PServiceApp`）。
2. 打開資料夾，滑鼠直接**點兩下 [`install_and_start_all.bat`](../install_and_start_all.bat)**。
   - 第一次開啟會自動安裝所需套件（約 1～2 分鐘，之後啟動只需 3 秒），並請您設定一組 **老闆密碼（Boss PIN）**。
   - 會自動偵測店內電腦的區網 IP、完成自動配對，並自動在瀏覽器打開 **「門市掃碼連線首頁」**！

> **若手機掃碼後顯示無法連線**：回到資料夾，對 **[`open_firewall_ports.bat`](../open_firewall_ports.bat)** 點**滑鼠右鍵** → 選擇 **「以系統管理員身分執行」** 一次，並確認電腦的 Wi-Fi 設為「私人網路」即可！

### 第 3 步：技師與老闆用手機掃 QR Code（手機免安裝！）
1. 確認手機已連上**跟店內電腦同一個 Wi-Fi**。
2. 打開手機相機，掃描店內電腦瀏覽器畫面上的 QR Code：
   - **技師手機** → 掃左邊 **Node A（技師工作台）** QR Code。
   - **老闆手機** → 掃右邊 **Node B（老闆總控台）** QR Code（輸入剛剛設定的老闆密碼即可進入）。
3. 在手機瀏覽器點選 **「加入主畫面 / Add to Home Screen」**，以後桌面就會出現圖示，像一般 App 一樣一鍵打開！

---

## 💻 方式二：把 Node A 或 Node B 獨立裝在別台 Windows 電腦（一樣免打指令）

如果您想讓老闆或技師在**各自的 Windows 筆電／平板**獨立執行（每台各自保存獨立金鑰與資料庫），同樣不需要打任何指令：

1. 先記下店內中繼電腦（Node R）畫面最上方顯示的 **IP 位址**（例如 `192.168.1.10`）。
2. 在目標電腦解壓縮本專案後：
   - **技師電腦**：雙擊 **[`start_node_a.bat`](../start_node_a.bat)** → 依畫面提示輸入「Node R 的 IP」、「技師編號（如 `T1002`）」、「技師名稱」→ 會自動安裝並開啟網頁。
   - **老闆電腦**：雙擊 **[`start_node_b.bat`](../start_node_b.bat)** → 依畫面提示輸入「Node R 的 IP」→ 會自動安裝並開啟網頁。
3. 之後只需要在 Node B 的 **「裝置與配對」** 頁與 Node A 的 **「裝置配對」** 頁互相貼上配對碼（或掃碼）一次即可完成綁定！

---

## 🧭 第一次使用 3 分鐘操作流程

1. **老闆發佈服務價目表（Node B）**：點 **服務目錄** → 點 **簽章並發佈至 Node R**。
2. **技師記帳（Node A）**：點右上角 **立即同步** 取得價目表 → 點選服務項目 → 可點 **客戶當面核對螢幕** 給客人確認 → 點送出（狀態顯示 `已交中繼`）。
3. **老闆對帳入帳（Node B）**：點右上角 **拉取密文並稽核** → 總帳立即出現該筆服務與應收回佣，並自動核對防弊雜湊鏈。
4. **發放回佣結算收據（Node B → Node A）**：老闆在 **技師與結算** 頁點 **結算收現並發收據** → 技師在 Node A 點 **立即同步** → 在 **回佣對帳** 頁即可看到老闆簽章加密的收據。
5. **老闆備份助記詞（重要！）**：老闆在 **報表與復原** 頁點 **顯示 24 字助記詞** 抄寫在紙上收好，並定期點 **下載加密快照（`.p2pbackup`）** 存到隨身碟。

---

## 🔧 進階 IT 部署（Linux / macOS / 多技師 / TLS HTTPS）

<details>
<summary>點此展開 IT 人員與進階手動指令（Ubuntu、macOS、多技師與自動化測試）</summary>

### 1. 手動安裝虛擬環境（Linux / macOS / Windows）

```bash
git clone https://github.com/leoworld415/P2PServiceApp.git
cd P2PServiceApp
python3 -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. 多機手動啟動（Node A / Node B 皆須指向 Node R 區網 IP）

假設店內中繼機 **Node R** 的區網 IP 為 `192.168.1.10`：

```bash
# 店內中繼機啟動 Node R（綁定 0.0.0.0:8000，內建私有網段白名單）
python node-r/node_r.py serve --host 0.0.0.0 --port 8000 --db data/node_r.db

# 老闆端啟動 Node B（指向 Node R IP）
python node-b/app.py --host 0.0.0.0 --port 8002 --db data/node_b.db --relay-url http://192.168.1.10:8000

# 技師端啟動 Node A（指向 Node R IP；第二位技師可改 --port 8003 --device-id T1002）
python node-a/app.py --host 0.0.0.0 --port 8001 --db data/node_a.db --device-id T1001 --name "技師小美" --relay-url http://192.168.1.10:8000
```

### 3. 啟用自簽或內網 CA TLS（HTTPS）

```bash
openssl req -x509 -newkey rsa:2048 \
  -keyout node_r_key.pem -out node_r_cert.pem \
  -days 365 -nodes -subj "/CN=salon-relay.local"

python node-r/node_r.py serve \
  --host 0.0.0.0 --port 8443 \
  --ssl-cert node_r_cert.pem \
  --ssl-key node_r_key.pem
```

啟用後將 Node A / Node B 的 `--relay-url` 設為 `https://<NODE_R_IP>:8443`。Ubuntu `systemd` 24/7 常駐設定見 [`node-r/README.md`](../node-r/README.md)。

### 4. 執行自動化測試

```powershell
.\.venv\Scripts\python.exe -m pytest -v node-r\test_node_r.py tests\test_closed_loop.py
```

預期結果：`30 passed`。

</details>

---

## ❓ 常見問題排解與 Q&A (Troubleshooting & Q&A)

### Q1：如何開放本機埠號（Open Local Machine Ports：`8000`、`8001`、`8002` / `8443`）讓店內手機與其他電腦連線？

> **安全提醒**：本系統為純店內區網架構，**切勿在路由器設定外網 Port Forwarding**；只需在執行服務的電腦上，對 **私人區網（Private Network）** 開放對應埠號即可。

#### Windows 10 / 11

**最簡單做法（一鍵免打指令）：**
1. 開啟 **設定** → **網路和網際網路** → 點目前連線的 **Wi-Fi / 乙太網路** → 確認設為 **「私人網路（Private network）」**。
2. 回到專案資料夾，對 **[`open_firewall_ports.bat`](../open_firewall_ports.bat)** 點 **滑鼠右鍵** → 選擇 **「以系統管理員身分執行」** 即可完成！

**方法 B（系統管理員 PowerShell 指令）：**

```powershell
# 僅對私人區網放行 Node R (8000)、Node A (8001)、Node B (8002) 與 TLS (8443)
New-NetFirewallRule -DisplayName "P2PServiceApp LAN Ports" `
  -Direction Inbound -Protocol TCP -LocalPort 8000,8001,8002,8003,8443 `
  -Profile Private -Action Allow

# 查看規則 / 移除規則
Get-NetFirewallRule -DisplayName "P2PServiceApp*" | Format-Table DisplayName, Enabled, Profile, Action
Remove-NetFirewallRule -DisplayName "P2PServiceApp LAN Ports"
```

**方法 C（Windows 圖形介面 GUI）：**
1. 按 `Win + R` 輸入 `wf.msc` 開啟 **Windows Defender 防火牆與進階安全性**。
2. 點左側 **輸入規則（Inbound Rules）** → 右側 **新增規則（New Rule...）**。
3. 選 **連接埠（Port）** → **TCP** → **特定本機連接埠** 輸入 `8000-8003, 8443`。
4. 選 **允許連線** → 套用設定檔 **只勾選「私人（Private）」** → 命名 `P2PServiceApp LAN Ports` 完成。

#### Ubuntu / Linux（UFW 防火牆）

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8000 proto tcp comment 'Node R HTTP'
sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp comment 'Node R HTTPS'
sudo ufw allow from 192.168.1.0/24 to any port 8001:8002 proto tcp comment 'Node A & B Sites'
sudo ufw status numbered
```

#### macOS

1. 前往 **系統設定** → **網路** → **防火牆** → **選項**。
2. 確認未勾選「封鎖所有連入連線」，並將 `python3` 設為 **允許連入連線**。

#### 驗證埠號是否已成功開放與監聽

```powershell
# Windows：確認監聽在 0.0.0.0:8000/8001/8002
netstat -ano | findstr ":8000 :8001 :8002"

# 在店內另一台電腦測試連線（將 192.168.1.10 換成實際 Node R IP）
Test-NetConnection -ComputerName 192.168.1.10 -Port 8000
```

---

### Q2：其他常見問題

| 問題 | 原因與解法 |
| :--- | :--- |
| 雙擊 `.bat` 顯示「尚未安裝 Python」 | 請安裝 Python 3.10+ 並務必勾選安裝畫面最下方的 **`Add python.exe to PATH`**，裝完重開再雙擊。 |
| 手機掃 QR Code 後無法開啟網頁 | 1) 確認手機與店內電腦連上**同一個 Wi-Fi**<br>2) 對 `open_firewall_ports.bat` 右鍵「以系統管理員身分執行」<br>3) 確認 Windows Wi-Fi 設定為「私人網路」而非「公用網路」。 |
| 電腦有多張網卡（如 VPN / 虛擬機）抓到錯的 IP | 手動傳入正確的店內 Wi-Fi IP 啟動：`.\install_and_start_all.bat 192.168.1.10`（可用 `ipconfig` 查詢無線網卡 IPv4）。 |
| 上傳時回傳 `401 device not registered` | 該技師尚未在老闆端登記白名單，請在 Node B「裝置與配對」貼上技師配對碼並核准。 |
| 上傳時回傳 `403 client address not allowed` | 手機開啟了行動數據或 VPN，請關閉 VPN 並改連店內 Wi-Fi。 |
| 上傳時回傳 `403 device revoked` | 該技師已被老闆撤銷權限；如需恢復請於 Node B 點選「恢復啟用」。 |
| Android APK 顯示「無法安裝」或 Google Play 安全防護擋下 | 本專案為開源離線軟體，請先在手機設定開啟瀏覽器的「允許安裝未知來源應用程式」；若 Play 安全防護提示未經辨識開發者，點「更多詳情 → 仍要安裝」。 |
| Android 舊手機放一晚之後隔天早上手機連不到 | 請將「P2P Node R 配對站」的電池省電策略改為「不受限制」（小米/華為另需開啟自啟動），並保持長插充電；建議於店內路由器設定 DHCP 固定 IP 綁定舊手機 MAC。 |
| 想要清空全部測試資料重來 | 關閉三個黑色視窗，刪除資料夾中的 `data` 資料夾，再雙擊 `install_and_start_all.bat` 即可。 |
