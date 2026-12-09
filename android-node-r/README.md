# 📱 把舊 Android 手機變身「門市 Node R 掃碼配對站」(`v2.3.0`)

不用買主機、不用開電腦、不怕停電斷線！隨便找一支抽屜裡的 **舊 Android 手機（Android 7.0 以上即可）** 插上電源、連上店內 Wi-Fi，立刻變身 24/7 **零信任盲遞中繼 + 掃碼配對立牌**！

---

## 🌟 老闆與技師只要 3 步驟，掃碼即配對（免打 IP、免貼指令！）

### 第 1 步：在舊 Android 手機安裝 APK（1 分鐘）
1. 前往 GitHub **[Releases 最新版本](https://github.com/leoworld415/P2PServiceApp/releases/latest)** 直接下載 **`P2PServiceApp-NodeR-Android.apk`**（僅 ~5.5 MB，內建 Rust 原生 `arm64-v8a` + `armeabi-v7a` 核心，支援 64 位元與老舊 32 位元安卓機）。
2. 點開 APK 完成安裝並開啟 **「P2P Node R 配對站」**：
   - App 會自動啟動背景前景服務（Foreground Service + WakeLock + Wi-Fi 鎖定），螢幕保持常亮顯示 **「老闆配對 QR」** 與 **「技師配對 QR」**。
   - **完全零信任**：在預設的「純中繼模式」下，舊手機記憶體僅佔 **~5 MB**，且**絕不存放老闆或技師的任何私鑰**。

### 第 2 步：老闆掃描舊手機上的「👔 老闆配對 QR」
- 老闆打開自己的 Node B → 切到 **裝置與配對** → 點 **「📷 開啟相機掃描老闆 QR」**（或貼上配對碼），對準舊手機螢幕一掃！
- 舊手機螢幕立刻亮綠燈顯示 **`✅ 老闆已配對：BOSS_01`**，並自動把老闆的**公鑰**整合進右邊的技師 QR Code！

### 第 3 步：每位技師掃描舊手機上的「💆 技師配對 QR」
- 技師打開自己的 Node A → 切到 **裝置配對** → 點 **「📷 開啟相機掃碼配對」**，對準舊手機螢幕一掃！
- **一掃同步完成兩件事**：
  1. 技師公鑰自動寫入舊 Android 手機（Node R）白名單（一次性 5 分鐘有效 Token，掃完即作廢並自動換新給下一位技師！）。
  2. 技師端自動取得並鎖定老闆的 `Ed25519` + `X25519` 公鑰與 Node R 區網 IP。
- 老闆下一次按 **「拉取密文並稽核」** 時，Node B 會自動從舊手機拉回所有已掃碼配對的技師清單，無需任何手動複製貼上！

---

## 💡 還有「單機全開免裝模式」（手機連 App 都不用裝！）
在舊 Android 手機 App 右上角點一下 **「模式：純中繼 → 全開 (R+A+B)」** 並設定老闆密碼（Boss PIN）：
- 舊手機會以單一 Rust 行程（~15 MB RAM）同時啟動 Node R + Node A + Node B。
- 螢幕切到 **「🌐 免裝 App 網頁掃碼」**，老闆與技師用手機原生相機一掃就能直接開網頁記帳對帳！

---

## 🔒 實體臨場安全設計（Zero-Trust Physical Presence）
- **配對 QR 限本機螢幕顯示**：`/kiosk` 與 `/api/v2/pairing/kiosk-state` 嚴格限定僅允許 `127.0.0.1` / `::1`（舊手機本機螢幕）讀取，店內 Wi-Fi 上其他裝置**無法遠端竊取配對 Token**，必須本人走到櫃檯前掃描舊手機螢幕！
- **單次使用 + 5 分鐘自動過期**：每個 `pair_token` 具 128-bit 密碼學亂數，一旦被掃描認領 (`POST /api/v2/pairing/claim`) 立即原子標記為已使用（重放回傳 `409 Conflict`），無法重複濫用。

---

## 🛠️ 備選方案：使用 Termux 在舊 Android 手機啟動
若您的舊手機已安裝 [Termux](https://f-droid.org/packages/com.termux/)，也可一行啟動：
```bash
curl -fsSL https://raw.githubusercontent.com/leoworld415/P2PServiceApp/main/android-node-r/install_termux.sh | bash
```
