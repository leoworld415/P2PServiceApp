#!/usr/bin/env bash
# ==============================================================================
# P2PServiceApp — Ubuntu / Debian 老舊筆電超簡易一鍵安裝腳本 (Rust 原生核心)
# Zero-IT One-Command Installer for Old Store Laptops (2 GB RAM / Dual-Core)
# ==============================================================================
set -euo pipefail

INSTALL_DIR="${P2P_INSTALL_DIR:-/opt/p2pservice}"
DATA_DIR="${P2P_DATA_DIR:-/var/lib/p2pservice}"
ENV_FILE="/etc/p2pservice.env"
SERVICE_FILE="/etc/systemd/system/p2pservice.service"
REPO_URL="https://github.com/leoworld415/P2PServiceApp.git"
RELEASE_BIN_URL="https://github.com/leoworld415/P2PServiceApp/releases/latest/download/p2p-service-linux-x86_64"
BRANCH="main"

echo "============================================================"
echo "  P2PServiceApp · Ubuntu 老舊筆電超簡易安裝 (Rust 原生核心)"
echo "  記憶體上限：64 MB · 單一原生行程 · 開機自動啟動"
echo "============================================================"
echo ""

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[提示] 需要系統管理員權限以安裝常駐服務與區網防火牆規則，將使用 sudo。"
  SUDO="sudo"
else
  SUDO=""
fi

# 1. 取得或編譯原生執行檔 p2p-service
BIN_PATH=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"

if [[ -x "${SCRIPT_DIR}/p2p-service" ]]; then
  BIN_PATH="${SCRIPT_DIR}/p2p-service"
elif [[ -x "${SCRIPT_DIR}/rust-core/target/release/p2p-service" ]]; then
  BIN_PATH="${SCRIPT_DIR}/rust-core/target/release/p2p-service"
elif [[ -x "${INSTALL_DIR}/p2p-service" ]]; then
  BIN_PATH="${INSTALL_DIR}/p2p-service"
fi

if [[ -z "$BIN_PATH" ]]; then
  ARCH="$(uname -m)"
  if [[ "$ARCH" == "x86_64" || "$ARCH" == "amd64" ]] && command -v curl >/dev/null 2>&1; then
    echo "[1/5] 正在從 GitHub Releases 下載預編譯原生執行檔（約 2.9 MB，免編譯秒裝）..."
    if curl -fL --retry 2 --connect-timeout 10 "${RELEASE_BIN_URL}" -o /tmp/p2p-service-dl; then
      chmod 755 /tmp/p2p-service-dl
      BIN_PATH="/tmp/p2p-service-dl"
      echo "      預編譯執行檔下載成功！"
    else
      rm -f /tmp/p2p-service-dl
      echo "      [提醒] 無法直接下載預編譯檔，改為本機原始碼編譯..."
    fi
  fi
fi

if [[ -z "$BIN_PATH" ]]; then
  echo "[1/5] 準備由原始碼編譯原生 p2p-service（約需 2~4 分鐘）..."
  $SUDO apt-get update -qq
  $SUDO apt-get install -y -qq curl git build-essential pkg-config >/dev/null

  if ! command -v cargo >/dev/null 2>&1; then
    echo "      正在安裝 Rust 工具鏈 (rustup)..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    # shellcheck disable=SC1091
    source "${HOME}/.cargo/env"
  fi

  BUILD_ROOT="${SCRIPT_DIR}"
  if [[ ! -f "${BUILD_ROOT}/rust-core/Cargo.toml" ]]; then
    BUILD_ROOT="/tmp/p2pservice-src"
    rm -rf "${BUILD_ROOT}"
    git clone --depth 1 --branch "${BRANCH}" "${REPO_URL}" "${BUILD_ROOT}"
  fi

  (cd "${BUILD_ROOT}/rust-core" && cargo build --release --bin p2p-service)
  BIN_PATH="${BUILD_ROOT}/rust-core/target/release/p2p-service"
else
  echo "[1/5] 已偵測到原生執行檔：${BIN_PATH}"
fi

# 2. 安裝執行檔與建立資料目錄
echo "[2/5] 安裝至 ${INSTALL_DIR} 並建立資料目錄 ${DATA_DIR}..."
$SUDO mkdir -p "${INSTALL_DIR}" "${DATA_DIR}"
$SUDO cp "${BIN_PATH}" "${INSTALL_DIR}/p2p-service"
$SUDO chmod 755 "${INSTALL_DIR}/p2p-service"

if ! id -u p2pservice >/dev/null 2>&1; then
  $SUDO useradd --system --home-dir "${DATA_DIR}" --shell /usr/sbin/nologin p2pservice
fi
$SUDO chown -R p2pservice:p2pservice "${DATA_DIR}"

# 3. 設定老闆密碼 (Boss PIN) — 避免區網內任何人未驗證直接開啟 Node B
echo "[3/5] 設定老闆總控台密碼 (Boss PIN，保護 Node B 總帳與 24 字助記詞)..."
if [[ -f "${ENV_FILE}" ]]; then
  echo "      偵測到既有 ${ENV_FILE}，保留原本設定。"
else
  BOSS_PIN="${NODE_B_PIN:-}"
  if [[ -z "${BOSS_PIN}" && -t 0 ]]; then
    while true; do
      read -r -s -p "      請輸入老闆密碼（至少 4 碼，輸入時不顯示）: " BOSS_PIN
      echo ""
      if [[ "${#BOSS_PIN}" -ge 4 ]]; then
        break
      fi
      echo "      [提醒] 密碼至少需要 4 碼，請重新輸入。"
    done
  fi
  if [[ -z "${BOSS_PIN}" ]]; then
    BOSS_PIN="$(tr -dc '0-9' </dev/urandom | head -c 6 || echo "888888")"
    echo "      已自動產生 6 碼初始老闆密碼：${BOSS_PIN}（請妥善記下，之後可在網頁修改）"
  fi
  printf 'NODE_B_PIN=%s\nP2P_THREADS=2\n' "${BOSS_PIN}" | $SUDO tee "${ENV_FILE}" >/dev/null
  $SUDO chmod 600 "${ENV_FILE}"
  $SUDO chown root:root "${ENV_FILE}"
fi

# 4. 僅對店內私人區網開放埠號 8000 / 8001 / 8002
echo "[4/5] 設定店內區網防火牆規則 (8000/8001/8002 僅限私有網段)..."
if command -v ufw >/dev/null 2>&1; then
  for SUBNET in 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12; do
    $SUDO ufw allow from "${SUBNET}" to any port 8000:8002 proto tcp >/dev/null 2>&1 || true
  done
  echo "      UFW 區網規則已套用。"
else
  echo "      未安裝 UFW，略過防火牆設定。"
fi

# 5. 建立並啟動 systemd 常駐服務 (極致省電、64 MB 記憶體上限)
echo "[5/5] 註冊開機自動啟動服務 (p2pservice.service)..."
$SUDO tee "${SERVICE_FILE}" >/dev/null <<EOF
[Unit]
Description=P2PServiceApp Rust Core (Low-RAM Store Server)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=p2pservice
Group=p2pservice
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=${INSTALL_DIR}/p2p-service all --threads 2 --data-dir ${DATA_DIR}
Restart=always
RestartSec=3
MemoryMax=64M
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

$SUDO systemctl daemon-reload
$SUDO systemctl enable --now p2pservice

LAN_IP="$("${INSTALL_DIR}/p2p-service" print-ip 2>/dev/null || hostname -I | awk '{print $1}')"

echo ""
echo "============================================================"
echo "  安裝並啟動完成！這台老筆電現在已是 24/7 店內中繼主機"
echo "------------------------------------------------------------"
echo "  門市 QR 連線首頁 (Portal) : http://${LAN_IP}:8000/"
echo "  Node A (技師手機工作台)   : http://${LAN_IP}:8001"
echo "  Node B (老闆手機總控台)   : http://${LAN_IP}:8002"
echo "------------------------------------------------------------"
echo "  手機連上店內 Wi-Fi 後，打開瀏覽器輸入 http://${LAN_IP}:8000/"
echo "  掃描 QR Code 即可開始使用（完全免裝 App）！"
echo "  查看服務狀態：sudo systemctl status p2pservice"
echo "============================================================"
