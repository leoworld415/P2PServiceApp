#!/data/data/com.termux/files/usr/bin/bash
# ==============================================================================
# P2PServiceApp — 舊 Android 手機 Termux 一行啟動 Node R 掃碼配對站
# ==============================================================================
set -euo pipefail

APP_DIR="${HOME}/p2pservice-noder"
DATA_DIR="${APP_DIR}/data"
REPO_URL="https://github.com/leoworld415/P2PServiceApp.git"
BRANCH="feat/android-node-r"

echo "============================================================"
echo "  P2PServiceApp · 舊 Android 手機 Node R 掃碼配對站 (Termux)"
echo "============================================================"
echo ""

pkg update -y >/dev/null 2>&1 || true
pkg install -y git rust clang pkg-config termux-api >/dev/null 2>&1 || pkg install -y git rust clang pkg-config

mkdir -p "${APP_DIR}" "${DATA_DIR}"
if [[ ! -d "${APP_DIR}/repo" ]]; then
  git clone --depth 1 --branch "${BRANCH}" "${REPO_URL}" "${APP_DIR}/repo"
else
  (cd "${APP_DIR}/repo" && git pull --ff-only || true)
fi

echo "[1/2] 編譯超輕量 Rust 原生核心 (p2p-service)..."
(cd "${APP_DIR}/repo/rust-core" && cargo build --release --bin p2p-service)

BIN="${APP_DIR}/repo/rust-core/target/release/p2p-service"
LAN_IP="$("${BIN}" print-ip || echo "127.0.0.1")"

# 防止 Android 休眠中斷中繼
termux-wake-lock >/dev/null 2>&1 || true

echo ""
echo "============================================================"
echo "  啟動完成！正在開啟「掃碼配對站」畫面..."
echo "  舊手機螢幕網址 : http://127.0.0.1:8000/kiosk"
echo "  店內區網位址   : http://${LAN_IP}:8000"
echo "  老闆與技師直接掃描這支手機螢幕上的 QR Code 即可配對！"
echo "============================================================"

(sleep 2 && termux-open-url "http://127.0.0.1:8000/kiosk" >/dev/null 2>&1 || true) &
exec "${BIN}" node-r serve --host 0.0.0.0 --port 8000 --db "${DATA_DIR}/node_r.db"
