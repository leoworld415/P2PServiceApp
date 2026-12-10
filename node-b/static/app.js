const I18N = {
  zh: {
    appTitle: "老闆總控台 · Node B",
    btnFetchSync: "拉取密文並稽核",
    clockAlertTitle: "紅燈警告：Node R 系統時鐘異常",
    tabDashboard: "總覽與稽核",
    tabSettlements: "技師與結算",
    tabCatalog: "服務目錄",
    tabDevices: "裝置與配對",
    tabRecovery: "報表與復原",
    kpiRevenue: "總實收金額",
    kpiCommission: "應收回佣總額",
    kpiOutstanding: "尚未結清餘額",
    kpiAlerts: "防弊稽核告警",
    auditBoardTitle: "防弊稽核看板 (SSD v2.1 §8)",
    orderedScan: "依 (device_id, seq_no ASC) 排序驗鏈",
    ledgerTitle: "全店權威總帳 (Master Ledger)",
    onlyFlagged: "只看異常",
    colTherapist: "技師",
    colService: "服務項目",
    colPrice: "實收",
    colCommission: "應收回佣",
    colTime: "時間",
    colAudit: "稽核狀態",
    therapistBalancesTitle: "各技師欠款清算與雜湊鏈狀態",
    settlementHistoryTitle: "已簽發之加密結算收據紀錄",
    boundSeqBadge: "綁定 up_to_seq_no 防重複核銷",
    colSettledAmt: "本次收現",
    colRemaining: "剩餘欠款",
    colMethod: "收款方式",
    catalogTitle: "服務目錄與抽成規則（已發佈版本 v",
    btnPublishCatalog: "Ed25519 簽章並發佈至 Node R",
    btnAddService: "新增 / 更新項目",
    colDuration: "時長",
    colRule: "抽成規則",
    colAction: "操作",
    bossPairingTitle: "1. 老闆端配對碼（供技師 Node A 匯入）",
    bossPairingDesc: "包含老闆 Ed25519/X25519 公鑰與 Node R 連線資訊。",
    btnCopyBossPairing: "複製老闆配對 JSON",
    bootstrapCliTitle: "Node R 首次 Bootstrap 指令",
    bootstrapCliDesc: "若尚未在 Node R 註冊此老闆裝置，請於 Node R 執行：",
    shopSettingsTitle: "門市與中繼設定",
    labelShopName: "門市名稱",
    labelRelayUrl: "Node R 位址",
    btnSaveConfig: "儲存設定",
    regTherapistTitle: "2. 登記新技師裝置（白名單）",
    regTherapistDesc: "貼上技師 Node A 產生的配對 JSON，即可一鍵寫入本地並同步至 Node R。",
    btnParseJson: "解析並填入欄位",
    labelOverrideBps: "專屬抽成覆寫 (BPS，可選，例如 4000 = 40%)",
    btnRegisterDevice: "核准加入白名單並同步 Node R",
    deviceListTitle: "已登記技師裝置（即時撤銷）",
    reportsTitle: "營運報表分析 (Daily / Weekly / Monthly)",
    btnExportCsv: "匯出 CSV",
    byServiceTitle: "熱門服務佔比",
    byTherapistTitle: "技師產值統計",
    mnemonicTitle: "BIP-39 24 字主助記詞 (HKDF-SHA256)",
    mnemonicDesc: "所有老闆私鑰與備份金鑰皆由這 24 字決定性衍生，請紙本抄寫妥善保管。",
    btnRevealMnemonic: "顯示 / 隱藏 24 字助記詞",
    recoverMnemonicTitle: "換機還原主金鑰",
    btnImportMnemonic: "以助記詞重建主金鑰",
    backupTitle: "零知識加密快照備份 (XChaCha20-Poly1305)",
    backupDesc: "僅持有同一組 24 字助記詞衍生的備份金鑰方可解密還原總帳、技師鏈與結算紀錄。",
    btnExportBackup: "下載加密快照 (.p2pbackup)",
    restoreBackupTitle: "從加密快照還原總帳",
    btnRestoreBackup: "解密並還原快照",
    settleModalTitle: "簽發加密回佣結算收據",
    labelUpToSeq: "核銷截止序號 (up_to_seq_no)",
    labelSettleAmount: "本次實收現金金額",
    labelNote: "備註",
    btnCancel: "取消",
    btnConfirmSettle: "簽章加密並推播至 Node R",
    allTherapists: "所有技師",
    btnSettle: "結算收現並發收據",
    btnRevoke: "撤銷權限",
    btnReactivate: "恢復啟用",
    btnDelete: "刪除",
    cleanOk: "全數正常 (OK)",
    noData: "暫無資料",
    copied: "已複製到剪貼簿",
    btnLock: "鎖定",
    pinWarnTitle: "安全提醒：尚未設定老闆存取 PIN 碼",
    pinWarnDesc: "若此電腦開放區網存取，建議立即設定老闆 PIN 碼，避免他人直接進入總控台或檢視助記詞。",
    btnGoSetPin: "前往設定 PIN",
    bossPinTitle: "老闆總控台存取 PIN 碼保護",
    bossPinDesc: "設定至少 4 碼 PIN，保護總帳、結算收據與 24 字 BIP-39 助記詞不被區網他人存取。",
    labelCurrentPin: "目前 PIN 碼",
    labelNewPin: "新 PIN 碼（至少 4 碼）",
    btnSavePin: "設定 / 更新 PIN 碼",
    pinLockTitle: "老闆總控台已鎖定",
    pinLockDesc: "請輸入老闆存取 PIN 碼解鎖總帳與管理功能。",
    btnUnlock: "解鎖進入總控台",
  },
  en: {
    appTitle: "Boss Authority · Node B",
    btnFetchSync: "Fetch, Audit & Purge",
    clockAlertTitle: "RED ALERT: Node R System Clock Anomaly",
    tabDashboard: "Dashboard & Audit",
    tabSettlements: "Therapists & Settlements",
    tabCatalog: "Service Catalog",
    tabDevices: "Devices & Pairing",
    tabRecovery: "Reports & Recovery",
    kpiRevenue: "Gross Revenue",
    kpiCommission: "Commission Due",
    kpiOutstanding: "Unsettled Balance",
    kpiAlerts: "Audit Alerts",
    auditBoardTitle: "Anti-Cheat Audit Board (SSD v2.1 §8)",
    orderedScan: "Ordered (device_id, seq_no ASC) Chain Scan",
    ledgerTitle: "Authoritative Master Ledger",
    onlyFlagged: "Flagged Only",
    colTherapist: "Therapist",
    colService: "Service",
    colPrice: "Price",
    colCommission: "Commission Due",
    colTime: "Timestamp",
    colAudit: "Audit Status",
    therapistBalancesTitle: "Therapist Balances & Hash-Chain Verification",
    settlementHistoryTitle: "Issued Encrypted Settlement Receipts",
    boundSeqBadge: "Bound to up_to_seq_no (Anti-Double-Settle)",
    colSettledAmt: "Received",
    colRemaining: "Remaining",
    colMethod: "Method",
    catalogTitle: "Service Catalog & Commission Rules (Published v",
    btnPublishCatalog: "Sign (Ed25519) & Publish to Node R",
    btnAddService: "Add / Update Item",
    colDuration: "Duration",
    colRule: "Commission Rule",
    colAction: "Action",
    bossPairingTitle: "1. Boss Pairing Code (Share with Node A)",
    bossPairingDesc: "Contains Boss Ed25519/X25519 public keys and Node R connection info.",
    btnCopyBossPairing: "Copy Boss Pairing JSON",
    bootstrapCliTitle: "Node R First-Time Bootstrap CLI",
    bootstrapCliDesc: "Run on Node R if this Boss device is not yet registered:",
    shopSettingsTitle: "Shop & Relay Settings",
    labelShopName: "Shop Name",
    labelRelayUrl: "Node R URL",
    btnSaveConfig: "Save Settings",
    regTherapistTitle: "2. Register Therapist Device (Whitelist)",
    regTherapistDesc: "Paste Therapist Node A pairing JSON to save locally and push to Node R.",
    btnParseJson: "Parse & Fill Fields",
    labelOverrideBps: "Commission Override (BPS, optional, e.g. 4000 = 40%)",
    btnRegisterDevice: "Approve Whitelist & Sync Node R",
    deviceListTitle: "Registered Therapists (Instant Revocation)",
    reportsTitle: "Operations Analytics (Daily / Weekly / Monthly)",
    btnExportCsv: "Export CSV",
    byServiceTitle: "Revenue by Service",
    byTherapistTitle: "Performance by Therapist",
    mnemonicTitle: "BIP-39 24-Word Master Mnemonic (HKDF-SHA256)",
    mnemonicDesc: "All Boss private keys and backup keys derive deterministically from these 24 words.",
    btnRevealMnemonic: "Show / Hide 24-Word Mnemonic",
    recoverMnemonicTitle: "Recover Keys on New Device",
    btnImportMnemonic: "Re-Derive Master Keys",
    backupTitle: "Zero-Knowledge Encrypted Backup (XChaCha20-Poly1305)",
    backupDesc: "Only the same 24-word mnemonic can decrypt and restore the ledger snapshot.",
    btnExportBackup: "Download Encrypted Snapshot (.p2pbackup)",
    restoreBackupTitle: "Restore Ledger from Encrypted Snapshot",
    btnRestoreBackup: "Decrypt & Restore Snapshot",
    settleModalTitle: "Issue Encrypted Settlement Receipt",
    labelUpToSeq: "Settle Up To Sequence (up_to_seq_no)",
    labelSettleAmount: "Cash / Payment Received",
    labelNote: "Note",
    btnCancel: "Cancel",
    btnConfirmSettle: "Sign, Encrypt & Push to Node R",
    allTherapists: "All Therapists",
    btnSettle: "Issue Settlement Receipt",
    btnRevoke: "Revoke",
    btnReactivate: "Reactivate",
    btnDelete: "Delete",
    cleanOk: "All Clear (OK)",
    noData: "No records yet",
    copied: "Copied to clipboard",
    btnLock: "Lock",
    pinWarnTitle: "Security Notice: Boss Access PIN Not Set",
    pinWarnDesc: "Set a Boss PIN immediately if this host is reachable on LAN to protect the master ledger and 24-word mnemonic.",
    btnGoSetPin: "Set PIN Now",
    bossPinTitle: "Boss Console Access PIN Protection",
    bossPinDesc: "Require a PIN (min 4 chars) before accessing ledger, settlements, or 24-word BIP-39 mnemonic.",
    labelCurrentPin: "Current PIN",
    labelNewPin: "New PIN (min 4 chars)",
    btnSavePin: "Save / Update PIN",
    pinLockTitle: "Boss Console Locked",
    pinLockDesc: "Enter Boss Access PIN to unlock the master ledger and controls.",
    btnUnlock: "Unlock Console",
  }
};

let lang = localStorage.getItem("node_b_lang") || "zh";
let state = null;
let mnemonicVisible = false;

function t(k) { return (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k; }
function fmtMoney(cents) {
  const n = Number(cents || 0);
  return `${n < 0 ? "-" : ""}$${(Math.abs(n) / 100).toFixed(2)}`;
}
function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}
function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add("hidden"), 3800);
}

async function api(path, options = {}) {
  const resp = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await resp.json().catch(() => ({}));
  if (resp.status === 401 && path !== "/api/node-b/auth/login") {
    showPinLock(true);
    throw new Error(data.detail || "Boss PIN required");
  }
  if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
  return data;
}

function showPinLock(locked) {
  document.getElementById("pinLockOverlay").classList.toggle("hidden", !locked);
  if (locked) {
    setTimeout(() => document.getElementById("pinLoginInput").focus(), 50);
  }
}

function applyI18n() {
  document.documentElement.lang = lang === "zh" ? "zh-Hant" : "en";
  document.getElementById("langToggle").textContent = lang === "zh" ? "EN" : "繁中";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key === "catalogTitle") {
      const ver = state ? state.profile.catalog_version : 0;
      el.innerHTML = `${t(key)}<span id="catVerText">${ver}</span>${lang === "zh" ? "）" : ")"}`;
    } else {
      el.textContent = t(key);
    }
  });
}

window.switchTab = function (tabName) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
  if (tabName === "recovery") loadReport();
};

function renderAuditBoard() {
  const counts = (state && state.summary.audit_counts) || {};
  const types = [
    ["HASH_BROKEN", "danger"],
    ["DUPLICATE_REVERSAL", "danger"],
    ["OVER_REVERSAL", "danger"],
    ["PENDING_GAP", "warn"],
    ["CLOCK_SKEW", "warn"],
    ["HIGH_REVERSAL", "warn"],
  ];
  const container = document.getElementById("auditChips");
  container.innerHTML = types.map(([code, sev]) => {
    const n = counts[code] || 0;
    const cls = n > 0 ? sev : "ok";
    return `<div class="audit-chip ${cls}"><span>${code}</span><strong>${n}</strong></div>`;
  }).join("");
}

function renderLedger() {
  const filterDev = document.getElementById("filterTherapist").value;
  const onlyFlagged = document.getElementById("filterFlaggedOnly").checked;
  const rows = (state.ledger || []).filter((r) => {
    if (filterDev && r.device_id !== filterDev) return false;
    if (onlyFlagged && (!r.audit_flags || !r.audit_flags.length)) return false;
    return true;
  });
  const tbody = document.getElementById("ledgerBody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-state">${t("noData")}</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map((r) => {
    const flagged = r.audit_flags && r.audit_flags.length > 0;
    const badges = flagged
      ? r.audit_flags.map((f) => `<span class="badge ${f === "PENDING_GAP" || f === "CLOCK_SKEW" ? "badge-amber" : "badge-red"}">${f}</span>`).join(" ")
      : `<span class="badge badge-green">OK</span>`;
    const vcode = escapeHtml(r.verify_code || `CHK-${String(r.record_hash || "").slice(0, 8).toUpperCase()}`);
    const dualCell = r.dual_reconciled_at
      ? `<span class="badge badge-green">✅ ${escapeHtml(r.dual_reconciled_channel || "SMS")}</span><br><small style="font-family:monospace;color:#64748b">${vcode}</small>`
      : `<code style="font-size:0.75rem;color:#0f766e;">${vcode}</code><br><button type="button" class="btn btn-secondary btn-sm" style="padding:3px 8px;font-size:0.74rem;margin-top:3px;" data-action="mark-reconcile" data-id="${escapeHtml(r.record_id)}">✅ 核對短訊</button>`;
    return `
      <tr class="${flagged ? "flagged-row" : ""}">
        <td><strong>#${r.seq_no}</strong></td>
        <td>${escapeHtml(r.therapist_name)}<br><small style="color:#64748b">${escapeHtml(r.device_id)}</small></td>
        <td>
          ${escapeHtml(r.service_name)}
          <span class="badge ${r.record_type === "REVERSAL" ? "badge-red" : "badge-slate"}">${r.record_type}</span>
          <span class="badge badge-slate">${escapeHtml(r.payment_method || "CASH")}</span>
          ${r.note ? `<br><small style="color:#64748b">${escapeHtml(r.note)}</small>` : ""}
        </td>
        <td class="${r.custom_price_cents < 0 ? "neg" : ""}">${fmtMoney(r.custom_price_cents)}</td>
        <td class="${r.commission_due_cents < 0 ? "neg" : ""}">${fmtMoney(r.commission_due_cents)}</td>
        <td><small>${new Date(r.client_timestamp).toLocaleString()}</small></td>
        <td>${badges}</td>
        <td>${dualCell}</td>
      </tr>
    `;
  }).join("");
}

function renderTherapistsAndSettlements() {
  const list = document.getElementById("therapistCards");
  const therapists = state.therapists || [];
  if (!therapists.length) {
    list.innerHTML = `<div class="empty-state">${t("noData")}</div>`;
  } else {
    list.innerHTML = therapists.map((th) => `
      <div class="t-card">
        <div class="t-card-top">
          <div>
            <strong>${escapeHtml(th.therapist_name)}</strong>
            <div style="font-size:0.78rem;color:#64748b">${escapeHtml(th.device_id)} · Verified Seq #${th.verified_seq_no} / Max #${th.max_seq_no}</div>
          </div>
          <span class="badge ${th.status === "ACTIVE" ? "badge-green" : "badge-red"}">${th.status}</span>
        </div>
        <div class="t-card-stats">
          <div><span>${t("kpiRevenue")}</span><strong>${fmtMoney(th.total_revenue_cents)}</strong></div>
          <div><span>${t("kpiCommission")}</span><strong>${fmtMoney(th.total_commission_cents)}</strong></div>
          <div><span>${t("colSettledAmt")}</span><strong>${fmtMoney(th.total_settled_cents)}</strong></div>
          <div><span>${t("kpiOutstanding")}</span><strong style="color:#059669">${fmtMoney(th.outstanding_balance_cents)}</strong></div>
        </div>
        <button type="button" class="btn btn-primary btn-sm" data-action="open-settle" data-id="${escapeHtml(th.device_id)}">${t("btnSettle")}</button>
      </div>
    `).join("");
  }

  const stBody = document.getElementById("settlementsBody");
  const settlements = state.settlements || [];
  if (!settlements.length) {
    stBody.innerHTML = `<tr><td colspan="7" class="empty-state">${t("noData")}</td></tr>`;
  } else {
    stBody.innerHTML = settlements.map((s) => `
      <tr>
        <td><code>${escapeHtml(s.receipt_id)}</code></td>
        <td>${escapeHtml(s.device_id)}</td>
        <td><strong>#${s.up_to_seq_no}</strong></td>
        <td><strong>${fmtMoney(s.amount_received_cents)}</strong></td>
        <td>${fmtMoney(s.remaining_balance_cents)}</td>
        <td><span class="badge badge-slate">${escapeHtml(s.payment_method)}</span></td>
        <td><small>${new Date(s.settled_at).toLocaleString()}</small></td>
      </tr>
    `).join("");
  }

  // Device management list in Tab 4
  const dmList = document.getElementById("deviceManageList");
  if (!therapists.length) {
    dmList.innerHTML = `<div class="empty-state">${t("noData")}</div>`;
  } else {
    dmList.innerHTML = therapists.map((th) => {
      const isAct = th.status === "ACTIVE";
      return `
        <div class="device-row">
          <div>
            <strong>${escapeHtml(th.therapist_name)}</strong> (${escapeHtml(th.device_id)})
            <span class="badge ${isAct ? "badge-green" : "badge-red"}">${th.status}</span>
            <div style="font-size:0.75rem;color:#64748b;">🔒 已綁定安全金鑰 · 已驗證序號 #${th.verified_seq_no}</div>
          </div>
          <button type="button" class="btn btn-sm ${isAct ? "btn-danger" : "btn-accent"}" data-action="toggle-device" data-id="${escapeHtml(th.device_id)}" data-status="${isAct ? "REVOKED" : "ACTIVE"}">
            ${isAct ? t("btnRevoke") : t("btnReactivate")}
          </button>
        </div>
      `;
    }).join("");
  }
}

function renderCatalog() {
  const tbody = document.getElementById("catalogBody");
  const items = state.catalog || [];
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">${t("noData")}</td></tr>`;
    return;
  }
  tbody.innerHTML = items.map((c) => {
    const rule = c.commission_type === "PERCENTAGE_BPS"
      ? `${(c.commission_value / 100).toFixed(1)}% (${c.commission_value} bps)`
      : `Fixed ${fmtMoney(c.commission_value)}`;
    return `
      <tr>
        <td><code>${escapeHtml(c.service_id)}</code></td>
        <td><strong>${escapeHtml(c.name)}</strong></td>
        <td>${c.default_duration} min</td>
        <td>${fmtMoney(c.suggested_price_cents)}</td>
        <td>${rule}</td>
        <td>
          <button type="button" class="btn btn-secondary btn-sm" data-action="delete-catalog" data-id="${escapeHtml(c.service_id)}">${t("btnDelete")}</button>
        </td>
      </tr>
    `;
  }).join("");
}

function renderState() {
  if (!state) return;
  const p = state.profile;
  const s = state.summary;

  document.getElementById("headerIdentity").textContent = `${p.boss_device_id} · ${p.shop_name}`;
  document.getElementById("pinWarnBanner").classList.toggle("hidden", Boolean(p.pin_enabled));
  document.getElementById("lockBtn").classList.toggle("hidden", !p.pin_enabled);
  document.getElementById("currentPinField").classList.toggle("hidden", !p.pin_enabled);
  const banner = document.getElementById("clockAnomalyBanner");
  banner.classList.toggle("hidden", !p.relay_clock_anomaly);
  if (p.relay_clock_anomaly) {
    document.getElementById("clockAlertDesc").textContent =
      `Clock offset between Boss and Node R is ${p.clock_offset}s (>±120s). Please check Node R system clock!`;
  }

  document.getElementById("kpiRevenue").textContent = fmtMoney(s.total_revenue_cents);
  document.getElementById("kpiOrders").textContent = `${s.total_service_orders} orders / ${s.total_records} records`;
  document.getElementById("kpiCommission").textContent = fmtMoney(s.total_commission_due_cents);
  document.getElementById("kpiActiveTherapists").textContent = `${s.active_therapists} active therapists`;
  document.getElementById("kpiOutstanding").textContent = fmtMoney(s.outstanding_balance_cents);
  document.getElementById("kpiSettled").textContent = `${fmtMoney(s.total_settled_cents)} settled`;
  document.getElementById("kpiAlerts").textContent = String(s.total_alerts);
  document.getElementById("kpiClockOffset").textContent = `Node R offset: ${p.clock_offset}s`;
  document.getElementById("kpiAlertCard").classList.toggle("has-alerts", s.total_alerts > 0);

  const dualEl = document.getElementById("dualReconcileStats");
  if (dualEl) {
    const recN = s.dual_reconciled_count || 0;
    const unrecN = s.unreconciled_service_count || 0;
    dualEl.textContent = `💬 雙重對帳：${recN} 已核對 / ${unrecN} 待核對`;
    dualEl.className = unrecN > 0 ? "badge badge-amber" : "badge badge-green";
  }

  // Populate therapist filter dropdown while preserving selection
  const sel = document.getElementById("filterTherapist");
  const curVal = sel.value;
  sel.innerHTML = `<option value="">${t("allTherapists")}</option>` +
    (state.therapists || []).map((th) => `<option value="${escapeHtml(th.device_id)}">${escapeHtml(th.therapist_name)} (${escapeHtml(th.device_id)})</option>`).join("");
  sel.value = curVal;

  document.getElementById("bossQrBox").innerHTML = state.pairing.qr_svg || "";
  document.getElementById("bossPairingJson").value = state.pairing.json;
  document.getElementById("bootstrapCliBox").value = p.bootstrap_cli;
  document.getElementById("cfgShopName").value = p.shop_name;
  const bRelayEl = document.getElementById("cfgRelayUrl");
  bRelayEl.value = p.relay_url;
  window._bossRelayUnlocked = false;
  window._bossRelayUnlockPin = "";
  bRelayEl.disabled = Boolean(p.relay_url_locked);
  const bRelayHint = document.getElementById("bossRelayLockHint");
  const bUnlockBox = document.getElementById("bossUnlockRelayBox");
  if (bUnlockBox) {
    bUnlockBox.open = false;
    bUnlockBox.classList.toggle("hidden", !p.relay_url_locked);
  }
  if (bRelayHint) {
    bRelayHint.textContent = p.relay_url_locked
      ? (lang === "zh"
          ? "🔒 已配對鎖定，防止誤改；如需更換 Node R 請重新掃碼對碼，或展開下方驗證解鎖。"
          : "🔒 Locked after pairing; scan Boss QR or use Advanced Unlock below.")
      : "";
  }
  if (document.getElementById("cfgBossWhatsapp")) {
    document.getElementById("cfgBossWhatsapp").value = p.boss_whatsapp || "";
  }
  if (document.getElementById("cfgBossWechat")) {
    document.getElementById("cfgBossWechat").value = p.boss_wechat || "";
  }

  applyI18n();
  renderAuditBoard();
  renderLedger();
  renderTherapistsAndSettlements();
  renderCatalog();
}

async function loadState() {
  state = await api("/api/node-b/state");
  renderState();
}

async function loadReport() {
  const period = document.getElementById("reportPeriod").value;
  const r = await api(`/api/node-b/reports?period=${period}`);
  document.getElementById("reportSummaryStrip").innerHTML = `
    <div class="kpi-card"><span class="kpi-label">${t("kpiRevenue")}</span><strong>${fmtMoney(r.revenue_cents)}</strong><small>${r.order_count} orders · ${r.reversal_count} rev</small></div>
    <div class="kpi-card"><span class="kpi-label">${t("kpiCommission")}</span><strong>${fmtMoney(r.commission_due_cents)}</strong></div>
    <div class="kpi-card"><span class="kpi-label">${t("colSettledAmt")}</span><strong>${fmtMoney(r.settled_cents)}</strong></div>
  `;
  document.getElementById("reportByService").innerHTML = r.by_service.length
    ? `<table class="data-table"><tbody>${r.by_service.map((x) => `<tr><td>${escapeHtml(x.service_name)}</td><td>${x.count}x</td><td><strong>${fmtMoney(x.revenue_cents)}</strong></td></tr>`).join("")}</tbody></table>`
    : `<div class="empty-state">${t("noData")}</div>`;
  document.getElementById("reportByTherapist").innerHTML = r.by_therapist.length
    ? `<table class="data-table"><tbody>${r.by_therapist.map((x) => `<tr><td>${escapeHtml(x.therapist_name)}</td><td>${x.orders} ord</td><td><strong>${fmtMoney(x.commission_cents)}</strong></td></tr>`).join("")}</tbody></table>`
    : `<div class="empty-state">${t("noData")}</div>`;
}

window.openSettleModal = function (deviceId) {
  const th = (state.therapists || []).find((x) => x.device_id === deviceId);
  if (!th) return;
  document.getElementById("settleDeviceId").value = deviceId;
  document.getElementById("settleTargetInfo").textContent =
    `${th.therapist_name} (${th.device_id}) · Outstanding: ${fmtMoney(th.outstanding_balance_cents)} · Max Seq #${th.max_seq_no}`;
  document.getElementById("settleUpToSeq").value = th.max_seq_no;
  document.getElementById("settleAmount").value = (Math.max(0, th.outstanding_balance_cents) / 100).toFixed(2);
  document.getElementById("settleNote").value = "";
  document.getElementById("settleModal").classList.remove("hidden");
};

window.closeSettleModal = function () {
  document.getElementById("settleModal").classList.add("hidden");
};

window.toggleDeviceStatus = async function (deviceId, nextStatus) {
  try {
    const res = await api(`/api/node-b/devices/${encodeURIComponent(deviceId)}/status`, {
      method: "POST",
      body: JSON.stringify({ status: nextStatus, sync_to_relay: true }),
    });
    showToast(`${deviceId} -> ${nextStatus}${res.relay_synced ? " (Synced to Node R)" : ` (${res.relay_error})`}`, !res.relay_synced);
    await loadState();
  } catch (err) {
    showToast(err.message, true);
  }
};

window.deleteCatalogItem = async function (serviceId) {
  try {
    await api(`/api/node-b/catalog/items/${encodeURIComponent(serviceId)}`, { method: "DELETE" });
    await loadState();
    showToast("Item removed (remember to Publish Catalog)");
  } catch (err) {
    showToast(err.message, true);
  }
};

// Events
document.getElementById("langToggle").addEventListener("click", () => {
  lang = lang === "zh" ? "en" : "zh";
  localStorage.setItem("node_b_lang", lang);
  renderState();
});

document.getElementById("syncBtn").addEventListener("click", async () => {
  const btn = document.getElementById("syncBtn");
  btn.disabled = true;
  try {
    const res = await api("/api/node-b/sync", { method: "POST" });
    await loadState();
    const msg = `Fetched:${res.fetched} · Ingested:${res.ingested} · Purged:${res.purged}${res.rejected ? ` · Rejected:${res.rejected}` : ""}`;
    showToast(msg, Boolean(res.errors && res.errors.length));
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("filterTherapist").addEventListener("change", renderLedger);
document.getElementById("filterFlaggedOnly").addEventListener("change", renderLedger);
document.getElementById("reportPeriod").addEventListener("change", loadReport);

document.getElementById("confirmSettleBtn").addEventListener("click", async () => {
  const devId = document.getElementById("settleDeviceId").value;
  const upToSeq = parseInt(document.getElementById("settleUpToSeq").value, 10);
  const amtCents = Math.round(parseFloat(document.getElementById("settleAmount").value || "0") * 100);
  try {
    const res = await api("/api/node-b/settlements", {
      method: "POST",
      body: JSON.stringify({
        device_id: devId,
        up_to_seq_no: upToSeq,
        amount_received_cents: amtCents,
        payment_method: document.getElementById("settleMethod").value,
        note: document.getElementById("settleNote").value.trim(),
        publish_to_relay: true,
      }),
    });
    closeSettleModal();
    await loadState();
    showToast(`Receipt ${res.receipt_id} issued${res.published_to_relay ? " & pushed to Node R" : ` (${res.relay_error})`}`, !res.published_to_relay);
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("catalogForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/node-b/catalog/items", {
      method: "POST",
      body: JSON.stringify({
        service_id: document.getElementById("catServiceId").value || null,
        name: document.getElementById("catName").value.trim(),
        default_duration: parseInt(document.getElementById("catDuration").value, 10),
        suggested_price_cents: Math.round(parseFloat(document.getElementById("catPrice").value) * 100),
        commission_type: document.getElementById("catCommType").value,
        commission_value: parseInt(document.getElementById("catCommVal").value, 10),
        is_active: true,
      }),
    });
    document.getElementById("catName").value = "";
    await loadState();
    showToast("Service saved");
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("publishCatalogBtn").addEventListener("click", async () => {
  try {
    const res = await api("/api/node-b/catalog/publish", { method: "POST" });
    await loadState();
    showToast(`Signed Catalog v${res.version} published (${res.service_count} services)`);
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("copyBossPairingBtn").addEventListener("click", async () => {
  await navigator.clipboard.writeText(document.getElementById("bossPairingJson").value);
  showToast(t("copied"));
});

document.getElementById("bossConfigForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/node-b/config", {
      method: "POST",
      body: JSON.stringify({
        shop_name: document.getElementById("cfgShopName").value.trim(),
        ...(document.getElementById("cfgRelayUrl").disabled
          ? {}
          : {
              relay_url: document.getElementById("cfgRelayUrl").value.trim(),
              allow_relay_url_change: Boolean(window._bossRelayUnlocked),
              ...(window._bossRelayUnlockPin ? { boss_pin: window._bossRelayUnlockPin } : {}),
            }),
        boss_whatsapp: document.getElementById("cfgBossWhatsapp")?.value.trim() || "",
        boss_wechat: document.getElementById("cfgBossWechat")?.value.trim() || "",
      }),
    });
    window._bossRelayUnlocked = false;
    window._bossRelayUnlockPin = "";
    await loadState();
    showToast("Settings saved");
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("unlockBossRelayBtn")?.addEventListener("click", () => {
  const pinEnabled = Boolean(state?.profile?.pin_enabled);
  let pinVal = "";
  if (pinEnabled) {
    const entered = prompt(
      lang === "zh"
        ? "請輸入老闆 PIN 碼以臨時解除「Node R 位址」鎖定（僅供路由器換 IP 補救使用）："
        : "Enter Boss PIN to temporarily unlock Node R address:"
    );
    if (entered === null || !entered.trim()) return;
    pinVal = entered.trim();
  } else {
    const ok = confirm(
      lang === "zh"
        ? "確定要臨時解除「Node R 位址」鎖定嗎？\n\n僅建議在無鏡頭桌機或路由器重啟更換 IP 時使用，儲存後將自動重新鎖定。"
        : "Temporarily unlock Node R address for this save? It will re-lock automatically after saving."
    );
    if (!ok) return;
  }
  window._bossRelayUnlocked = true;
  window._bossRelayUnlockPin = pinVal;
  const bRelayEl = document.getElementById("cfgRelayUrl");
  bRelayEl.disabled = false;
  bRelayEl.focus();
  const bRelayHint = document.getElementById("bossRelayLockHint");
  if (bRelayHint) {
    bRelayHint.textContent = lang === "zh"
      ? "🔓 已臨時解鎖（請修改新 IP 後點「儲存設定」，儲存後將自動重新鎖定）"
      : "🔓 Temporarily unlocked — save to re-lock automatically.";
  }
});

document.getElementById("parseTherapistBtn").addEventListener("click", () => {
  try {
    const obj = JSON.parse(document.getElementById("pasteTherapistJson").value.trim());
    document.getElementById("regDevId").value = obj.device_id || "";
    document.getElementById("regDevName").value = obj.display_name || obj.therapist_name || "";
    document.getElementById("regVerifyPub").value = obj.verify_pub_key || "";
    document.getElementById("regEncryptPub").value = obj.encrypt_pub_key || "";
    showToast("Parsed therapist pairing JSON");
  } catch (err) {
    showToast(`Invalid JSON: ${err.message}`, true);
  }
});

document.getElementById("registerTherapistForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ov = document.getElementById("regOverrideBps").value.trim();
  try {
    const res = await api("/api/node-b/devices/register", {
      method: "POST",
      body: JSON.stringify({
        device_id: document.getElementById("regDevId").value.trim(),
        display_name: document.getElementById("regDevName").value.trim(),
        verify_pub_key: document.getElementById("regVerifyPub").value.trim(),
        encrypt_pub_key: document.getElementById("regEncryptPub").value.trim(),
        commission_override_bps: ov ? parseInt(ov, 10) : null,
        sync_to_relay: true,
      }),
    });
    document.getElementById("pasteTherapistJson").value = "";
    await loadState();
    showToast(`Registered${res.relay_synced ? " & synced to Node R" : ` (${res.relay_error})`}`, !res.relay_synced);
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("revealMnemonicBtn").addEventListener("click", async () => {
  const box = document.getElementById("mnemonicBox");
  mnemonicVisible = !mnemonicVisible;
  if (!mnemonicVisible) {
    box.classList.add("hidden");
    box.innerHTML = "";
    return;
  }
  const data = await api("/api/node-b/recovery/mnemonic");
  const words = data.mnemonic.split(" ");
  box.innerHTML = words.map((w, i) => `<div class="mnemonic-word"><span>${i + 1}.</span>${escapeHtml(w)}</div>`).join("");
  box.classList.remove("hidden");
});

document.getElementById("importMnemonicBtn").addEventListener("click", async () => {
  const phrase = document.getElementById("importMnemonicInput").value.trim();
  if (!phrase) return;
  try {
    await api("/api/node-b/recovery/import-mnemonic", {
      method: "POST",
      body: JSON.stringify({ mnemonic: phrase }),
    });
    document.getElementById("importMnemonicInput").value = "";
    mnemonicVisible = false;
    document.getElementById("mnemonicBox").classList.add("hidden");
    await loadState();
    showToast("Master keys re-derived from BIP-39 mnemonic!");
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("exportBackupBtn").addEventListener("click", async () => {
  try {
    const resp = await fetch("/api/node-b/backup/export", { method: "POST" });
    const text = await resp.text();
    const blob = new Blob([text], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `node_b_snapshot_${new Date().toISOString().slice(0, 10)}.p2pbackup`;
    a.click();
    URL.revokeObjectURL(url);
    showToast("Zero-knowledge encrypted backup downloaded");
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("backupFileInput").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  document.getElementById("backupBlobInput").value = await file.text();
});

document.getElementById("restoreBackupBtn").addEventListener("click", async () => {
  const blob = document.getElementById("backupBlobInput").value.trim();
  if (!blob) return;
  try {
    const res = await api("/api/node-b/backup/restore", {
      method: "POST",
      body: JSON.stringify({ backup_blob: blob }),
    });
    await loadState();
    showToast(`Restored ${res.restored_ledger} ledger records, ${res.restored_settlements} settlements`);
  } catch (err) {
    showToast(err.message, true);
  }
});

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-action]");
  if (!btn) return;
  const action = btn.dataset.action;
  const id = btn.dataset.id || "";
  if (action === "open-settle") openSettleModal(id);
  else if (action === "toggle-device") toggleDeviceStatus(id, btn.dataset.status || "REVOKED");
  else if (action === "delete-catalog") deleteCatalogItem(id);
  else if (action === "mark-reconcile") markSingleReconcile(id);
});

async function markSingleReconcile(recordId) {
  try {
    await api("/api/node-b/reconcile/mark", {
      method: "POST",
      body: JSON.stringify({ record_id: recordId, channel: "WHATSAPP", reconciled: true }),
    });
    showToast(`✅ 已標記 ${recordId} 完成短訊雙重對帳`);
    await loadState();
  } catch (err) {
    showToast(err.message, true);
  }
}

document.getElementById("openSmsReconcileBtn")?.addEventListener("click", () => {
  document.getElementById("smsReconcileResult").classList.add("hidden");
  document.getElementById("smsReconcileResult").innerHTML = "";
  document.getElementById("smsReconcileModal").classList.remove("hidden");
});
document.getElementById("closeSmsReconcileBtn")?.addEventListener("click", () => {
  document.getElementById("smsReconcileModal").classList.add("hidden");
});
document.getElementById("runSmsReconcileBtn")?.addEventListener("click", async () => {
  const text = document.getElementById("smsReconcileInput").value.trim();
  const channel = document.getElementById("smsReconcileChannel").value;
  if (!text) return;
  const resBox = document.getElementById("smsReconcileResult");
  try {
    const r = await api("/api/node-b/reconcile/sms", {
      method: "POST",
      body: JSON.stringify({ text, channel }),
    });
    const parts = [
      `<div style="padding:10px;border-radius:10px;background:#f8fafc;border:1px solid #cbd5e1;">`,
      `<strong>比對完成（共解析 ${r.parsed_count} 筆短訊）：</strong> `,
      `<span class="badge badge-green">✅ 吻合 ${r.matched_count}</span> `,
      `<span class="badge ${r.mismatched_count ? "badge-red" : "badge-slate"}">🚨 金額/對帳碼不符 ${r.mismatched_count}</span> `,
      `<span class="badge ${r.missing_count ? "badge-amber" : "badge-slate"}">⚠️ 總帳漏單 ${r.missing_count}</span>`,
    ];
    if (r.mismatched && r.mismatched.length) {
      parts.push(`<div style="margin-top:8px;color:#b91c1c;"><strong>🚨 異常警示（短訊與總帳不符）：</strong><ul>`);
      r.mismatched.forEach((m) => {
        parts.push(`<li><code>${escapeHtml(m.record_id)}</code> (${escapeHtml(m.therapist_name)}): ${escapeHtml((m.reasons || []).join("; "))}</li>`);
      });
      parts.push(`</ul></div>`);
    }
    if (r.missing_in_ledger && r.missing_in_ledger.length) {
      parts.push(`<div style="margin-top:8px;color:#b45309;"><strong>⚠️ 總帳找不到（技師尚未同步或疑漏單）：</strong><ul>`);
      r.missing_in_ledger.forEach((m) => {
        parts.push(`<li><code>${escapeHtml(m.record_id)}</code> · 短訊對帳碼 ${escapeHtml(m.verify_code || "無")} · 短訊金額 ${m.sms_amount_cents != null ? fmtMoney(m.sms_amount_cents) : "未知"}</li>`);
      });
      parts.push(`</ul></div>`);
    }
    parts.push(`</div>`);
    resBox.innerHTML = parts.join("");
    resBox.classList.remove("hidden");
    await loadState();
    showToast(`雙重對帳完成：吻合 ${r.matched_count} 筆，異常 ${r.mismatched_count + r.missing_count} 筆`, (r.mismatched_count + r.missing_count) > 0);
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("pinLoginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pin = document.getElementById("pinLoginInput").value;
  try {
    await api("/api/node-b/auth/login", {
      method: "POST",
      body: JSON.stringify({ pin }),
    });
    document.getElementById("pinLoginInput").value = "";
    showPinLock(false);
    await loadState();
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("lockBtn").addEventListener("click", async () => {
  try {
    await api("/api/node-b/auth/logout", { method: "POST" });
  } catch (_) {}
  showPinLock(true);
});

document.getElementById("setPinForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const currentPin = document.getElementById("currentPinInput").value;
  const newPin = document.getElementById("newPinInput").value;
  try {
    await api("/api/node-b/auth/set-pin", {
      method: "POST",
      body: JSON.stringify({ new_pin: newPin, current_pin: currentPin || null }),
    });
    document.getElementById("currentPinInput").value = "";
    document.getElementById("newPinInput").value = "";
    showToast("Boss PIN updated & locked!");
    await loadState();
  } catch (err) {
    showToast(err.message, true);
  }
});

// One-Scan Android Node R QR Pairing for Boss (Camera + Paste)
let bossQrStream = null;
let bossQrTimer = null;

function stopBossQrScanner() {
  if (bossQrTimer) { clearInterval(bossQrTimer); bossQrTimer = null; }
  if (bossQrStream) {
    bossQrStream.getTracks().forEach((tr) => tr.stop());
    bossQrStream = null;
  }
  const vid = document.getElementById("bossRelayQrVideo");
  const stopBtn = document.getElementById("bossStopScanBtn");
  if (vid) vid.classList.add("hidden");
  if (stopBtn) stopBtn.classList.add("hidden");
}

async function submitBossRelayPair(rawJson) {
  const txt = (rawJson || document.getElementById("bossRelayPairInput").value || "").trim();
  if (!txt) return;
  try {
    const res = await api("/api/node-b/pairing/claim-relay", {
      method: "POST",
      body: JSON.stringify({ qr_json: txt }),
    });
    document.getElementById("bossRelayPairInput").value = "";
    stopBossQrScanner();
    showToast(`✅ 老闆端已成功綁定 Node R（${res.relay_url}）！現在可請技師掃碼配對`);
    await loadState();
  } catch (err) {
    showToast(`配對失敗：${err.message}`, true);
  }
}

document.getElementById("bossClaimRelayPairBtn")?.addEventListener("click", () => submitBossRelayPair());
document.getElementById("bossStopScanBtn")?.addEventListener("click", stopBossQrScanner);
document.getElementById("bossScanRelayQrBtn")?.addEventListener("click", async () => {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    showToast("此瀏覽器環境無法啟用相機（請改用 HTTPS/localhost 或貼上配對碼）", true);
    return;
  }
  if (typeof window.BarcodeDetector === "undefined") {
    showToast("此瀏覽器不支援內建 BarcodeDetector，請用手機相機掃描後複製貼上配對碼", true);
    return;
  }
  try {
    const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
    const vid = document.getElementById("bossRelayQrVideo");
    bossQrStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    vid.srcObject = bossQrStream;
    vid.classList.remove("hidden");
    document.getElementById("bossStopScanBtn").classList.remove("hidden");
    await vid.play();
    bossQrTimer = setInterval(async () => {
      try {
        const codes = await detector.detect(vid);
        if (codes && codes.length > 0 && codes[0].rawValue) {
          document.getElementById("bossRelayPairInput").value = codes[0].rawValue;
          stopBossQrScanner();
          await submitBossRelayPair(codes[0].rawValue);
        }
      } catch (_) {}
    }, 350);
  } catch (err) {
    stopBossQrScanner();
    showToast(`無法啟動相機：${err.message}`, true);
  }
});

async function bootstrapNodeB() {
  applyI18n();
  try {
    const auth = await api("/api/node-b/auth/status");
    if (auth.pin_enabled && !auth.authenticated) {
      showPinLock(true);
      return;
    }
    showPinLock(false);
    await loadState();
  } catch (e) {
    showToast(e.message, true);
  }
}

bootstrapNodeB();
