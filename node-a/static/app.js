const I18N = {
  zh: {
    appTitle: "技師工作台 · Node A",
    syncNow: "立即同步",
    unpairedTitle: "尚未與老闆端完成金鑰配對",
    unpairedDesc: "請先至「裝置配對」貼上老闆端配對資料，並將本機配對資料提供給老闆登記。",
    goSetup: "前往配對",
    tabRecord: "記帳建檔",
    tabLedger: "個人紀錄",
    tabSettlements: "回佣對帳",
    tabSetup: "裝置配對",
    kpiTotalRecords: "累計筆數",
    kpiPendingUpload: "待上傳中繼",
    kpiOutstanding: "預估未結回佣",
    catalogPickTitle: "選擇服務項目（目錄版本 v",
    offlineFirst: "離線優先加密",
    recordDetailTitle: "服務明細",
    labelServiceName: "服務項目（下拉選擇）",
    labelDuration: "時長（分鐘）",
    labelPrice: "實收金額",
    labelEstComm: "預估回佣（HALF_UP 整數分）",
    labelNote: "備註（可選）",
    autoSyncAfterSave: "建檔加密後自動嘗試同步至中繼站 (Node R)",
    btnCustomerConfirm: "客戶當面核對螢幕",
    btnSaveRecord: "簽章加密並寫入本地鏈",
    ledgerTitle: "個人雜湊鏈紀錄（Append-Only 不可篡改）",
    ledgerHint: "輸錯請點「沖銷」建立負數沖銷單",
    sumTotalComm: "累計預估回佣",
    sumTotalSettled: "已結算回佣",
    sumSettledSeq: "已核銷至序號",
    receiptsTitle: "老闆簽發之加密結算收據",
    e2eVerified: "X25519 解密 + Ed25519 驗簽",
    deviceProfileTitle: "本機身份與中繼連線",
    labelDeviceId: "裝置 ID (Device ID)",
    labelTherapistName: "技師名稱",
    labelRelayUrl: "Node R 中繼位址",
    btnSaveProfile: "儲存設定",
    btnPingRelay: "測試 Node R 連線",
    keyVerify: "Ed25519 驗簽公鑰",
    keyEncrypt: "X25519 加密公鑰",
    keyBossStatus: "老闆端配對狀態",
    keyClockOffset: "時鐘補償 (Clock Offset)",
    myPairingTitle: "1. 技師配對碼（交給老闆端登記）",
    myPairingDesc: "僅包含公鑰，私鑰永遠留在本機 SQLite。",
    btnCopyPairing: "複製技師配對 JSON",
    importBossTitle: "2. 匯入老闆端配對碼",
    importBossDesc: "貼上老闆端 Node B 產生的配對 JSON，以取得老闆加密/驗簽公鑰與中繼設定。",
    btnImportBoss: "匯入並鎖定老闆公鑰",
    custScreenBadge: "客戶當面核對螢幕",
    btnCancel: "返回",
    btnCustAccept: "客戶確認無誤並送出",
    reversalTitle: "建立沖銷單 (Append-Only Reversal)",
    labelRevAmount: "沖銷金額（輸入正數，系統將自動記為負數）",
    labelRevReason: "沖銷原因（必填）",
    btnSubmitReversal: "確認簽發沖銷單",
    pairedYes: "已配對 (Boss Ed25519 + X25519)",
    pairedNo: "未配對",
    noCatalog: "尚未同步價目表，請先點右上角「立即同步」以載入老闆端服務列表。",
    noRecords: "尚無服務紀錄。",
    noReceipts: "尚無老闆簽發的結算收據。",
    statusLocal: "本機未傳",
    statusQueued: "已交中繼",
    statusAcked: "老闆已入帳",
    customerConfirmed: "客戶已核對",
    btnReverse: "沖銷",
    lockedDeviceId: "已有本地紀錄，為保護雜湊鏈無法更改裝置 ID。",
    unlockedDeviceId: "建檔前可自由設定裝置 ID。",
    copied: "已複製到剪貼簿",
    saved: "已儲存",
    syncDone: "同步完成",
    recordCreated: "紀錄已簽章加密並寫入本地鏈",
    reversalCreated: "沖銷單已寫入本地鏈",
    bossImported: "已成功匯入老闆端公鑰與連線設定",
  },
  en: {
    appTitle: "Therapist Desk · Node A",
    syncNow: "Sync Now",
    unpairedTitle: "Boss Key Pairing Required",
    unpairedDesc: "Import Boss pairing JSON in Setup tab and share your Therapist pairing JSON with Boss.",
    goSetup: "Go to Setup",
    tabRecord: "New Record",
    tabLedger: "My Records",
    tabSettlements: "Settlements",
    tabSetup: "Device Setup",
    kpiTotalRecords: "Total Records",
    kpiPendingUpload: "Pending Relay",
    kpiOutstanding: "Est. Unpaid Commission",
    catalogPickTitle: "Service Catalog (v",
    offlineFirst: "Offline-First E2EE",
    recordDetailTitle: "Service Details",
    labelServiceName: "Service (Dropdown)",
    labelDuration: "Duration (min)",
    labelPrice: "Actual Price",
    labelEstComm: "Est. Commission (HALF_UP cents)",
    labelNote: "Note (optional)",
    autoSyncAfterSave: "Auto-sync with Node R after encrypting",
    btnCustomerConfirm: "Customer Confirm Screen",
    btnSaveRecord: "Sign, Encrypt & Save Locally",
    ledgerTitle: "Personal Hash-Chain Ledger (Append-Only)",
    ledgerHint: "Use Reverse to issue an append-only reversal record",
    sumTotalComm: "Total Est. Commission",
    sumTotalSettled: "Total Settled",
    sumSettledSeq: "Settled Up To Seq",
    receiptsTitle: "Boss-Signed Encrypted Settlement Receipts",
    e2eVerified: "X25519 Decrypted + Ed25519 Verified",
    deviceProfileTitle: "Device Identity & Relay",
    labelDeviceId: "Device ID",
    labelTherapistName: "Therapist Name",
    labelRelayUrl: "Node R Relay URL",
    btnSaveProfile: "Save Profile",
    btnPingRelay: "Test Node R Health",
    keyVerify: "Ed25519 Verify Public Key",
    keyEncrypt: "X25519 Encrypt Public Key",
    keyBossStatus: "Boss Pairing Status",
    keyClockOffset: "Clock Offset",
    myPairingTitle: "1. My Therapist Pairing Code (Share with Boss)",
    myPairingDesc: "Public keys only. Private keys never leave local SQLite.",
    btnCopyPairing: "Copy Therapist Pairing JSON",
    importBossTitle: "2. Import Boss Pairing Code",
    importBossDesc: "Paste Boss Node B pairing JSON to pin Boss keys and Relay URL.",
    btnImportBoss: "Import & Pin Boss Keys",
    custScreenBadge: "Customer On-Screen Confirmation",
    btnCancel: "Cancel",
    btnCustAccept: "Customer Confirms & Submit",
    reversalTitle: "Issue Append-Only Reversal",
    labelRevAmount: "Reversal Amount (enter positive; stored negative)",
    labelRevReason: "Reason (required)",
    btnSubmitReversal: "Sign & Issue Reversal",
    pairedYes: "Paired (Boss Ed25519 + X25519)",
    pairedNo: "Not Paired",
    noCatalog: "No catalog synced yet. Tap Sync Now to load the Boss service list.",
    noRecords: "No service records yet.",
    noReceipts: "No settlement receipts received yet.",
    statusLocal: "LOCAL",
    statusQueued: "QUEUED",
    statusAcked: "ACKED",
    customerConfirmed: "Customer Confirmed",
    btnReverse: "Reverse",
    lockedDeviceId: "Locked after first record to preserve hash chain.",
    unlockedDeviceId: "Editable before creating first record.",
    copied: "Copied to clipboard",
    saved: "Saved",
    syncDone: "Sync completed",
    recordCreated: "Record signed, encrypted & appended",
    reversalCreated: "Reversal record appended",
    bossImported: "Boss public keys imported",
  }
};

let lang = localStorage.getItem("node_a_lang") || "zh";
let state = null;
let selectedServiceId = null;

function t(key) {
  return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
}

function fmtMoney(cents) {
  const num = Number(cents || 0);
  const sign = num < 0 ? "-" : "";
  return `${sign}$${(Math.abs(num) / 100).toFixed(2)}`;
}

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add("hidden"), 3600);
}

function applyI18n() {
  document.documentElement.lang = lang === "zh" ? "zh-Hant" : "en";
  document.getElementById("langToggle").textContent = lang === "zh" ? "EN" : "繁中";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key === "catalogPickTitle") {
      const ver = state ? state.profile.catalog_version : 0;
      el.innerHTML = `${t(key)}<span id="catVerBadge">${ver}</span>${lang === "zh" ? "）" : ")"}`;
    } else {
      el.textContent = t(key);
    }
  });
}

function switchTab(tabName) {
  document.querySelectorAll(".tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });
}

async function api(path, options = {}) {
  const resp = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `HTTP ${resp.status}`);
  }
  return data;
}

function computeEstCommCents(priceCents, commType, commValue) {
  if (commType === "FIXED_CENTS") {
    return priceCents < 0 ? -Math.abs(commValue) : Math.abs(commValue);
  }
  const sign = priceCents < 0 ? -1 : 1;
  return sign * Math.floor((Math.abs(priceCents) * commValue + 5000) / 10000);
}

function updateCommissionPreview() {
  const priceVal = parseFloat(document.getElementById("priceInput").value || "0");
  const priceCents = Math.round(priceVal * 100);
  const cType = document.getElementById("commTypeInput").value || "PERCENTAGE_BPS";
  const cVal = parseInt(document.getElementById("commValInput").value || "3000", 10);
  const comm = isNaN(priceCents) || priceCents <= 0 ? 0 : computeEstCommCents(priceCents, cType, cVal);
  document.getElementById("estCommDisplay").value = fmtMoney(comm);
}

function renderCatalog() {
  const grid = document.getElementById("catalogGrid");
  const sel = document.getElementById("serviceSelect");
  const items = (state && state.catalog) || [];
  if (!items.length) {
    grid.innerHTML = `<div class="empty-state">${t("noCatalog")}</div>`;
    if (sel) {
      sel.innerHTML = `<option value="">${lang === "zh" ? "（尚未同步價目表，請先點右上角「立即同步」）" : "(No catalog synced yet — tap Sync Now)"}</option>`;
      sel.disabled = true;
    }
    return;
  }
  if (sel) {
    sel.disabled = false;
    const placeholder = lang === "zh" ? "-- 請選擇服務項目 --" : "-- Select a service --";
    sel.innerHTML = `<option value="">${placeholder}</option>` + items.map((svc) => {
      const label = `${escapeHtml(svc.name)} (${svc.default_duration}m · ${fmtMoney(svc.suggested_price_cents)})`;
      return `<option value="${escapeHtml(svc.service_id)}">${label}</option>`;
    }).join("");
    if (selectedServiceId && items.some((s) => s.service_id === selectedServiceId)) {
      sel.value = selectedServiceId;
    } else {
      sel.value = "";
    }
  }
  grid.innerHTML = items.map((svc) => {
    const commText = svc.commission_type === "PERCENTAGE_BPS"
      ? `${(svc.commission_value / 100).toFixed(1)}%`
      : fmtMoney(svc.commission_value);
    const activeCls = selectedServiceId === svc.service_id ? "selected" : "";
    return `
      <button type="button" class="catalog-tile ${activeCls}" data-action="pick-service" data-id="${escapeHtml(svc.service_id)}">
        <div class="svc-name">${escapeHtml(svc.name)}</div>
        <div class="svc-meta">${svc.default_duration} min · ${commText}</div>
        <div class="svc-price">${fmtMoney(svc.suggested_price_cents)}</div>
      </button>
    `;
  }).join("");
}

window.pickService = function (serviceId) {
  const sel = document.getElementById("serviceSelect");
  if (!serviceId) {
    selectedServiceId = null;
    document.getElementById("serviceIdInput").value = "";
    document.getElementById("serviceNameInput").value = "";
    if (sel) sel.value = "";
    updateCommissionPreview();
    renderCatalog();
    return;
  }
  const svc = (state.catalog || []).find((s) => s.service_id === serviceId);
  if (!svc) return;
  selectedServiceId = serviceId;
  if (sel) sel.value = svc.service_id;
  document.getElementById("serviceIdInput").value = svc.service_id;
  document.getElementById("serviceNameInput").value = svc.name;
  document.getElementById("durationInput").value = svc.default_duration;
  document.getElementById("priceInput").value = (svc.suggested_price_cents / 100).toFixed(2);
  document.getElementById("commTypeInput").value = svc.commission_type;
  document.getElementById("commValInput").value = svc.commission_value;
  updateCommissionPreview();
  renderCatalog();
};

function renderRecords() {
  const list = document.getElementById("recordsList");
  const records = (state && state.records) || [];
  if (!records.length) {
    list.innerHTML = `<div class="empty-state">${t("noRecords")}</div>`;
    return;
  }
  list.innerHTML = records.map((r) => {
    const isRev = r.record_type === "REVERSAL";
    const stMap = {
      local: ["badge-amber", t("statusLocal")],
      queued: ["badge-blue", t("statusQueued")],
      acked: ["badge-green", t("statusAcked")],
    };
    const [stCls, stText] = stMap[r.relay_status] || ["badge-amber", r.relay_status];
    const custBadge = r.customer_confirmed_at
      ? `<span class="badge badge-teal">${t("customerConfirmed")}</span>`
      : "";
    const smsBadge = r.receipt_sent_channel
      ? `<span class="badge badge-green">💬 已發 ${escapeHtml(r.receipt_sent_channel)}</span>`
      : `<span class="badge badge-amber">⚠️ 未發短訊</span>`;
    const revBtn = !isRev
      ? `<button type="button" class="btn btn-secondary btn-sm" data-action="open-reversal" data-id="${escapeHtml(r.record_id)}">${t("btnReverse")}</button>`
      : "";
    const smsBtn = `<button type="button" class="btn btn-primary btn-sm" style="background:#16a34a;" data-action="open-sms-notify" data-id="${escapeHtml(r.record_id)}">💬 發短訊對帳</button>`;
    return `
      <div class="record-item ${isRev ? "reversal" : ""}">
        <div class="record-main">
          <div class="record-title">
            <span>#${r.seq_no}</span>
            <span>${escapeHtml(r.service_name)}</span>
            <span class="badge ${isRev ? "badge-red" : "badge-teal"}">${r.record_type}</span>
            <span class="badge ${stCls}">${stText}</span>
            <span class="badge badge-blue">${escapeHtml(r.payment_method || "CASH")}</span>
            ${smsBadge}
            ${custBadge}
          </div>
          <div class="record-sub">
            ${r.duration_minutes} min · ${new Date(r.client_timestamp).toLocaleString()}
            ${r.note ? ` · ${escapeHtml(r.note)}` : ""}
            ${r.reversal_target_id ? ` · Target: ${escapeHtml(r.reversal_target_id)}` : ""}
          </div>
          <div class="record-hash">對帳碼: <strong>${escapeHtml(r.verify_code || "")}</strong> · 單號: ${escapeHtml(r.record_id)}</div>
        </div>
        <div class="record-right">
          <div class="record-price ${r.custom_price_cents < 0 ? "neg" : ""}">${fmtMoney(r.custom_price_cents)}</div>
          <div class="record-comm">${t("labelEstComm").split("（")[0]}: ${fmtMoney(r.estimated_commission_cents)}</div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;margin-top:4px;">${smsBtn}${revBtn}</div>
        </div>
      </div>
    `;
  }).join("");
}

function renderReceipts() {
  const list = document.getElementById("receiptsList");
  const receipts = (state && state.receipts) || [];
  if (!receipts.length) {
    list.innerHTML = `<div class="empty-state">${t("noReceipts")}</div>`;
    return;
  }
  list.innerHTML = receipts.map((rc) => `
    <div class="record-item">
      <div class="record-main">
        <div class="record-title">
          <span>${escapeHtml(rc.receipt_id)}</span>
          <span class="badge badge-green">Up to Seq #${rc.up_to_seq_no}</span>
          <span class="badge badge-teal">${escapeHtml(rc.payment_method)}</span>
        </div>
        <div class="record-sub">
          ${new Date(rc.settled_at).toLocaleString()}
          ${rc.note ? ` · ${escapeHtml(rc.note)}` : ""}
        </div>
        <div class="record-hash">Boss Sig: ${rc.boss_signature.slice(0, 24)}…</div>
      </div>
      <div class="record-right">
        <div class="record-price">${fmtMoney(rc.amount_settled_cents)}</div>
        <div class="record-comm">Remaining: ${fmtMoney(rc.settled_balance_cents)}</div>
      </div>
    </div>
  `).join("");
}

function renderState() {
  if (!state) return;
  const p = state.profile;
  const s = state.summary;

  document.getElementById("headerIdentity").textContent = `${p.device_id} · ${p.therapist_name}`;
  document.getElementById("unpairedBanner").classList.toggle("hidden", p.boss_paired);

  const pb = document.getElementById("pendingBadge");
  pb.textContent = String(s.pending_upload);
  pb.classList.toggle("hidden", s.pending_upload === 0);

  document.getElementById("kpiRecords").textContent = String(s.total_records);
  document.getElementById("kpiPending").textContent = String(s.pending_upload);
  document.getElementById("kpiOutstanding").textContent = fmtMoney(s.estimated_outstanding_cents);

  document.getElementById("sumComm").textContent = fmtMoney(s.total_commission_cents);
  document.getElementById("sumSettled").textContent = fmtMoney(s.total_settled_cents);
  document.getElementById("sumSeq").textContent = `#${s.latest_settled_seq_no}`;

  document.getElementById("cfgDeviceId").value = p.device_id;
  document.getElementById("cfgDeviceId").disabled = !p.can_change_device_id;
  document.getElementById("deviceIdLockHint").textContent = p.can_change_device_id
    ? t("unlockedDeviceId")
    : t("lockedDeviceId");
  document.getElementById("cfgTherapistName").value = p.therapist_name;
  const relayEl = document.getElementById("cfgRelayUrl");
  relayEl.value = p.relay_url;
  window._nodeARelayUnlocked = false;
  relayEl.disabled = Boolean(p.relay_url_locked);
  const relayHint = document.getElementById("relayUrlLockHint");
  const unlockBox = document.getElementById("nodeAUnlockRelayBox");
  if (unlockBox) {
    unlockBox.open = false;
    unlockBox.classList.toggle("hidden", !p.relay_url_locked);
  }
  if (relayHint) {
    relayHint.textContent = p.relay_url_locked
      ? (lang === "zh"
          ? "🔒 配對完成已鎖定，防止誤改；如需更換中繼機請重新掃碼對碼，或展開下方臨時解鎖。"
          : "🔒 Locked after pairing; re-pair via QR or use Advanced Unlock below.")
      : "";
  }
  if (document.getElementById("cfgBossWhatsapp")) {
    document.getElementById("cfgBossWhatsapp").value = p.boss_whatsapp || "";
  }
  if (document.getElementById("cfgBossWechat")) {
    document.getElementById("cfgBossWechat").value = p.boss_wechat || "";
  }

  const vpEl = document.getElementById("metaVerifyPub");
  if (vpEl) vpEl.textContent = p.verify_pub_key;
  const epEl = document.getElementById("metaEncryptPub");
  if (epEl) epEl.textContent = p.encrypt_pub_key;
  document.getElementById("metaBossStatus").textContent = p.boss_paired ? t("pairedYes") : t("pairedNo");
  const absOff = Math.abs(p.clock_offset || 0);
  document.getElementById("metaClockOffset").textContent = absOff <= 60
    ? (lang === "zh" ? `正常 (${p.clock_offset}s)` : `Synced (${p.clock_offset}s)`)
    : (lang === "zh" ? `已自動補償 (${p.clock_offset}s)` : `Auto-compensated (${p.clock_offset}s)`);

  document.getElementById("myQrContainer").innerHTML = state.pairing.qr_svg || "";
  document.getElementById("myPairingJson").value = state.pairing.json;

  applyI18n();
  renderCatalog();
  renderRecords();
  renderReceipts();
}

async function loadState() {
  state = await api("/api/node-a/state");
  renderState();
}

async function submitServiceRecord(customerConfirmed) {
  const serviceId = document.getElementById("serviceIdInput").value.trim();
  const serviceName = document.getElementById("serviceNameInput").value.trim();
  const duration = parseInt(document.getElementById("durationInput").value, 10);
  const priceVal = parseFloat(document.getElementById("priceInput").value);
  const priceCents = Math.round(priceVal * 100);
  if (!serviceId || !serviceName || isNaN(priceCents) || priceCents <= 0) {
    showToast(lang === "zh" ? "請先從下拉列表選擇服務項目並確認金額" : "Please select a service from the dropdown and enter a valid price", true);
    return;
  }
  const cType = document.getElementById("commTypeInput").value || "PERCENTAGE_BPS";
  const cVal = parseInt(document.getElementById("commValInput").value || "3000", 10);
  const estComm = computeEstCommCents(priceCents, cType, cVal);

  const paymentMethod = (document.getElementById("paymentMethodInput")?.value || "CASH");

  try {
    const created = await api("/api/node-a/records", {
      method: "POST",
      body: JSON.stringify({
        record_type: "SERVICE",
        service_id: document.getElementById("serviceIdInput").value || null,
        service_name: serviceName,
        duration_minutes: duration,
        custom_price_cents: priceCents,
        estimated_commission_cents: estComm,
        payment_method: paymentMethod,
        note: document.getElementById("noteInput").value.trim(),
        customer_confirmed: customerConfirmed,
      }),
    });
    document.getElementById("noteInput").value = "";
    closeConfirmModal();
    showToast(`${t("recordCreated")} (${created.verify_code})`);
    if (document.getElementById("autoSyncCheck").checked) {
      await runSync(true);
    } else {
      await loadState();
    }
    if (document.getElementById("autoSmsNotifyCheck")?.checked) {
      openSmsNotifyModal({
        record_id: created.record_id,
        verify_code: created.verify_code,
        receipt_message: created.receipt_message,
        whatsapp_url: created.whatsapp_url,
        boss_whatsapp: created.boss_whatsapp,
        boss_wechat: created.boss_wechat,
      });
    }
  } catch (err) {
    showToast(err.message, true);
  }
}

async function runSync(silentOk = false) {
  const btn = document.getElementById("syncBtn");
  btn.disabled = true;
  try {
    const res = await api("/api/node-a/sync", { method: "POST" });
    await loadState();
    const summary = `${t("syncDone")}: ↑${res.uploaded} · Ack:${res.acked_updates} · Receipts:${res.receipts_synced}${res.catalog_updated ? ` · Catalog v${res.catalog_version}` : ""}`;
    if (res.errors && res.errors.length) {
      showToast(`${summary} | ${res.errors[0]}`, true);
    } else if (!silentOk || res.uploaded > 0 || res.receipts_synced > 0 || res.catalog_updated) {
      showToast(summary);
    }
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
  }
}

function closeConfirmModal() {
  document.getElementById("confirmModal").classList.add("hidden");
}

window.openReversalModal = function (recordId) {
  const rec = (state.records || []).find((r) => r.record_id === recordId);
  if (!rec) return;
  document.getElementById("revTargetId").value = rec.record_id;
  document.getElementById("revTargetSummary").textContent =
    `#${rec.seq_no} ${rec.service_name} (${fmtMoney(rec.custom_price_cents)}) · ${rec.record_id}`;
  document.getElementById("revAmountInput").value = (Math.abs(rec.custom_price_cents) / 100).toFixed(2);
  document.getElementById("revReasonInput").value = "";
  document.getElementById("reversalModal").classList.remove("hidden");
};

function closeReversalModal() {
  document.getElementById("reversalModal").classList.add("hidden");
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

// Wire events
document.getElementById("langToggle").addEventListener("click", () => {
  lang = lang === "zh" ? "en" : "zh";
  localStorage.setItem("node_a_lang", lang);
  renderState();
});

document.getElementById("syncBtn").addEventListener("click", () => runSync(false));
document.getElementById("priceInput").addEventListener("input", updateCommissionPreview);
document.getElementById("serviceSelect")?.addEventListener("change", (e) => {
  pickService(e.target.value);
});

document.getElementById("recordForm").addEventListener("submit", (e) => {
  e.preventDefault();
  submitServiceRecord(false);
});

document.getElementById("customerConfirmOpenBtn").addEventListener("click", () => {
  const svcId = document.getElementById("serviceIdInput").value.trim();
  const name = document.getElementById("serviceNameInput").value.trim();
  const dur = document.getElementById("durationInput").value;
  const price = Math.round(parseFloat(document.getElementById("priceInput").value || "0") * 100);
  if (!svcId || !name || price <= 0) {
    showToast(lang === "zh" ? "請先從下拉列表選擇服務項目" : "Select a service from the dropdown first", true);
    return;
  }
  document.getElementById("cmServiceName").textContent = name;
  document.getElementById("cmDuration").textContent = `${dur} min`;
  document.getElementById("cmPrice").textContent = fmtMoney(price);
  document.getElementById("cmNote").textContent = document.getElementById("noteInput").value.trim();
  document.getElementById("confirmModal").classList.remove("hidden");
});

document.getElementById("cmAcceptBtn").addEventListener("click", () => submitServiceRecord(true));

document.getElementById("revSubmitBtn").addEventListener("click", async () => {
  const targetId = document.getElementById("revTargetId").value;
  const rec = (state.records || []).find((r) => r.record_id === targetId);
  const amt = Math.round(parseFloat(document.getElementById("revAmountInput").value || "0") * 100);
  const reason = document.getElementById("revReasonInput").value.trim();
  if (!rec || amt <= 0 || !reason) {
    showToast("Amount and reason are required", true);
    return;
  }
  try {
    await api("/api/node-a/records", {
      method: "POST",
      body: JSON.stringify({
        record_type: "REVERSAL",
        reversal_target_id: rec.record_id,
        service_id: rec.service_id || null,
        service_name: `[REVERSAL] ${rec.service_name}`,
        duration_minutes: rec.duration_minutes,
        custom_price_cents: -amt,
        note: reason,
        customer_confirmed: false,
      }),
    });
    closeReversalModal();
    showToast(t("reversalCreated"));
    await loadState();
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("profileForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/node-a/config/profile", {
      method: "POST",
      body: JSON.stringify({
        device_id: document.getElementById("cfgDeviceId").value.trim(),
        therapist_name: document.getElementById("cfgTherapistName").value.trim(),
        ...(document.getElementById("cfgRelayUrl").disabled
          ? {}
          : {
              relay_url: document.getElementById("cfgRelayUrl").value.trim(),
              allow_relay_url_change: Boolean(window._nodeARelayUnlocked),
            }),
        boss_whatsapp: document.getElementById("cfgBossWhatsapp")?.value.trim() || "",
        boss_wechat: document.getElementById("cfgBossWechat")?.value.trim() || "",
      }),
    });
    window._nodeARelayUnlocked = false;
    showToast(t("saved"));
    await loadState();
  } catch (err) {
    showToast(err.message, true);
  }
});

document.getElementById("unlockNodeARelayBtn")?.addEventListener("click", () => {
  const msg = lang === "zh"
    ? "確定要臨時解鎖「Node R 中繼位址」嗎？\n\n僅建議在路由器重啟更換區網 IP 且無法掃碼時使用。修改並點「儲存設定」後將自動重新鎖定。"
    : "Temporarily unlock Node R Relay URL for this save? Only use if your store router changed the LAN IP and you cannot scan QR.";
  if (!confirm(msg)) return;
  window._nodeARelayUnlocked = true;
  const relayEl = document.getElementById("cfgRelayUrl");
  relayEl.disabled = false;
  relayEl.focus();
  const relayHint = document.getElementById("relayUrlLockHint");
  if (relayHint) {
    relayHint.textContent = lang === "zh"
      ? "🔓 已臨時解鎖（請輸入新位址後點「儲存設定」，儲存後將自動重新鎖定）"
      : "🔓 Temporarily unlocked — save to re-lock automatically.";
  }
});

document.getElementById("pingRelayBtn").addEventListener("click", async () => {
  const box = document.getElementById("relayHealthResult");
  box.classList.remove("hidden");
  box.style.background = "#f1f5f9";
  box.style.color = "#334155";
  box.style.border = "1px solid #cbd5e1";
  box.textContent = lang === "zh" ? "⏳ 正在測試與店內中繼機 (Node R) 的連線..." : "⏳ Testing connection to Store Relay (Node R)...";
  try {
    const res = await api("/api/node-a/health-relay");
    if (res.reachable) {
      const lat = res.latency_ms != null ? `${res.latency_ms} ms` : "OK";
      const off = Number(res.clock_offset || 0);
      const clockText = Math.abs(off) <= 60
        ? (lang === "zh" ? "時鐘同步正常" : "Clock synced")
        : (lang === "zh" ? `時差 ${off} 秒（已自動補償）` : `Clock offset ${off}s (auto-compensated)`);
      box.style.background = "#dcfce7";
      box.style.color = "#166534";
      box.style.border = "1px solid #86efac";
      box.innerHTML = lang === "zh"
        ? `<strong>✅ 連線成功！店內中繼機運作正常</strong><br><small>回應速度：${escapeHtml(lat)} · ${escapeHtml(clockText)}</small>`
        : `<strong>✅ Connected! Store Relay is online</strong><br><small>Latency: ${escapeHtml(lat)} · ${escapeHtml(clockText)}</small>`;
    } else {
      box.style.background = "#fee2e2";
      box.style.color = "#991b1b";
      box.style.border = "1px solid #fca5a5";
      box.innerHTML = lang === "zh"
        ? `<strong>❌ 無法連上店內中繼機 (Node R)</strong><br><small>請確認手機已連上店內 Wi-Fi，且櫃檯電腦／舊手機已開啟服務。</small>`
        : `<strong>❌ Cannot reach Store Relay (Node R)</strong><br><small>Please check your store Wi-Fi and verify the relay device is running.</small>`;
    }
    await loadState();
  } catch (err) {
    box.style.background = "#fee2e2";
    box.style.color = "#991b1b";
    box.style.border = "1px solid #fca5a5";
    box.innerHTML = lang === "zh"
      ? `<strong>❌ 連線測試失敗</strong><br><small>請確認手機已連上店內 Wi-Fi，且中繼位址設定正確。</small>`
      : `<strong>❌ Connection test failed</strong><br><small>Please check Wi-Fi and the Node R address.</small>`;
  }
});

document.getElementById("copyMyPairingBtn").addEventListener("click", async () => {
  const txt = document.getElementById("myPairingJson").value;
  await navigator.clipboard.writeText(txt);
  showToast(t("copied"));
});

document.getElementById("importBossBtn").addEventListener("click", async () => {
  const raw = document.getElementById("bossPairingInput").value.trim();
  if (!raw) return;
  try {
    const obj = JSON.parse(raw);
    await api("/api/node-a/pairing/import-boss", {
      method: "POST",
      body: JSON.stringify({
        boss_verify_pub_key: obj.boss_verify_pub_key || obj.verify_pub_key,
        boss_encrypt_pub_key: obj.boss_encrypt_pub_key || obj.encrypt_pub_key,
        relay_url: obj.relay_url || null,
        relay_verify_pub_key: obj.relay_verify_pub_key || null,
      }),
    });
    document.getElementById("bossPairingInput").value = "";
    showToast(t("bossImported"));
    await loadState();
  } catch (err) {
    showToast(`Invalid Boss Pairing JSON: ${err.message}`, true);
  }
});

// One-Scan Android Node R QR Pairing (Camera + Paste)
let qrScanStream = null;
let qrScanTimer = null;

function stopRelayQrScanner() {
  if (qrScanTimer) { clearInterval(qrScanTimer); qrScanTimer = null; }
  if (qrScanStream) {
    qrScanStream.getTracks().forEach((tr) => tr.stop());
    qrScanStream = null;
  }
  const vid = document.getElementById("relayQrVideo");
  const stopBtn = document.getElementById("stopScanRelayBtn");
  if (vid) vid.classList.add("hidden");
  if (stopBtn) stopBtn.classList.add("hidden");
}

async function submitRelayPairClaim(rawJson) {
  const txt = (rawJson || document.getElementById("relayPairInput").value || "").trim();
  if (!txt) return;
  try {
    const res = await api("/api/node-a/pairing/claim-relay", {
      method: "POST",
      body: JSON.stringify({ qr_json: txt }),
    });
    document.getElementById("relayPairInput").value = "";
    stopRelayQrScanner();
    showToast(
      res.boss_paired
        ? `✅ 掃碼配對成功！已連線 ${res.relay_url} 並自動鎖定老闆公鑰`
        : `✅ 已加入 Node R 白名單（${res.relay_url}）`
    );
    await loadState();
  } catch (err) {
    showToast(`配對失敗：${err.message}`, true);
  }
}

document.getElementById("claimRelayPairBtn")?.addEventListener("click", () => submitRelayPairClaim());
document.getElementById("stopScanRelayBtn")?.addEventListener("click", stopRelayQrScanner);
document.getElementById("scanRelayQrBtn")?.addEventListener("click", async () => {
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
    const vid = document.getElementById("relayQrVideo");
    qrScanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    vid.srcObject = qrScanStream;
    vid.classList.remove("hidden");
    document.getElementById("stopScanRelayBtn").classList.remove("hidden");
    await vid.play();
    qrScanTimer = setInterval(async () => {
      try {
        const codes = await detector.detect(vid);
        if (codes && codes.length > 0 && codes[0].rawValue) {
          document.getElementById("relayPairInput").value = codes[0].rawValue;
          stopRelayQrScanner();
          await submitRelayPairClaim(codes[0].rawValue);
        }
      } catch (_) {}
    }, 350);
  } catch (err) {
    stopRelayQrScanner();
    showToast(`無法啟動相機：${err.message}`, true);
  }
});

// WhatsApp / WeChat Dual-Reconciliation Modal Helpers
let activeSmsPayload = null;

function openSmsNotifyModal(payload) {
  activeSmsPayload = payload;
  document.getElementById("smsReceiptPreview").value = payload.receipt_message || "";
  const wa = payload.boss_whatsapp || (state?.profile?.boss_whatsapp) || "";
  const wc = payload.boss_wechat || (state?.profile?.boss_wechat) || "";
  const parts = [];
  if (wa) parts.push(`老闆 WhatsApp：+${wa.replace(/\D/g, "")}`);
  if (wc) parts.push(`老闆 WeChat：${wc}`);
  document.getElementById("smsBossTargetHint").textContent = parts.length
    ? `${parts.join(" · ")} · 對帳碼 ${payload.verify_code || ""}`
    : `對帳碼 ${payload.verify_code || ""}（提示：在「設定與配對」填寫老闆 WhatsApp 電話可免選聯絡人直接送出）`;
  document.getElementById("smsNotifyModal").classList.remove("hidden");
}

function closeSmsNotifyModal() {
  document.getElementById("smsNotifyModal").classList.add("hidden");
  activeSmsPayload = null;
}

async function recordSmsChannelSent(channel) {
  if (!activeSmsPayload?.record_id) return;
  try {
    await api(`/api/node-a/records/${encodeURIComponent(activeSmsPayload.record_id)}/notify-sent`, {
      method: "POST",
      body: JSON.stringify({ channel }),
    });
    await loadState();
  } catch (_) {}
}

document.getElementById("smsCloseBtn")?.addEventListener("click", closeSmsNotifyModal);
document.getElementById("smsSendWaBtn")?.addEventListener("click", async () => {
  if (!activeSmsPayload) return;
  window.open(activeSmsPayload.whatsapp_url, "_blank", "noopener");
  await recordSmsChannelSent("WHATSAPP");
  showToast("已開啟 WhatsApp 傳送收款雙重對帳單！");
  closeSmsNotifyModal();
});
document.getElementById("smsSendWcBtn")?.addEventListener("click", async () => {
  if (!activeSmsPayload) return;
  const txt = activeSmsPayload.receipt_message || "";
  try {
    if (navigator.clipboard) await navigator.clipboard.writeText(txt);
  } catch (_) {}
  await recordSmsChannelSent("WECHAT");
  showToast("已複製雙重對帳單！正在開啟 WeChat（直接貼上發給老闆即可）");
  // Trigger WeChat deep link on mobile; safe no-op on desktop
  try { window.location.href = "weixin://"; } catch (_) {}
  closeSmsNotifyModal();
});
document.getElementById("smsShareBtn")?.addEventListener("click", async () => {
  if (!activeSmsPayload) return;
  const txt = activeSmsPayload.receipt_message || "";
  if (navigator.share) {
    try {
      await navigator.share({ title: "收款雙重對帳通知", text: txt });
      await recordSmsChannelSent("SHARE");
      closeSmsNotifyModal();
      return;
    } catch (_) {}
  }
  if (navigator.clipboard) {
    await navigator.clipboard.writeText(txt);
    await recordSmsChannelSent("SHARE");
    showToast("已複製收款對帳單，請貼上到 WhatsApp / WeChat 發給老闆！");
    closeSmsNotifyModal();
  }
});

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-action]");
  if (!btn) return;
  const action = btn.dataset.action;
  const id = btn.dataset.id || "";
  if (action === "pick-service") pickService(id);
  else if (action === "open-reversal") openReversalModal(id);
  else if (action === "open-sms-notify") {
    const rec = (state?.records || []).find((r) => r.record_id === id);
    if (rec) openSmsNotifyModal(rec);
  }
});

loadState().catch((e) => showToast(e.message, true));
