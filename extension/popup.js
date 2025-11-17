// popup.js — polished + explanations + policy hits
// Works with background.js message types: GET_LAST, SCAN_ACTIVE

const $ = (id) => document.getElementById(id);
const badge = $("badge"), probEl = $("prob"), urlEl = $("url");
const table = $("reasons-table"), alertPill = $("alert-pill"), clusterPill = $("cluster-pill");
const deepChk = $("mode-deep");

// Human-friendly labels (extend as you like)
const LABELS = {
  // Core
  password_fields: "Password fields",
  off_domain_posts: "Off-domain form posts",
  mismatch_links: "Mismatched links",
  overlays: "Overlays/modals",
  meta_refresh: "Meta refresh",
  urgency_hits: "Urgency keywords",
  mixed_script: "Mixed alphabets",
  brand_sim: "Brand similarity",
  scheme_https: "HTTPS",
  hsts: "HSTS",
  content_type: "Content-Type",
  host: "Host",
  domain: "Registered domain",

  // Reputation (support both schemas)
  safe_browsing: "Google Safe Browsing",
  sb_reason: "GSB status",
  gsb_status: "Google Safe Browsing",
  gsb_threat: "GSB threat",

  // Policy & explanations
  policy_hits: "Policy hits",
  explain_top: "Top reasons",
};

// Values we never show to users (noise/placeholders)
const HIDE_VALUES = new Set(["no_key", "disabled", "error", null, undefined, ""]);

// Pin these first in the table; others follow alphabetically
const PIN = [
  "password_fields","off_domain_posts","mismatch_links","overlays","meta_refresh",
  "urgency_hits","mixed_script","brand_sim","scheme_https","hsts","content_type",
  "host","domain",
  // Reputation (support both schemas)
  "gsb_status","gsb_threat","safe_browsing","sb_reason",
  // Explanations & policy
  "policy_hits","explain_top",
];

function setBadge(label) {
  badge.classList.remove("ok","warn","bad");
  if (label === "phish") {
    badge.classList.add("bad");
    badge.textContent = "⚠️ Suspicious";
  } else if (label === "uncertain") {
    badge.classList.add("warn");
    badge.textContent = "⚠️ Uncertain";
  } else if (label === "benign") {
    badge.classList.add("ok");
    badge.textContent = "✅ Benign";
  } else {
    badge.textContent = label || "—";
  }
}

function prettyValue(key, value) {
  // Hide placeholders
  if (HIDE_VALUES.has(value)) return null;

  // Arrays → comma-separated chip-like string
  if (Array.isArray(value)) {
    if (value.length === 0) return null;
    return value.join(", ");
  }

  // New GSB schema
  if (key === "gsb_status") {
    if (value === "clear") return "no match";
    if (value === "hit")   return "match";
    // 'disabled'/'error' handled by HIDE_VALUES
  }
  if (key === "gsb_threat") {
    const v = String(value || "").trim();
    return v ? v : null;
  }

  // Legacy GSB schema
  if (key === "safe_browsing") {
    // backend sets boolean; true => match
    return value ? "match" : "no match";
  }
  if (key === "sb_reason") {
    if (value === "match") return "match";
    if (value === "clear") return "no match";
    return null; // hide no_key/error/empty
  }

  // Booleans → yes/no for a few keys
  if (key === "scheme_https" || key === "hsts") {
    return value ? "yes" : "no";
  }

  // Numbers: keep integers; trim floats
  if (typeof value === "number") {
    return Number.isInteger(value) ? value : value.toFixed(3);
  }

  return String(value);
}

function renderReasons(reasons) {
  table.innerHTML = "";
  if (!reasons) return;

  // stable order: PIN first, then the rest sorted
  const rest = Object.keys(reasons)
    .filter(k => !PIN.includes(k))
    .sort((a, b) => a.localeCompare(b));
  const keys = [...PIN, ...rest];

  for (const k of keys) {
    if (!(k in reasons)) continue;

    const pretty = prettyValue(k, reasons[k]);
    if (pretty === null) continue; // skip hidden/placeholder values

    const tr = document.createElement("tr");
    const tdK = document.createElement("td");
    tdK.className = "k";
    tdK.textContent = LABELS[k] || k;

    const tdV = document.createElement("td");
    tdV.className = "v";
    tdV.textContent = String(pretty);

    tr.appendChild(tdK);
    tr.appendChild(tdV);
    table.appendChild(tr);
  }
}

function renderMeta(cluster_id, alert, probability) {
  if (cluster_id) {
    clusterPill.style.display = "inline-block";
    clusterPill.textContent = `cluster: ${cluster_id}`;
  } else {
    clusterPill.style.display = "none";
  }
  if (alert) {
    alertPill.style.display = "inline-block";
    alertPill.textContent = alert;
  } else {
    alertPill.style.display = "none";
  }
  probEl.textContent = `${(probability * 100).toFixed(1)}%`;
}

async function refreshFromCache() {
  const resp = await chrome.runtime.sendMessage({ type: "GET_LAST" });
  if (!resp || !resp.ok) {
    setBadge("—");
    urlEl.textContent = (resp && resp.error) || "No active tab";
    probEl.textContent = "—";
    table.innerHTML = "";
    return;
  }
  const { url, last } = resp;
  urlEl.textContent = url || "—";

  if (last && last.data) {
    const { label, probability, reasons, cluster_id, alert } = last.data;
    setBadge(label);
    renderMeta(cluster_id, alert, probability);
    renderReasons(reasons);
  } else if (last && last.error) {
    setBadge("error");
    probEl.textContent = "—";
    table.innerHTML = `<tr><td class="k">error</td><td class="v">${last.error}</td></tr>`;
  } else {
    setBadge("—");
    probEl.textContent = "—";
    table.innerHTML = "";
  }
}

async function scanActive() {
  const mode = deepChk && deepChk.checked ? "deep" : "quick";
  setBadge("Scanning…");
  probEl.textContent = "…";
  table.innerHTML = "";

  const resp = await chrome.runtime.sendMessage({ type: "SCAN_ACTIVE", mode });
  if (!resp || !resp.ok) {
    setBadge("error");
    probEl.textContent = "—";
    urlEl.textContent = (resp && resp.error) || "No active tab";
    return;
  }

  const { url, data } = resp;
  urlEl.textContent = url || "—";
  if (data) {
    setBadge(data.label);
    renderMeta(data.cluster_id, data.alert, data.probability);
    renderReasons(data.reasons);
  } else {
    setBadge("—");
    probEl.textContent = "—";
  }
}

$("btn-rescan").addEventListener("click", scanActive);

// On open: show last result immediately, then (re)scan
document.addEventListener("DOMContentLoaded", async () => {
  await refreshFromCache();
  await scanActive();
});

