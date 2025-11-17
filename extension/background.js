// === Config ===
const API = "http://localhost:8000/scan";
const DEEP_MODE = "deep";               // or "quick"
const AUTOSCAN = true;                  // auto scan on navigation
const AUTOSCAN_DEBOUNCE_MS = 1200;      // avoid spam when pages redirect

// session cache (MV3 supports chrome.storage.session)
const cacheKey = (tabId) => `last:${tabId}`;

// --- Core scan ---
async function scanUrl(url, mode = DEEP_MODE) {
  const r = await fetch(API, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, mode })
  });
  if (!r.ok) throw new Error(`API ${r.status}`);
  return r.json(); // {label, probability, reasons, cluster_id, alert}
}

// --- Notifications ---
function notifyVerdict(tabId, verdict, probability) {
  const title =
    verdict === "phish" ? "⚠️ Suspicious page detected" :
    verdict === "uncertain" ? "⚠️ Needs caution" :
    "✅ Page looks safe";

  const message = `Verdict: ${verdict.toUpperCase()}  •  Risk: ${(probability*100).toFixed(1)}%`;
  const iconUrl =
    verdict === "phish" ? "icons/icon128.png" :
    verdict === "uncertain" ? "icons/icon128.png" : "icons/icon128.png";

  chrome.notifications.create({
    type: "basic",
    iconUrl,
    title,
    message,
    priority: 2
  });
}

// --- Debounce per tab ---
const timeouts = new Map();
function debouncedScan(tabId, url) {
  clearTimeout(timeouts.get(tabId));
  timeouts.set(tabId, setTimeout(async () => {
    try {
      const data = await scanUrl(url);
      await chrome.storage.session.set({ [cacheKey(tabId)]: { url, data, ts: Date.now() } });
      if (data.label !== "benign") notifyVerdict(tabId, data.label, data.probability);
    } catch (e) {
      await chrome.storage.session.set({ [cacheKey(tabId)]: { url, error: String(e), ts: Date.now() } });
    }
  }, AUTOSCAN_DEBOUNCE_MS));
}

// --- Auto-scan on navigation (optional) ---
if (AUTOSCAN) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === "complete" && tab.active && tab.url && /^https?:\/\//i.test(tab.url)) {
      debouncedScan(tabId, tab.url);
    }
  });
}

// --- Messages from popup ---
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "SCAN_ACTIVE") {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
          return sendResponse({ ok: false, error: "No URL (chrome:// or internal page)" });
        }
        const data = await scanUrl(tab.url, msg.mode || DEEP_MODE);
        await chrome.storage.session.set({ [cacheKey(tab.id)]: { url: tab.url, data, ts: Date.now() } });
        if (data.label !== "benign") notifyVerdict(tab.id, data.label, data.probability);
        return sendResponse({ ok: true, url: tab.url, data });
      }
      if (msg.type === "GET_LAST") {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        if (!tab) return sendResponse({ ok: false, error: "No active tab" });
        const obj = (await chrome.storage.session.get(cacheKey(tab.id)))[cacheKey(tab.id)];
        return sendResponse({ ok: true, tabId: tab.id, last: obj || null, url: tab.url });
      }
    } catch (e) {
      return sendResponse({ ok: false, error: String(e) });
    }
  })();
  return true; // async
});
