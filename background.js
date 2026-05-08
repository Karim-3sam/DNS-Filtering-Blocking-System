// VirusTotal URL Guard - Background Service Worker
// Handles: API calls, tab navigation interception, caching

const VT_API_BASE = "https://www.virustotal.com/api/v3";
const CACHE_DURATION = 30 * 60 * 1000; // 30 minutes cache
const urlCache = new Map();

// ─── Utility: Base64url encode a URL (VirusTotal requirement) ───
function encodeUrl(url) {
  return btoa(url).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

// ─── Get API key from storage ───
async function getApiKey() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['vtApiKey'], (result) => {
      resolve(result.vtApiKey || null);
    });
  });
}

// ─── Check URL against VirusTotal ───
async function checkUrl(url) {
  const apiKey = await getApiKey();
  if (!apiKey) return { error: "no_api_key" };

  // Strip fragments and clean up
  try {
    const cleanUrl = new URL(url);
    cleanUrl.hash = '';
    url = cleanUrl.href;
  } catch (_) {
    return { error: "invalid_url" };
  }

  // Check cache
  const cached = urlCache.get(url);
  if (cached && Date.now() - cached.timestamp < CACHE_DURATION) {
    return cached.data;
  }

  try {
    const encodedUrl = encodeUrl(url);
    const response = await fetch(`${VT_API_BASE}/urls/${encodedUrl}`, {
      headers: {
        "x-apikey": apiKey,
        "Accept": "application/json"
      }
    });

    if (response.status === 404) {
      // URL not in VT database — submit it for scanning
      const submitRes = await submitUrl(url, apiKey);
      return submitRes;
    }

    if (!response.ok) {
      if (response.status === 401) return { error: "invalid_api_key" };
      if (response.status === 429) return { error: "rate_limit" };
      return { error: `api_error_${response.status}` };
    }

    const data = await response.json();
    const result = parseVtResponse(data);

    urlCache.set(url, { data: result, timestamp: Date.now() });
    return result;

  } catch (err) {
    return { error: "network_error" };
  }
}

// ─── Submit new URL for scanning ───
async function submitUrl(url, apiKey) {
  try {
    const formData = new URLSearchParams();
    formData.append('url', url);

    const res = await fetch(`${VT_API_BASE}/urls`, {
      method: 'POST',
      headers: {
        "x-apikey": apiKey,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: formData.toString()
    });

    if (!res.ok) return { error: "submit_failed" };
    // Return as unknown — analysis still pending
    return { status: "unknown", malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total: 0, pending: true };
  } catch (_) {
    return { error: "network_error" };
  }
}

// ─── Parse VirusTotal API response ───
function parseVtResponse(data) {
  const stats = data?.data?.attributes?.last_analysis_stats;
  const url = data?.data?.attributes?.url || "";

  if (!stats) return { status: "unknown", malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total: 0 };

  const malicious = stats.malicious || 0;
  const suspicious = stats.suspicious || 0;
  const harmless = stats.harmless || 0;
  const undetected = stats.undetected || 0;
  const total = malicious + suspicious + harmless + undetected;

  let status = "safe";
  if (malicious >= 3) status = "dangerous";
  else if (malicious >= 1 || suspicious >= 3) status = "suspicious";

  return { status, malicious, suspicious, harmless, undetected, total, url };
}

// ─── Listen for messages from content script / popup ───
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "CHECK_URL") {
    checkUrl(message.url).then(sendResponse);
    return true; // Keep channel open for async response
  }

  if (message.type === "CHECK_URLS_BATCH") {
    const promises = message.urls.map(url => checkUrl(url));
    Promise.all(promises).then(results => {
      const map = {};
      message.urls.forEach((url, i) => { map[url] = results[i]; });
      sendResponse(map);
    });
    return true;
  }

  if (message.type === "GET_API_KEY") {
    getApiKey().then(key => sendResponse({ key }));
    return true;
  }
});

// ─── Intercept tab navigation — warn before entering dangerous sites ───
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return; // Main frame only

  const url = details.url;
  if (!url.startsWith('http')) return;

  // Skip internal/local
  try {
    const parsed = new URL(url);
    if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') return;
    if (parsed.hostname.endsWith('.google.com')) return; // Don't block Google searches
  } catch (_) { return; }

  const apiKey = await getApiKey();
  if (!apiKey) return;

  const result = await checkUrl(url);

  if (result.status === "dangerous") {
    // Store warning data for the warning page to read
    chrome.storage.local.set({
      [`warn_${details.tabId}`]: {
        url: url,
        result: result,
        timestamp: Date.now()
      }
    });

    // Redirect to warning page
    chrome.tabs.update(details.tabId, {
      url: chrome.runtime.getURL(`warning.html?url=${encodeURIComponent(url)}&tab=${details.tabId}`)
    });
  }
});
