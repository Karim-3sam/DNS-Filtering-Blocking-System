// VirusTotal URL Guard - Popup Script

const apiKeyInput = document.getElementById('apiKeyInput');
const saveKeyBtn  = document.getElementById('saveKeyBtn');
const urlInput    = document.getElementById('urlInput');
const checkBtn    = document.getElementById('checkBtn');
const clearBtn    = document.getElementById('clearBtn');
const resultCard  = document.getElementById('resultCard');
const resultIcon  = document.getElementById('resultIcon');
const resultTitle = document.getElementById('resultTitle');
const resultUrl   = document.getElementById('resultUrl');
const statsRow    = document.getElementById('statsRow');
const loadingBar  = document.getElementById('loadingBar');
const statusDot   = document.getElementById('statusDot');
const apiStatus   = document.getElementById('apiStatus');
const toast       = document.getElementById('toast');

// ─── Load saved API key on open ───
chrome.storage.local.get(['vtApiKey'], ({ vtApiKey }) => {
  if (vtApiKey) {
    apiKeyInput.value = vtApiKey;
    setApiStatus(true);
  } else {
    setApiStatus(false);
  }
});

// ─── Save API key ───
saveKeyBtn.addEventListener('click', () => {
  const key = apiKeyInput.value.trim();
  if (!key) {
    showToast('⚠ Please enter an API key');
    return;
  }
  chrome.storage.local.set({ vtApiKey: key }, () => {
    setApiStatus(true);
    showToast('✓ API key saved!');
  });
});

// ─── Clear URL input ───
clearBtn.addEventListener('click', () => {
  urlInput.value = '';
  hideResult();
  urlInput.focus();
});

// ─── Check URL on Enter key ───
urlInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') checkBtn.click();
});

// ─── Check URL button ───
checkBtn.addEventListener('click', async () => {
  let url = urlInput.value.trim();
  if (!url) {
    showToast('↑ Enter a URL to scan');
    return;
  }

  // Auto-add https if missing
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    url = 'https://' + url;
    urlInput.value = url;
  }

  // Validate URL
  try { new URL(url); } catch (_) {
    showToast('❌ Invalid URL format');
    return;
  }

  setLoading(true);
  hideResult();

  chrome.runtime.sendMessage({ type: 'CHECK_URL', url }, (result) => {
    setLoading(false);

    if (!result) {
      showResult('info', '?', 'Error', url, null);
      return;
    }

    if (result.error) {
      const errMessages = {
        no_api_key:      { icon: '🔑', title: 'No API Key Set', cls: 'info' },
        invalid_api_key: { icon: '🔑', title: 'Invalid API Key', cls: 'info' },
        rate_limit:      { icon: '⏱', title: 'Rate Limit Reached', cls: 'info' },
        network_error:   { icon: '📡', title: 'Network Error', cls: 'info' },
        invalid_url:     { icon: '⚠', title: 'Invalid URL', cls: 'info' },
        submit_failed:   { icon: '⚠', title: 'Submission Failed', cls: 'info' },
      };
      const msg = errMessages[result.error] || { icon: '?', title: 'Unknown Error', cls: 'info' };
      showResult(msg.cls, msg.icon, msg.title, url, null);
      return;
    }

    if (result.pending) {
      showResult('info', '⏳', 'Scanning... Check back soon', url, result);
      return;
    }

    const configs = {
      dangerous:  { cls: 'danger',  icon: '🚨', title: 'DANGEROUS — Do NOT visit!' },
      suspicious: { cls: 'warning', icon: '⚠️',  title: 'Suspicious — Proceed with caution' },
      safe:       { cls: 'safe',    icon: '✅',  title: 'Clean — No threats detected' },
    };

    const cfg = configs[result.status] || { cls: 'info', icon: '❓', title: 'Unknown Status' };
    showResult(cfg.cls, cfg.icon, cfg.title, url, result);
  });
});

// ─── Show/hide result card ───
function showResult(cls, icon, title, url, stats) {
  resultCard.className = `result-card visible ${cls}`;
  resultIcon.textContent = icon;
  resultTitle.textContent = title;

  // Truncate URL for display
  const displayUrl = url.length > 55 ? url.substring(0, 52) + '...' : url;
  resultUrl.textContent = displayUrl;
  resultUrl.title = url;

  statsRow.innerHTML = '';
  if (stats && typeof stats.total === 'number') {
    const boxes = [
      { num: stats.malicious,  label: 'Malicious',  cls: 'danger-stat' },
      { num: stats.suspicious, label: 'Suspicious',  cls: 'warn-stat' },
      { num: stats.harmless,   label: 'Harmless',    cls: 'safe-stat' },
      { num: stats.total,      label: 'Total',       cls: 'muted-stat' },
    ];
    boxes.forEach(b => {
      const box = document.createElement('div');
      box.className = `stat-box ${b.cls}`;
      box.innerHTML = `<div class="stat-num">${b.num}</div><div class="stat-label">${b.label}</div>`;
      statsRow.appendChild(box);
    });
  }
}

function hideResult() {
  resultCard.className = 'result-card';
}

// ─── Loading state ───
function setLoading(active) {
  loadingBar.className = 'loading-bar' + (active ? ' active' : '');
  checkBtn.disabled = active;
  checkBtn.textContent = active ? '⏳ Scanning...' : '🔍 Scan URL';
}

// ─── API status indicator ───
function setApiStatus(hasKey) {
  statusDot.className = 'status-dot' + (hasKey ? '' : ' off');
  apiStatus.className = 'api-status' + (hasKey ? ' ok' : ' no-key');
  apiStatus.textContent = hasKey ? 'API Connected' : 'No API Key';
}

// ─── Toast notification ───
function showToast(msg) {
  toast.textContent = msg;
  toast.classList.add('show');
  setTimeout(() => toast.classList.remove('show'), 2200);
}

// ─── Pre-fill current tab URL ───
chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const tab = tabs[0];
  if (tab?.url && tab.url.startsWith('http')) {
    urlInput.value = tab.url;
  }
});
