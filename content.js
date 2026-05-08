// VirusTotal URL Guard v2.0 — Content Script
// Supports: Google, Bing, Yahoo, DuckDuckGo, Yandex

const PROCESSED = new Set();
let debounceTimer = null;

// ─── Engine-specific selectors ───
const ENGINES = {
  google: {
    test: () => location.hostname.includes('google.'),
    resultSelector: 'div.g, div[data-sokoban-container], div.tF2Cxc, div.MjjYud > div',
    linkSelector: 'a[href]:not([href^="#"])',
    citeSelector: 'cite, div.TbwUpd, span.VuuXrf',
    titleSelector: 'h3',
    extractUrl: (a) => {
      const href = a.href || '';
      if (href.includes('/url?')) {
        try { return new URL(href).searchParams.get('q') || href; } catch(_) {}
      }
      return href;
    }
  },
  bing: {
    test: () => location.hostname.includes('bing.com'),
    resultSelector: 'li.b_algo, div.b_algo',
    linkSelector: 'h2 a[href], a.tilk[href]',
    citeSelector: 'div.b_attribution cite, cite',
    titleSelector: 'h2',
    extractUrl: (a) => a.href || ''
  },
  yahoo: {
    test: () => location.hostname.includes('yahoo.com'),
    resultSelector: 'div[class*="algo"], li[class*="first"]',
    linkSelector: 'a.ac-algo[href], h3 a[href]',
    citeSelector: 'span.fz-ms, span[class*="url"]',
    titleSelector: 'h3',
    extractUrl: (a) => {
      // Yahoo wraps in redirect
      try {
        const u = new URL(a.href);
        return u.searchParams.get('RU') || a.href;
      } catch(_) { return a.href || ''; }
    }
  },
  duckduckgo: {
    test: () => location.hostname.includes('duckduckgo.com'),
    resultSelector: 'article[data-testid="result"], div.result',
    linkSelector: 'a[data-testid="result-title-a"], h2 a[href]',
    citeSelector: 'span[class*="url"], a[data-testid="result-extras-url-link"]',
    titleSelector: 'h2',
    extractUrl: (a) => a.href || ''
  },
  yandex: {
    test: () => location.hostname.includes('yandex.'),
    resultSelector: 'li.serp-item, div.serp-item',
    linkSelector: 'a.link_theme_outer[href], h2 a[href]',
    citeSelector: 'div.path, span.link__domain',
    titleSelector: 'h2',
    extractUrl: (a) => a.href || ''
  }
};

// ─── Detect current engine ───
function getEngine() {
  for (const [name, eng] of Object.entries(ENGINES)) {
    if (eng.test()) return { name, ...eng };
  }
  return null;
}

const ENGINE = getEngine();

// ─── Get search result links from current engine ───
function getResultLinks() {
  if (!ENGINE) return new Map();
  const links = new Map();

  document.querySelectorAll(ENGINE.resultSelector).forEach(container => {
    const anchors = container.querySelectorAll(ENGINE.linkSelector);
    anchors.forEach(anchor => {
      const url = ENGINE.extractUrl(anchor);
      if (!url || !url.startsWith('http')) return;
      // Skip the search engine's own links
      try {
        const parsed = new URL(url);
        const host = parsed.hostname;
        if (host.includes('google.') || host.includes('bing.com') ||
            host.includes('yahoo.com') || host.includes('duckduckgo.com') ||
            host.includes('yandex.')) return;
      } catch(_) { return; }

      if (!links.has(url)) links.set(url, { anchor, container });
    });
  });

  return links;
}

// ─── Create badge ───
function createBadge(result, url) {
  const badge = document.createElement('span');
  badge.className = 'vt-guard-badge';
  badge.dataset.vtUrl = url;

  if (result.error === 'no_api_key') {
    badge.className += ' vt-badge-unknown';
    badge.innerHTML = `<span class="vt-icon">🔑</span><span class="vt-text">Set API Key</span>`;
    return badge;
  }
  if (result.error) return null;

  if (result.status === 'dangerous') {
    badge.className += ' vt-badge-danger';
    badge.innerHTML = `<span class="vt-icon">⛔</span><span class="vt-text">DANGEROUS · ${result.malicious} engines</span>`;
    badge.title = `${result.malicious} security engines detected this URL as malicious!`;
  } else if (result.status === 'suspicious') {
    badge.className += ' vt-badge-warn';
    badge.innerHTML = `<span class="vt-icon">⚠️</span><span class="vt-text">Suspicious · ${result.malicious + result.suspicious} flags</span>`;
    badge.title = `This URL has suspicious reports`;
  } else if (result.status === 'safe') {
    badge.className += ' vt-badge-safe';
    badge.innerHTML = `<span class="vt-icon">✔</span><span class="vt-text">Safe · ${result.total} checked</span>`;
    badge.title = `No threats found by ${result.total} security engines`;
  } else if (result.pending) {
    badge.className += ' vt-badge-unknown';
    badge.innerHTML = `<span class="vt-icon">⏳</span><span class="vt-text">Scanning...</span>`;
  } else {
    badge.className += ' vt-badge-unknown';
    badge.innerHTML = `<span class="vt-icon">?</span><span class="vt-text">Unknown</span>`;
  }
  return badge;
}

// ─── Insert badge near the URL citation line ───
function insertBadge(badge, container, anchor) {
  if (!badge) return;
  // Remove any existing badge for this URL
  container.querySelectorAll('.vt-guard-badge').forEach(b => {
    if (b.dataset.vtUrl === badge.dataset.vtUrl) b.remove();
  });

  const cite = container.querySelector(ENGINE.citeSelector);
  if (cite) {
    cite.after(badge);
  } else {
    anchor.after(badge);
  }
}

// ─── Main scan function ───
async function scanResults() {
  if (!ENGINE) return;
  const links = getResultLinks();
  const toScan = [...links.keys()].filter(url => !PROCESSED.has(url));
  if (toScan.length === 0) return;

  // Show loading placeholders
  toScan.forEach(url => {
    const { anchor, container } = links.get(url);
    if (container.querySelector(`.vt-guard-badge[data-vt-url="${CSS.escape(url)}"]`)) return;
    const loading = document.createElement('span');
    loading.className = 'vt-guard-badge vt-badge-loading';
    loading.dataset.vtUrl = url;
    loading.innerHTML = `<span class="vt-icon vt-spin">◌</span><span class="vt-text">Checking...</span>`;
    insertBadge(loading, container, anchor);
  });

  // Batch check via background
  chrome.runtime.sendMessage({ type: 'CHECK_URLS_BATCH', urls: toScan }, (resultMap) => {
    if (!resultMap) return;
    const currentLinks = getResultLinks();

    toScan.forEach(url => {
      PROCESSED.add(url);
      const result = resultMap[url];
      if (!result) return;

      const entry = currentLinks.get(url);
      if (!entry) return;
      const { anchor, container } = entry;

      const badge = createBadge(result, url);
      insertBadge(badge, container, anchor);
    });
  });
}

// ─── Watch for dynamic content (Google loads results via JS) ───
const observer = new MutationObserver(() => {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(scanResults, 500);
});

observer.observe(document.body, { childList: true, subtree: true });

// Initial scan after page stabilizes
setTimeout(scanResults, 900);
