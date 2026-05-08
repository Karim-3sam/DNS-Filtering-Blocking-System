// VirusTotal URL Guard v2.0 — Ad Guard
// Intercepts clicks on ad/sponsored links, scans via VT, blocks if dangerous

(function() {
  'use strict';

  // ─── Ad selectors — catches most ad formats across the web ───
  const AD_SELECTORS = [
    // Google Ads
    '[data-text-ad]', 'div[id^="tads"] a', 'div[id^="bottomads"] a',
    'div.ads-ad a', 'li.ads-ad a', 'div[aria-label="Ads"] a',
    // Generic ad containers
    '[class*="adsbygoogle"]', '[id*="google_ads"]', '[class*="advertisement"] a',
    '[class*="ad-container"] a', '[class*="ad-wrapper"] a', '[class*="ad-slot"] a',
    '[class*="ad-unit"] a', '[class*="sponsored"] a', '[data-ad] a',
    '[data-adunit] a', '[data-ad-slot] a', '[aria-label*="dvertisement"] a',
    '[aria-label*="ponsored"] a',
    // iframes with ads (we handle the container)
    'ins.adsbygoogle',
  ];

  // URLs that are safe to click without scanning (major trusted domains)
  const TRUSTED_DOMAINS = [
    'google.com', 'google.com.eg', 'youtube.com', 'facebook.com',
    'twitter.com', 'x.com', 'instagram.com', 'linkedin.com',
    'microsoft.com', 'apple.com', 'amazon.com', 'wikipedia.org',
    'github.com', 'stackoverflow.com'
  ];

  function isTrusted(url) {
    try {
      const host = new URL(url).hostname.replace(/^www\./, '');
      return TRUSTED_DOMAINS.some(d => host === d || host.endsWith('.' + d));
    } catch(_) { return false; }
  }

  // ─── Create blocking overlay on a suspicious/unknown ad ───
  function createOverlay(element, status) {
    if (element.dataset.vtOverlayed) return;
    element.dataset.vtOverlayed = '1';

    const rect = element.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return;

    // Make the element itself non-clickable
    const originalPointerEvents = element.style.pointerEvents;
    const originalPosition = element.style.position || getComputedStyle(element).position;

    if (status === 'blocked') {
      element.style.pointerEvents = 'none';
      element.style.opacity = '0.4';
      element.style.filter = 'grayscale(80%)';
      element.title = '⛔ VirusTotal Guard: Dangerous ad link blocked';

      // Add a warning ribbon
      const ribbon = document.createElement('div');
      ribbon.className = 'vt-ad-blocked-ribbon';
      ribbon.textContent = '⛔ BLOCKED BY VT GUARD';
      ribbon.title = 'This ad was flagged as dangerous by VirusTotal';

      if (originalPosition === 'static') element.style.position = 'relative';
      element.appendChild(ribbon);
    }
  }

  // ─── Show scan toast notification ───
  let toastEl = null;
  function showToast(msg, type = 'info', duration = 3000) {
    if (!toastEl) {
      toastEl = document.createElement('div');
      toastEl.id = 'vt-ad-toast';
      document.body.appendChild(toastEl);
    }
    toastEl.textContent = msg;
    toastEl.className = `vt-ad-toast-${type}`;
    toastEl.style.display = 'flex';
    toastEl.style.opacity = '1';

    clearTimeout(toastEl._timer);
    toastEl._timer = setTimeout(() => {
      if (toastEl) toastEl.style.opacity = '0';
    }, duration);
  }

  // ─── Show blocking modal ───
  function showBlockModal(url, result, originalClick) {
    // Remove existing modal
    document.getElementById('vt-block-modal')?.remove();

    const modal = document.createElement('div');
    modal.id = 'vt-block-modal';
    modal.innerHTML = `
      <div class="vt-modal-backdrop"></div>
      <div class="vt-modal-box">
        <div class="vt-modal-icon">⛔</div>
        <div class="vt-modal-badge">DANGEROUS AD LINK</div>
        <h2 class="vt-modal-title">This ad leads to a dangerous site</h2>
        <p class="vt-modal-desc">
          VirusTotal detected <strong>${result.malicious}</strong> security engine(s) flagging this link as malicious.
          Clicking it may expose you to malware or phishing.
        </p>
        <div class="vt-modal-url">${url.length > 80 ? url.substring(0, 77) + '...' : url}</div>
        <div class="vt-modal-stats">
          <div class="vt-mstat vt-mstat-danger"><span>${result.malicious}</span><small>Malicious</small></div>
          <div class="vt-mstat vt-mstat-warn"><span>${result.suspicious}</span><small>Suspicious</small></div>
          <div class="vt-mstat vt-mstat-safe"><span>${result.harmless}</span><small>Harmless</small></div>
          <div class="vt-mstat"><span>${result.total}</span><small>Total</small></div>
        </div>
        <div class="vt-modal-btns">
          <button class="vt-modal-back" id="vtModalBack">✅ Keep me safe</button>
          <button class="vt-modal-proceed" id="vtModalProceed">I understand, continue anyway</button>
        </div>
        <div class="vt-modal-footer">Protected by VirusTotal URL Guard</div>
      </div>
    `;
    document.body.appendChild(modal);
    requestAnimationFrame(() => modal.classList.add('vt-modal-visible'));

    document.getElementById('vtModalBack').addEventListener('click', () => {
      modal.classList.remove('vt-modal-visible');
      setTimeout(() => modal.remove(), 300);
    });

    document.getElementById('vtModalProceed').addEventListener('click', () => {
      modal.remove();
      window.open(url, '_blank', 'noopener');
    });

    modal.querySelector('.vt-modal-backdrop').addEventListener('click', () => {
      modal.classList.remove('vt-modal-visible');
      setTimeout(() => modal.remove(), 300);
    });
  }

  // ─── Intercept a click on a potential ad link ───
  function interceptClick(e) {
    const anchor = e.target.closest('a[href]');
    if (!anchor) return;

    const url = anchor.href;
    if (!url || !url.startsWith('http')) return;
    if (isTrusted(url)) return;

    // Only intercept if this anchor is inside an ad container
    const isAd = AD_SELECTORS.some(sel => {
      try { return anchor.closest(sel) !== null || anchor.matches(sel); }
      catch(_) { return false; }
    });

    if (!isAd) return;

    // Stop the click immediately
    e.preventDefault();
    e.stopImmediatePropagation();

    showToast('🔍 VT Guard: Scanning ad link...', 'scanning', 8000);

    chrome.runtime.sendMessage({ type: 'CHECK_URL', url }, (result) => {
      if (!result || result.error) {
        // On error (no API key, network issue) — allow navigation
        showToast('⚠️ VT Guard: Could not scan, proceeding...', 'warn', 2500);
        window.open(url, '_blank', 'noopener');
        return;
      }

      if (result.status === 'dangerous') {
        showToast('⛔ VT Guard: DANGEROUS ad link blocked!', 'danger', 5000);
        showBlockModal(url, result, e);
        // Also visually mark the ad element
        const adContainer = AD_SELECTORS.reduce((found, sel) => {
          return found || anchor.closest(sel);
        }, null);
        if (adContainer) createOverlay(adContainer, 'blocked');
      } else if (result.status === 'suspicious') {
        showToast(`⚠️ VT Guard: Suspicious ad (${result.suspicious} flags) — opening in new tab`, 'warn', 4000);
        window.open(url, '_blank', 'noopener');
      } else {
        // Safe — proceed normally
        showToast('✅ VT Guard: Ad link is clean', 'safe', 2000);
        window.open(url, '_blank', 'noopener');
      }
    });
  }

  // ─── Block iframe ad clicks (popunders) ───
  function neutralizeAdIframes() {
    document.querySelectorAll('ins.adsbygoogle, iframe[src*="doubleclick"], iframe[src*="googlesyndication"], iframe[id*="aswift"]').forEach(frame => {
      if (frame.dataset.vtNeutralized) return;
      frame.dataset.vtNeutralized = '1';

      // Wrap in a click interceptor div
      const wrapper = document.createElement('div');
      wrapper.style.cssText = `
        position: relative;
        display: inline-block;
        width: ${frame.offsetWidth || '100%'}px;
        height: ${frame.offsetHeight || '100%'}px;
      `;

      const shield = document.createElement('div');
      shield.className = 'vt-iframe-shield';
      shield.title = 'VirusTotal Guard: Ad click will be scanned before navigation';

      frame.parentNode.insertBefore(wrapper, frame);
      wrapper.appendChild(frame);
      wrapper.appendChild(shield);

      shield.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        showToast('🔍 VT Guard: Ad iframe click intercepted — use keyboard or direct URL', 'warn', 3000);
      });
    });
  }

  // ─── Init ───
  document.addEventListener('click', interceptClick, true);

  // Neutralize iframes after page loads
  const iframeObserver = new MutationObserver(() => {
    neutralizeAdIframes();
  });
  iframeObserver.observe(document.body, { childList: true, subtree: true });

  setTimeout(neutralizeAdIframes, 1500);

})();
