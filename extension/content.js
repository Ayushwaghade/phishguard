/**
 * PhishGuard AI — Content Script
 * Implements two layers of protection:
 * 1. Pre-Click Link Scanner: Displays a warning/info tooltip on link hover.
 * 2. Form Submission Interceptor: Intercepts form submit events on flagged pages.
 */

(function () {
  "use strict";

  function escapeHtml(str) {
    if (typeof str !== 'string') return String(str);
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
  }

  // ─── Pre-Click Link Scanner ─────────────────────────

  let hoverTimeout = null;
  let currentHoveredLink = null;
  let mouseX = 0;
  let mouseY = 0;

  let tooltipContainer = null;
  let tooltipBody = null;
  let tooltipShadow = null;

  // Track mouse coordinates to place the tooltip
  document.addEventListener("mousemove", (e) => {
    mouseX = e.clientX;
    mouseY = e.clientY;
    updateTooltipPosition();
  });

  // Listen for scroll to hide the tooltip
  document.addEventListener("scroll", hideTooltip, { passive: true });

  // Mouse over link
  document.addEventListener("mouseover", (e) => {
    const url = getLinkUrl(e.target);
    if (!url) return;

    if (currentHoveredLink === url) return;

    clearTimeout(hoverTimeout);
    hideTooltip();

    currentHoveredLink = url;

    hoverTimeout = setTimeout(() => {
      showTooltipLoading(url);

      chrome.runtime.sendMessage({ type: "scanLink", url: url }, (response) => {
        // Confirm user is still hovering over this specific link
        if (currentHoveredLink !== url) return;

        if (response && response.success && response.result) {
          showTooltipResult(response.result);
        } else {
          hideTooltip();
        }
      });
    }, 450); // 450ms debounce
  });

  // Mouse out of link
  document.addEventListener("mouseout", (e) => {
    const url = getLinkUrl(e.target);
    if (!url) return;

    if (currentHoveredLink === url) {
      clearTimeout(hoverTimeout);
      currentHoveredLink = null;
      hideTooltip();
    }
  });

  /**
   * Check if element is a valid link to scan.
   */
  function getLinkUrl(el) {
    const anchor = el.closest("a");
    if (!anchor) return null;
    const href = anchor.getAttribute("href");
    if (!href) return null;

    if (
      href.startsWith("#") ||
      href.startsWith("javascript:") ||
      href.startsWith("mailto:") ||
      href.startsWith("tel:")
    ) {
      return null;
    }

    try {
      const resolved = new URL(href, window.location.href);
      if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
        return null;
      }
      return resolved.href;
    } catch (e) {
      return null;
    }
  }

  /**
   * Position tooltip relative to viewport client coordinates.
   */
  function updateTooltipPosition() {
    if (!tooltipBody || !tooltipContainer || !tooltipBody.classList.contains("visible")) return;

    let left = mouseX + 15;
    let top = mouseY + 15;

    const vw = window.innerWidth;
    const vh = window.innerHeight;

    // Approximate size
    const tw = 260;
    const th = 85;

    if (left + tw > vw) {
      left = mouseX - tw - 15;
    }
    if (top + th > vh) {
      top = mouseY - th - 15;
    }

    tooltipBody.style.left = left + "px";
    tooltipBody.style.top = top + "px";
  }

  /**
   * Create Shadow DOM container for the tooltip to isolate styles.
   */
  function createTooltip() {
    if (tooltipContainer) return;

    tooltipContainer = document.createElement("div");
    tooltipContainer.id = "phishguard-tooltip-root";
    tooltipContainer.style.position = "fixed";
    tooltipContainer.style.pointerEvents = "none";
    tooltipContainer.style.zIndex = "2147483647";
    tooltipContainer.style.left = "0";
    tooltipContainer.style.top = "0";

    tooltipShadow = tooltipContainer.attachShadow({ mode: "open" });
    const shadow = tooltipShadow;

    const styles = `
      .pg-tooltip {
        position: fixed;
        background: rgba(18, 22, 30, 0.96);
        color: #ffffff;
        padding: 10px 14px;
        border-radius: 10px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        font-size: 12px;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.5);
        pointer-events: none;
        width: 260px;
        display: flex;
        flex-direction: column;
        gap: 6px;
        border: 1px solid rgba(255, 255, 255, 0.12);
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        opacity: 0;
        transform: scale(0.95);
        transition: opacity 0.15s cubic-bezier(0.4, 0, 0.2, 1), transform 0.15s cubic-bezier(0.4, 0, 0.2, 1);
        left: 0;
        top: 0;
      }
      .pg-tooltip.visible {
        opacity: 1;
        transform: scale(1);
      }
      .pg-tooltip-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
      }
      .pg-badge {
        font-weight: 800;
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        padding: 3px 8px;
        border-radius: 4px;
        color: #ffffff;
      }
      .pg-badge-safe { background: #2ECC71; }
      .pg-badge-suspicious { background: #F39C12; }
      .pg-badge-dangerous { background: #E74C3C; }
      
      .pg-score {
        font-weight: 700;
        font-size: 12px;
      }
      .pg-score-safe { color: #2ECC71; }
      .pg-score-suspicious { color: #F39C12; }
      .pg-score-dangerous { color: #E74C3C; }

      .pg-url {
        font-size: 10.5px;
        color: #90A4AE;
        word-break: break-all;
        font-family: monospace;
        margin-top: 2px;
      }
      .pg-reasons {
        font-size: 11px;
        color: #CFD8DC;
        line-height: 1.4;
        border-top: 1px solid rgba(255, 255, 255, 0.1);
        padding-top: 6px;
        margin-top: 2px;
      }
      .spinner {
        width: 12px;
        height: 12px;
        border: 2px solid rgba(255, 255, 255, 0.2);
        border-top-color: #ffffff;
        border-radius: 50%;
        animation: spin 0.6s linear infinite;
        display: inline-block;
      }
      @keyframes spin {
        to { transform: rotate(360deg); }
      }
      .loading-container {
        display: flex;
        align-items: center;
        gap: 8px;
        font-style: italic;
        color: #B0BEC5;
      }
    `;

    const markup = `
      <style>${styles}</style>
      <div class="pg-tooltip" id="tooltipBody">
        <div class="pg-tooltip-header">
          <span class="pg-badge pg-badge-safe" id="badge">Safe</span>
          <span class="pg-score" id="score">0 / 100</span>
        </div>
        <div class="pg-url" id="url">—</div>
        <div class="pg-reasons" id="reasons">—</div>
      </div>
    `;

    shadow.innerHTML = markup;
    document.body.appendChild(tooltipContainer);
    tooltipBody = shadow.getElementById("tooltipBody");
  }

  function showTooltipLoading(url) {
    createTooltip();

    const shadow = tooltipShadow;
    const badge = shadow.getElementById("badge");
    const score = shadow.getElementById("score");
    const urlEl = shadow.getElementById("url");
    const reasons = shadow.getElementById("reasons");

    let dispUrl = url;
    if (dispUrl.length > 35) dispUrl = dispUrl.substring(0, 35) + "...";

    urlEl.textContent = dispUrl;
    badge.style.display = "none";
    score.style.display = "none";
    reasons.innerHTML = `<div class="loading-container"><div class="spinner"></div>Scanning link safety...</div>`;

    tooltipBody.classList.add("visible");
    updateTooltipPosition();
  }

  function showTooltipResult(result) {
    createTooltip();

    const shadow = tooltipShadow;
    const badge = shadow.getElementById("badge");
    const score = shadow.getElementById("score");
    const urlEl = shadow.getElementById("url");
    const reasons = shadow.getElementById("reasons");

    badge.style.display = "inline-block";
    score.style.display = "inline-block";

    badge.className = "pg-badge pg-badge-" + result.risk_level;
    badge.textContent = result.risk_level;

    score.className = "pg-score pg-score-" + result.risk_level;
    score.textContent = result.risk_score + " / 100";

    let dispUrl = result.url || "";
    if (dispUrl.length > 35) dispUrl = dispUrl.substring(0, 35) + "...";
    urlEl.textContent = dispUrl;

    if (result.risk_level === "safe") {
      reasons.textContent = result.recommendation || "This link appears secure.";
    } else {
      let reasonText = "";
      if (result.reasons && result.reasons.length > 0) {
        reasonText = result.reasons[0];
      } else {
        reasonText = result.recommendation || "Flagged by AI analyzer.";
      }
      reasons.textContent = "⚠️ " + reasonText;
    }

    tooltipBody.classList.add("visible");
    updateTooltipPosition();
  }

  function hideTooltip() {
    if (tooltipBody) {
      tooltipBody.classList.remove("visible");
    }
  }


  // ─── Form Submission Interceptor ────────────────────

  let modalContainer = null;

  document.addEventListener("submit", (e) => {
    const form = e.target;
    
    // If submission is approved, proceed naturally
    if (form.dataset.phishguardApproved === "true") {
      return;
    }

    // Intercept form submission
    e.preventDefault();

    // Check backend status of current website via background worker
    chrome.runtime.sendMessage({
      type: "checkFormSubmission",
      url: window.location.href,
      domFeatures: getDomFeatures()
    }, (response) => {
      if (response && response.success && response.shouldBlock) {
        showBlockModal(form, response.result);
      } else {
        submitForm(form);
      }
    });
  }, true); // Capture phase to prevent listener bypasses

  function submitForm(form) {
    form.dataset.phishguardApproved = "true";
    form.submit();
  }

  function showBlockModal(form, result) {
    if (modalContainer) {
      modalContainer.remove();
    }

    modalContainer = document.createElement("div");
    modalContainer.id = "phishguard-modal-root";
    modalContainer.style.position = "fixed";
    modalContainer.style.inset = "0";
    modalContainer.style.zIndex = "2147483647";

    const shadow = modalContainer.attachShadow({ mode: "closed" });

    const styles = `
      .pg-modal-overlay {
        position: fixed;
        inset: 0;
        background: rgba(10, 10, 14, 0.92);
        display: flex;
        align-items: center;
        justify-content: center;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        backdrop-filter: blur(6px);
        -webkit-backdrop-filter: blur(6px);
        animation: pgFadeIn 0.25s ease;
      }
      @keyframes pgFadeIn {
        from { opacity: 0; }
        to { opacity: 1; }
      }
      .pg-modal-box {
        background: #151922;
        color: #ffffff;
        width: 90%;
        max-width: 460px;
        border-radius: 14px;
        padding: 30px;
        border: 1px solid rgba(231, 76, 60, 0.3);
        box-shadow: 0 16px 40px rgba(0, 0, 0, 0.6);
        display: flex;
        flex-direction: column;
        align-items: center;
        text-align: center;
        animation: pgScaleUp 0.25s cubic-bezier(0.34, 1.56, 0.64, 1);
      }
      @keyframes pgScaleUp {
        from { transform: scale(0.95); opacity: 0; }
        to { transform: scale(1); opacity: 1; }
      }
      .pg-modal-icon {
        font-size: 56px;
        margin-bottom: 16px;
        animation: pgPulse 2s ease-in-out infinite;
      }
      @keyframes pgPulse {
        0%, 100% { transform: scale(1); }
        50% { transform: scale(1.08); }
      }
      .pg-modal-title {
        font-size: 20px;
        font-weight: 800;
        color: #E74C3C;
        margin: 0 0 12px 0;
        text-transform: uppercase;
        letter-spacing: 0.5px;
      }
      .pg-modal-desc {
        font-size: 14px;
        color: #CFD8DC;
        line-height: 1.6;
        margin-bottom: 24px;
      }
      .pg-modal-url {
        font-family: monospace;
        background: rgba(231, 76, 60, 0.12);
        color: #FF8A80;
        padding: 6px 14px;
        border-radius: 6px;
        border: 1px dashed rgba(231, 76, 60, 0.35);
        word-break: break-all;
        margin: 8px 0;
        display: inline-block;
        font-size: 13px;
      }
      .pg-modal-actions {
        display: flex;
        gap: 12px;
        width: 100%;
      }
      .pg-btn {
        flex: 1;
        padding: 12px 18px;
        border-radius: 8px;
        font-size: 14px;
        font-weight: 700;
        cursor: pointer;
        font-family: inherit;
        transition: all 0.2s ease;
        border: none;
      }
      .pg-btn-cancel {
        background: #2ECC71;
        color: #ffffff;
      }
      .pg-btn-cancel:hover {
        background: #27AE60;
        transform: translateY(-1px);
        box-shadow: 0 4px 12px rgba(46, 204, 113, 0.3);
      }
      .pg-btn-proceed {
        background: transparent;
        color: #90A4AE;
        border: 1px solid #37474F;
      }
      .pg-btn-proceed:hover {
        color: #ffffff;
        background: rgba(255, 255, 255, 0.05);
      }
    `;

    const hostname = escapeHtml(window.location.hostname);
    let reasonsText = "";
    if (result.reasons && result.reasons.length > 0) {
      reasonsText = escapeHtml(result.reasons.join(" • "));
    } else {
      reasonsText = escapeHtml(result.recommendation || "Flagged by ML detection pipeline.");
    }

    const markup = `
      <style>${styles}</style>
      <div class="pg-modal-overlay">
        <div class="pg-modal-box">
          <div class="pg-modal-icon">⚠️</div>
          <h2 class="pg-modal-title">Data Submission Blocked</h2>
          <div class="pg-modal-desc">
            You are about to submit information to:<br>
            <div class="pg-modal-url">${hostname}</div><br>
            PhishGuard AI has classified this site as <strong style="color: #E74C3C;">${escapeHtml(result.risk_level.toUpperCase())}</strong> (Risk Score: ${escapeHtml(String(result.risk_score))}/100).<br><br>
            <span style="font-size: 12px; color: #FF8A80; font-weight: 600;">Reason: ${reasonsText}</span>
          </div>
          <div class="pg-modal-actions">
            <button class="pg-btn pg-btn-cancel" id="btnCancel">🚫 Cancel & Keep Safe</button>
            <button class="pg-btn pg-btn-proceed" id="btnProceed">Proceed Anyway</button>
          </div>
        </div>
      </div>
    `;

    shadow.innerHTML = markup;
    document.body.appendChild(modalContainer);

    shadow.getElementById("btnCancel").addEventListener("click", () => {
      modalContainer.remove();
      modalContainer = null;
    });

    shadow.getElementById("btnProceed").addEventListener("click", () => {
      modalContainer.remove();
      modalContainer = null;
      submitForm(form);
    });
  }

  // ─── DOM Features Extraction ────────────────────────
  function getDomFeatures() {
    let hasPassword = false;
    try {
      hasPassword = document.querySelector('input[type="password"]') !== null;
    } catch (e) {}

    let hasExternalForm = false;
    try {
      const forms = document.querySelectorAll('form');
      const currentOrigin = window.location.origin;
      for (let i = 0; i < forms.length; i++) {
        const action = forms[i].getAttribute('action');
        if (action) {
          try {
            const resolved = new URL(action, window.location.href);
            if (resolved.origin !== currentOrigin && !resolved.protocol.startsWith('javascript:')) {
              hasExternalForm = true;
              break;
            }
          } catch (e) {}
        }
      }
    } catch (e) {}

    let hasHiddenIframe = false;
    try {
      const iframes = document.querySelectorAll('iframe');
      for (let i = 0; i < iframes.length; i++) {
        const iframe = iframes[i];
        const style = window.getComputedStyle(iframe);
        const isZeroSize = iframe.width === '0' || iframe.height === '0' || style.width === '0px' || style.height === '0px';
        const isHidden = style.display === 'none' || style.visibility === 'hidden';
        if (isZeroSize || isHidden) {
          hasHiddenIframe = true;
          break;
        }
      }
    } catch (e) {}

    let isRightClickDisabled = false;
    try {
      if (document.oncontextmenu || document.body?.oncontextmenu) {
        isRightClickDisabled = true;
      }
      if (document.body) {
        const bodyStyle = window.getComputedStyle(document.body);
        if (bodyStyle.userSelect === 'none' || bodyStyle.webkitUserSelect === 'none') {
          isRightClickDisabled = true;
        }
      }
    } catch (e) {}

    return {
      has_password_field: hasPassword,
      has_external_form_action: hasExternalForm,
      has_hidden_iframe: hasHiddenIframe,
      is_right_click_disabled: isRightClickDisabled,
      page_title: document.title || ""
    };
  }

  // Listen for requests for DOM features
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === "getDomFeatures") {
      sendResponse(getDomFeatures());
    }
    return true;
  });
})();
