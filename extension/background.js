/**
 * PhishGuard AI — Background Service Worker (Manifest V3)
 * Supports 3 protection modes: Relaxed, Standard, Paranoid.
 * Listens for tab URL changes, sends URLs to backend for analysis,
 * updates badge, injects warning banners, and stores scan history.
 */

const API_BASE = "http://localhost:8000";
const API_URL = API_BASE + "/analyze";
const MAX_HISTORY = 500;
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const MAX_CACHE_SIZE = 200;

function escapeHtml(str) {
  if (typeof str !== 'string') return String(str);
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

// ─── Trusted Domains ─────────────────────────────────────────
// Fallback list used when the backend is unreachable.
// On startup, the canonical list is fetched from GET /trusted-domains
// so the backend remains the single source of truth.
let trustedDomains = [
  "google.com", "google.co.in", "googleapis.com", "gstatic.com",
  "youtube.com", "youtu.be", "ytimg.com",
  "microsoft.com", "live.com", "office.com", "office365.com",
  "outlook.com", "microsoftonline.com", "azure.com",
  "apple.com", "icloud.com",
  "amazon.com", "amazon.in", "amazonaws.com", "aws.amazon.com",
  "facebook.com", "fb.com", "instagram.com",
  "twitter.com", "x.com",
  "linkedin.com",
  "github.com", "githubusercontent.com",
  "stackoverflow.com", "stackexchange.com",
  "reddit.com",
  "wikipedia.org", "wikimedia.org",
  "cloudflare.com",
  "whatsapp.com", "whatsapp.net",
  "netflix.com",
  "paypal.com",
  "zoom.us",
  "dropbox.com",
  "notion.so",
  "figma.com",
  "sbi.co.in", "onlinesbi.sbi",
  "hdfcbank.com", "icicibank.com"
];

// Fetch the canonical trusted domains list from backend on startup
async function syncTrustedDomains() {
  try {
    const response = await fetch(API_BASE + "/trusted-domains", { method: "GET" });
    if (response.ok) {
      const data = await response.json();
      if (Array.isArray(data.domains) && data.domains.length > 0) {
        trustedDomains = data.domains;
        console.log("[PhishGuard] Synced", trustedDomains.length, "trusted domains from backend");
      }
    }
  } catch (e) {
    console.warn("[PhishGuard] Could not sync trusted domains, using fallback list");
  }
}

// Sync on service worker startup
syncTrustedDomains();

function isTrustedDomain(url) {
  try {
    const parsed = new URL(url);
    const hostname = parsed.hostname.toLowerCase();
    return trustedDomains.some(domain => hostname === domain || hostname.endsWith("." + domain));
  } catch (e) {
    return false;
  }
}

// ─── Scan Cache with TTL ─────────────────────────────────────
// Entries expire after CACHE_TTL_MS to avoid serving stale results
// for sites that may have been compromised after initial scan.
const scanCache = new Map();

function getCachedResult(url) {
  const entry = scanCache.get(url);
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL_MS) {
    scanCache.delete(url);
    return null;
  }
  return entry.result;
}

function setCachedResult(url, result) {
  // Evict oldest entry if cache is full
  if (scanCache.size >= MAX_CACHE_SIZE) {
    const oldestKey = scanCache.keys().next().value;
    scanCache.delete(oldestKey);
  }
  scanCache.set(url, { result, timestamp: Date.now() });
}

// Helper to fetch or read from cache / whitelist
async function scanUrlHelper(url, skipWhitelist = false, domFeatures = null) {
  if (!skipWhitelist && isTrustedDomain(url)) {
    console.log("[PhishGuard] [Whitelist] Skipping scan. Domain is whitelisted:", url);
    return {
      url: url,
      prediction: "legitimate",
      confidence: 99.0,
      risk_score: 0,
      risk_level: "safe",
      reasons: [],
      similar_to: null,
      safe_browsing_flagged: false,
      recommendation: "This site appears safe",
    };
  }

  const cached = getCachedResult(url);
  if (cached) {
    console.log("[PhishGuard] [Cache] HIT for:", url);
    return cached;
  }

  console.log("[PhishGuard] [Cache] MISS for:", url, "- Querying backend API...");
  const response = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      url,
      skip_whitelist: skipWhitelist,
      dom_features: domFeatures,
    }),
  });

  if (!response.ok) {
    throw new Error(`Backend returned ${response.status}`);
  }

  const result = await response.json();
  setCachedResult(url, result);
  return result;
}

// ─── Protection Mode Configuration ──────────────────────────

const MODE_CONFIG = {
  relaxed: {
    threshold: 75,
    useWhitelist: true,
    showBadge: false,
    injectWarning: "dangerous",     // Only inject on dangerous
    blockPage: false,
  },
  standard: {
    threshold: 50,
    useWhitelist: true,
    showBadge: true,
    injectWarning: "suspicious",    // Inject on suspicious + dangerous
    blockPage: false,
  },
  paranoid: {
    threshold: 30,
    useWhitelist: false,            // Scan everything, even google.com
    showBadge: true,
    injectWarning: "suspicious",    // Inject on suspicious + dangerous
    blockPage: true,                // Full-page block on dangerous
  },
};

const RISK_LEVELS_SEVERITY = { safe: 0, suspicious: 1, dangerous: 2 };

// URLs to skip analysis for
const SKIP_PATTERNS = [
  "chrome://",
  "chrome-extension://",
  "about:",
  "edge://",
  "brave://",
  "localhost",
  "127.0.0.1",
];

// Badge config by risk level
const BADGE_CONFIG = {
  safe: { text: "OK", color: "#2ECC71" },
  suspicious: { text: "WARN", color: "#F39C12" },
  dangerous: { text: "RISK", color: "#E74C3C" },
};

/**
 * Get current protection mode from storage.
 */
async function getMode() {
  try {
    const data = await chrome.storage.local.get("protectionMode");
    return data.protectionMode || "standard";
  } catch (e) {
    return "standard";
  }
}

/**
 * Check if a URL should be skipped from analysis.
 */
function shouldSkip(url) {
  if (!url) return true;
  const lower = url.toLowerCase();
  return SKIP_PATTERNS.some((pattern) => lower.includes(pattern));
}

/**
 * Update the extension badge icon with risk level.
 */
function updateBadge(tabId, riskLevel, mode) {
  try {
    const modeConfig = MODE_CONFIG[mode] || MODE_CONFIG.standard;

    if (!modeConfig.showBadge) {
      chrome.action.setBadgeText({ text: "", tabId });
      return;
    }

    const config = BADGE_CONFIG[riskLevel] || BADGE_CONFIG.safe;
    chrome.action.setBadgeText({ text: config.text, tabId });
    chrome.action.setBadgeBackgroundColor({ color: config.color, tabId });
  } catch (e) {
    console.error("[PhishGuard] Badge update error:", e.message);
  }
}

/**
 * Determine if a warning should be shown based on mode and risk level.
 */
function shouldShowWarning(riskLevel, riskScore, mode) {
  const modeConfig = MODE_CONFIG[mode] || MODE_CONFIG.standard;

  if (riskScore < modeConfig.threshold) return false;

  const minLevel = modeConfig.injectWarning;
  return RISK_LEVELS_SEVERITY[riskLevel] >= RISK_LEVELS_SEVERITY[minLevel];
}

/**
 * Save a scan result to history in chrome.storage.local.
 */
async function saveToHistory(result) {
  try {
    const data = await chrome.storage.local.get(["scanHistory"]);
    const history = data.scanHistory || [];

    const entry = {
      url: result.url,
      prediction: result.prediction,
      confidence: result.confidence,
      risk_score: result.risk_score,
      risk_level: result.risk_level,
      reasons: result.reasons || [],
      similar_to: result.similar_to || null,
      safe_browsing_flagged: result.safe_browsing_flagged || false,
      recommendation: result.recommendation || "",
      timestamp: Date.now(),
    };

    history.unshift(entry);
    if (history.length > MAX_HISTORY) {
      history.length = MAX_HISTORY;
    }

    // Derive stats from actual history to prevent desync
    const stats = { total: 0, safe: 0, suspicious: 0, dangerous: 0 };
    for (let i = 0; i < history.length; i++) {
      stats.total++;
      const level = history[i].risk_level;
      if (level === "safe") stats.safe++;
      else if (level === "suspicious") stats.suspicious++;
      else if (level === "dangerous") stats.dangerous++;
    }

    await chrome.storage.local.set({ scanHistory: history, scanStats: stats });
  } catch (e) {
    console.error("[PhishGuard] History save error:", e.message);
  }
}

/**
 * Inject a warning banner into dangerous/suspicious pages.
 */
function injectWarningBanner(tabId, result) {
  try {
    chrome.scripting.executeScript({
      target: { tabId },
      func: showWarningBanner,
      args: [result],
    }).catch((err) => {
      console.error("[PhishGuard] Script injection error:", err.message);
    });
  } catch (e) {
    console.error("[PhishGuard] Injection error:", e.message);
  }
}

/**
 * Inject a full-page blocker for paranoid mode on dangerous sites.
 */
function injectPageBlocker(tabId, result) {
  try {
    chrome.scripting.executeScript({
      target: { tabId },
      func: showPageBlocker,
      args: [result],
    }).catch((err) => {
      console.error("[PhishGuard] Page blocker injection error:", err.message);
    });
  } catch (e) {
    console.error("[PhishGuard] Page blocker error:", e.message);
  }
}

/**
 * This function runs INSIDE the web page context.
 * Creates a warning banner at the top of the page.
 */
function showWarningBanner(result) {
  if (document.getElementById("phishguard-warning-banner")) return;

  const isDangerous = result.risk_level === "dangerous";
  const banner = document.createElement("div");
  banner.id = "phishguard-warning-banner";

  const bgColor = isDangerous ? "#E74C3C" : "#F39C12";
  const title = isDangerous
    ? "PhishGuard AI: DANGEROUS SITE DETECTED"
    : "PhishGuard AI: SUSPICIOUS SITE DETECTED";
  const message = escapeHtml(result.recommendation || "Proceed with caution");

  let reasonsText = "";
  if (result.reasons && result.reasons.length > 0) {
    reasonsText = escapeHtml(result.reasons.join(" \u2022 "));
  }

  banner.innerHTML = `
    <div style="
      position: fixed; top: 0; left: 0; right: 0;
      z-index: 2147483647;
      background: ${bgColor}; color: #fff;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      box-shadow: 0 4px 20px rgba(0,0,0,0.3);
      animation: phishguardSlideDown 0.4s ease-out;
    " id="phishguard-banner-inner">
      <style>
        @keyframes phishguardSlideDown {
          from { transform: translateY(-100%); opacity: 0; }
          to   { transform: translateY(0); opacity: 1; }
        }
        @keyframes phishguardPulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.7; }
        }
      </style>
      <div style="
        max-width: 1200px; margin: 0 auto; padding: 12px 20px;
        display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
      ">
        <div style="font-size: 28px; flex-shrink: 0;
          ${isDangerous ? 'animation: phishguardPulse 1.5s ease-in-out infinite;' : ''}
        ">\u26A0</div>
        <div style="flex: 1; min-width: 200px;">
          <div style="font-weight: 700; font-size: 14px; letter-spacing: 0.5px;">${title}</div>
          <div style="font-size: 12px; opacity: 0.95; margin-top: 2px;">
            ${message}${reasonsText ? ' \u2014 ' + reasonsText : ''}
          </div>
        </div>
        <div style="background: rgba(0,0,0,0.2); border-radius: 20px; padding: 4px 14px;
          font-size: 13px; font-weight: 700; flex-shrink: 0;">
          Risk: ${escapeHtml(String(result.risk_score))}/100
        </div>
        <button onclick="
          document.getElementById('phishguard-warning-banner').remove();
          document.body.style.marginTop = document.body.dataset.phishguardOrigMargin || '0';
        " style="
          background: rgba(0,0,0,0.2); border: none; color: white;
          width: 28px; height: 28px; border-radius: 50%; font-size: 16px;
          cursor: pointer; display: flex; align-items: center; justify-content: center;
        " title="Dismiss warning">\u2715</button>
      </div>
    </div>
  `;

  document.body.appendChild(banner);
  const bannerHeight = banner.querySelector("#phishguard-banner-inner").offsetHeight;
  document.body.dataset.phishguardOrigMargin = document.body.style.marginTop || "0";
  document.body.style.marginTop = bannerHeight + "px";
}

/**
 * This function runs INSIDE the web page context.
 * Creates a full-page blocking overlay (paranoid mode).
 */
function showPageBlocker(result) {
  if (document.getElementById("phishguard-page-blocker")) return;

  const overlay = document.createElement("div");
  overlay.id = "phishguard-page-blocker";
  overlay.innerHTML = `
    <div style="
      position: fixed; inset: 0; z-index: 2147483647;
      background: rgba(15, 15, 20, 0.97);
      display: flex; align-items: center; justify-content: center;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      animation: phishguardBlockFade 0.3s ease;
    ">
      <style>
        @keyframes phishguardBlockFade {
          from { opacity: 0; }
          to   { opacity: 1; }
        }
        @keyframes phishguardBlockPulse {
          0%, 100% { transform: scale(1); }
          50% { transform: scale(1.05); }
        }
      </style>
      <div style="text-align: center; color: #fff; max-width: 480px; padding: 40px;">
        <div style="
          font-size: 64px; margin-bottom: 20px;
          animation: phishguardBlockPulse 2s ease-in-out infinite;
        ">\u26D4</div>
        <h1 style="font-size: 24px; font-weight: 800; margin-bottom: 8px; color: #E74C3C;">
          DANGEROUS SITE BLOCKED
        </h1>
        <p style="font-size: 14px; color: #aaa; margin-bottom: 24px; line-height: 1.6;">
          PhishGuard AI has detected this site as dangerous with a risk score of
          <strong style="color: #E74C3C;">${escapeHtml(String(result.risk_score))}/100</strong>.
          ${result.reasons && result.reasons.length > 0
            ? '<br><br>' + escapeHtml(result.reasons.join(' \u2022 '))
            : ''}
        </p>
        <div style="display: flex; gap: 12px; justify-content: center; flex-wrap: wrap;">
          <button onclick="history.back()" style="
            padding: 12px 28px; border-radius: 8px; font-size: 14px; font-weight: 700;
            background: #2ECC71; color: #fff; border: none; cursor: pointer;
            font-family: inherit;
          ">\u2190 Go Back (Safe)</button>
          <button onclick="document.getElementById('phishguard-page-blocker').remove()" style="
            padding: 12px 28px; border-radius: 8px; font-size: 14px; font-weight: 600;
            background: transparent; color: #666; border: 1px solid #444; cursor: pointer;
            font-family: inherit;
          ">Continue Anyway</button>
        </div>
      </div>
    </div>
  `;

  document.body.appendChild(overlay);
}

/**
 * Analyze a URL by calling the PhishGuard backend.
 * Mode-aware: adjusts behavior based on protection mode.
 */
async function analyzeUrl(url, tabId) {
  try {
    const mode = await getMode();
    const modeConfig = MODE_CONFIG[mode] || MODE_CONFIG.standard;
    console.log(`[PhishGuard] [Scan] Initiating analysis for: ${url} (Tab ID: ${tabId}, Mode: ${mode})`);

    // Try to get DOM features from the tab's content script
    let domFeatures = null;
    if (tabId) {
      try {
        console.log(`[PhishGuard] [Scan] Requesting DOM features from Content Script for tab ${tabId}...`);
        domFeatures = await Promise.race([
          chrome.tabs.sendMessage(tabId, { type: "getDomFeatures" }),
          new Promise((_, reject) => setTimeout(() => reject(new Error("Timeout")), 1000))
        ]);
        console.log("[PhishGuard] [Scan] Received DOM features:", domFeatures);
      } catch (err) {
        console.log("[PhishGuard] Could not retrieve DOM features from tab:", err.message);
      }
    }

    const result = await scanUrlHelper(url, !modeConfig.useWhitelist, domFeatures);

    console.log(`[PhishGuard] [Scan] Result for ${url}: Level=${result.risk_level}, Score=${result.risk_score}`);
    if (result.reasons && result.reasons.length > 0) {
      console.log("[PhishGuard] [Scan] Warning Reasons:", result.reasons);
    }

    // Store latest result for popup (include mode info)
    await chrome.storage.local.set({
      lastResult: {
        ...result,
        tabId: tabId,
        timestamp: Date.now(),
      },
    });

    // Save to scan history
    await saveToHistory(result);

    // Update badge (mode-aware)
    updateBadge(tabId, result.risk_level, mode);

    // Inject warnings based on mode thresholds
    if (shouldShowWarning(result.risk_level, result.risk_score, mode)) {
      injectWarningBanner(tabId, result);

      // Paranoid mode: block page on dangerous sites
      if (modeConfig.blockPage && result.risk_level === "dangerous") {
        injectPageBlocker(tabId, result);
      }
    }

    console.log(`[PhishGuard] [${mode}] Analysis complete:`, result.risk_level, result.risk_score);
  } catch (error) {
    console.error("[PhishGuard] Backend error:", error.message);

    await chrome.storage.local.set({
      lastResult: {
        error: "Backend unreachable",
        url: url,
        tabId: tabId,
        timestamp: Date.now(),
      },
    });
  }
}

/**
 * Listen for tab URL changes.
 */
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  try {
    if (changeInfo.status !== "complete") return;

    const url = tab.url;
    if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) return;
    if (shouldSkip(url)) return;

    console.log("[PhishGuard] Analyzing:", url);
    analyzeUrl(url, tabId);
  } catch (error) {
    console.error("[PhishGuard] Listener error:", error.message);
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "analyzeUrl" && message.url) {
    console.log("[PhishGuard] [Message] Received analyzeUrl request from popup for:", message.url);
    if (message.forceFresh) {
      scanCache.delete(message.url);
      console.log("[PhishGuard] [Cache] Evicted cached URL for fresh scan:", message.url);
    }
    analyzeUrl(message.url, message.tabId);
    sendResponse({ status: "analyzing" });
  } else if (message.type === "scanLink" && message.url) {
    console.log("[PhishGuard] [Message] Received scanLink hover request for link:", message.url);
    getMode()
      .then((mode) => {
        const modeConfig = MODE_CONFIG[mode] || MODE_CONFIG.standard;
        return scanUrlHelper(message.url, !modeConfig.useWhitelist);
      })
      .then((result) => {
        sendResponse({ success: true, result });
      })
      .catch((err) => {
        sendResponse({ success: false, error: err.message });
      });
    return true; // Keep channel open for async response
  } else if (message.type === "checkFormSubmission" && message.url) {
    console.log("[PhishGuard] [Form Interceptor] Intercepted submit attempt on page:", message.url);
    console.log("[PhishGuard] [Form Interceptor] DOM features sent by page:", message.domFeatures);
    getMode()
      .then((mode) => {
        const modeConfig = MODE_CONFIG[mode] || MODE_CONFIG.standard;
        return scanUrlHelper(message.url, !modeConfig.useWhitelist, message.domFeatures)
          .then((result) => {
            let shouldBlock = false;
            if (mode === "standard") {
              shouldBlock = (result.risk_level === "dangerous");
            } else if (mode === "paranoid") {
              shouldBlock = (result.risk_level === "dangerous" || result.risk_level === "suspicious");
            }
            console.log(`[PhishGuard] [Form Interceptor] Decision - ShouldBlock: ${shouldBlock}, Risk Level: ${result.risk_level}`);
            sendResponse({ success: true, shouldBlock, result });
          });
      })
      .catch((err) => {
        sendResponse({ success: false, error: err.message });
      });
    return true; // Keep channel open for async response
  }
  return true;
});
