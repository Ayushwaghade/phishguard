/**
 * PhishGuard AI — Background Service Worker (Manifest V3)
 * Listens for tab URL changes, sends URLs to backend for analysis,
 * updates badge, injects warning banners, and stores scan history.
 */

const API_URL = "http://localhost:8000/analyze";
const MAX_HISTORY = 500;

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
function updateBadge(tabId, riskLevel) {
  try {
    const config = BADGE_CONFIG[riskLevel] || BADGE_CONFIG.safe;
    chrome.action.setBadgeText({ text: config.text, tabId });
    chrome.action.setBadgeBackgroundColor({ color: config.color, tabId });
  } catch (e) {
    console.error("[PhishGuard] Badge update error:", e.message);
  }
}

/**
 * Save a scan result to history in chrome.storage.local.
 * Maintains a capped array of MAX_HISTORY entries, newest first.
 */
async function saveToHistory(result) {
  try {
    const data = await chrome.storage.local.get(["scanHistory", "scanStats"]);
    const history = data.scanHistory || [];
    const stats = data.scanStats || { total: 0, safe: 0, suspicious: 0, dangerous: 0 };

    // Build history entry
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

    // Prepend (newest first) and cap
    history.unshift(entry);
    if (history.length > MAX_HISTORY) {
      history.length = MAX_HISTORY;
    }

    // Update stats
    stats.total++;
    if (result.risk_level === "safe") stats.safe++;
    else if (result.risk_level === "suspicious") stats.suspicious++;
    else if (result.risk_level === "dangerous") stats.dangerous++;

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
    const riskLevel = result.risk_level;
    if (riskLevel === "safe") return;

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
 * This function runs INSIDE the web page context.
 * It creates a warning banner at the top of the page.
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
  const message = result.recommendation || "Proceed with caution";

  let reasonsText = "";
  if (result.reasons && result.reasons.length > 0) {
    reasonsText = result.reasons.join(" \u2022 ");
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
          Risk: ${result.risk_score}/100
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
 * Analyze a URL by calling the PhishGuard backend.
 */
async function analyzeUrl(url, tabId) {
  try {
    const response = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    if (!response.ok) {
      throw new Error(`Backend returned ${response.status}`);
    }

    const result = await response.json();

    // Store latest result for popup
    await chrome.storage.local.set({
      lastResult: {
        ...result,
        tabId: tabId,
        timestamp: Date.now(),
      },
    });

    // Save to scan history
    await saveToHistory(result);

    // Update badge with risk level
    updateBadge(tabId, result.risk_level);

    // Inject warning banner for suspicious/dangerous pages
    injectWarningBanner(tabId, result);

    console.log("[PhishGuard] Analysis complete:", result.risk_level, result.risk_score);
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

/**
 * Listen for messages from the popup to trigger analysis.
 * This centralizes all API calls through background.js.
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "analyzeUrl" && message.url) {
    analyzeUrl(message.url, message.tabId);
    sendResponse({ status: "analyzing" });
  }
  return true; // Keep channel open for async response
});

