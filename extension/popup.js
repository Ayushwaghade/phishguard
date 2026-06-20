/**
 * PhishGuard AI — Popup Script
 * Reads analysis results from chrome.storage and renders the UI.
 */

(function () {
  "use strict";

  // ─── DOM References ────────────────────────────────

  const stateLoading   = document.getElementById("stateLoading");
  const stateError     = document.getElementById("stateError");
  const stateResult    = document.getElementById("stateResult");
  const errorTitle     = document.getElementById("errorTitle");
  const errorSubtext   = document.getElementById("errorSubtext");
  const headerBadge    = document.getElementById("headerBadge");
  const contentArea    = document.getElementById("contentArea");

  // Result elements
  const statusSection      = document.getElementById("statusSection");
  const statusIcon         = document.getElementById("statusIcon");
  const statusLabel        = document.getElementById("statusLabel");
  const statusPrediction   = document.getElementById("statusPrediction");
  const confidenceBadge    = document.getElementById("confidenceBadge");
  const riskValue          = document.getElementById("riskValue");
  const progressFill       = document.getElementById("progressFill");
  const urlValue           = document.getElementById("urlValue");
  const reasonsSection     = document.getElementById("reasonsSection");
  const reasonsList        = document.getElementById("reasonsList");
  const similarSection     = document.getElementById("similarSection");
  const similarValue       = document.getElementById("similarValue");
  const sbIcon             = document.getElementById("sbIcon");
  const sbStatus           = document.getElementById("sbStatus");
  const recommendationText = document.getElementById("recommendationText");

  // ─── Status Config ─────────────────────────────────

  const STATUS_CONFIG = {
    safe: {
      icon: "\u2713",
      label: "SAFE",
      badgeText: "SAFE",
      cssClass: "status-safe",
    },
    suspicious: {
      icon: "!",
      label: "SUSPICIOUS",
      badgeText: "WARN",
      cssClass: "status-suspicious",
    },
    dangerous: {
      icon: "\u2716",
      label: "DANGEROUS",
      badgeText: "RISK",
      cssClass: "status-dangerous",
    },
  };

  // ─── Helpers ───────────────────────────────────────

  function truncateUrl(url, max) {
    if (!url) return "—";
    max = max || 45;
    return url.length > max ? url.substring(0, max) + "..." : url;
  }

  function showState(stateName) {
    stateLoading.classList.add("hidden");
    stateError.classList.add("hidden");
    stateResult.classList.add("hidden");

    if (stateName === "loading") stateLoading.classList.remove("hidden");
    if (stateName === "error")   stateError.classList.remove("hidden");
    if (stateName === "result")  stateResult.classList.remove("hidden");
  }

  function clearStatusClasses() {
    contentArea.classList.remove("status-safe", "status-suspicious", "status-dangerous");
  }

  // ─── Render Result ─────────────────────────────────

  function renderResult(data) {
    try {
      var riskLevel = data.risk_level || "safe";
      var config = STATUS_CONFIG[riskLevel] || STATUS_CONFIG.safe;

      // Apply status class to content area (drives all color theming)
      clearStatusClasses();
      contentArea.classList.add(config.cssClass);

      // Header badge
      headerBadge.textContent = config.badgeText;

      // Status section
      statusIcon.textContent = config.icon;
      statusLabel.textContent = config.label;
      statusPrediction.textContent = "Prediction: " + (data.prediction || "unknown");
      confidenceBadge.textContent = (data.confidence || 0).toFixed(1) + "%";

      // Risk score
      var score = data.risk_score || 0;
      riskValue.textContent = score + " / 100";

      // Animate progress bar after a short delay
      setTimeout(function () {
        progressFill.style.width = score + "%";
      }, 100);

      // URL
      urlValue.textContent = truncateUrl(data.url);

      // Reasons
      var reasons = data.reasons || [];
      if (reasons.length > 0) {
        reasonsSection.classList.remove("hidden");
        reasonsList.innerHTML = "";
        reasons.forEach(function (reason) {
          var li = document.createElement("li");
          li.textContent = reason;
          reasonsList.appendChild(li);
        });
      } else {
        reasonsSection.classList.add("hidden");
      }

      // Similar to
      if (data.similar_to) {
        similarSection.classList.remove("hidden");
        similarValue.textContent = data.similar_to;
      } else {
        similarSection.classList.add("hidden");
      }

      // Safe Browsing
      if (data.safe_browsing_flagged) {
        sbIcon.className = "sb-icon sb-flagged";
        sbIcon.textContent = "\u2716";
        sbStatus.className = "sb-status sb-status-flagged";
        sbStatus.textContent = "FLAGGED";
      } else {
        sbIcon.className = "sb-icon sb-clean";
        sbIcon.textContent = "\u2713";
        sbStatus.className = "sb-status sb-status-clean";
        sbStatus.textContent = "CLEAN";
      }

      // Recommendation
      recommendationText.textContent = data.recommendation || "—";

      showState("result");
    } catch (err) {
      console.error("[PhishGuard Popup] Render error:", err);
      showError("Rendering error", "Something went wrong displaying results");
    }
  }

  // ─── Error Display ─────────────────────────────────

  function showError(title, subtext) {
    clearStatusClasses();
    headerBadge.textContent = "--";
    errorTitle.textContent = title || "Could not analyze this page";
    errorSubtext.textContent = subtext || "Make sure the PhishGuard backend is running";
    showState("error");
  }

  // ─── Check if URL is analyzable ────────────────────

  function isAnalyzableUrl(url) {
    if (!url) return false;
    if (!url.startsWith("http://") && !url.startsWith("https://")) return false;
    var skipPatterns = ["chrome://", "chrome-extension://", "about:", "edge://", "brave://"];
    var lower = url.toLowerCase();
    for (var i = 0; i < skipPatterns.length; i++) {
      if (lower.includes(skipPatterns[i])) return false;
    }
    return true;
  }

  // ─── Trigger Backend Analysis ──────────────────────

  function triggerAnalysis(url, tabId) {
    try {
      fetch("http://localhost:8000/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url }),
      })
        .then(function (response) {
          if (!response.ok) throw new Error("Backend returned " + response.status);
          return response.json();
        })
        .then(function (result) {
          // Store & render immediately
          chrome.storage.local.set({
            lastResult: {
              url: result.url,
              prediction: result.prediction,
              confidence: result.confidence,
              risk_score: result.risk_score,
              risk_level: result.risk_level,
              reasons: result.reasons,
              similar_to: result.similar_to,
              safe_browsing_flagged: result.safe_browsing_flagged,
              recommendation: result.recommendation,
              tabId: tabId,
              timestamp: Date.now(),
            },
          });
          renderResult(result);
        })
        .catch(function () {
          showError("Backend unreachable", "Make sure the PhishGuard backend is running on localhost:8000");
        });
    } catch (err) {
      showError("Connection error", "Could not reach the analysis server");
    }
  }

  // ─── Main Init ─────────────────────────────────────

  function init() {
    showState("loading");

    try {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        try {
          var tab = tabs && tabs[0];
          if (!tab || !tab.url) {
            showError("No active tab", "Could not detect the current tab");
            return;
          }

          var currentUrl = tab.url;
          var tabId = tab.id;

          // Check if it's an analyzable URL
          if (!isAnalyzableUrl(currentUrl)) {
            showError("No analysis available", "PhishGuard only analyzes web pages (HTTP/HTTPS)");
            return;
          }

          // Check storage for existing result
          chrome.storage.local.get("lastResult", function (data) {
            try {
              var result = data && data.lastResult;

              // If we have a matching result for this URL, render it
              if (result && !result.error && result.url === currentUrl) {
                renderResult(result);
                return;
              }

              // Otherwise trigger a fresh analysis and poll for result
              triggerAnalysis(currentUrl, tabId);

              // Also poll storage in case background.js delivers a result
              var pollCount = 0;
              var maxPolls = 20; // 20 x 500ms = 10 seconds

              var pollInterval = setInterval(function () {
                pollCount++;

                chrome.storage.local.get("lastResult", function (pollData) {
                  try {
                    var pollResult = pollData && pollData.lastResult;

                    if (pollResult && pollResult.url === currentUrl && !pollResult.error) {
                      clearInterval(pollInterval);
                      renderResult(pollResult);
                      return;
                    }

                    if (pollResult && pollResult.error) {
                      clearInterval(pollInterval);
                      showError("Backend unreachable", "Make sure the PhishGuard backend is running on localhost:8000");
                      return;
                    }

                    if (pollCount >= maxPolls) {
                      clearInterval(pollInterval);
                      // Don't show error if we already showed a result via fetch
                      if (stateLoading.classList.contains("hidden")) return;
                      showError("Analysis timeout", "The backend took too long to respond");
                    }
                  } catch (e) {
                    clearInterval(pollInterval);
                  }
                });
              }, 500);
            } catch (e) {
              showError("Storage error", "Could not read analysis results");
            }
          });
        } catch (e) {
          showError("Tab error", "Could not access the current tab");
        }
      });
    } catch (e) {
      showError("Extension error", "Something went wrong initializing PhishGuard");
    }
  }

  // ─── History Button ─────────────────────────────────

  try {
    var historyBtn = document.getElementById("viewHistory");
    if (historyBtn) {
      historyBtn.addEventListener("click", function () {
        chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
      });
    }
  } catch (e) {
    // Silently ignore
  }

  // Start
  init();
})();
