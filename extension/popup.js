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

  // Active Tab Info
  var activeTabUrl         = null;
  var activeTabId          = null;
  var pollInterval         = null;
  var popupPrediction      = "legitimate";

  // ─── Status Config ─────────────────────────────────

  const STATUS_CONFIG = {
    safe: {
      icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
      label: "SAFE",
      badgeText: "SAFE",
      cssClass: "status-safe",
    },
    suspicious: {
      icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
      label: "SUSPICIOUS",
      badgeText: "WARN",
      cssClass: "status-suspicious",
    },
    dangerous: {
      icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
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
      statusIcon.innerHTML = config.icon;
      statusLabel.textContent = config.label;
      statusPrediction.textContent = "Prediction: " + (data.prediction || "unknown");
      confidenceBadge.textContent = (data.confidence || 0).toFixed(1) + "%";

      // Risk score
      var score = data.risk_score || 0;
      riskValue.textContent = score + " / 100";

      // Animate progress bar after a short delay
      setTimeout(function () {
        progressFill.style.width = score + "%";
        var progressGlow = document.getElementById("progressGlow");
        if (progressGlow) {
          progressGlow.style.width = score + "%";
        }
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

      // Inspector panel updates
      var inspectMLDecision = document.getElementById("inspectMLDecision");
      var inspectMLConfidence = document.getElementById("inspectMLConfidence");
      var inspectSSLIssuer = document.getElementById("inspectSSLIssuer");
      var inspectSSLExpiry = document.getElementById("inspectSSLExpiry");
      var inspectSBStatus = document.getElementById("inspectSBStatus");
      var inspectSimilarity = document.getElementById("inspectSimilarity");

      if (inspectMLDecision) {
        inspectMLDecision.textContent = (data.prediction || "legitimate").toUpperCase();
        inspectMLDecision.className = "inspect-val " + (data.prediction === "phishing" ? "danger-val" : "safe-val");
      }
      if (inspectMLConfidence) {
        inspectMLConfidence.textContent = (data.confidence || 0).toFixed(1) + "%";
        inspectMLConfidence.className = "inspect-val " + (data.prediction === "phishing" ? "danger-val" : "safe-val");
      }
      if (inspectSSLIssuer) {
        inspectSSLIssuer.textContent = data.ssl_issuer || "None";
        inspectSSLIssuer.title = data.ssl_issuer || "None";
        inspectSSLIssuer.className = "inspect-val text-scroll " + (data.ssl_valid ? "safe-val" : "danger-val");
      }
      if (inspectSSLExpiry) {
        inspectSSLExpiry.textContent = data.ssl_days_to_expiry !== undefined ? data.ssl_days_to_expiry + " days" : "0 days";
        inspectSSLExpiry.className = "inspect-val " + (data.ssl_valid ? "safe-val" : "danger-val");
      }
      if (inspectSBStatus) {
        inspectSBStatus.textContent = data.safe_browsing_flagged ? "FLAGGED" : "CLEAN";
        inspectSBStatus.className = "inspect-val " + (data.safe_browsing_flagged ? "danger-val" : "safe-val");
      }
      if (inspectSimilarity) {
        inspectSimilarity.textContent = data.similar_to ? "SUSPICIOUS" : "CLEAN";
        inspectSimilarity.title = data.similar_to ? "Impersonates: " + data.similar_to : "No brand similarity flagged";
        inspectSimilarity.className = "inspect-val " + (data.similar_to ? "danger-val" : "safe-val");
      }

      // Reset feedback widget state
      var fbPhase1 = document.getElementById("fbPhase1");
      var fbPhase2 = document.getElementById("fbPhase2");
      var fbThanks = document.getElementById("fbThanks");
      if (fbPhase1) fbPhase1.classList.remove("hidden");
      if (fbPhase2) fbPhase2.classList.add("hidden");
      if (fbThanks) fbThanks.classList.add("hidden");

      popupPrediction = data.prediction || "legitimate";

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

  function triggerAnalysis(url, tabId, forceFresh) {
    try {
      // Delegate to background.js — centralizes API URL and avoids duplicate calls
      chrome.runtime.sendMessage(
        { type: "analyzeUrl", url: url, tabId: tabId, forceFresh: !!forceFresh },
        function (response) {
          if (chrome.runtime.lastError) {
            showError("Extension error", "Could not communicate with background service");
          }
          // Result will arrive via storage polling below
        }
      );
    } catch (err) {
      showError("Connection error", "Could not reach the analysis service");
    }
  }

  // ─── Polling ───────────────────────────────────────

  function startPolling(url) {
    if (pollInterval) {
      clearInterval(pollInterval);
    }

    var pollCount = 0;
    var maxPolls = 20; // 20 x 500ms = 10 seconds

    pollInterval = setInterval(function () {
      pollCount++;

      chrome.storage.local.get("lastResult", function (pollData) {
        try {
          var pollResult = pollData && pollData.lastResult;

          if (pollResult && pollResult.url === url && !pollResult.error) {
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
            if (stateLoading.classList.contains("hidden")) return;
            showError("Analysis timeout", "The backend took too long to respond");
          }
        } catch (e) {
          clearInterval(pollInterval);
        }
      });
    }, 500);
  }

  // ─── Mode Selector ─────────────────────────────────

  function updateModeUI(activeMode) {
    var modePills = document.querySelectorAll(".mode-pill");
    modePills.forEach(function (pill) {
      if (pill.getAttribute("data-mode") === activeMode) {
        pill.classList.add("active");
      } else {
        pill.classList.remove("active");
      }
    });
  }

  function initModeSelector() {
    chrome.storage.local.get("protectionMode", function (data) {
      var currentMode = data.protectionMode || "standard";
      updateModeUI(currentMode);
    });

    var modePills = document.querySelectorAll(".mode-pill");
    modePills.forEach(function (pill) {
      pill.addEventListener("click", function () {
        var selectedMode = pill.getAttribute("data-mode");
        
        // Don't do anything if clicking the already active mode
        if (pill.classList.contains("active")) return;

        chrome.storage.local.set({ protectionMode: selectedMode }, function () {
          updateModeUI(selectedMode);
          
          if (activeTabUrl && activeTabId && isAnalyzableUrl(activeTabUrl)) {
            showState("loading");
            triggerAnalysis(activeTabUrl, activeTabId, true);
            startPolling(activeTabUrl);
          }
        });
      });
    });
  }

  // ─── Main Init ─────────────────────────────────────

  function init() {
    showState("loading");
    initModeSelector();

    try {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        try {
          var tab = tabs && tabs[0];
          if (!tab || !tab.url) {
            showError("No active tab", "Could not detect the current tab");
            return;
          }

          activeTabUrl = tab.url;
          activeTabId = tab.id;

          // Check if it's an analyzable URL
          if (!isAnalyzableUrl(activeTabUrl)) {
            showError("No analysis available", "PhishGuard only analyzes web pages (HTTP/HTTPS)");
            return;
          }

          // Check storage for existing result
          chrome.storage.local.get("lastResult", function (data) {
            try {
              var result = data && data.lastResult;

              // If we have a matching result for this URL, render it
              if (result && !result.error && result.url === activeTabUrl) {
                renderResult(result);
                return;
              }

              // Otherwise trigger a fresh analysis and poll for result
              triggerAnalysis(activeTabUrl, activeTabId);
              startPolling(activeTabUrl);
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

  // ─── Re-Scan Button ───────────────────────────────────

  try {
    var rescanBtn = document.getElementById("rescanBtn");
    if (rescanBtn) {
      rescanBtn.addEventListener("click", function () {
        if (!activeTabUrl || !activeTabId || !isAnalyzableUrl(activeTabUrl)) return;

        // Clear stored result so polling doesn't pick up the old one
        chrome.storage.local.remove("lastResult", function () {
          showState("loading");
          triggerAnalysis(activeTabUrl, activeTabId, true);
          startPolling(activeTabUrl);
        });
      });
    }
  } catch (e) {
    // Silently ignore
  }

  // ─── Technical Diagnostics Inspector Toggle ────────────

  try {
    var inspectorToggleBtn = document.getElementById("inspectorToggleBtn");
    var inspectorContent = document.getElementById("inspectorContent");
    if (inspectorToggleBtn && inspectorContent) {
      inspectorToggleBtn.addEventListener("click", function () {
        var isOpen = inspectorToggleBtn.classList.contains("open");
        if (isOpen) {
          inspectorToggleBtn.classList.remove("open");
          inspectorContent.classList.add("hidden");
        } else {
          inspectorToggleBtn.classList.add("open");
          inspectorContent.classList.remove("hidden");
        }
      });
    }
  } catch (e) {
    // Silently ignore
  }

  // ─── User Feedback Reporting ───────────────────────────

  function submitFeedback(url, predicted, correct, status) {
    if (!url) return;
    fetch("http://localhost:8000/feedback", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        url: url,
        predicted_label: predicted,
        correct_label: correct,
        user_feedback: status
      })
    })
    .then(function (res) {
      return res.json();
    })
    .then(function (data) {
      console.log("[PhishGuard] Feedback submitted:", data);
    })
    .catch(function (err) {
      console.error("[PhishGuard] Feedback submission error:", err);
    });
  }

  try {
    var fbCorrectBtn = document.getElementById("fbCorrectBtn");
    var fbWrongBtn = document.getElementById("fbWrongBtn");
    var fbSafeBtn = document.getElementById("fbSafeBtn");
    var fbPhishingBtn = document.getElementById("fbPhishingBtn");

    var fbPhase1 = document.getElementById("fbPhase1");
    var fbPhase2 = document.getElementById("fbPhase2");
    var fbThanks = document.getElementById("fbThanks");

    if (fbCorrectBtn && fbPhase1 && fbThanks) {
      fbCorrectBtn.addEventListener("click", function () {
        submitFeedback(activeTabUrl, popupPrediction, popupPrediction, "correct");
        fbPhase1.classList.add("hidden");
        fbThanks.classList.remove("hidden");
      });
    }

    if (fbWrongBtn && fbPhase1 && fbPhase2) {
      fbWrongBtn.addEventListener("click", function () {
        fbPhase1.classList.add("hidden");
        fbPhase2.classList.remove("hidden");
      });
    }

    if (fbSafeBtn && fbPhase2 && fbThanks) {
      fbSafeBtn.addEventListener("click", function () {
        submitFeedback(activeTabUrl, popupPrediction, "legitimate", "wrong");
        fbPhase2.classList.add("hidden");
        fbThanks.classList.remove("hidden");
      });
    }

    if (fbPhishingBtn && fbPhase2 && fbThanks) {
      fbPhishingBtn.addEventListener("click", function () {
        submitFeedback(activeTabUrl, popupPrediction, "phishing", "wrong");
        fbPhase2.classList.add("hidden");
        fbThanks.classList.remove("hidden");
      });
    }
  } catch (e) {
    console.error("[PhishGuard] Error binding feedback buttons:", e);
  }

  // Start
  init();
})();
