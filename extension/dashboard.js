/**
 * PhishGuard AI — Dashboard Script
 * Renders scan history with search, filter, pagination, and CSV export.
 */

(function () {
  "use strict";

  // ─── Config ────────────────────────────────────────

  var ITEMS_PER_PAGE = 20;
  var currentPage = 1;
  var filteredHistory = [];
  var fullHistory = [];

  // ─── DOM Refs ──────────────────────────────────────

  var statTotal      = document.getElementById("statTotal");
  var statSafe       = document.getElementById("statSafe");
  var statSuspicious = document.getElementById("statSuspicious");
  var statDangerous  = document.getElementById("statDangerous");
  var searchInput    = document.getElementById("searchInput");
  var riskFilter     = document.getElementById("riskFilter");
  var resultsCount   = document.getElementById("resultsCount");
  var historyBody    = document.getElementById("historyBody");
  var emptyState     = document.getElementById("emptyState");
  var tableContainer = document.querySelector(".table-container");
  var prevBtn        = document.getElementById("prevBtn");
  var nextBtn        = document.getElementById("nextBtn");
  var pageInfo       = document.getElementById("pageInfo");
  var exportCsvBtn   = document.getElementById("exportCsvBtn");
  var clearHistoryBtn = document.getElementById("clearHistoryBtn");
  var clearModal     = document.getElementById("clearModal");
  var cancelClearBtn = document.getElementById("cancelClearBtn");
  var confirmClearBtn = document.getElementById("confirmClearBtn");
  var modalCount     = document.getElementById("modalCount");

  // ─── Time Formatting ──────────────────────────────

  function timeAgo(timestamp) {
    var now = Date.now();
    var diff = Math.floor((now - timestamp) / 1000);

    if (diff < 60) return "Just now";
    if (diff < 3600) return Math.floor(diff / 60) + " min ago";
    if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
    if (diff < 172800) return "Yesterday";

    var date = new Date(timestamp);
    var day = date.getDate();
    var months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
    return day + " " + months[date.getMonth()] + " " + date.getFullYear();
  }

  function formatTimestamp(timestamp) {
    var date = new Date(timestamp);
    return date.toLocaleString();
  }

  // ─── Truncate URL ──────────────────────────────────

  function truncateUrl(url, max) {
    max = max || 60;
    return url && url.length > max ? url.substring(0, max) + "..." : url;
  }

  // ─── Render Stats ──────────────────────────────────

  function renderStats(stats) {
    statTotal.textContent = stats.total || 0;
    statSafe.textContent = stats.safe || 0;
    statSuspicious.textContent = stats.suspicious || 0;
    statDangerous.textContent = stats.dangerous || 0;
  }

  // ─── Filter & Search ──────────────────────────────

  function applyFilters() {
    var query = searchInput.value.toLowerCase().trim();
    var level = riskFilter.value;

    filteredHistory = fullHistory.filter(function (entry) {
      var matchesSearch = !query || (entry.url && entry.url.toLowerCase().includes(query));
      var matchesLevel = level === "all" || entry.risk_level === level;
      return matchesSearch && matchesLevel;
    });

    currentPage = 1;
    renderTable();
  }

  // ─── Render Table ──────────────────────────────────

  function renderTable() {
    historyBody.innerHTML = "";

    var totalItems = filteredHistory.length;
    var totalPages = Math.max(1, Math.ceil(totalItems / ITEMS_PER_PAGE));

    if (currentPage > totalPages) currentPage = totalPages;

    var start = (currentPage - 1) * ITEMS_PER_PAGE;
    var end = Math.min(start + ITEMS_PER_PAGE, totalItems);
    var pageItems = filteredHistory.slice(start, end);

    // Update results count
    resultsCount.textContent = totalItems + " result" + (totalItems !== 1 ? "s" : "");

    // Show/hide empty state
    if (totalItems === 0) {
      emptyState.classList.remove("hidden");
      document.getElementById("historyTable").style.display = "none";
    } else {
      emptyState.classList.add("hidden");
      document.getElementById("historyTable").style.display = "";
    }

    // Render rows
    for (var i = 0; i < pageItems.length; i++) {
      var entry = pageItems[i];
      var rowId = "row-" + (start + i);

      // Main row
      var tr = document.createElement("tr");
      tr.className = "row-main";
      tr.dataset.rowId = rowId;
      tr.innerHTML = buildMainRow(entry, rowId);
      tr.addEventListener("click", toggleDetail.bind(null, rowId));
      historyBody.appendChild(tr);

      // Detail row
      var detailTr = document.createElement("tr");
      detailTr.className = "row-detail";
      detailTr.id = rowId + "-detail";
      detailTr.innerHTML = '<td colspan="6">' + buildDetailContent(entry) + "</td>";
      historyBody.appendChild(detailTr);
    }

    // Pagination
    prevBtn.disabled = currentPage <= 1;
    nextBtn.disabled = currentPage >= totalPages;
    pageInfo.textContent = "Page " + currentPage + " of " + totalPages;
  }

  function buildMainRow(entry, rowId) {
    var level = entry.risk_level || "safe";
    return (
      '<td class="th-status"><span class="status-dot dot-' + level + '"></span></td>' +
      '<td class="url-cell" title="' + escapeHtml(entry.url || "") + '">' + escapeHtml(truncateUrl(entry.url)) + "</td>" +
      '<td class="score-cell score-' + level + '">' + (entry.risk_score || 0) + "</td>" +
      '<td><span class="level-badge badge-' + level + '">' + level + "</span></td>" +
      '<td class="time-cell" title="' + formatTimestamp(entry.timestamp) + '">' + timeAgo(entry.timestamp) + "</td>" +
      '<td><span class="expand-arrow" id="arrow-' + rowId + '">&#9654;</span></td>'
    );
  }

  function buildDetailContent(entry) {
    var reasons = entry.reasons || [];
    var level = entry.risk_level || "safe";

    var html = '<div class="detail-content">';
    html += '<div class="detail-grid">';

    html += '<div class="detail-item"><span class="detail-label">Full URL</span>';
    html += '<span class="detail-value" style="word-break:break-all;font-family:monospace;font-size:12px;">' + escapeHtml(entry.url || "") + "</span></div>";

    html += '<div class="detail-item"><span class="detail-label">Prediction</span>';
    html += '<span class="detail-value">' + escapeHtml(entry.prediction || "—") + "</span></div>";

    html += '<div class="detail-item"><span class="detail-label">Confidence</span>';
    html += '<span class="detail-value">' + (entry.confidence || 0) + "%</span></div>";

    html += '<div class="detail-item"><span class="detail-label">Risk Score</span>';
    html += '<span class="detail-value">' + (entry.risk_score || 0) + " / 100</span></div>";

    html += '<div class="detail-item"><span class="detail-label">Similar To</span>';
    html += '<span class="detail-value">' + escapeHtml(entry.similar_to || "None") + "</span></div>";

    html += '<div class="detail-item"><span class="detail-label">Safe Browsing</span>';
    html += '<span class="detail-value">' + escapeHtml(entry.safe_browsing_flagged ? "FLAGGED" : "Clean") + "</span></div>";

    html += '<div class="detail-item"><span class="detail-label">Scanned At</span>';
    html += '<span class="detail-value">' + formatTimestamp(entry.timestamp) + "</span></div>";

    html += '<div class="detail-item"><span class="detail-label">Recommendation</span>';
    html += '<span class="detail-value">' + escapeHtml(entry.recommendation || "—") + "</span></div>";

    html += "</div>"; // close grid

    if (reasons.length > 0) {
      html += '<div class="detail-reasons"><h4>Reasons</h4><ul>';
      for (var r = 0; r < reasons.length; r++) {
        html += '<li class="reason-' + level + '">' + escapeHtml(reasons[r]) + "</li>";
      }
      html += "</ul></div>";
    }

    html += "</div>";
    return html;
  }

  // ─── Toggle Detail Row ────────────────────────────

  function toggleDetail(rowId) {
    var detailRow = document.getElementById(rowId + "-detail");
    var arrow = document.getElementById("arrow-" + rowId);
    if (!detailRow) return;

    if (detailRow.classList.contains("visible")) {
      detailRow.classList.remove("visible");
      if (arrow) arrow.classList.remove("expanded");
    } else {
      detailRow.classList.add("visible");
      if (arrow) arrow.classList.add("expanded");
    }
  }

  // ─── CSV Export ────────────────────────────────────

  function exportCsv() {
    if (filteredHistory.length === 0) return;

    var headers = [
      "URL", "Prediction", "Confidence", "Risk Score",
      "Risk Level", "Similar To", "Safe Browsing Flagged",
      "Reasons", "Recommendation", "Timestamp"
    ];

    var rows = [headers.join(",")];

    for (var i = 0; i < filteredHistory.length; i++) {
      var e = filteredHistory[i];
      var row = [
        '"' + (e.url || "").replace(/"/g, '""') + '"',
        e.prediction || "",
        e.confidence || 0,
        e.risk_score || 0,
        e.risk_level || "",
        '"' + (e.similar_to || "None") + '"',
        e.safe_browsing_flagged ? "Yes" : "No",
        '"' + (e.reasons || []).join("; ").replace(/"/g, '""') + '"',
        '"' + (e.recommendation || "").replace(/"/g, '""') + '"',
        '"' + formatTimestamp(e.timestamp).replace(/"/g, '""') + '"'
      ];
      rows.push(row.join(","));
    }

    var csvContent = rows.join("\n");
    var blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    var url = URL.createObjectURL(blob);

    var link = document.createElement("a");
    link.href = url;
    link.download = "phishguard_report_" + new Date().toISOString().slice(0, 10) + ".csv";
    link.click();

    URL.revokeObjectURL(url);
  }

  // ─── Clear History ─────────────────────────────────

  function showClearModal() {
    modalCount.textContent = fullHistory.length;
    clearModal.classList.remove("hidden");
  }

  function hideClearModal() {
    clearModal.classList.add("hidden");
  }

  function confirmClear() {
    chrome.storage.local.remove(["scanHistory", "scanStats"], function () {
      fullHistory = [];
      filteredHistory = [];
      renderStats({ total: 0, safe: 0, suspicious: 0, dangerous: 0 });
      renderTable();
      hideClearModal();
    });
  }

  // ─── Escape HTML ───────────────────────────────────

  function escapeHtml(str) {
    if (!str) return "";
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ─── Event Listeners ──────────────────────────────

  searchInput.addEventListener("input", applyFilters);
  riskFilter.addEventListener("change", applyFilters);

  prevBtn.addEventListener("click", function () {
    if (currentPage > 1) {
      currentPage--;
      renderTable();
      window.scrollTo(0, 0);
    }
  });

  nextBtn.addEventListener("click", function () {
    var totalPages = Math.ceil(filteredHistory.length / ITEMS_PER_PAGE);
    if (currentPage < totalPages) {
      currentPage++;
      renderTable();
      window.scrollTo(0, 0);
    }
  });

  exportCsvBtn.addEventListener("click", exportCsv);
  clearHistoryBtn.addEventListener("click", showClearModal);
  cancelClearBtn.addEventListener("click", hideClearModal);
  confirmClearBtn.addEventListener("click", confirmClear);

  // Close modal on overlay click
  clearModal.addEventListener("click", function (e) {
    if (e.target === clearModal) hideClearModal();
  });

  // ─── Init ──────────────────────────────────────────

  function init() {
    chrome.storage.local.get(["scanHistory", "scanStats"], function (data) {
      fullHistory = data.scanHistory || [];
      filteredHistory = fullHistory.slice();

      var stats = data.scanStats || { total: 0, safe: 0, suspicious: 0, dangerous: 0 };
      renderStats(stats);
      renderTable();
    });
  }

  init();
})();
