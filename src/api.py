import io
from pathlib import Path
from flask import Flask, jsonify, render_template_string, request
from flask_cors import CORS
import pandas as pd

try:
    from predict import load_model, predict_from_sms, predict_url
except ImportError:
    from .predict import load_model, predict_from_sms, predict_url

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = PROJECT_ROOT / "models" / "phishing_model.joblib"
MAX_WEB_CSV_ROWS = 200

app = Flask(__name__)
CORS(app)

MODEL = load_model(MODEL_PATH)

WEB_APP_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Phishing URL Guard — ML Security Scanner</title>
  <style>
    :root {
      --bg: #0b1120;
      --panel-2: #1e293b;
      --border: rgba(148, 163, 184, 0.18);
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-2: #6366f1;
      --safe-bg: rgba(16, 185, 129, 0.12);
      --safe-bd: rgba(16, 185, 129, 0.45);
      --safe-tx: #6ee7b7;
      --warn-bg: rgba(245, 158, 11, 0.12);
      --warn-bd: rgba(245, 158, 11, 0.45);
      --warn-tx: #fcd34d;
      --risk-bg: rgba(239, 68, 68, 0.14);
      --risk-bd: rgba(239, 68, 68, 0.5);
      --risk-tx: #fca5a5;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      min-height: 100vh;
      font-family: "Segoe UI", system-ui, -apple-system, Arial, sans-serif;
      background:
        radial-gradient(circle at 15% 15%, rgba(56, 189, 248, 0.12), transparent 40%),
        radial-gradient(circle at 85% 20%, rgba(99, 102, 241, 0.14), transparent 42%),
        var(--bg);
      color: var(--text);
      padding: 36px 16px;
      display: flex;
      align-items: flex-start;
      justify-content: center;
    }

    .container {
      width: 100%;
      max-width: 820px;
      background: linear-gradient(180deg, rgba(17, 24, 39, 0.96), rgba(15, 23, 42, 0.96));
      border: 1px solid var(--border);
      border-radius: 18px;
      padding: 28px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
    }

    .top-tag {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 12px;
      font-weight: 600;
      color: var(--accent);
      background: rgba(56, 189, 248, 0.1);
      border: 1px solid rgba(56, 189, 248, 0.25);
      padding: 5px 12px;
      border-radius: 999px;
      margin-bottom: 12px;
    }

    h1 {
      margin: 0 0 6px;
      font-size: 26px;
      letter-spacing: -0.02em;
    }

    .sub {
      margin: 0 0 20px;
      color: var(--muted);
      font-size: 14px;
      line-height: 1.5;
    }

    .tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 20px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
    }

    .tab-btn {
      padding: 9px 16px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: rgba(30, 41, 59, 0.6);
      color: var(--muted);
      font-size: 13.5px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
    }

    .tab-btn.active {
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.2), rgba(99, 102, 241, 0.22));
      border-color: rgba(56, 189, 248, 0.5);
      color: var(--text);
    }

    .tab-panel {
      display: none;
    }

    .tab-panel.active {
      display: block;
    }

    .input-group {
      display: flex;
      gap: 10px;
    }

    input[type="text"],
    textarea {
      flex: 1;
      padding: 13px 15px;
      border-radius: 11px;
      border: 1px solid var(--border);
      background: var(--panel-2);
      color: var(--text);
      font-size: 14px;
      font-family: inherit;
      outline: none;
      transition: border-color 0.2s, box-shadow 0.2s;
    }

    textarea {
      width: 100%;
      min-height: 110px;
      resize: vertical;
      line-height: 1.5;
      margin-bottom: 12px;
    }

    input[type="text"]::placeholder,
    textarea::placeholder {
      color: #64748b;
    }

    input[type="text"]:focus,
    textarea:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.16);
    }

    button.primary-btn {
      padding: 13px 20px;
      border: none;
      border-radius: 11px;
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      color: #ffffff;
      font-weight: 700;
      font-size: 14px;
      cursor: pointer;
      white-space: nowrap;
      transition: transform 0.12s, opacity 0.2s;
    }

    button.primary-btn:hover {
      opacity: 0.94;
    }

    button.primary-btn:active {
      transform: scale(0.98);
    }

    button.primary-btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }

    .samples {
      margin-top: 14px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .samples-label {
      font-size: 12px;
      color: var(--muted);
      margin-right: 2px;
    }

    .chip {
      font-size: 12px;
      padding: 5px 10px;
      border-radius: 8px;
      background: rgba(30, 41, 59, 0.8);
      border: 1px solid var(--border);
      color: #cbd5e1;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s;
    }

    .chip:hover {
      background: #273549;
      border-color: rgba(148, 163, 184, 0.35);
    }

    .result-card {
      margin-top: 24px;
      padding: 20px;
      border-radius: 14px;
      border: 1px solid transparent;
      display: none;
    }

    .result-card.safe {
      background: var(--safe-bg);
      border-color: var(--safe-bd);
    }

    .result-card.medium {
      background: var(--warn-bg);
      border-color: var(--warn-bd);
    }

    .result-card.risky {
      background: var(--risk-bg);
      border-color: var(--risk-bd);
    }

    .result-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 10px;
    }

    .verdict {
      font-size: 19px;
      font-weight: 800;
    }

    .safe .verdict { color: var(--safe-tx); }
    .medium .verdict { color: var(--warn-tx); }
    .risky .verdict { color: var(--risk-tx); }

    .tier-pill {
      font-size: 12px;
      font-weight: 700;
      padding: 4px 11px;
      border-radius: 999px;
      background: rgba(15, 23, 42, 0.55);
      border: 1px solid var(--border);
      color: var(--text);
    }

    .summary-text {
      font-size: 13.5px;
      color: #e2e8f0;
      margin-bottom: 14px;
      line-height: 1.45;
    }

    .meter-wrap {
      margin-bottom: 14px;
    }

    .meter-labels {
      display: flex;
      justify-content: space-between;
      font-size: 12px;
      color: var(--muted);
      margin-bottom: 6px;
    }

    .meter-track {
      width: 100%;
      height: 9px;
      border-radius: 999px;
      background: rgba(15, 23, 42, 0.65);
      overflow: hidden;
    }

    .meter-fill {
      height: 100%;
      width: 0%;
      border-radius: 999px;
      transition: width 0.35s ease;
    }

    .safe .meter-fill { background: #10b981; }
    .medium .meter-fill { background: #f59e0b; }
    .risky .meter-fill { background: #ef4444; }

    .reasons-box {
      background: rgba(15, 23, 42, 0.5);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
    }

    .reasons-title {
      font-size: 12px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      margin-bottom: 8px;
    }

    .reasons-list {
      margin: 0;
      padding-left: 18px;
      font-size: 13px;
      color: #e2e8f0;
      line-height: 1.55;
    }

    .upload-box {
      border: 1px dashed rgba(148, 163, 184, 0.35);
      background: rgba(30, 41, 59, 0.45);
      border-radius: 14px;
      padding: 18px;
    }

    .upload-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
      margin-top: 10px;
    }

    input[type="file"] {
      flex: 1;
      color: #cbd5e1;
      font-size: 13px;
    }

    .helper-note {
      font-size: 12.5px;
      color: var(--muted);
      margin: 0;
      line-height: 1.45;
    }

    .batch-output,
    .sms-output {
      margin-top: 22px;
      display: none;
    }

    .stats-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
      margin-bottom: 16px;
    }

    .stat-card {
      background: rgba(30, 41, 59, 0.75);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
    }

    .stat-label {
      font-size: 12px;
      color: var(--muted);
      margin-bottom: 4px;
    }

    .stat-value {
      font-size: 22px;
      font-weight: 800;
    }

    .stat-value.safe-tx { color: var(--safe-tx); }
    .stat-value.risk-tx { color: var(--risk-tx); }

    .batch-toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 10px;
    }

    .secondary-btn {
      padding: 8px 14px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--panel-2);
      color: var(--text);
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
    }

    .secondary-btn:hover {
      background: #273549;
    }

    .table-wrap {
      overflow-x: auto;
      border: 1px solid var(--border);
      border-radius: 12px;
      background: rgba(15, 23, 42, 0.55);
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }

    th, td {
      padding: 10px 12px;
      text-align: left;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }

    th {
      font-size: 11.5px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      background: rgba(30, 41, 59, 0.7);
    }

    tr:last-child td {
      border-bottom: none;
    }

    .badge-phishing {
      color: var(--risk-tx);
      font-weight: 700;
    }

    .badge-legit {
      color: var(--safe-tx);
      font-weight: 700;
    }

    .url-cell {
      max-width: 280px;
      word-break: break-all;
    }

    .sms-item {
      border: 1px solid var(--border);
      background: rgba(30, 41, 59, 0.55);
      border-radius: 12px;
      padding: 14px;
      margin-bottom: 10px;
    }

    .sms-item-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 6px;
    }

    .sms-url {
      font-size: 13.5px;
      font-weight: 600;
      word-break: break-all;
      color: var(--text);
    }

    .history-section {
      margin-top: 28px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
    }

    .history-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 12px;
    }

    .history-title {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
    }

    @media (max-width: 600px) {
      .input-group {
        flex-direction: column;
      }
      button.primary-btn {
        width: 100%;
      }
      .stats-grid {
        grid-template-columns: 1fr;
      }
    }
  </style>
</head>
<body>
  <main class="container">
    <div class="top-tag">Real-Time Lexical ML Scanner</div>
    <h1>Phishing URL Checker</h1>
    <p class="sub">
      Check a single website link, scan an SMS/chat message for links, or upload a CSV file for batch scanning.
    </p>

    <div class="tabs" role="tablist">
      <button type="button" class="tab-btn active" data-tab="singleTab">Single URL Scan</button>
      <button type="button" class="tab-btn" data-tab="smsTab">SMS / Message Scan</button>
      <button type="button" class="tab-btn" data-tab="batchTab">Batch CSV Scan</button>
    </div>

    <!-- SINGLE URL TAB -->
    <div id="singleTab" class="tab-panel active">
      <div class="input-group">
        <input
          id="urlInput"
          type="text"
          placeholder="https://example.com/login-verify..."
          autocomplete="off"
        />
        <button id="checkBtn" class="primary-btn" type="button">Scan URL</button>
      </div>

      <div class="samples">
        <span class="samples-label">Quick Test:</span>
        <button
          type="button"
          class="chip"
          data-url="https://www.wikipedia.org/wiki/Machine_learning"
        >
          Safe: Wikipedia
        </button>
        <button
          type="button"
          class="chip"
          data-url="http://192.168.0.99/bank-login/verify-kyc-update?session=982371"
        >
          Risky: IP + KYC
        </button>
        <button
          type="button"
          class="chip"
          data-url="http://secure-account-confirm-bonus.xyz/signin"
        >
          Risky: Suspicious Domain
        </button>
      </div>

      <section id="resultBox" class="result-card" aria-live="polite">
        <div class="result-head">
          <div id="resTitle" class="verdict"></div>
          <div id="resTier" class="tier-pill"></div>
        </div>
        <div id="resSummary" class="summary-text"></div>

        <div class="meter-wrap">
          <div class="meter-labels">
            <span>Phishing Probability</span>
            <span id="resProbText">0%</span>
          </div>
          <div class="meter-track">
            <div id="resMeterFill" class="meter-fill"></div>
          </div>
        </div>

        <div class="reasons-box">
          <div class="reasons-title">Detected Signals / Analysis</div>
          <ul id="resReasons" class="reasons-list"></ul>
        </div>
      </section>
    </div>

    <!-- SMS / MESSAGE TAB -->
    <div id="smsTab" class="tab-panel">
      <textarea
        id="smsInput"
        placeholder="Paste an SMS, WhatsApp text, or email message containing links..."
      ></textarea>
      <button id="scanSmsBtn" class="primary-btn" type="button">Extract &amp; Scan Links</button>

      <div class="samples">
        <span class="samples-label">Sample Message:</span>
        <button
          type="button"
          class="chip"
          id="sampleSmsChip"
          data-sms="Alert: Your bank KYC is pending. Verify now at http://bank-kyc-update-secure.com/verify or check official guidelines on https://www.rbi.org.in"
        >
          Load Scam + Safe SMS
        </button>
      </div>

      <div id="smsOutput" class="sms-output">
        <p id="smsSummaryText" class="helper-note"></p>
        <div id="smsList"></div>
      </div>
    </div>

    <!-- BATCH CSV TAB -->
    <div id="batchTab" class="tab-panel">
      <div class="upload-box">
        <p class="helper-note">
          Upload a <strong>.csv</strong> file containing a <code>url</code> column (or URLs in the first column). Up to 200 rows are scanned per upload in the web view.
        </p>
        <div class="upload-row">
          <input id="csvFileInput" type="file" accept=".csv,text/csv" />
          <button id="scanCsvBtn" class="primary-btn" type="button">Scan CSV</button>
        </div>
      </div>

      <div id="batchOutput" class="batch-output">
        <div class="stats-grid">
          <div class="stat-card">
            <div class="stat-label">Total Scanned</div>
            <div id="statTotal" class="stat-value">0</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">Phishing Detected</div>
            <div id="statPhishing" class="stat-value risk-tx">0</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">Legitimate URLs</div>
            <div id="statLegit" class="stat-value safe-tx">0</div>
          </div>
        </div>

        <div class="batch-toolbar">
          <span id="batchInfoText" class="helper-note"></span>
          <button id="downloadCsvBtn" class="secondary-btn" type="button">Download Results CSV</button>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>URL</th>
                <th>Prediction</th>
                <th>Probability</th>
                <th>Risk Tier</th>
                <th>Primary Signal</th>
              </tr>
            </thead>
            <tbody id="batchTableBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- RECENT SCAN HISTORY -->
    <section class="history-section" aria-label="Recent Scan History">
      <div class="history-head">
        <div>
          <h2 class="history-title">Recent Scan History</h2>
          <p class="helper-note">Last 10 scanned URLs saved locally for quick demo review.</p>
        </div>
        <button id="clearHistoryBtn" class="secondary-btn" type="button">Clear History</button>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>URL</th>
              <th>Status</th>
              <th>Risk Tier</th>
              <th>Probability</th>
            </tr>
          </thead>
          <tbody id="historyTableBody">
            <tr>
              <td colspan="4" class="helper-note">No URLs scanned yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <script>
    const HISTORY_STORAGE_KEY = "phishing_url_guard_recent_scans_v1";
    const MAX_HISTORY_ITEMS = 10;

    // Tab switching
    const tabButtons = document.querySelectorAll(".tab-btn");
    const tabPanels = document.querySelectorAll(".tab-panel");

    tabButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.dataset.tab;
        tabButtons.forEach((b) => b.classList.remove("active"));
        tabPanels.forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(targetId).classList.add("active");
      });
    });

    // Recent scan history helpers
    const historyTableBody = document.getElementById("historyTableBody");
    const clearHistoryBtn = document.getElementById("clearHistoryBtn");

    function loadHistory() {
      try {
        const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
        const parsed = raw ? JSON.parse(raw) : [];
        return Array.isArray(parsed) ? parsed : [];
      } catch (_) {
        return [];
      }
    }

    function saveHistory(items) {
      try {
        localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(items.slice(0, MAX_HISTORY_ITEMS)));
      } catch (_) {
        // Ignore storage quota errors
      }
    }

    function renderHistory() {
      const items = loadHistory();
      historyTableBody.innerHTML = "";

      if (!items.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.className = "helper-note";
        td.textContent = "No URLs scanned yet.";
        tr.appendChild(td);
        historyTableBody.appendChild(tr);
        return;
      }

      items.forEach((entry) => {
        const tr = document.createElement("tr");

        const tdUrl = document.createElement("td");
        tdUrl.className = "url-cell";
        tdUrl.textContent = entry.url || "";

        const tdStatus = document.createElement("td");
        const isPhish = entry.prediction === "Phishing";
        tdStatus.className = isPhish ? "badge-phishing" : "badge-legit";
        tdStatus.textContent = entry.prediction || "Unknown";

        const tdTier = document.createElement("td");
        tdTier.textContent = entry.risk_tier || "N/A";

        const tdProb = document.createElement("td");
        const pct = ((Number(entry.phishing_probability || 0)) * 100).toFixed(1);
        tdProb.textContent = `${pct}%`;

        tr.appendChild(tdUrl);
        tr.appendChild(tdStatus);
        tr.appendChild(tdTier);
        tr.appendChild(tdProb);
        historyTableBody.appendChild(tr);
      });
    }

    function recordScanHistory(resultItem) {
      if (!resultItem || !resultItem.url) return;
      const current = loadHistory();
      const filtered = current.filter((item) => item.url !== resultItem.url);
      const updated = [
        {
          url: resultItem.url,
          prediction: resultItem.prediction || "Unknown",
          risk_tier: resultItem.risk_tier || "N/A",
          phishing_probability: Number(resultItem.phishing_probability || 0)
        },
        ...filtered
      ].slice(0, MAX_HISTORY_ITEMS);

      saveHistory(updated);
      renderHistory();
    }

    clearHistoryBtn.addEventListener("click", () => {
      saveHistory([]);
      renderHistory();
    });

    // Single URL elements
    const urlInput = document.getElementById("urlInput");
    const checkBtn = document.getElementById("checkBtn");
    const resultBox = document.getElementById("resultBox");
    const resTitle = document.getElementById("resTitle");
    const resTier = document.getElementById("resTier");
    const resSummary = document.getElementById("resSummary");
    const resProbText = document.getElementById("resProbText");
    const resMeterFill = document.getElementById("resMeterFill");
    const resReasons = document.getElementById("resReasons");

    document.querySelectorAll(".chip[data-url]").forEach((chip) => {
      chip.addEventListener("click", () => {
        urlInput.value = chip.dataset.url || "";
        urlInput.focus();
      });
    });

    function toPlainEnglishReason(reason) {
      if (typeof reason !== "string") return "URL structure signal detected";
      if (reason.includes("IP address")) {
        return "Uses an IP address instead of a domain name";
      }
      if (reason.includes("'@'")) {
        return "Contains an '@' symbol, which can mask the real destination";
      }
      const hyphenMatch = reason.match(/hyphens \('-'\).*?\((\d+)\)/i);
      if (hyphenMatch) {
        return `Contains many hyphens ('-') in the URL (${hyphenMatch[1]})`;
      }
      const dotMatch = reason.match(/dots \('\.'\).*?\((\d+)\)/i);
      if (dotMatch) {
        return `Contains many dots ('.') in the URL (${dotMatch[1]})`;
      }
      const lenMatch = reason.match(/lamba hai \((\d+) characters\)/i);
      if (lenMatch) {
        return `URL is unusually long (${lenMatch[1]} characters)`;
      }
      const digitMatch = reason.match(/ratio kaafi zyada hai \((\d+\.\d+)\)/i);
      if (digitMatch) {
        return `High ratio of digits in the URL (${digitMatch[1]})`;
      }
      const kwMatch = reason.match(/Suspicious keywords mile:\s*(.+)/i);
      if (kwMatch) {
        return `Contains suspicious keywords: ${kwMatch[1]}`;
      }
      const entMatch = reason.match(/entropy zyada hai \((\d+\.\d+)\)/i);
      if (entMatch) {
        return `High randomness/entropy score in the URL (${entMatch[1]})`;
      }
      if (reason.includes("Domain name unusually lamba")) {
        return "Domain name is unusually long";
      }
      if (reason.includes("koi bada suspicious signal nahi mila")) {
        return "No major suspicious lexical patterns found";
      }
      return reason;
    }

    function getSummary(isPhishing, riskTier) {
      if (!isPhishing && riskTier === "Low Risk") {
        return "Low phishing risk — no strong suspicious URL patterns detected.";
      }
      if (riskTier === "Medium Risk") {
        return "Moderate phishing risk — verify the link and website before entering any details.";
      }
      return "High phishing risk — do not enter passwords, OTPs, or personal information.";
    }

    function getCardStyle(isPhishing, riskTier) {
      if (isPhishing || riskTier === "High Risk") return "risky";
      if (riskTier === "Medium Risk") return "medium";
      return "safe";
    }

    function setReasons(items) {
      resReasons.innerHTML = "";
      const list = Array.isArray(items) && items.length > 0
        ? items.map(toPlainEnglishReason)
        : ["No detailed signal available."];
      list.forEach((text) => {
        const li = document.createElement("li");
        li.textContent = text;
        resReasons.appendChild(li);
      });
    }

    async function checkUrl() {
      const rawUrl = urlInput.value.trim();
      if (!rawUrl) {
        alert("Please paste or enter a URL first.");
        return;
      }

      checkBtn.disabled = true;
      checkBtn.textContent = "Scanning...";

      try {
        const res = await fetch("/check-url", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: rawUrl })
        });
        const data = await res.json();

        if (!res.ok) {
          throw new Error(data.error || "Prediction failed");
        }

        const isPhishing = data.prediction === "Phishing";
        const probNum = Number(data.phishing_probability || 0);
        const probPct = Math.max(0, Math.min(100, probNum * 100));
        const tier = data.risk_tier || "N/A";
        const styleClass = getCardStyle(isPhishing, tier);

        resultBox.className = `result-card ${styleClass}`;
        resultBox.style.display = "block";
        resTitle.textContent = isPhishing
          ? "Phishing / Risky URL Detected"
          : "Legitimate / Safe URL";
        resTier.textContent = `Risk Tier: ${tier}`;
        resSummary.textContent = getSummary(isPhishing, tier);
        resProbText.textContent = `${probPct.toFixed(1)}%`;
        resMeterFill.style.width = `${probPct}%`;
        setReasons(data.reasons);

        recordScanHistory({
          url: data.url || rawUrl,
          prediction: data.prediction,
          risk_tier: tier,
          phishing_probability: probNum
        });
      } catch (err) {
        resultBox.className = "result-card risky";
        resultBox.style.display = "block";
        resTitle.textContent = "Scan Error";
        resTier.textContent = "Error";
        resSummary.textContent = err.message;
        resProbText.textContent = "0%";
        resMeterFill.style.width = "0%";
        setReasons(["Make sure the URL starts with http:// or https://."]);
      } finally {
        checkBtn.disabled = false;
        checkBtn.textContent = "Scan URL";
      }
    }

    checkBtn.addEventListener("click", checkUrl);
    urlInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") checkUrl();
    });

    // SMS / Message scanner elements & logic
    const smsInput = document.getElementById("smsInput");
    const scanSmsBtn = document.getElementById("scanSmsBtn");
    const sampleSmsChip = document.getElementById("sampleSmsChip");
    const smsOutput = document.getElementById("smsOutput");
    const smsSummaryText = document.getElementById("smsSummaryText");
    const smsList = document.getElementById("smsList");

    sampleSmsChip.addEventListener("click", () => {
      smsInput.value = sampleSmsChip.dataset.sms || "";
      smsInput.focus();
    });

    async function handleSmsScan() {
      const text = smsInput.value.trim();
      if (!text) {
        alert("Please paste or enter a message first.");
        return;
      }

      scanSmsBtn.disabled = true;
      scanSmsBtn.textContent = "Scanning...";

      try {
        const res = await fetch("/scan-sms", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text })
        });
        const data = await res.json();

        if (!res.ok) {
          throw new Error(data.error || "SMS scan failed.");
        }

        const results = Array.isArray(data.results) ? data.results : [];
        smsList.innerHTML = "";
        smsOutput.style.display = "block";

        if (!results.length) {
          smsSummaryText.textContent = "No links were found in this message.";
          return;
        }

        const phishCount = results.filter((r) => r.prediction === "Phishing").length;
        smsSummaryText.textContent = `Found ${results.length} link(s): ${phishCount} phishing/risky, ${results.length - phishCount} legitimate.`;

        results.forEach((item) => {
          recordScanHistory(item);

          const card = document.createElement("div");
          card.className = "sms-item";

          const top = document.createElement("div");
          top.className = "sms-item-top";

          const urlEl = document.createElement("div");
          urlEl.className = "sms-url";
          urlEl.textContent = item.url || "";

          const predEl = document.createElement("span");
          const isPhish = item.prediction === "Phishing";
          const pct = ((Number(item.phishing_probability || 0)) * 100).toFixed(1);
          predEl.className = isPhish ? "badge-phishing" : "badge-legit";
          predEl.textContent = `${item.prediction} (${pct}%) • ${item.risk_tier || "N/A"}`;

          top.appendChild(urlEl);
          top.appendChild(predEl);
          card.appendChild(top);

          const reasonEl = document.createElement("div");
          reasonEl.className = "helper-note";
          const firstReason = Array.isArray(item.reasons) && item.reasons.length > 0
            ? toPlainEnglishReason(item.reasons[0])
            : "No signal details.";
          reasonEl.textContent = `Signal: ${firstReason}`;
          card.appendChild(reasonEl);

          smsList.appendChild(card);
        });
      } catch (err) {
        alert(err.message);
      } finally {
        scanSmsBtn.disabled = false;
        scanSmsBtn.textContent = "Extract & Scan Links";
      }
    }

    scanSmsBtn.addEventListener("click", handleSmsScan);

    // Batch CSV elements & logic
    const csvFileInput = document.getElementById("csvFileInput");
    const scanCsvBtn = document.getElementById("scanCsvBtn");
    const batchOutput = document.getElementById("batchOutput");
    const statTotal = document.getElementById("statTotal");
    const statPhishing = document.getElementById("statPhishing");
    const statLegit = document.getElementById("statLegit");
    const batchInfoText = document.getElementById("batchInfoText");
    const batchTableBody = document.getElementById("batchTableBody");
    const downloadCsvBtn = document.getElementById("downloadCsvBtn");

    let latestBatchResults = [];

    function escapeCsvCell(val) {
      const str = String(val ?? "");
      if (str.includes('"') || str.includes(",") || str.includes("\\n")) {
        return `"${str.replace(/"/g, '""')}"`;
      }
      return str;
    }

    function renderBatchResults(data) {
      const results = Array.isArray(data.results) ? data.results : [];
      const summary = data.summary || {};
      latestBatchResults = results;

      statTotal.textContent = summary.total ?? results.length;
      statPhishing.textContent = summary.phishing ?? 0;
      statLegit.textContent = summary.legitimate ?? 0;
      batchInfoText.textContent = data.truncated
        ? `Showing first ${results.length} rows from uploaded CSV.`
        : `Scanned ${results.length} URLs from uploaded CSV.`;

      batchTableBody.innerHTML = "";
      results.forEach((item) => {
        const tr = document.createElement("tr");

        const tdUrl = document.createElement("td");
        tdUrl.className = "url-cell";
        tdUrl.textContent = item.url || "";

        const tdPred = document.createElement("td");
        const isPhish = item.prediction === "Phishing";
        tdPred.className = isPhish ? "badge-phishing" : "badge-legit";
        tdPred.textContent = item.prediction || "Unknown";

        const tdProb = document.createElement("td");
        const pct = ((Number(item.phishing_probability || 0)) * 100).toFixed(1);
        tdProb.textContent = `${pct}%`;

        const tdTier = document.createElement("td");
        tdTier.textContent = item.risk_tier || "N/A";

        const tdReason = document.createElement("td");
        const firstReason = Array.isArray(item.reasons) && item.reasons.length > 0
          ? toPlainEnglishReason(item.reasons[0])
          : "N/A";
        tdReason.textContent = firstReason;

        tr.appendChild(tdUrl);
        tr.appendChild(tdPred);
        tr.appendChild(tdProb);
        tr.appendChild(tdTier);
        tr.appendChild(tdReason);
        batchTableBody.appendChild(tr);
      });

      batchOutput.style.display = "block";
    }

    async function handleCsvScan() {
      const file = csvFileInput.files && csvFileInput.files[0];
      if (!file) {
        alert("Please select a .csv file first.");
        return;
      }

      scanCsvBtn.disabled = true;
      scanCsvBtn.textContent = "Scanning CSV...";

      try {
        const formData = new FormData();
        formData.append("file", file);

        const res = await fetch("/scan-csv", {
          method: "POST",
          body: formData
        });
        const data = await res.json();

        if (!res.ok) {
          throw new Error(data.error || "CSV scan failed.");
        }

        renderBatchResults(data);
      } catch (err) {
        alert(err.message);
      } finally {
        scanCsvBtn.disabled = false;
        scanCsvBtn.textContent = "Scan CSV";
      }
    }

    function downloadResultsCsv() {
      if (!latestBatchResults.length) return;
      const headers = ["url", "prediction", "phishing_probability", "risk_tier", "reasons"];
      const rows = [headers.join(",")];

      latestBatchResults.forEach((item) => {
        const reasonsStr = Array.isArray(item.reasons)
          ? item.reasons.map(toPlainEnglishReason).join(" | ")
          : "";
        const line = [
          escapeCsvCell(item.url),
          escapeCsvCell(item.prediction),
          escapeCsvCell(item.phishing_probability),
          escapeCsvCell(item.risk_tier),
          escapeCsvCell(reasonsStr)
        ].join(",");
        rows.push(line);
      });

      const blob = new Blob([rows.join("\\n")], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "phishing_scan_results.csv";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    }

    scanCsvBtn.addEventListener("click", handleCsvScan);
    downloadCsvBtn.addEventListener("click", downloadResultsCsv);

    // Initial history render
    renderHistory();
  </script>
</body>
</html>
"""


@app.get("/")
def home():
    return render_template_string(WEB_APP_HTML)


@app.get("/health")
def health():
    return jsonify({"status": "ok", "model_loaded": MODEL is not None})


@app.post("/check-url")
def check_url():
    data = request.get_json(silent=True) or {}
    raw_url = (data.get("url") or "").strip()

    if not raw_url:
        return jsonify({"error": "The 'url' field is required."}), 400

    if not raw_url.startswith(("http://", "https://")):
        return jsonify({"error": "Only http:// or https:// URLs are supported."}), 400

    result = predict_url(raw_url, model=MODEL)
    return jsonify(result), 200


@app.post("/scan-sms")
def scan_sms():
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()

    if not text:
        return jsonify({"error": "The 'text' field is required."}), 400

    results = predict_from_sms(text, model=MODEL)
    return jsonify({"results": results}), 200


@app.post("/scan-csv")
def scan_csv():
    if "file" not in request.files:
        return jsonify({"error": "No CSV file uploaded."}), 400

    uploaded_file = request.files["file"]
    if not uploaded_file or not uploaded_file.filename:
        return jsonify({"error": "Please choose a valid CSV file."}), 400

    if not uploaded_file.filename.lower().endswith(".csv"):
        return jsonify({"error": "Only .csv files are supported."}), 400

    try:
        raw_bytes = uploaded_file.read()
        df = pd.read_csv(io.BytesIO(raw_bytes))
    except Exception as exc:
        return jsonify({"error": f"Could not read CSV file: {exc}"}), 400

    if df.empty:
        return jsonify({"error": "Uploaded CSV file is empty."}), 400

    target_col = "url" if "url" in df.columns else df.columns[0]
    urls = [
        str(val).strip()
        for val in df[target_col].dropna().tolist()
        if str(val).strip()
    ]

    if not urls:
        return jsonify({"error": f"No valid URLs found in column '{target_col}'."}), 400

    truncated = len(urls) > MAX_WEB_CSV_ROWS
    urls_to_scan = urls[:MAX_WEB_CSV_ROWS]

    results = [predict_url(u, model=MODEL) for u in urls_to_scan]
    phishing_count = sum(1 for r in results if r["prediction"] == "Phishing")
    legit_count = len(results) - phishing_count

    return jsonify({
        "summary": {
            "total": len(results),
            "phishing": phishing_count,
            "legitimate": legit_count,
        },
        "truncated": truncated,
        "results": results,
    }), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)