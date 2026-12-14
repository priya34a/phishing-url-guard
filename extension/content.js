(() => {
  const currentUrl = window.location.href;

  if (!currentUrl.startsWith("http://") && !currentUrl.startsWith("https://")) {
    return;
  }

  function getFriendlySummary(isPhishing, riskTier) {
    if (!isPhishing && riskTier === "Low Risk") {
      return "Low phishing risk — no suspicious URL patterns detected.";
    }
    if (riskTier === "Medium Risk") {
      return "Moderate phishing risk — verify the domain before entering details.";
    }
    return "High phishing risk — avoid sharing passwords or personal information.";
  }

  function renderBadge(result) {
    const existing = document.getElementById("phishing-url-guard-badge");
    if (existing) {
      existing.remove();
    }

    const isPhishing = result.prediction === "Phishing";
    const probPercent = ((result.phishing_probability || 0) * 100).toFixed(1);
    const riskTier = result.risk_tier || "N/A";
    const friendlySummary = getFriendlySummary(isPhishing, riskTier);
    const topReason =
      Array.isArray(result.reasons) && result.reasons.length > 0
        ? result.reasons[0]
        : "";

    const badge = document.createElement("div");
    badge.id = "phishing-url-guard-badge";

    const bgColor = isPhishing ? "#b91c1c" : "#15803d";
    const borderColor = isPhishing ? "#fca5a5" : "#86efac";
    const statusText = isPhishing ? "PHISHING WARNING" : "SAFE URL";

    badge.style.cssText = `
      position: fixed;
      top: 16px;
      right: 16px;
      z-index: 2147483647;
      max-width: 320px;
      background: ${bgColor};
      color: #ffffff;
      border: 1.5px solid ${borderColor};
      border-radius: 10px;
      padding: 10px 14px;
      font-family: Arial, sans-serif;
      font-size: 12.5px;
      line-height: 1.4;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
    `;

    const headerRow = document.createElement("div");
    headerRow.style.cssText = `
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-weight: 700;
      margin-bottom: 4px;
    `;

    const titleSpan = document.createElement("span");
    titleSpan.textContent = `${statusText} (${probPercent}%)`;

    const closeBtn = document.createElement("button");
    closeBtn.textContent = "×";
    closeBtn.title = "Close";
    closeBtn.style.cssText = `
      background: transparent;
      border: none;
      color: #ffffff;
      font-size: 16px;
      font-weight: bold;
      cursor: pointer;
      padding: 0 2px;
      line-height: 1;
    `;
    closeBtn.addEventListener("click", () => badge.remove());

    headerRow.appendChild(titleSpan);
    headerRow.appendChild(closeBtn);

    const metaDiv = document.createElement("div");
    metaDiv.textContent = `Risk: ${riskTier}`;
    metaDiv.style.cssText = "font-size: 11.5px; opacity: 0.95;";

    const summaryDiv = document.createElement("div");
    summaryDiv.textContent = friendlySummary;
    summaryDiv.style.cssText =
      "font-size: 11.5px; margin-top: 4px; font-weight: 600; opacity: 0.98;";

    badge.appendChild(headerRow);
    badge.appendChild(metaDiv);
    badge.appendChild(summaryDiv);

    if (isPhishing && topReason) {
      const reasonDiv = document.createElement("div");
      reasonDiv.textContent = `Reason: ${topReason}`;
      reasonDiv.style.cssText =
        "font-size: 11px; margin-top: 4px; opacity: 0.95;";
      badge.appendChild(reasonDiv);
    }

    document.documentElement.appendChild(badge);
  }

  chrome.runtime.sendMessage(
    { type: "CHECK_URL", url: currentUrl },
    (response) => {
      if (chrome.runtime.lastError || !response || !response.ok) {
        return;
      }
      renderBadge(response.data);
    }
  );
})();