const API_URL = "http://127.0.0.1:5000/check-url";

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && message.type === "CHECK_URL" && message.url) {
    fetch(API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ url: message.url })
    })
      .then(async (response) => {
        const data = await response.json();
        if (!response.ok) {
          sendResponse({ ok: false, error: data.error || "API error" });
          return;
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => {
        sendResponse({
          ok: false,
          error: err.message || "Backend server reachable nahi hai"
        });
      });

    return true;
  }
});
