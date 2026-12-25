const HOST = "com.usbkey.native_bridge";

async function getActiveDomain() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  try {
    return { tabId: tab.id, domain: new URL(tab.url).hostname };
  } catch {
    return { tabId: tab?.id, domain: "" };
  }
}

function sendNative(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendNativeMessage(HOST, msg, (resp) => {
      if (chrome.runtime.lastError) return reject(chrome.runtime.lastError.message);
      resolve(resp);
    });
  });
}

async function autofill(tabId, username, password) {
  await chrome.scripting.executeScript({
    target: { tabId },
    args: [username, password],
    func: (u, p) => {
      const pw = document.querySelector('input[type="password"]');
      const user = document.querySelector('input[type="email"], input[type="text"], input[name*="user"]');
      if (user) { user.value = u; user.dispatchEvent(new Event("input", { bubbles: true })); }
      if (pw) { pw.value = p; pw.dispatchEvent(new Event("input", { bubbles: true })); }
    },
  });
}

(async () => {
  const statusEl = document.getElementById("status");
  const listEl = document.getElementById("list");
  try {
    const { tabId, domain } = await getActiveDomain();
    const res = await sendNative({ action: "list_credentials", domain });
    if (!res?.ok) throw new Error(res?.error || "Bridge error");
    statusEl.textContent = `Connected (${res.credentials.length} match(es) for ${domain || "all"})`;
    for (const c of res.credentials) {
      const div = document.createElement("div");
      div.className = "item";
      div.innerHTML = `<div><strong>${c.site}</strong><br/><small>${c.username}</small></div>`;
      const btn = document.createElement("button");
      btn.textContent = "Fill";
      btn.onclick = async () => {
        const full = await sendNative({ action: "get_credential", entry_id: c.entry_id });
        if (full?.ok) await autofill(tabId, full.credential.username, full.credential.password);
      };
      div.appendChild(btn);
      listEl.appendChild(div);
    }
  } catch (err) {
    statusEl.textContent = `Bridge unavailable: ${err}`;
  }
})();
