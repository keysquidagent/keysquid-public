/**
 * Offscreen page with one job: clear a copied password from the clipboard
 * after 90 seconds (the background can't touch the clipboard itself).
 */
chrome.runtime.onMessage.addListener((m: { type?: string; text?: string }, sender: { id?: string }) => {
  if (sender.id !== chrome.runtime.id || (m?.type !== "ks-offscreen-clear" && m?.type !== "ks-offscreen-copy")) return false;
  // "copy" puts a one-time code on the clipboard after a fill; "clear" empties the clipboard 90 seconds later.
  const text = m.type === "ks-offscreen-copy" ? String(m.text ?? "") : "";
  const clear = (e: ClipboardEvent) => {
    e.clipboardData?.setData("text/plain", text);
    e.preventDefault();
  };
  document.addEventListener("copy", clear, { once: true });
  document.execCommand("copy");
  if (m.type === "ks-offscreen-clear") window.setTimeout(() => window.close(), 200);
  return false;
});

export {};
