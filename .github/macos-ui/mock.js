const query = new URLSearchParams(location.search), s = query.get("s");
// The Mac app reads no certificates or PIN count.
const card = { outcome: "PivCard", name: "Example USB Smart Card Reader", authentication: "ManualCheck", days_left: null, chain: null, pin_tries: null, issuers: [], certificates: [] };
const roots = l => ["DoD Root CA 3", "DoD Root CA 5", "DoD Root CA 6"].map(n => [n, l]);
const data = { platform: "macos", presence: { readers: 1, cards: 1 }, reader: { outcome: "PivCard", readers: [card] }, trust: { roots: roots("SystemKeychain"), misplaced: false },
  middleware: [], firefox: { version: "162.0.1", esr: false, policy: {}, profiles: 1, skipped: 0 },
  system: { default_browser: "Safari" }, expired_certificates: 0 };
if (s === "roots") { data.trust.roots = roots("Missing"); card.chain = "RootNotTrusted"; }
if (s === "nocard") { data.reader = { outcome: "ReaderReadyNoCard", readers: [{ outcome: "ReaderReadyNoCard", name: card.name }] }; }
if (s === "lowpin") { card.pin_tries = 1; card.days_left = 20; data.expired_certificates = 2; }
if (s === "pin") card.pin_tries = 3;
localStorage.clear();
if (s === "history") localStorage.setItem("x", "x");
window.__TAURI__ = { app: { getVersion: async () => "0.2.0" }, core: { invoke: async cmd => {
  if (cmd === "check_all") return s === "checking" ? new Promise(() => {}) : structuredClone(data);
  if (cmd === "card_presence") return data.presence;
  if (cmd === "test_authentication") return s === "pin" ? "PinRejected" : "Verified";
} } };
addEventListener("load", () => setTimeout(() => {
  const c = id => document.getElementById(id).click();
  if (s === "failed") { c("failure"); const x = document.getElementById("symptom"); x.selectedIndex = 2; x.dispatchEvent(new Event("change")); }
  if (s === "worked") c("success");
  if (s === "pin" || s === "tested") c("test-btn");
  if (s === "open") document.querySelectorAll("details").forEach(d => d.open = true);
  setTimeout(() => scrollTo(0, Number(query.get("y"))), 300);
}, 400));
