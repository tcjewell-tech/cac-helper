const s = new URLSearchParams(location.search).get("s");
const cert = (purpose, issuer, in_windows, days_left = 412) => ({ purpose, absent: false, days_left, issuer, in_windows });
const card = { outcome: "PivCard", name: "Example USB Smart Card Reader", authentication: "Matched", days_left: 412, chain: "Complete", pin_tries: 3,
  issuers: ["DOD ID CA-79", "DoD Root CA 6"],
  certificates: [cert("Authentication", "DOD ID CA-79", true), cert("Signature", "DOD EMAIL CA-79", true), cert("Encryption", "DOD EMAIL CA-79", true), cert("CardOnly", "DOD ID CA-79", false)] };
const roots = l => ["DoD Root CA 3", "DoD Root CA 5", "DoD Root CA 6"].map(n => [n, l]);
const data = { platform: "macos", presence: { readers: 1, cards: 1 }, reader: { outcome: "PivCard", readers: [card] }, trust: { roots: roots("Machine"), misplaced: false },
  middleware: [], firefox: { version: "162.0.1", esr: false, policy: {}, profiles: 1, skipped: 0 },
  services: { smart_card: "Running", propagation: "Running", device_enumeration: "Running", propagation_policy_off: false },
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
}, 400));
