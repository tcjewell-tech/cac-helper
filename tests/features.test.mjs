import test from "node:test";
import assert from "node:assert/strict";
import { explain } from "../src/errors.js";
import { changes, forget, load, save, snapshot } from "../src/history.js";
import { firefoxLines, guide } from "../src/guide.js";
import { recheck } from "../src/recheck.js";
import { report } from "../src/report.js";
import { SYMPTOMS, advice } from "../src/symptoms.js";

function fixture(card = {}, extra = {}) {
  return {
    platform: "windows",
    presence: { readers: 1, cards: 1 },
    reader: {
      outcome: "PivCard",
      readers: [{ outcome: "PivCard", name: "Reader SN12345", authentication: "Matched", days_left: 400, chain: "Complete", ...card }],
    },
    trust: { roots: [3, 5, 6].map(n => ["DoD Root CA " + n, "Machine"]), misplaced: false },
    middleware: [],
    firefox: { version: "162.0.1", esr: false, policy: {}, profiles: 1, skipped: 0 },
    services: { smart_card: "Running", propagation: "Running", device_enumeration: "Running", propagation_policy_off: false },
    system: { build: "26300", release: "26H2", default_browser: "Microsoft Edge" },
    expired_certificates: 0,
    ...extra,
  };
}

const withServices = (data, services) => ({ ...data, services: { ...data.services, ...services } });
const noService = () => fixture({}, { reader: { outcome: "PcscServiceUnavailable", readers: [] } });

test("an idle service is normal and a disabled one is named with its fix", () => {
  const idle = guide(withServices(noService(), { smart_card: "Idle" }));
  assert.equal(idle.first.result[1], "Connect your reader");
  const disabled = guide(withServices(noService(), { smart_card: "Disabled" }));
  assert.equal(disabled.next, "Smart Card service is disabled");
  assert.match(disabled.hint, /Startup type to Manual/);
  assert.equal(guide(withServices(noService(), { smart_card: "Missing" })).next, "Smart Card service is missing");
});

test("propagation problems replace the wait message only when the certificate is absent", () => {
  const absent = fixture({ authentication: "NotInWindows" });
  assert.equal(guide(absent).checks[1].result[1], "Waiting for Windows");
  assert.equal(guide(withServices(absent, { propagation: "Disabled" })).checks[1].result[1], "Certificate Propagation is disabled");
  assert.equal(guide(withServices(absent, { propagation_policy_off: true })).checks[1].result[1], "A policy blocks card certificates");
  assert.equal(guide(withServices(fixture(), { propagation: "Disabled" })).ready, true);
});

test("expiry separates an expired card from a wrong clock", () => {
  assert.equal(guide(fixture({ authentication: "NotCurrent", days_left: -2 })).checks[1].result[1], "This CAC certificate has expired");
  const notCopied = guide(withServices(fixture({ authentication: "NotInWindows", days_left: -2 }), { propagation: "Disabled" }));
  assert.equal(notCopied.checks[1].result[1], "This CAC certificate has expired");
  assert.equal(notCopied.checks[1].office, true);
  assert.equal(guide(fixture({ authentication: "NotCurrent", days_left: 90 })).checks[1].result[1], "Check certificate dates");
  const titles = days => guide(fixture({ days_left: days })).notes.map(n => n[0]);
  assert.deepEqual(titles(31), []);
  assert.deepEqual(titles(30), ["Your CAC certificate expires soon"]);
  assert.deepEqual(titles(0), ["Your CAC certificate expires soon"]);
});

test("notes never block a ready setup, but a blocked issuer does", () => {
  for (const chain of ["IssuerMissing", "OtherRoot", "NotCurrent"]) {
    const model = guide(fixture({ chain }, { expired_certificates: 2 }));
    assert.equal(model.ready, true);
    assert.equal(model.notes.length, 2);
  }
  assert.equal(guide(fixture({ chain: "Complete" })).notes.length, 0);
  assert.equal(guide(fixture({ chain: "Unknown" })).notes.length, 0);
  for (const chain of ["RootNotTrusted", "Unknown"]) {
    const model = guide(fixture({ chain }));
    assert.equal(model.ready, false);
    assert.equal(model.first.result[1], "Your certificate chain isn’t confirmed");
  }
  const blocked = guide(fixture({ chain: "Blocked" }));
  assert.equal(blocked.ready, false);
  assert.equal(blocked.first.result[1], "Review the trust store");
  assert.equal(blocked.first.tools, false);
});

test("Firefox guidance follows the version and lets policy override it", () => {
  const text = firefox => firefoxLines(fixture({}, { firefox })).join(" ");
  assert.match(text({ version: "89.0", policy: {} }), /doesn’t use certificates/);
  assert.match(text({ version: "115.9.0", esr: true, policy: {} }), /115\.9\.0 ESR is installed.*doesn’t trust DoD roots/);
  assert.doesNotMatch(text({ version: "115.9.0", policy: { import_roots: true } }), /doesn’t trust/);
  assert.doesNotMatch(text({ version: "120.0", policy: {} }), /doesn’t/);
  assert.match(text({ version: "162.0", policy: { client_certs: false } }), /policy turns off OS client certificates/);
  assert.match(text({ version: null, policy: {} }), /wasn’t found/);
});

test("a reader change refreshes, but never while the user follows a warning", () => {
  const base = { data: fixture(), now: { readers: 1, cards: 1 }, reading: false, retries: 0, elapsed: 60000 };
  assert.equal(recheck(base), null);
  assert.equal(recheck({ ...base, now: { readers: 1, cards: 0 } }), "refresh");
  assert.equal(recheck({ ...base, now: { readers: 1, cards: 0 }, reading: true }), "notice");
  assert.equal(recheck({ ...base, now: null }), null);
  const swapped = { ...base, data: fixture({}, { presence: { readers: 1, cards: 1, events: 1 } }), now: { readers: 1, cards: 1, events: 3 } };
  assert.equal(recheck(swapped), "refresh");
});

test("retries wait for Windows to copy the certificate and then stop", () => {
  const data = fixture({ authentication: "NotInWindows" });
  const base = { data, now: { readers: 1, cards: 1 }, reading: false, retries: 0, elapsed: 5000 };
  assert.equal(recheck(base), "retry");
  assert.equal(recheck({ ...base, elapsed: 4999 }), null);
  assert.equal(recheck({ ...base, retries: 3 }), null);
  assert.equal(recheck({ ...base, reading: true }), null);
  assert.equal(recheck({ ...base, data: withServices(data, { propagation: "Disabled" }) }), null);
});

test("every symptom has steps, and the safety steps come first", () => {
  const data = fixture({}, { expired_certificates: 1 });
  for (const [id] of SYMPTOMS) assert.ok(advice(id, data, guide(data)).length >= 2, id);
  assert.deepEqual(advice("", data, guide(data)), []);
  assert.deepEqual(advice("constructor", data, guide(data)), []);
  assert.match(advice("pin", data, guide(data))[0], /^Stop/);
  assert.match(advice("warning", data, guide(data))[0], /Don’t continue past the warning/);
});

test("symptom steps use the scan", () => {
  const old = fixture({}, { firefox: { version: "78.0", policy: {} }, system: { default_browser: "Firefox" } });
  assert.match(advice("noPrompt", old, guide(old))[0], /Firefox 78/);
  const missing = fixture();
  missing.trust.roots[0][1] = "Missing";
  assert.match(advice("noPrompt", missing, guide(missing))[0], /^Fix this check first: DoD root certificates/);
  assert.match(advice("warning", missing, guide(missing))[1], /hasn’t passed/);
});

test("the report has the facts and leaves out reader names", () => {
  const data = fixture();
  const text = report(data, guide(data, "Verified"), { version: "0.1.0", date: "2026-12-22", signIn: "failed", symptom: "denied" });
  for (const part of ["App version: 0.1.0", "Windows 11 26H2, build 26300", "Days until it expires: 400", "DoD Root CA 3: Machine",
    "Smart Card: Running", "Local key test: Authentication key verified", "Browser sign-in: failed", "access was denied"]) {
    assert.ok(text.includes(part), part);
  }
  assert.ok(!text.includes("SN12345"));
});

test("the report also works with no reader and on macOS", () => {
  const empty = noService();
  assert.ok(report(empty, guide(empty), { date: "2026-12-22" }).includes("App version: unknown"));
  const mac = fixture({ authentication: "ManualCheck", days_left: undefined, chain: undefined });
  mac.platform = "macos";
  for (const key of ["services", "system", "expired_certificates"]) delete mac[key];
  const text = report(mac, guide(mac), { date: "2026-12-22" });
  assert.ok(text.includes("System: macos"));
  assert.ok(!text.includes("undefined"));
});

const CARD = [
  { purpose: "Authentication", absent: false, days_left: 400, issuer: "DOD ID CA-72", in_windows: true },
  { purpose: "Signature", absent: false, days_left: 400, issuer: "DOD EMAIL CA-71", in_windows: false },
  { purpose: "Encryption", absent: true },
  { purpose: "CardOnly", absent: false },
];
const noReader = codes => fixture({}, { usb_readers: codes, reader: { outcome: "NoReaderFound", readers: [] } });

test("a driver problem is named instead of asking for a reader that is already connected", () => {
  const broken = guide(noReader([28]));
  assert.equal(broken.next, "The reader has a driver problem");
  assert.match(broken.hint, /No driver is installed.*Code 28/);
  assert.match(guide(noReader([99])).hint, /Device status\. Device Manager calls this Code 99/);
  assert.equal(guide(noReader([0])).next, "The reader is connected but not ready");
  const absent = guide(noReader([]));
  assert.equal(absent.next, "Connect your reader");
  assert.match(absent.checks[0].steps[0], /doesn’t see a smart card reader on USB/);
  assert.match(guide({ ...noService(), usb_readers: [] }).checks[0].steps[0], /doesn’t see a smart card reader on USB/);
  assert.deepEqual(guide(noReader(null)).checks[0].steps, []);
  assert.equal(guide(withServices(noService(), { smart_card: "Disabled" })).next, "Smart Card service is disabled");
  assert.equal(guide(fixture({}, { usb_readers: [28, 0] })).ready, true);
});

test("a reader that doesn’t see the card gets steps", () => {
  const empty = n => fixture({}, { reader: { outcome: "ReaderReadyNoCard", readers: Array(n).fill({ name: "R", outcome: "ReaderReadyNoCard" }) } });
  assert.match(guide(empty(1)).checks[0].steps[0], /gold chip/);
  assert.match(guide(empty(2)).checks[0].steps[0], /This computer has 2 readers/);
  assert.deepEqual(guide(fixture()).checks[0].steps, []);
});

test("the card list marks the one certificate for websites", () => {
  const model = guide(fixture({ certificates: CARD }));
  assert.deepEqual(model.certificates.map(c => c.pick), [true, false, false, false]);
  // Never tell the user to choose an expired certificate.
  const expired = guide(fixture({ certificates: [{ ...CARD[0], days_left: -1 }] }));
  assert.equal(expired.certificates[0].pick, false);
  assert.match(expired.tip, /has expired/);
  assert.deepEqual(model.certificates.map(c => c.status), [
    "400 days left · Issued by DOD ID CA-72 · In Windows",
    "400 days left · Issued by DOD EMAIL CA-71 · Not in Windows",
    "Not on this card", "Couldn’t be read",
  ]);
  assert.equal(model.tip, "In the browser’s list, choose the certificate issued by DOD ID CA-72.");
  const same = CARD.map(c => ({ ...c, issuer: "DOD ID CA-72" }));
  assert.match(guide(fixture({ certificates: same })).tip, /Smart Card Logon/);
  assert.equal(guide(fixture()).tip, "");
  assert.equal(guide(fixture({ certificates: [{ ...CARD[0], issuer: "Another authority" }] })).tip, "");
  assert.deepEqual(guide(fixture({ certificates: CARD }), "CheckAgain").certificates, []);
});

test("PIN tries are shown, and a low count stops optional PIN prompts", () => {
  const normal = guide(fixture({ pin_tries: 3 }));
  assert.equal(normal.pin, "PIN tries left at this check: 3.");
  assert.equal(normal.canTest, true);
  const last = guide(fixture({ pin_tries: 1 }));
  assert.match(last.pin, /wrong PIN now blocks/);
  assert.equal(last.next, "1 PIN try left");
  assert.match(last.hint, /blocks your card/);
  assert.equal(guide(fixture({ pin_tries: 1, authentication: "NoKeyLink" })).lastTry, false);
  assert.equal(last.canTest, false);
  const blocked = guide(fixture({ pin_tries: 0 }));
  assert.equal(blocked.next, "PIN blocked");
  assert.equal(blocked.ready, false);
  assert.equal(blocked.canTest, false);
  assert.equal(blocked.checks[1].office, true);
  assert.match(guide(fixture({ pin_tries: null })).pin, /didn’t report/);
  assert.equal(guide(fixture({ pin_tries: null })).canTest, true);
  assert.equal(guide(fixture()).pin, "");
});

test("a PIN count is not shown after a test that may have changed it", () => {
  const data = fixture({ pin_tries: 3 });
  // The user can cancel after a wrong PIN, so a canceled test counts too.
  for (const result of ["PinRejected", "Verified", "Cancelled"]) {
    assert.match(guide(data, result).pin, /^Select Check again/);
    assert.ok(!guide(data, result).printed.some(([name]) => name === "PIN tries left"));
  }
  assert.ok(report(data, guide(data), { date: "2026-12-22" }).includes("PIN tries left at this check: 3"));
  assert.ok(!report(data, guide(data, "PinRejected"), { date: "2026-12-22" }).includes("tries left at this check"));
});

test("a card without a sign-in certificate says so and offers the ID card office", () => {
  const model = guide(fixture({ authentication: "CertificateAbsent", days_left: undefined, certificates: [{ purpose: "Authentication", absent: true }] }));
  assert.equal(model.next, "No PIV Authentication certificate");
  assert.equal(model.checks[1].office, true);
  assert.equal(model.tip, "");
  assert.equal(guide(fixture()).checks[1].office, false);
});

test("the issuer path names the missing link", () => {
  const path = (chain, issuers) => guide(fixture({ chain, issuers })).checks[1].path;
  assert.deepEqual(path("Complete", ["DOD ID CA-72", "DoD Root CA 3"]), ["Your certificate", "DOD ID CA-72", "DoD Root CA 3 (trusted DoD root)"]);
  assert.deepEqual(path("IssuerMissing", ["DOD ID CA-72"]), ["Your certificate", "DOD ID CA-72 (not on this computer)"]);
  assert.deepEqual(path("Unknown", []), []);
  assert.equal(guide(fixture({ chain: "IssuerMissing", issuers: ["DOD ID CA-72"] })).notes[0][0], "DOD ID CA-72 isn’t on this computer");
  assert.equal(guide(fixture({ chain: "IssuerMissing", issuers: ["Another authority"] })).notes[0][0], "An issuing certificate isn’t on this computer");
});

test("pasted errors map to their own cause", () => {
  const model = guide(fixture());
  for (const [text, title] of [
    ["No Client Certificate presented #555.550130d6", /didn’t get a usable certificate/],
    ["ERR_BAD_SSL_CLIENT_AUTH_CERT", /didn’t get a usable certificate/],
    ["net::ERR_SSL_CLIENT_AUTH_SIGNATURE_FAILED", /couldn’t use its key/],
    ["HTTP Error 403.7 - Forbidden", /didn’t get/], ["403.13", /revoked/], ["403.16", /doesn’t trust/], ["403.17", /expired/],
    ["Error 403 Forbidden", /refused access/],
    ["NET::ERR_CERT_AUTHORITY_INVALID", /doesn’t trust the website/],
    ["SEC_ERROR_UNKNOWN_ISSUER", /doesn’t trust the website/],
    ["NET::ERR_CERT_DATE_INVALID", /date is wrong/],
    ["ERR_NAME_NOT_RESOLVED", /couldn’t find the website/],
    ["ERR_CONNECTION_TIMED_OUT", /didn’t answer/],
    ["Error Code: 2148073485", /key for your signature/],
  ]) assert.match(explain(text, model)?.title ?? "none", title, text);
  for (const text of ["", "hello", "4030", undefined]) assert.equal(explain(text, model), null);
});

test("an error caused by setup points to the failed check first", () => {
  const missing = fixture();
  missing.trust.roots[0][1] = "Missing";
  assert.match(explain("ERR_CERT_AUTHORITY_INVALID", guide(missing)).steps[0], /^Fix this check first: DoD root/);
  assert.match(explain("ERR_CERT_AUTHORITY_INVALID", guide(fixture())).steps[0], /^Don’t continue/);
});

test("history reports real changes and ignores normal ones", () => {
  const saved = snapshot(fixture({ issuers: ["DOD ID CA-72"] }), "2026-12-01");
  assert.deepEqual(changes(saved, fixture({ issuers: ["DOD ID CA-72"] })), []);
  assert.deepEqual(changes(saved, withServices(fixture({ issuers: ["DOD ID CA-72"] }), { smart_card: "Idle" })), []);
  assert.deepEqual(changes(saved, noService()), []);
  const later = fixture({ issuers: ["DOD ID CA-80"] }, { system: { build: "27000", release: "27H2", default_browser: "Microsoft Edge" } });
  later.trust.roots[0][1] = "Missing";
  assert.deepEqual(changes(saved, later).map(c => c.name), ["Windows version", "Card certificate issuer", "DoD Root CA 3"]);
  const lost = withServices(fixture({ authentication: "NotInWindows", issuers: ["DOD ID CA-72"] }), { propagation_policy_off: true });
  assert.deepEqual(changes(saved, lost).map(c => c.name), ["Certificate propagation policy", "PIV authentication"]);
  assert.ok(!JSON.stringify(saved).includes("SN12345"));
});

test("saved history survives a round trip and bad storage is ignored", () => {
  const items = new Map();
  const storage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, v), removeItem: k => items.delete(k) };
  assert.equal(load(storage), null);
  const saved = snapshot(fixture(), "2026-12-01");
  assert.equal(save(storage, saved), true);
  assert.deepEqual(load(storage), saved);
  for (const bad of ["{", "null", "[]", '{"date":"x","facts":{}}', '{"date":"2026-12-01","facts":{"a":1}}', '{"date":"2026-12-01"}']) {
    items.set("last-sign-in", bad);
    assert.equal(load(storage), null, bad);
  }
  assert.equal(forget(storage), true);
  assert.equal(items.size, 0);
  const blocked = { getItem() { throw Error(); }, setItem() { throw Error(); }, removeItem() { throw Error(); } };
  assert.deepEqual([load(blocked), save(blocked, saved), forget(blocked)], [null, false, false]);
});

test("the report adds card, driver and change details without the pasted text", () => {
  const data = fixture({ certificates: CARD, issuers: ["DOD ID CA-72"] }, { usb_readers: [0, 28] });
  const saved = snapshot(fixture({ issuers: ["DOD ID CA-60"] }), "2026-12-01");
  const text = report(data, guide(data), { date: "2026-12-22", saved, error: "The website didn’t answer" });
  for (const part of ["USB readers in Device Manager: working, Code 28", "Digital Signature: 400 days left", "Issuers: DOD ID CA-72",
    "Last confirmed sign-in: 2026-12-01", "Card certificate issuer: DOD ID CA-60 to DOD ID CA-72", "Error message: The website"]) {
    assert.ok(text.includes(part), part);
  }
  assert.ok(!text.includes("SN12345") && !text.includes("undefined"));
});

test("signing and email steps use the card’s certificates", () => {
  const data = fixture({ certificates: CARD });
  assert.match(advice("signPdf", data, guide(data)).join(" "), /doesn’t have the card’s Digital Signature/);
  assert.match(advice("email", data, guide(data))[0], /no Key Management certificate/);
  assert.match(advice("email", fixture(), guide(fixture()))[0], /older CAC/);
});
