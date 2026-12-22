// Plain text for a support desk. Built only from status codes and counts.
// Reader names can hold serial numbers, so readers are numbered instead.
import { CHAINS, SERVICE_LABELS, SERVICE_STATES, firefoxLines, readerTitle } from "./guide.js";
import { changes } from "./history.js";
import { SYMPTOMS } from "./symptoms.js";

const STATES = { pass: "OK", warn: "CHECK", wait: "WAITING", fail: "PROBLEM" };

function platformLine(data) {
  if (data.platform !== "windows") return "System: " + data.platform;
  const { build, release } = data.system ?? {};
  if (!build) return "System: Windows, build unknown";
  // The registry still calls Windows 11 “Windows 10”. Build 22000 is the first 11.
  const name = Number(build) >= 22000 ? "Windows 11" : "Windows 10 or earlier";
  return "System: " + name + (release ? " " + release : "") + ", build " + build;
}

function section(title, lines) {
  return lines.length ? ["", title, ...lines.map(line => "- " + line)] : [];
}

export function report(data, model, { version, date, signIn, symptom, error, saved } = {}) {
  const services = data.services ?? {};
  const cards = data.reader.readers.filter(r => typeof r.days_left === "number");
  const usb = data.usb_readers;
  const outcome = [];
  if (model.test) outcome.push("Local key test: " + model.test[1]);
  if (signIn) outcome.push("Browser sign-in: " + (signIn === "worked" ? "worked" : "failed"));
  const reported = SYMPTOMS.find(([id]) => id === symptom);
  if (reported) outcome.push("User reported: " + reported[1]);
  if (error) outcome.push("Error message: " + error);
  if (saved) outcome.push("Last confirmed sign-in: " + saved.date);
  return [
    "CAC Helper support report",
    "App version: " + (version || "unknown"),
    "Date: " + date,
    platformLine(data),
    ...(data.system?.default_browser ? ["Default browser: " + data.system.default_browser] : []),
    ...section("Checks", model.checks.map(c => STATES[c.result[0]] + ": " + c.label + ": " + c.result[1])),
    ...section("Readers", data.reader.readers.map((r, i) => "Reader " + (i + 1) + ": " + readerTitle(r.outcome))
      .concat(usb ? ["USB readers in Device Manager: " + (usb.map(code => code ? "Code " + code : "working").join(", ") || "none")] : [])),
    ...section("Card certificate", cards.flatMap(r => [
      "Days until it expires: " + r.days_left,
      "Issuer chain: " + (CHAINS[r.chain] || CHAINS.Unknown),
      ...(r.issuers?.length ? ["Issuers: " + r.issuers.join(", ")] : []),
    ])),
    ...section("PIN status", model.pin && !model.test ? [model.pin] : []),
    ...section("Certificates on the card", model.certificates.map(c => c.name + ": " + c.status)),
    ...section("Root certificates", data.trust.roots.map(([name, location]) => name + ": " + location)),
    ...section("Windows services", Object.entries(SERVICE_LABELS)
      .filter(([key]) => services[key])
      .map(([key, label]) => label + ": " + (SERVICE_STATES[services[key]] || SERVICE_STATES.Unknown))
      .concat(services.propagation_policy_off ? ["Certificate propagation is turned off by policy"] : [])),
    ...section("Notes", model.notes.map(([title]) => title)),
    ...section("Middleware files", data.middleware),
    ...section("Firefox", firefoxLines(data)),
    ...section("Results", outcome),
    ...section("Changed since that sign-in", saved ? changes(saved, data).map(c => c.name + ": " + c.before + " to " + c.now) : []),
    "",
    "This report has no names, card numbers, certificate serial numbers or PINs.",
  ].join("\n");
}
