// Remembers the setup from the last sign-in that the user confirmed, so a
// later failure can show what changed. Status codes and versions only: no
// names, card numbers, serial numbers or PINs. It stays on this computer.
import { CHAINS, LOCATIONS, SERVICE_LABELS, SERVICE_STATES, authTitle, selectedCard } from "./guide.js";

const KEY = "last-sign-in";

export function snapshot(data, date) {
  const card = selectedCard(data.reader.readers);
  const { build, release, default_browser } = data.system ?? {};
  const facts = {
    "Windows version": build && [release, "build " + build].filter(Boolean).join(", "),
    "Default browser": default_browser,
    "Firefox version": data.firefox.version,
    "Certificate propagation policy": data.services && (data.services.propagation_policy_off ? "Turned off" : "Not turned off"),
    "PIV authentication": card && authTitle(card.authentication),
    "Card certificate issuer": card?.issuers?.[0],
    "Issuer chain": card?.chain && (CHAINS[card.chain] || CHAINS.Unknown),
    "Middleware files": data.middleware.join(", ") || "None",
  };
  for (const [name, location] of data.trust.roots) facts[name] = LOCATIONS[location] || LOCATIONS.Unknown;
  for (const [key, label] of Object.entries(SERVICE_LABELS)) {
    const state = data.services?.[key];
    // Windows starts and stops these on demand, so that change means nothing.
    if (state) facts["Service: " + label] = ["Running", "Idle"].includes(state) ? "Available" : SERVICE_STATES[state] || SERVICE_STATES.Unknown;
  }
  return { date, facts: Object.fromEntries(Object.entries(facts).filter(([, value]) => value)) };
}

// A card that isn't inserted now is not a change, so skip absent values.
export function changes(saved, data) {
  const now = snapshot(data, "").facts;
  return Object.entries(saved.facts)
    .filter(([name, before]) => Object.hasOwn(now, name) && now[name] !== before)
    .map(([name, before]) => ({ name, before, now: now[name] }));
}

// Storage can be blocked, cleared or edited, so treat it as untrusted input.
export function load(storage) {
  try {
    const saved = JSON.parse(storage.getItem(KEY));
    const valid = /^\d{4}-\d\d-\d\d$/.test(saved?.date) && saved.facts && typeof saved.facts === "object"
      && Object.values(saved.facts).every(value => typeof value === "string");
    return valid ? { date: saved.date, facts: saved.facts } : null;
  } catch {
    return null;
  }
}

export function save(storage, saved) {
  try {
    storage.setItem(KEY, JSON.stringify(saved));
    return true;
  } catch {
    return false;
  }
}

export function forget(storage) {
  try {
    storage.removeItem(KEY);
    return true;
  } catch {
    return false;
  }
}
