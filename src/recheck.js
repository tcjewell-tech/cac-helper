// Decides what a reader poll means. Kept apart from the page for testing.
const MAX_RETRIES = 3;
const RETRY_AFTER_MS = 5000;

// Windows copies certificates from the card a few seconds after insertion.
// Only that wait is worth repeating. A disabled service won't fix itself.
function waitingForWindows(data) {
  const services = data.services ?? {};
  return data.platform === "windows"
    && data.reader.readers.some(r => r.authentication === "NotInWindows")
    && !data.reader.readers.some(r => r.authentication === "Matched")
    && services.propagation !== "Disabled" && !services.propagation_policy_off;
}

export function recheck({ data, now, reading, retries, elapsed }) {
  const before = data.presence;
  if (!before || !now) return null;
  if (before.readers !== now.readers || before.cards !== now.cards || before.events !== now.events) {
    // Never replace a PIN warning or steps that the user is following.
    return reading ? "notice" : "refresh";
  }
  if (!reading && retries < MAX_RETRIES && elapsed >= RETRY_AFTER_MS && waitingForWindows(data)) {
    return "retry";
  }
  return null;
}
