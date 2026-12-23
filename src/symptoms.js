// Steps for a failed browser sign-in. Each list uses the last scan, so advice
// that this computer has already ruled out is not repeated.
import { firefoxMajor } from "./guide.js";

export const SYMPTOMS = [
  ["noPrompt", "The site never asked for a certificate"],
  ["wrongList", "My certificate is missing, or I see several"],
  ["pin", "My PIN was rejected or blocked"],
  ["warning", "The browser showed a security warning"],
  ["denied", "I signed in, but access was denied"],
  ["unreachable", "The page did not load"],
  ["newCard", "It stopped working after I got a new CAC"],
  ["signPdf", "I can’t sign a PDF"],
  ["email", "I can’t open encrypted email"],
];

const ONE_BROWSER = "Close every browser window, then open the site again. A browser can remember an earlier certificate choice.";
const PICK = "Choose the PIV Authentication certificate. Don’t choose a certificate for email signing or encryption.";
const PRIVATE = "Try an InPrivate or Incognito window. It forgets earlier choices and turns off most extensions.";
const SCANNING = "Security software can block CAC sign-in when it scans encrypted connections. Add an exception for the site in its settings. On a managed computer, ask your support desk.";

const pickStep = model => model.tip || PICK;

function certificate(data, purpose) {
  return data.reader.readers.flatMap(r => r.certificates ?? []).find(c => c.purpose === purpose);
}

function noPrompt(data, model) {
  const steps = [];
  const major = firefoxMajor(data.firefox);
  if (data.system?.default_browser === "Firefox" && major && major < 90) {
    steps.push("Your default browser is Firefox " + major + ". It can’t use certificates from Windows by default. Open the site in Edge or Chrome.");
  }
  if (data.firefox.client_certs_disabled || data.firefox.policy?.client_certs === false) {
    steps.push("Firefox is set to ignore certificates from the operating system. Try a different browser.");
  }
  steps.push(ONE_BROWSER, "Look for a CAC or smart card sign-in button. Some sites ask for a certificate only after you select it.", PRIVATE);
  steps.push(model.test?.[0] === "pass"
    ? "The local key test passed, so your card and its provider work. Ask the site’s support desk which browsers and networks it supports."
    : "Take the card out, put it back in and wait for the PIV authentication check to pass.", SCANNING);
  return steps;
}

function wrongList(data, model) {
  const steps = [pickStep(model)];
  if (data.expired_certificates) {
    steps.push("Windows holds expired DoD certificates. In the certificate list, choose one with a current date.");
  }
  steps.push("If the card’s certificate isn’t listed, reinsert the card, wait 10 seconds and check again.", ONE_BROWSER);
  return steps;
}

function pin() {
  return [
    "Stop now. More wrong attempts can block the card.",
    "Select Check again to see how many PIN tries are left. This doesn’t use a try.",
    "Check that Num Lock is on before you use the number pad. When it’s off, those keys don’t type numbers.",
    "If you’re unsure of the PIN, contact your ID card office. They can reset it.",
    "New middleware or a different reader won’t fix a blocked PIN.",
  ];
}

function warning(data, model) {
  const steps = ["Stop. Don’t continue past the warning. Check the site address for errors."];
  const roots = model.checks.find(c => c.label === "DoD root certificates");
  steps.push(roots.result[0] === "pass"
    ? "The three DoD roots are present, so ask the site’s support desk about its certificate."
    : "The DoD root certificate check hasn’t passed. Open that check above and follow its steps first.");
  steps.push("Check that the date, time and time zone on this computer are correct.");
  return steps;
}

function denied(_data, model) {
  return [
    "Your CAC may work correctly. The site can refuse an account that isn’t registered or approved.",
    "Close every browser window and try once more. " + pickStep(model),
    "Ask the site’s support desk about your account. Ask if the site needs a government device or network.",
  ];
}

function unreachable() {
  return [
    "Check that another website opens.",
    "Some DoD sites open only from a government network or an approved VPN. Ask the site’s support desk.",
    "Try the DoD Cyber Exchange button above. If that page opens, your internet connection works.",
    SCANNING,
  ];
}

function newCard(data, model) {
  const steps = [
    "A site can link your account to the certificate on your old CAC. Look for a “new CAC” or registration link, or contact the site’s support desk.",
    ONE_BROWSER, pickStep(model),
  ];
  if (data.expired_certificates) {
    steps.push("Expired DoD certificates are still on this computer. Ask your support desk before you delete any. You may need an old encryption certificate to read old email.");
  }
  return steps;
}

function signPdf(data) {
  const signature = certificate(data, "Signature");
  const steps = signature?.absent
    ? ["This card has no Digital Signature certificate. Contact your ID card office."]
    : ["Save the PDF, then open it in Adobe Acrobat Reader. The PDF viewer in a browser can’t add a CAC signature."];
  if (signature && !signature.absent && signature.in_windows === false) {
    steps.push("Windows doesn’t have the card’s Digital Signature certificate yet. Take the card out, put it back in and wait 10 seconds.");
  }
  steps.push("Select a signature field, then choose a certificate with a current date from the card that is in the reader now.");
  return steps;
}

function email(data) {
  const encryption = certificate(data, "Encryption");
  const steps = [];
  if (encryption?.absent) steps.push("This card has no Key Management certificate, so it can’t open encrypted email. Contact your ID card office.");
  else if (encryption?.in_windows === false) steps.push("Windows doesn’t have the card’s Key Management certificate yet. Take the card out, put it back in and wait 10 seconds.");
  steps.push(
    "Email that was encrypted for an older CAC needs that card’s key. Ask your support desk how to recover it. Don’t delete old certificates.",
    "Webmail may need an extra component or a specific browser to open encrypted email. Ask your email support desk what it supports.",
  );
  return steps;
}

const STEPS = { noPrompt, wrongList, pin, warning, denied, unreachable, newCard, signPdf, email };

export function advice(symptom, data, model) {
  if (!Object.hasOwn(STEPS, symptom)) return [];
  const steps = STEPS[symptom](data, model);
  // A failed setup check is the likely cause when no usable certificate shows.
  if (["noPrompt", "wrongList"].includes(symptom) && model.first) {
    steps.unshift("Fix this check first: " + model.first.label + ". " + model.first.result[2]);
  }
  return steps;
}
