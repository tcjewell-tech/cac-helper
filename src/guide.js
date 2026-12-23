// All status decisions live here so simulated hardware can exercise the same
// guidance as the desktop app. Unrecognized results never produce a pass.
const READER = {
  PcscServiceUnavailable: ["wait", "Connect your reader", "The smart card service is idle or unavailable. It may start when a reader connects."],
  NoReaderFound: ["wait", "Connect your reader", "Plug the reader directly into a USB port, insert your CAC and check again."],
  ReaderReadyNoCard: ["wait", "Insert your CAC", "Seat the card as shown on the reader. CAC Helper checks again when it sees the card."],
  CardBusy: ["warn", "The card is busy", "Finish any open smart card prompt, close other apps using the card and check again."],
  CardUnreadable: ["warn", "The card didn’t respond", "Reseat the card and try another USB port. Check the chip orientation shown on the reader."],
  CardNotRecognized: ["warn", "Card type unconfirmed", "No supported PIV or CAC application responded. Check which card is inserted and try again."],
  LegacyCard: ["warn", "Legacy card detected", "The card responded to a legacy application only. Ask your support desk about compatible middleware."],
  PivCard: ["pass", "PIV card detected", "The card responded to the PIV application check."],
  CheckFailed: ["warn", "Reader check unavailable", "Reconnect the reader, then check again. If this continues, ask your support desk to check the reader driver."],
};

const AUTH = {
  Matched: ["pass", "Authentication certificate found", "Windows has this card’s current PIV Authentication certificate."],
  OtherProvider: ["pass", "Certificate linked to another provider", "The card certificate matches Windows. Its provider is outside the scope of the local key test."],
  NoKeyLink: ["warn", "Key provider link missing", "Windows sees the certificate without a key provider link. Reinsert the card. If this persists, ask your support desk about the smart card driver."],
  NotCurrent: ["warn", "Check certificate dates", "The certificate is outside its validity dates. Check your system clock, then contact your ID card office if needed."],
  NotInWindows: ["warn", "Waiting for Windows", "The card’s authentication certificate hasn’t appeared in Windows. Wait 10 seconds and check again. If it stays missing, check the Certificate Propagation service and reader driver."],
  CertificateUnreadable: ["warn", "Certificate read incomplete", "The PIV application responded, but its authentication certificate couldn’t be read. Reinsert the card, then try the browser if this persists."],
  CertificateAbsent: ["fail", "No PIV Authentication certificate", "This card has no certificate for website sign-in. Contact your ID card office."],
  StoreUnavailable: ["warn", "Windows check unavailable", "The Personal certificate store couldn’t be read. Try again or check with your support desk."],
  ManualCheck: ["wait", "Confirm in your browser", "Check for a PIV Authentication certificate in your browser’s sign-in prompt."],
  Waiting: ["wait", "Waiting for a PIV card", "This check starts when the reader detects a PIV card."],
};

export const LOCATIONS = {
  Account: "Your account",
  Machine: "This computer",
  Blocked: "Explicitly blocked",
  NotCurrent: "Outside validity dates",
  IntermediateOnly: "In intermediate store only",
  SystemKeychain: "System keychain",
  Missing: "Missing",
  Unknown: "Check unavailable",
};

export const SERVICE_LABELS = {
  smart_card: "Smart Card",
  propagation: "Certificate Propagation",
  device_enumeration: "Smart Card Device Enumeration Service",
};

export const SERVICE_STATES = {
  Running: "Running",
  Idle: "Ready, starts when needed",
  Disabled: "Disabled",
  Missing: "Not installed",
  Unknown: "Check unavailable",
};

export const CHAINS = {
  Complete: "Complete, ends at a DoD root",
  IssuerMissing: "Issuing certificate not on this computer",
  RootNotTrusted: "Root not trusted on this computer",
  OtherRoot: "Ends at a different root",
  NotCurrent: "A certificate is outside its dates",
  Blocked: "Explicitly blocked",
  Unknown: "Check unavailable",
};

const PURPOSES = {
  Authentication: ["PIV Authentication", "Signs you in to websites."],
  Signature: ["Digital Signature", "Signs documents and email."],
  Encryption: ["Key Management", "Opens encrypted email. Don’t use it for sign-in."],
  CardOnly: ["Card Authentication", "Identifies the card, for example at a door. Don’t use it for sign-in."],
};

// Microsoft’s Device Manager error messages. 0 means no problem.
const DRIVER_PROBLEMS = {
  10: "Windows couldn’t start the reader. In Device Manager, right-click the reader and select Update driver.",
  14: "Restart this computer to finish the reader setup.",
  22: "The reader is turned off. In Device Manager, right-click the reader and select Enable device.",
  28: "No driver is installed for the reader. Run Windows Update, or get the driver from the reader maker’s website.",
  31: "Windows couldn’t load the reader driver. In Device Manager, right-click the reader and select Update driver.",
  39: "The reader driver is damaged or missing. Install it again from Windows Update or the reader maker’s website.",
  43: "The reader reported a failure. Unplug it, wait a few seconds and use a different USB port.",
  52: "Windows blocked the reader driver because its signature isn’t valid. Get a signed driver from the reader maker’s website.",
};

const CARD_STEPS = [
  "Check the direction. The gold chip goes into the reader first. Some readers need the chip to face down.",
  "Push the card in until it stops, then wait 10 seconds.",
  "Wipe the gold chip with a soft, dry cloth.",
  "Connect the reader directly to the computer, not through a hub or monitor.",
  "Try the card in another reader. If it fails there too, contact your ID card office.",
];

// The names of the checks. Only Windows has the last one.
export const CHECKS = ["Reader and card", "PIV authentication", "DoD root certificates", "Middleware readiness"];

const EXPIRY_NOTICE_DAYS = 30;

const enableService = label => "Open the Services app, double-click " + label + ", set Startup type to Manual and select Apply. Then reconnect the reader. On a managed computer, ask your support desk.";

function daysText(days) {
  if (days < 0) return "Expired";
  if (days === 0) return "Expires in less than a day";
  return days + (days === 1 ? " day" : " days");
}

export function firefoxMajor(firefox) {
  return parseInt(firefox.version, 10) || null;
}

// Firefox reads OS client certificates by default since version 90, and OS
// roots since 120. See ADR-001 and VER-016.
export function firefoxLines(data) {
  const f = data.firefox;
  const policy = f.policy ?? {};
  const major = firefoxMajor(f);
  const lines = [];
  if (major) {
    lines.push("Firefox " + f.version + (f.esr ? " ESR" : "") + " is installed.");
    if (major < 90 && policy.client_certs !== true) lines.push("This version doesn’t use certificates from the operating system by default. Update Firefox, or use a different browser for CAC sites.");
    else if (major < 120 && policy.import_roots !== true) lines.push("This version doesn’t trust DoD roots from the operating system by default. Update Firefox, or use a different browser for CAC sites.");
  } else {
    lines.push("Firefox wasn’t found in the usual place.");
  }
  if (policy.client_certs === false) lines.push("A policy turns off OS client certificates in Firefox.");
  if (policy.import_roots === false) lines.push("A policy turns off OS root import in Firefox.");
  if (policy.client_certs === true || policy.import_roots === true) lines.push("A policy turns on OS certificate support in Firefox.");
  if (f.profiles) {
    lines.push("Firefox profiles checked for saved preferences: " + f.profiles + ".");
    if (f.client_certs_disabled) lines.push("A profile has disabled OS client certificates (security.osclientcerts.autoload).");
    if (f.roots_disabled) lines.push("A profile has disabled OS root import (security.enterprise_roots.enabled).");
    if (f.extra_module) lines.push("A profile lists an extra security module. Check for duplicates if you get repeated prompts.");
    if (!f.client_certs_disabled && !f.roots_disabled) lines.push("No explicit opt-out found for OS certificates in the preferences checked.");
  } else {
    lines.push("No readable local Firefox preferences found.");
  }
  if (f.skipped) lines.push("Profiles skipped: " + f.skipped + ".");
  if (data.platform !== "windows") lines.push("Managed configuration profiles aren’t checked.");
  return lines;
}

// Facts that don’t block sign-in, so they never change the result of a check.
function notesFor(data, selected) {
  const notes = [];
  const days = selected?.days_left;
  if (days >= 0 && days <= EXPIRY_NOTICE_DAYS) {
    notes.push(["Your CAC certificate expires soon", "Time left: " + daysText(days).toLowerCase() + ". Contact your ID card office about a replacement."]);
  }
  if (selected?.chain === "IssuerMissing") {
    const missing = selected.issuers?.at(-1);
    notes.push([missing?.toLowerCase().startsWith("dod ") ? missing + " isn’t on this computer" : "An issuing certificate isn’t on this computer", "It’s part of your certificate chain. Windows can often download it during sign-in. If sign-in fails, DISA’s InstallRoot can add it. In InstallRoot, select Online Update first, then Install Certificates."]);
  }
  if (selected?.chain === "OtherRoot") {
    notes.push(["Your certificate chain ends at a different root", "A cross-certificate can cause this. If a site rejects your CAC, ask your support desk to review the DoD certificates on this computer."]);
  }
  if (selected?.chain === "NotCurrent" && days >= 0) {
    notes.push(["A certificate in the issuer chain is outside its dates", "Check the date and time on this computer. If they’re correct, ask your support desk about the DoD intermediate certificates."]);
  }
  const expired = data.expired_certificates;
  if (expired && selected?.authentication !== "NotCurrent") {
    notes.push([expired === 1 ? "1 expired DoD certificate is still on this computer" : expired + " expired DoD certificates are still on this computer",
      "They can appear in the sign-in list. Choose a certificate with a current date. Ask your support desk before you delete any, because an old encryption certificate may be needed to read old email."]);
  }
  if (data.system?.default_browser === "Firefox") {
    notes.push(["Links open in Firefox", "Firefox is your default browser. Open Firefox details below to see if it can use Windows certificates."]);
  }
  return notes;
}

// A driver problem hides a connected reader from the smart card service.
function deviceProblem(codes, outcome) {
  if (!codes?.length || !["PcscServiceUnavailable", "NoReaderFound"].includes(outcome)) return null;
  if (codes.includes(0)) {
    return ["warn", "The reader is connected but not ready", "Windows sees the reader on USB, but the Smart Card service doesn’t. Unplug the reader, wait a few seconds and plug it in again. If this continues, restart the computer."];
  }
  return ["warn", "The reader has a driver problem", (DRIVER_PROBLEMS[codes[0]] || "In Device Manager, open the reader and read its Device status.") + " Device Manager calls this Code " + codes[0] + "."];
}

function readerSteps(data) {
  const { outcome, readers } = data.reader;
  if (["PcscServiceUnavailable", "NoReaderFound"].includes(outcome) && data.usb_readers?.length === 0) {
    return ["Windows doesn’t see a smart card reader on USB. Try a different port, then a different cable if the reader has one.",
      "Connect the reader directly to the computer, not through a hub or monitor.",
      "Try the reader on another computer. If it isn’t found there, the reader may be faulty."];
  }
  if (!["ReaderReadyNoCard", "CardUnreadable", "CardNotRecognized"].includes(outcome)) return [];
  return readers.length > 1
    ? ["This computer has " + readers.length + " readers. Check that the card is in the one that you want to use.", ...CARD_STEPS]
    : CARD_STEPS;
}

function issuerPath(card) {
  if (!card?.issuers?.length) return [];
  const end = { Complete: "trusted DoD root", IssuerMissing: "not on this computer", RootNotTrusted: "not trusted on this computer", OtherRoot: "trusted, but not an expected DoD root" }[card.chain];
  return ["Your certificate", ...card.issuers.map((name, i) => i === card.issuers.length - 1 && end ? name + " (" + end + ")" : name)];
}

function cardCertificates(card) {
  return (card?.certificates ?? []).map(cert => {
    const [name, use] = PURPOSES[cert.purpose] || [cert.purpose, ""];
    const found = typeof cert.days_left === "number";
    const parts = !found ? [cert.absent ? "Not on this card" : "Couldn’t be read"]
      : [cert.days_left < 0 ? "Expired" : daysText(cert.days_left) + (cert.days_left ? " left" : ""), "Issued by " + cert.issuer];
    // Windows doesn’t need a copy of the Card Authentication certificate.
    if (found && cert.purpose !== "CardOnly") parts.push(cert.in_windows ? "In Windows" : "Not in Windows");
    return { name, use, issuer: cert.issuer, status: parts.join(" · "), pick: found && cert.days_left >= 0 && cert.purpose === "Authentication" };
  });
}

// Browsers list the issuer, so say how to find the right row.
function pickerTip(card) {
  const found = (card?.certificates ?? []).filter(c => typeof c.days_left === "number");
  const auth = found.find(c => c.purpose === "Authentication");
  if (auth?.days_left < 0) return "The PIV Authentication certificate on this card has expired, so websites won’t accept it.";
  if (!auth?.issuer?.toLowerCase().startsWith("dod ")) return "";
  const same = found.some(c => c !== auth && c.issuer === auth.issuer);
  return "In the browser’s list, choose the certificate issued by " + auth.issuer + (same
    ? ". More than one certificate has that issuer. Open the certificate details and choose the one that lists Smart Card Logon."
    : ".");
}

// Replaces a general message when Windows shows the exact cause.
function serviceProblem(services, outcome, auth) {
  if (outcome === "PcscServiceUnavailable") {
    if (services.smart_card === "Disabled") return ["reader", ["warn", "Smart Card service is disabled", enableService(SERVICE_LABELS.smart_card)]];
    if (services.smart_card === "Missing") return ["reader", ["warn", "Smart Card service is missing", "Windows can’t use a reader without this service. Ask your support desk for help."]];
  }
  if (auth === "NotInWindows") {
    if (services.propagation_policy_off) return ["auth", ["warn", "A policy blocks card certificates", "Certificate propagation is turned off by policy, so Windows doesn’t copy certificates from the card. Ask your support desk."]];
    if (services.propagation === "Disabled") return ["auth", ["warn", "Certificate Propagation is disabled", enableService(SERVICE_LABELS.propagation)]];
  }
  return [];
}

export function authTitle(status) {
  return (AUTH[status] || AUTH.CertificateUnreadable)[1];
}

export function readerTitle(outcome) {
  return (READER[outcome] || READER.CheckFailed)[1];
}

// InstallRoot’s built-in list is older than DoD Root CA 6, and its update server
// needs that root. So a computer without it can’t update InstallRoot (ADR-009).
const ADD_ROOT_6 = [
  "InstallRoot can’t update itself until this computer trusts DoD Root CA 6, so add that root first. On DISA’s download page, get “PKI CA Certificate Bundles: PKCS#7 for DoD PKI Only”.",
  "Extract the ZIP file. Open the file with DoD_Root_CA_6 in its name, then open the folders in that window until you see the certificates.",
  "Open DoD Root CA 6. Select Install Certificate, keep Current User and select Next.",
  "Select “Place all certificates in the following store”, then Browse. Choose Trusted Root Certification Authorities, then select OK, Next and Finish.",
  "Windows shows a security warning with a thumbprint. Compare it with this one: D37ECF61 C0B4ED88 681EF363 0C4E2FC7 87B37AEF Select Yes only if they match. If they’re different, select No and contact DoD PKI support.",
];
const RUN_INSTALLROOT = [
  "On DISA’s download page, get InstallRoot. Install it, then open it from the Start menu.",
  "On the Home tab, select Online Update. When it finishes, select Install Certificates.",
  "Select Check again in CAC Helper. If InstallRoot shows a signature or update error, stop and contact DoD PKI support.",
];

function rootCheck(trust, windows, chain) {
  const locations = trust.roots.map(([, location]) => location);
  const details = trust.roots.map(([name, location]) => [name, LOCATIONS[location] || LOCATIONS.Unknown]);
  const supported = windows ? ["Account", "Machine"] : ["SystemKeychain"];
  const count = locations.filter(loc => supported.includes(loc)).length;
  let tools = false;
  let steps = [];
  let result;
  if (locations.includes("Blocked") || chain === "Blocked" || trust.misplaced) {
    result = ["warn", "Review the trust store", locations.includes("Blocked")
      ? "Windows explicitly blocks a required root. Contact your support desk before changing trust."
      : chain === "Blocked" ? "Windows explicitly blocks a certificate in your CAC’s issuer chain. Contact your support desk before changing trust."
      : "A possible interoperability cross-certificate is in Trusted Root. Ask your support desk to review it."];
  } else if (locations.length !== 3 || locations.some(loc => !Object.hasOwn(LOCATIONS, loc) || loc === "Unknown")) {
    result = ["warn", "Root check unavailable", "The certificate stores couldn’t be read. Check again before installing anything."];
  } else if (count < 3) {
    tools = true;
    if (windows) {
      const root6 = trust.roots.find(([name]) => name === "DoD Root CA 6")?.[1];
      steps = [...(["Missing", "IntermediateOnly"].includes(root6) ? ADD_ROOT_6 : []), ...RUN_INSTALLROOT];
    }
    result = ["warn", "DoD certificates are missing", windows
      ? "Add them with DISA’s InstallRoot. Follow the steps in the DoD root certificates check."
      : "Follow DISA’s macOS guidance for the DoD PKI bundle. Check the System keychain and its trust settings."];
  } else if (!windows) {
    result = ["wait", "Found, but confirm the trust", "Confirm trust settings in Keychain Access. This check only verifies presence."];
  } else if (["RootNotTrusted", "Unknown"].includes(chain)) {
    result = ["warn", "Your certificate chain isn’t confirmed", "The three DoD roots are present, but Windows couldn’t confirm the chain from your CAC certificate to a trusted root. Ask your support desk to review the DoD certificates on this computer."];
  } else {
    result = ["pass", "All three DoD roots found", "The fingerprints and validity dates match. Each website still needs a valid certificate chain."];
  }
  return {
    result, details,
    tools, steps,
    help: result[0] === "warn",
  };
}

const TEST_RESULTS = {
  Verified: ["pass", "Authentication key verified", "You don’t need additional middleware for standard CAC sign-in on this computer. Windows used your CAC to sign the test, and the signature matched your authentication certificate."],
  Cancelled: ["wait", "Test canceled", "No result was recorded. You can still try a browser sign-in. To run the test again, select Check again first."],
  Busy: ["wait", "Another check is running", "Wait for that check to finish, then select Check again."],
  CheckAgain: ["wait", "Recheck the card", "The previous match could not be confirmed. Leave one PIV card inserted and select Check again."],
  PinRejected: ["fail", "PIN rejected", "Stop here to avoid locking your CAC. Contact your ID card office if you’re unsure of your PIN. Select Check again to see how many tries are left."],
  PinBlocked: ["fail", "PIN blocked", "Contact your ID card office to unlock the CAC. Installing middleware won’t clear a blocked PIN."],
  ProviderFailed: ["warn", "Windows couldn’t use the key", "Close other smart card prompts. If Windows rejected your PIN, stop. Otherwise, ask your support desk to check the provider and driver."],
  VerificationFailed: ["fail", "Signature verification failed", "The signature did not verify against the selected card. Stop and contact your support desk."],
  Unavailable: ["warn", "Authentication test unavailable", "The local test could not finish. This alone does not establish a need for middleware."],
};

function readiness(outcome, auth, test) {
  if (test === TEST_RESULTS.Verified) {
    return ["pass", "No additional middleware needed", "Windows’ built-in smart card support passed the test. Try your site in Chrome or Edge. Some applications may have their own requirements."];
  }
  if (test === TEST_RESULTS.CheckAgain) return ["wait", "Waiting for a fresh check", "Select Check again to confirm the current card and provider."];
  if (test && test !== TEST_RESULTS.Cancelled) return test;
  if (outcome === "LegacyCard") {
    return ["warn", "Additional middleware may be needed", "Windows’ built-in PIV driver doesn’t support legacy-only cards. Confirm your organization’s middleware requirements before installing anything."];
  }
  if (auth === "NotInWindows") {
    return ["warn", "Additional middleware may be needed", "Check the driver and Certificate Propagation service first. Confirm your organization’s middleware requirements before installing anything."];
  }
  if (outcome !== "PivCard") return ["wait", "Waiting for a card", "Connect your reader and insert a CAC to check the Windows provider."];
  if (auth === "Matched") return ["pass", "Native Windows support detected", "The live certificate is linked to Microsoft’s smart card provider. Try the optional key test or sign in before installing extra middleware."];
  if (auth === "OtherProvider") return ["warn", "Another provider is configured", "Try your browser first. The optional key test supports Microsoft’s smart card providers only."];
  if (auth === "NoKeyLink") return ["fail", "No usable authentication provider detected", "Windows has no key provider linked to this certificate. Check your reader driver and ask your support desk about middleware."];
  return ["wait", "Provider check incomplete", "Resolve the PIV certificate check first."];
}

const expired = card => card?.days_left < 0;

// A PIN attempt after the scan changes the count, so say when it was read.
// This includes a canceled test, because the user can cancel after a wrong PIN.
function pinText(tries, testResult) {
  if (tries === undefined) return "";
  if (testResult) return "Select Check again to update the PIN tries left.";
  if (tries === null) return "PIN tries left: the card didn’t report a count.";
  if (tries === 0) return "PIN tries left: 0. The PIN is blocked.";
  return "PIN tries left at this check: " + tries + "." + (tries === 1 ? " A wrong PIN now blocks the card." : "");
}

// The facts that the app prints on the drawn card.
function printedFacts(card, testResult) {
  const facts = [];
  if (typeof card?.days_left === "number") facts.push(["Certificate time left", daysText(card.days_left)]);
  if (typeof card?.pin_tries === "number" && !testResult) facts.push(["PIN tries left", String(card.pin_tries)]);
  return facts;
}

export function selectedCard(readers) {
  return readers.find(r => r.authentication === "Matched" && r.outcome === "PivCard")
    || readers.find(r => r.outcome === "PivCard");
}

export function guide(data, testResult = null) {
  const windows = data.platform === "windows";
  const { outcome, readers } = data.reader;
  const devices = READER[outcome] || READER.CheckFailed;
  const selected = selectedCard(readers);
  const test = testResult ? TEST_RESULTS[testResult] || TEST_RESULTS.Unavailable : null;
  const services = data.services ?? {};
  const device = deviceProblem(data.usb_readers, outcome);
  let [layer, problem] = serviceProblem(services, outcome, outcome === "PivCard" ? selected?.authentication : null);
  if (!layer && device) [layer, problem] = ["reader", device];
  const auth = testResult === "CheckAgain" ? AUTH.Waiting
    : expired(selected) ? ["warn", "This CAC certificate has expired", "Contact your ID card office. First check that the date on this computer is correct."]
    : selected?.pin_tries === 0 ? TEST_RESULTS.PinBlocked
    : layer === "auth" ? problem
    : outcome === "PivCard" ? AUTH[selected?.authentication] || AUTH.CertificateUnreadable : AUTH.Waiting;
  const multiple = selected?.authentication === "Matched"
    && readers.filter(r => r.outcome === "PivCard").length > 1;
  // A wrong PIN here would block the card, so don’t offer an optional test.
  const lowTries = typeof selected?.pin_tries === "number" && selected.pin_tries <= 1;
  const canTest = windows && outcome === "PivCard" && selected?.authentication === "Matched"
    && !lowTries && !multiple && !test;
  const roots = rootCheck(data.trust, windows, selected?.chain);
  const authDetails = selected ? [[selected.name, "Selected reader"]] : [];
  if (typeof selected?.days_left === "number") {
    authDetails.push(["Certificate time left", daysText(selected.days_left)], ["Issuer chain", CHAINS[selected.chain] || CHAINS.Unknown]);
  }
  const serviceDetails = Object.entries(SERVICE_LABELS)
    .filter(([key]) => services[key])
    .map(([key, label]) => [label, SERVICE_STATES[services[key]] || SERVICE_STATES.Unknown]);
  const checks = [
    { label: CHECKS[0], result: testResult === "CheckAgain" ? test : layer === "reader" ? problem : devices,
      details: testResult === "CheckAgain" ? [] : [...readers.map(r => [r.name, readerTitle(r.outcome)]), ...serviceDetails],
      steps: testResult === "CheckAgain" || layer === "reader" ? [] : readerSteps(data),
      readerHelp: windows && ["PcscServiceUnavailable", "NoReaderFound", "CheckFailed"].includes(outcome) },
    { label: CHECKS[1], result: auth, details: testResult !== "CheckAgain" ? authDetails : [],
      path: testResult !== "CheckAgain" ? issuerPath(selected) : [],
      office: expired(selected) || selected?.pin_tries === 0 || selected?.authentication === "CertificateAbsent" },
    { label: CHECKS[2], ...roots },
  ];
  if (windows) {
    checks.push({
      label: CHECKS[3],
      result: readiness(outcome, selected?.authentication, test),
      details: data.middleware.map(name => [name, "File found, not loaded"]),
    });
  }
  const first = checks.find(c => c.result[0] !== "pass");
  const ready = !first && windows;
  const stop = ["PinRejected", "PinBlocked", "VerificationFailed"].includes(testResult);
  // The last PIN try is more important than good results.
  const lastTry = selected?.pin_tries === 1 && !test && !checks.some(c => ["warn", "fail"].includes(c.result[0]));
  const next = stop ? test[1] : lastTry ? "1 PIN try left" : ready ? "Try signing in" : first?.result[1] || "Confirm in your browser";
  let hint = stop ? test[2] : ready ? "Your setup checks passed. Sign in to a CAC-enabled site to confirm access." : first?.result[2];
  if (lastTry) hint = "A wrong PIN blocks your card. If you aren’t sure of your PIN, don’t sign in. Contact your ID card office.";
  if (["PcscServiceUnavailable", "NoReaderFound"].includes(outcome) && layer !== "reader") {
    hint = "Plug in the reader and insert your CAC. CAC Helper checks again when it sees a change.";
  }
  const notes = testResult === "CheckAgain" ? [] : notesFor(data, selected);
  const certificates = testResult === "CheckAgain" ? [] : cardCertificates(selected);
  const pin = pinText(selected?.pin_tries, testResult);
  const tip = certificates.length ? pickerTip(selected) : "";
  const printed = testResult === "CheckAgain" ? [] : printedFacts(selected, testResult);
  return { checks, notes, certificates, tip, pin, printed, lowTries, lastTry, ready, first, next, hint, windows, canTest, test, multiple, stop };
}
