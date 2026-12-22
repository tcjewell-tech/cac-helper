// All status decisions live here so simulated hardware can exercise the same
// guidance as the desktop app. Unrecognized results never produce a pass.
const READER = {
  PcscServiceUnavailable: ["wait", "Connect your reader", "The smart card service is idle or unavailable. It may start when a reader connects."],
  NoReaderFound: ["wait", "Connect your reader", "Plug the reader directly into a USB port, insert your CAC and check again."],
  ReaderReadyNoCard: ["wait", "Insert your CAC", "Seat the card as shown on the reader. Wait 10 seconds, then check again."],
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
  StoreUnavailable: ["warn", "Windows check unavailable", "The Personal certificate store couldn’t be read. Try again or check with your support desk."],
  ManualCheck: ["wait", "Confirm in your browser", "Check for a PIV Authentication certificate in your browser’s sign-in prompt."],
  Waiting: ["wait", "Waiting for a PIV card", "This check starts when the reader detects a PIV card."],
};

const LOCATIONS = {
  Account: "Your account",
  Machine: "This PC",
  Blocked: "Explicitly blocked",
  NotCurrent: "Outside validity dates",
  IntermediateOnly: "In intermediate store only",
  SystemKeychain: "System keychain",
  Missing: "Missing",
  Unknown: "Check unavailable",
};

export function readerTitle(outcome) {
  return (READER[outcome] || READER.CheckFailed)[1];
}

function rootCheck(trust, windows) {
  const locations = trust.roots.map(([, location]) => location);
  const details = trust.roots.map(([name, location]) => [name, LOCATIONS[location] || LOCATIONS.Unknown]);
  const supported = windows ? ["Account", "Machine"] : ["SystemKeychain"];
  const count = locations.filter(loc => supported.includes(loc)).length;
  let tools = false;
  let result;
  if (locations.includes("Blocked") || trust.misplaced) {
    result = ["warn", "Review the trust store", locations.includes("Blocked")
      ? "Windows explicitly blocks a required root. Contact your support desk before changing trust."
      : "A possible interoperability cross-certificate is in Trusted Root. Ask your support desk to review it."];
  } else if (locations.length !== 3 || locations.some(loc => !Object.hasOwn(LOCATIONS, loc) || loc === "Unknown")) {
    result = ["warn", "Root check unavailable", "The certificate stores couldn’t be read. Check again before installing anything."];
  } else if (count < 3) {
    tools = true;
    result = ["warn", "DoD roots incomplete", windows
      ? "Use DISA’s InstallRoot for Windows. Open the tool, select the DoD certificates for Microsoft, choose Install Certificates and check again. If signature verification fails, stop and contact DoD PKI support."
      : "Follow DISA’s macOS guidance for the DoD PKI bundle. Check the System keychain and its trust settings."];
  } else if (!windows) {
    result = ["wait", "Roots present in Keychain", "Confirm trust settings in Keychain Access. This check only verifies presence."];
  } else {
    result = ["pass", "All three DoD roots found", "The fingerprints and validity dates match. Each website still needs a valid certificate chain."];
  }
  return {
    result, details,
    tools,
    help: result[0] === "warn",
  };
}

const TEST_RESULTS = {
  Verified: ["pass", "Authentication key verified", "You don’t need additional middleware for standard CAC sign-in on this PC. Windows used your CAC to sign the test, and the signature matched your authentication certificate."],
  Cancelled: ["wait", "Test canceled", "No result was recorded. You can still try a browser sign-in."],
  Busy: ["wait", "Another check is running", "Wait for that check to finish, then select Check again."],
  CheckAgain: ["wait", "Recheck the card", "The previous match could not be confirmed. Leave one PIV card inserted and select Check again."],
  PinRejected: ["fail", "PIN rejected", "Stop here to avoid locking your CAC. Contact your ID card office if you’re unsure of your PIN."],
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

export function guide(data, testResult = null) {
  const windows = data.platform === "windows";
  const { outcome, readers } = data.reader;
  const devices = READER[outcome] || READER.CheckFailed;
  const selected = readers.find(r => r.authentication === "Matched" && r.outcome === "PivCard")
    || readers.find(r => r.outcome === "PivCard");
  const test = testResult ? TEST_RESULTS[testResult] || TEST_RESULTS.Unavailable : null;
  const auth = testResult === "CheckAgain" ? AUTH.Waiting
    : outcome === "PivCard" ? AUTH[selected?.authentication] || AUTH.CertificateUnreadable : AUTH.Waiting;
  const multiple = selected?.authentication === "Matched"
    && readers.filter(r => r.outcome === "PivCard").length > 1;
  const canTest = windows && outcome === "PivCard" && selected?.authentication === "Matched"
    && !multiple && (!test || testResult === "Cancelled");
  const roots = rootCheck(data.trust, windows);
  const checks = [
    { label: "Reader and card", result: testResult === "CheckAgain" ? test : devices,
      details: testResult === "CheckAgain" ? [] : readers.map(r => [r.name, readerTitle(r.outcome)]),
      readerHelp: windows && ["PcscServiceUnavailable", "NoReaderFound", "CheckFailed"].includes(outcome) },
    { label: "PIV authentication", result: auth, details: selected && testResult !== "CheckAgain" ? [[selected.name, "Selected reader"]] : [] },
    { label: "DoD root certificates", ...roots },
  ];
  if (windows) {
    checks.push({
      label: "Middleware readiness",
      result: readiness(outcome, selected?.authentication, test),
      details: data.middleware.map(name => [name, "File found, not loaded"]),
    });
  }
  const first = checks.find(c => c.result[0] !== "pass");
  const ready = !first && windows;
  const stop = ["PinRejected", "PinBlocked", "VerificationFailed"].includes(testResult);
  const next = stop ? test[1] : ready ? "Try signing in" : first?.result[1] || "Confirm in your browser";
  let hint = stop ? test[2] : ready ? "Your setup checks passed. Sign in to a CAC-enabled site to confirm access." : first?.result[2];
  if (["PcscServiceUnavailable", "NoReaderFound"].includes(outcome)) {
    hint = "Plug in the reader, insert your CAC and wait 10 seconds. Then select Check again.";
  }
  return { checks, ready, first, next, hint, windows, canTest, test, multiple, stop };
}
