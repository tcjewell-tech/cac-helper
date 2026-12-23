import test from "node:test";
import assert from "node:assert/strict";
import { guide } from "../src/guide.js";

function fixture(authentication = "Matched", location = "Account") {
  return {
    platform: "windows",
    reader: {
      outcome: "PivCard",
      readers: [{ outcome: "PivCard", name: "CAC", authentication }],
    },
    trust: {
      roots: [3, 5, 6].map(n => ["DoD Root CA " + n, location]),
      misplaced: false,
    },
    middleware: [],
  };
}

test("current-user roots plus the live Windows match can pass without third-party files", () => {
  assert.equal(guide(fixture()).ready, true);
  assert.equal(guide(fixture("Matched", "Machine")).ready, true);
});

test("a PIV selection alone does not prove the authentication certificate is usable", () => {
  for (const status of ["NoKeyLink", "NotCurrent", "NotInWindows", "CertificateUnreadable", "StoreUnavailable", null, "unexpected"]) {
    const model = guide(fixture(status));
    assert.equal(model.ready, false);
    assert.equal(model.first, model.checks[1]);
  }
});

test("the right reader can pass even when an unrelated card is listed first", () => {
  const input = fixture();
  input.reader.readers.unshift({ name: "Other", outcome: "PivCard", authentication: "NotInWindows" });
  const result = guide(input);
  assert.equal(result.ready, true);
  assert.equal(result.checks[1].details[0][0], "CAC");
});

test("reader and PC/SC failures do not hide independent trust results", () => {
  for (const outcome of ["PcscServiceUnavailable", "NoReaderFound", "ReaderReadyNoCard", "CardBusy", "CardUnreadable", "LegacyCard", "CardNotRecognized", "CheckFailed", "unexpected"]) {
    const input = fixture();
    input.reader = { outcome, readers: [] };
    const model = guide(input);
    assert.equal(model.ready, false);
    assert.equal(model.first, model.checks[0]);
    assert.equal(model.checks[1].result[0], "wait");
    assert.equal(model.checks[2].result[0], "pass");
  }
});

test("guide to InstallRoot only on missing, misplaced or outdated roots", () => {
  for (const location of ["NotCurrent", "IntermediateOnly", "Missing", "Blocked", "Unknown", "unexpected"]) {
    const data = fixture();
    data.trust.roots[1][1] = location;
    const result = guide(data);
    assert.equal(result.ready, false);
    assert.equal(result.first.tools, ["NotCurrent", "IntermediateOnly", "Missing"].includes(location));
  }
  const input = fixture();
  input.trust.misplaced = true;
  assert.equal(guide(input).first.tools, false);
});

test("root steps add DoD Root CA 6 first only when it isn’t trusted yet", () => {
  const steps = (root, location, platform = "windows") => {
    const data = fixture();
    data.platform = platform;
    data.trust.roots[root][1] = location;
    return guide(data).checks[2].steps;
  };
  const installRoot = steps(0, "Missing");
  assert.equal(installRoot.length, 3);
  assert.match(installRoot[1], /Online Update.*Install Certificates/);
  // main.js puts the button under the steps with these words.
  assert.match(installRoot[0], /DISA’s download page/);
  assert.match(installRoot[2], /Select Check again in CAC Helper/);
  for (const location of ["Missing", "IntermediateOnly"]) {
    const all = steps(2, location);
    assert.match(all[0], /DISA’s download page/);
    assert.match(all[4], /D37ECF61 C0B4ED88 681EF363 0C4E2FC7 87B37AEF/);
    assert.deepEqual(all.slice(-3), installRoot);
  }
  for (const location of ["Account", "Blocked", "Unknown"]) assert.deepEqual(steps(2, location), []);
  assert.deepEqual(steps(2, "Missing", "macos"), []);
});

test("keychain presence alone is not a trust decision on Mac", () => {
  const data = fixture("ManualCheck", "SystemKeychain");
  data.platform = "macos";
  data.reader.readers[0].pin_tries = 1;
  const model = guide(data);
  // A Mac also reads the PIN count, so the warning must show there too.
  assert.match(model.pin, /wrong PIN now blocks/);
  assert.deepEqual(model.printed, [["PIN tries left", "1"]]);
  assert.equal(model.ready, false);
  assert.equal(model.checks[2].result[0], "wait");
  assert.equal(model.checks[2].tools, false);
  assert.equal(model.canTest, false);
  assert.equal(model.checks.length, 3);
});

test("readiness uses the live provider and keeps the private key test optional", () => {
  const input = fixture();
  const native = guide(input);
  assert.equal(native.checks[3].label, "Middleware readiness");
  assert.equal(native.checks[3].result[0], "pass");
  assert.equal(native.canTest, true);
  assert.equal(native.test, null);
  for (const [auth, state] of [["NoKeyLink", "fail"], ["NotInWindows", "warn"],
    ["OtherProvider", "warn"], ["NotCurrent", "wait"], ["StoreUnavailable", "wait"]]) {
    const data = fixture(auth);
    data.middleware.push("OpenSC");
    assert.equal(guide(data).checks[3].result[0], state);
    assert.equal(guide(data).canTest, false);
  }
  input.reader.readers.push({ outcome: "PivCard", authentication: "Matched" });
  assert.equal(guide(input).canTest, false);
  assert.equal(guide(input).multiple, true);
  // Two non-matched PIV cards should not claim that leaving one card enables testing.
  const unmatchedMulti = fixture("NoKeyLink");
  unmatchedMulti.reader.readers.push({ name: "Other", outcome: "PivCard", authentication: "NotInWindows" });
  assert.equal(guide(unmatchedMulti).canTest, false);
  assert.equal(guide(unmatchedMulti).multiple, false);
  input.reader = { outcome: "LegacyCard", readers: [] };
  const legacy = guide(input);
  assert.equal(legacy.checks[3].result[0], "warn");
  assert.doesNotMatch(legacy.checks[3].result[2], /Certificate Propagation/);
  assert.equal(legacy.canTest, false);
});

test("test results remain separate from browser success and DoD trust", () => {
  const input = fixture();
  const verified = guide(input, "Verified");
  assert.equal(verified.test[0], "pass");
  assert.equal(verified.checks[3].result[1], "No additional middleware needed");
  assert.match(verified.test[2], /don’t need additional middleware for standard CAC sign-in on this computer/);
  assert.equal(verified.next, "Try signing in");
  assert.equal(verified.canTest, false);
  assert.equal(guide(fixture("Matched", "Missing"), "Verified").ready, false);
  assert.equal(guide(input, "Cancelled").canTest, false);
  assert.equal(guide(input, "Cancelled").test[0], "wait");
  for (const result of ["PinBlocked", "PinRejected", "VerificationFailed", "ProviderFailed",
    "CheckAgain", "Busy", "Unavailable", "unknown"]) {
    const model = guide(input, result);
    assert.equal(model.canTest, false);
    assert.equal(model.ready, false);
    assert.equal(model.stop, ["PinBlocked", "PinRejected", "VerificationFailed"].includes(result));
  }
  assert.equal(guide(input, "CheckAgain").checks[0].result[0], "wait");
  assert.equal(guide(input).test, null);
});

test("only a verified signature gives the no-middleware recommendation", () => {
  const data = fixture();
  for (const outcome of [null, "Cancelled", "CheckAgain", "Busy", "PinRejected", "PinBlocked",
    "ProviderFailed", "VerificationFailed", "Unavailable", "unknown"]) {
    const model = guide(data, outcome);
    assert.doesNotMatch([...model.checks[3].result, ...(model.test ?? [])].join(" "),
      /no additional middleware needed|don’t need additional middleware/i);
  }
});
