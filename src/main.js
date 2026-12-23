import { drawBoard, drawPattern, light } from "./board.js";
import { explain } from "./errors.js";
import { CHECKS, firefoxLines, guide } from "./guide.js";
import { changes, forget, load, save, snapshot } from "./history.js";
import { recheck } from "./recheck.js";
import { report } from "./report.js";
import { SYMPTOMS, advice } from "./symptoms.js";

const byId = id => document.getElementById(id);
const invoke = (cmd, args) => window.__TAURI__.core.invoke(cmd, args);

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

// A thumbprint gets its own line, because people compare it with a Windows prompt.
const THUMBPRINT = /((?:[0-9A-F]{8} ){4}[0-9A-F]{8})/;
function listItem(text) {
  const node = el("li");
  node.append(...text.split(THUMBPRINT).map((part, i) => i % 2 ? el("code", part) : part));
  return node;
}

function list(tag, items) {
  const node = el(tag);
  node.append(...items.map(listItem));
  return node;
}

const ICONS = { pass: "M6 12.5l4 4 8-9", warn: "M12 6.5v6.5M12 17v.01", wait: "M9 9.4a3 3 0 1 1 4.4 2.6c-1 .5-1.4 1-1.4 2M12 17.6v.01", fail: "M8 8l8 8M16 8l-8 8" };
// With a card in the reader, "wait" is a question that only the user can answer.
// Without a card there is nothing to mark yet.
function badge(state) {
  if (state === "wait" && byId("app").dataset.card !== "in") return "";
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "badge");
  svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", ICONS[state]);
  svg.append(path);
  return svg;
}

const NO_CARD = { ReaderReadyNoCard: "out", NoReaderFound: "unplugged", PcscServiceUnavailable: "unplugged", CheckFailed: "unplugged" };

const today = () => new Date().toLocaleDateString("en-CA");

async function openPage(page) {
  byId("link-error").textContent = "";
  try {
    await invoke("open_page", { page });
  } catch (err) {
    byId("link-error").textContent = String(err);
  }
}

async function startSignIn(page) {
  await openPage(page);
  if (!signIn && !byId("link-error").textContent) reach(1);
}

function pageButton(title, page) {
  const button = el("button", title);
  button.type = "button";
  button.addEventListener("click", () => openPage(page));
  return button;
}

// A step that names a button has that button under it.
const STEP_BUTTONS = [
  ["DISA’s download page", () => pageButton("Open DISA’s download page", "Tools")],
  ["Select Check again in CAC Helper", () => {
    const button = el("button", "Check again");
    button.type = "button";
    button.addEventListener("click", () => {
      scrollTo(0, 0);
      byId("refresh").click();
    });
    return button;
  }],
];

// Steps that the user has finished. A new check keeps them.
const finished = new Set();
function stepList(items) {
  const steps = el("ol", null, "path");
  steps.append(...items.map((text, i) => {
    const step = listItem(text);
    step.className = "node";
    const box = el("input");
    box.type = "checkbox";
    box.checked = finished.has(text);
    box.setAttribute("aria-label", "Step " + (i + 1) + " done");
    box.addEventListener("change", () => {
      finished[box.checked ? "add" : "delete"](text);
      byId("rail").className = "";
      draw();
    });
    step.prepend(box);
    for (const [words, make] of STEP_BUTTONS) {
      if (!text.includes(words)) continue;
      step.append(make());
      step.lastChild.className = "primary";
    }
    return step;
  }));
  return steps;
}

function facts(check) {
  const node = el("details", null, "facts");
  node.append(el("summary", "Technical details"));
  if (check.path?.length) {
    node.append(el("p", "Who issued your certificate:"));
    const path = list("ol", check.path);
    path.className = "issuers";
    node.append(path);
  }
  for (const [name, status] of check.details) {
    const line = el("div", null, "evidence");
    line.append(el("span", name), el("strong", status));
    node.append(line);
  }
  node.open = check.result[0] === "pass";
  return node;
}

// The details of one contact open under the chip.
function openCheck(check) {
  const [state, title, hint] = check?.result ?? [];
  const body = byId("detail-body");
  byId("detail").hidden = !check;
  for (const pad of byId("checks").children) pad.setAttribute("aria-expanded", pad.firstChild.textContent === check?.label);
  body.replaceChildren();
  if (check) {
    byId("detail-heading").replaceChildren(badge(state), check.label);
    byId("detail").className = state;
    // The top of the page may already show this problem.
    if (title !== byId("next").textContent) body.append(el("p", title, "title"));
    if (hint !== byId("hint").textContent) body.append(el("p", hint));
    if (check.readerHelp) {
      body.append(el("p", "If it’s already plugged in, try a different USB port. Look under Smart card readers in Device Manager."));
    }
    if (check.steps?.length) body.append(el("p", "Select a number when you finish that step.", "tick"), stepList(check.steps));
    if (check.tools || check.help || check.office) {
      const buttons = el("div", null, "actions");
      if (check.tools && !check.steps.length) buttons.append(pageButton("DoD PKI tools", "Tools"));
      if (check.help) buttons.append(pageButton("DoD PKI help", "Help"));
      if (check.office) buttons.append(pageButton("Find an ID card office", "IdCardOffice"));
      if (!check.steps?.length) buttons.firstChild.className = "primary";
      body.append(buttons);
    }
    if (check.path?.length || check.details.length) body.append(facts(check));
  }
  draw();
}

function renderPad(check) {
  const [state, title] = check.result;
  const pad = el("button", null, "pad");
  pad.type = "button";
  pad.dataset.state = state;
  pad.setAttribute("aria-controls", "detail");
  pad.append(el("span", check.label, "label"), el("span", title, "description"), badge(state));
  pad.addEventListener("click", () => openCheck(pad.getAttribute("aria-expanded") === "true" ? null : check));
  return pad;
}

function optional(data) {
  const lines = firefoxLines(data);
  if (data.platform !== "windows" && data.middleware.length) {
    lines.push("Middleware files found: " + data.middleware.join(", ") + ". The libraries weren’t loaded.");
  }
  byId("optional").replaceChildren(...lines.map(line => el("p", line)));
  byId("extra").hidden = false;
}

function renderNotes(notes) {
  byId("note-list").replaceChildren(...notes.map(([title, text]) => {
    const item = el("li");
    item.append(el("strong", title), el("p", text));
    return item;
  }));
  byId("notes").hidden = !notes.length;
}

function renderPrinted(facts) {
  byId("printed").replaceChildren(...facts.map(([name, value]) => {
    const fact = el("div", null, name === "PIN tries left" && value < 2 ? "low" : "");
    fact.append(el("dt", name), el("dd", value));
    return fact;
  }));
}

// The number of tries is the part to notice.
function renderPin(text) {
  byId("pin").replaceChildren(...text.replace(/(\d)\./, "$1").split(/(\d+)/).map((part, i) => i % 2 ? el("b", part) : part));
}

function renderSignIn(data, model) {
  const browser = model.windows ? "Chrome or Edge" : "Safari";
  byId("open-site").textContent = "Try Login with DoD CAC at www.cyber.mil, or open the site you need in " + browser + ". " + browserHint(data, model.windows);
  byId("tip").textContent = model.tip || "Choose the PIV Authentication certificate.";
  const status = (cert, skip) => {
    const line = el("p", null, "status");
    line.append(...cert.status.split(" · ").filter(fact => fact !== skip).map(fact => el("span", fact)));
    return line;
  };
  // The browser’s list shows the issuer, so that is the large text.
  const pick = model.certificates.find(cert => cert.pick);
  const others = model.certificates.filter(cert => cert !== pick);
  byId("pick").hidden = !pick;
  if (pick) {
    const issuer = el("p", "Issued by", "issuer");
    issuer.append(el("strong", pick.issuer));
    const what = el("div");
    what.append(el("strong", pick.name), el("p", "Use this one to sign in to websites."), status(pick, "Issued by " + pick.issuer));
    byId("pick").replaceChildren(issuer, what);
  }
  byId("others").hidden = !others.length;
  byId("others").open = !pick;
  byId("others").firstElementChild.textContent = pick ? "Other certificates on your card" : "Certificates on your card";
  byId("cert-list").replaceChildren(...others.map(cert => {
    const item = el("li");
    item.append(el("strong", cert.name), el("p", cert.use), status(cert));
    return item;
  }));
  renderPin(model.pin);
  byId("pin").className = model.lowTries && !model.test ? "low" : "";
  byId("sign-in").hidden = model.stop;
  // When all is ready, the top of the page is already the title of these steps.
  byId("sign-in").className = model.ready && !model.lastTry && !model.notes.length ? "follows" : "";
}

function renderHistory(data) {
  const saved = load(localStorage);
  byId("history").hidden = !saved;
  if (!saved) return;
  const changed = changes(saved, data);
  byId("history-text").textContent = "You confirmed a sign-in on " + new Date(saved.date + "T00:00").toLocaleDateString([], { dateStyle: "long" }) + ". " + (changed.length
    ? "If sign-in fails now, look at these changes first:"
    : "Nothing that CAC Helper can compare has changed since then.");
  byId("change-list").replaceChildren(...changed.map(c => el("li", c.name + ": " + c.before + " → " + c.now)));
}

const symptom = () => document.querySelector("input[name=symptom]:checked")?.value ?? "";

function updateReport() {
  // Old results stay on screen during a check, but there is no scan to report.
  if (!lastScan) return;
  byId("report").value = report(lastScan, lastReport, {
    version, signIn, symptom: symptom(), date: today(), saved: load(localStorage),
    error: explain(byId("error-text").value, lastReport)?.title,
  });
  byId("copy-status").textContent = "";
}

async function copyReport() {
  const box = byId("report");
  try {
    await navigator.clipboard.writeText(box.value);
    byId("copy-status").textContent = "Copied. Read it before you send it.";
  } catch {
    box.focus();
    box.select();
    byId("copy-status").textContent = "Couldn’t copy. The text is selected, so press Ctrl+C or Command+C.";
  }
}

function renderSteps(cause, steps) {
  byId("cause").textContent = cause;
  byId("steps").replaceChildren(...steps.map(listItem));
  updateReport();
}

function renderAdvice() {
  byId("error-text").value = "";
  // Show the steps under the answer that was selected.
  document.querySelector("input[name=symptom]:checked").parentNode.after(byId("answer"));
  renderSteps("", advice(symptom(), lastScan, lastReport));
}

function clearSymptom() {
  const chosen = document.querySelector("input[name=symptom]:checked");
  if (chosen) chosen.checked = false;
}

function renderError() {
  const text = byId("error-text").value.trim();
  clearSymptom();
  byId("paste").after(byId("answer"));
  const found = explain(text, lastReport);
  renderSteps(found ? found.title : text ? "This message isn’t in the list. Choose the closest answer above." : "", found?.steps ?? []);
}

function browserHint(data, windows) {
  const name = data.system?.default_browser;
  if (["Microsoft Edge", "Google Chrome", "Firefox"].includes(name)) return "The link opens in " + name + ", your default browser.";
  return windows ? "The link opens in your default browser. Use Chrome or Edge if you can." : "The link opens in your default browser.";
}

function summary(title, hint) {
  byId("next").textContent = title;
  byId("hint").textContent = hint;
}

// The path is live when nothing stops the user before the next step.
function draw() {
  const problem = lastReport?.checks.some(check => ["warn", "fail"].includes(check.result[0]));
  drawBoard(!!lastReport && byId("app").dataset.card === "in" && !problem && !lastReport.lastTry);
}

// New results replace these controls, so find the same one again to keep the keyboard focus.
const controls = () => [...document.querySelectorAll("#checks button, #detail :is(button, input, summary)")]
  .map(node => [node, (node.closest("#detail") ? byId("detail-heading").textContent : "") + (node.ariaLabel ?? node.firstChild.textContent)]);

const stamp = () => {
  byId("checked").textContent = "Checked " + new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
};

let lastReport;
let lastScan;
let lastScanTime = 0;
let cardReader = null;
let signIn = null;
let version = "";
function render(data, result = null) {
  const model = guide(data, result);
  summary(model.next, model.hint);
  const app = byId("app");
  const chip = byId("checks");
  const automatic = !app.classList.contains("checking");
  const open = chip.querySelector("[aria-expanded=true]")?.firstChild.textContent;
  const held = controls().findIndex(([node]) => node === document.activeElement);
  const heldName = controls()[held]?.[1];
  // The gold doesn’t flow in again when the card never left.
  chip.className = automatic && app.dataset.card === "in" ? "still" : "";
  app.dataset.card = NO_CARD[data.reader.outcome] ?? "in";
  chip.replaceChildren(...model.checks.map(renderPad));
  renderPrinted(model.printed);
  byId("card-office").hidden = !model.lastTry;
  if (!result) stamp();
  byId("key-test").hidden = !model.windows;
  byId("test-btn").hidden = !model.canTest;
  const hint = byId("test-hint");
  hint.hidden = !!model.test && !model.canTest;
  hint.textContent = model.canTest
    ? "Check your CAC key without opening a website. After you confirm, Windows may prompt for your PIN. A cached PIN may skip the prompt."
    : model.lowTries ? "Not available because a wrong PIN could block your card."
    : model.multiple ? "Leave just one PIV card inserted and check again."
    : "Available when one PIV card matches a Microsoft smart card provider.";
  const status = byId("test-result");
  status.className = "";
  status.replaceChildren();
  if (model.test) {
    const [state, title, detail] = model.test;
    status.className = state;
    status.append(el("strong", title), el("p", detail));
    if (["PinRejected", "PinBlocked"].includes(result)) status.append(pageButton("Find an ID card office", "IdCardOffice"));
  }
  optional(data);
  renderNotes(model.notes);
  renderSignIn(data, model);
  renderHistory(data);
  lastReport = model;
  lastScan = data;
  if (data.reader.outcome === "PivCard") cardReader = data.reader;
  byId("support").hidden = false;
  updateReport();
  // The path lights up after the lines from the chip.
  byId("rail").className = "fresh";
  // Forget ticks for steps that no check needs now.
  const steps = model.checks.flatMap(check => check.steps ?? []);
  for (const text of finished) if (!steps.includes(text)) finished.delete(text);
  // An automatic check must not close the steps that the user is following.
  // If there are none, open the first check that has more to say than the top of the page.
  const kept = automatic && model.checks.find(check => check.label === open && check.result[0] !== "pass");
  openCheck(kept || model.checks.find(check => check.steps?.length || check.tools || check.help || check.office || check.readerHelp));
  if (heldName) {
    const now = controls();
    (now[held]?.[1] === heldName ? now[held] : now.find(([, name]) => name === heldName))?.[0].focus({ preventScroll: true });
  }
}

// Marks the first steps of the sign-in as done.
function reach(count) {
  [...byId("sign-in").querySelectorAll(".node")].forEach((node, i) => node.classList.toggle("done", i < count));
  byId("rail").className = "";
  draw();
}

// Keeps the selected answer visible on its button.
function setSignIn(value) {
  signIn = value;
  byId("success").setAttribute("aria-pressed", value === "worked");
  byId("failure").setAttribute("aria-pressed", value === "failed");
  byId("outcome").classList.toggle("failed", value === "failed");
  // After a failure, only the first step is known to be done.
  reach(value === "worked" ? 4 : value === "failed" ? 1 : 0);
}

function clearSignIn() {
  setSignIn(null);
  byId("trouble").hidden = true;
  clearSymptom();
  byId("error-text").value = "";
  byId("cause").textContent = "";
  byId("steps").replaceChildren();
  byId("feedback").replaceChildren();
}

// Contacts without results, for the first check and for a check that failed.
function emptyChip() {
  const names = navigator.userAgent.includes("Mac") ? CHECKS.slice(0, 3) : CHECKS;
  byId("checks").replaceChildren(...names.map(name => {
    const pad = el("span", null, "pad");
    pad.append(el("span", name, "label"));
    return pad;
  }));
}

function clearResults() {
  for (const id of ["detail", "sign-in", "extra", "key-test", "notes", "history", "support", "card-office"]) byId(id).hidden = true;
  for (const id of ["checked", "link-error", "test-result", "printed"]) byId(id).replaceChildren();
  emptyChip();
  byId("test-result").className = "";
}

// "Check again" stays enabled during a check, because a disabled button loses the keyboard focus.
let busy = false;
function setBusy(value) {
  busy = value;
  byId("refresh").setAttribute("aria-disabled", value);
}

async function testAuthentication() {
  const button = byId("test-btn");
  if (!lastReport?.canTest || busy) return;
  setBusy(true);
  button.disabled = true;
  byId("sign-in").inert = true;
  clearSignIn();
  const status = byId("test-result");
  status.className = "";
  status.textContent = "Waiting for Windows. You can cancel in the Windows dialog. Check the taskbar if the prompt opened behind this window.";
  let result;
  try {
    result = await invoke("test_authentication");
  } catch {
    result = "Unavailable";
  } finally {
    button.disabled = false;
    setBusy(false);
    byId("sign-in").inert = false;
  }
  render(lastScan, result);
}

// Everything in a scan except the reader events.
const findings = data => JSON.stringify({ ...data, presence: null });

// An automatic check changes the page only when it finds something new.
async function refresh(automatic = false) {
  if (busy) return;
  setBusy(true);
  const button = byId("refresh");
  const answer = signIn;
  button.textContent = "Checking…";
  if (!automatic) {
    byId("app").classList.add("checking");
    for (const id of ["checked", "link-error", "printed"]) byId(id).replaceChildren();
    byId("card-office").hidden = true;
    summary("Checking your setup…", "No PIN needed.");
    // These buttons need results, and the last results stay on screen during a check.
    byId("sign-in").inert = true;
    clearSignIn();
    lastReport = null;
    lastScan = null;
  }
  try {
    const data = await invoke("check_all");
    if (automatic && findings(data) === findings(lastScan)) {
      lastScan = data;
      stamp();
    } else if (!automatic || signIn === answer) {
      // If the user answered during an automatic check, the next poll decides.
      clearSignIn();
      render(data);
    }
  } catch {
    clearSignIn();
    lastReport = null;
    lastScan = null;
    clearResults();
    byId("app").dataset.card = "unplugged";
    draw();
    summary("Couldn’t finish the checks", "Run CAC Helper as a desktop app. Reconnect the reader and try again.");
  } finally {
    setBusy(false);
    button.textContent = "Check again";
    byId("app").classList.remove("checking");
    byId("sign-in").inert = false;
    lastScanTime = Date.now();
  }
}

let retries = 0;
async function watchReader() {
  const idle = () => lastScan && !document.hidden && !busy;
  if (idle()) {
    const data = lastScan;
    const now = await invoke("card_presence").catch(() => null);
    // A check or key test may have started while the poll was running.
    if (idle() && data === lastScan) {
      const reading = lastReport.stop || !byId("trouble").hidden;
      const action = recheck({ data, now, reading, retries, elapsed: Date.now() - lastScanTime });
      if (action === "notice") byId("checked").textContent = "Reader or card changed. Select Check again.";
      else if (action) {
        retries = action === "retry" ? retries + 1 : 0;
        await refresh(true);
      }
    }
  }
  setTimeout(watchReader, 2000);
}

byId("symptoms").append(...SYMPTOMS.map(([id, text]) => {
  const label = el("label");
  const input = el("input");
  input.type = "radio";
  input.name = "symptom";
  input.value = id;
  label.append(input, text);
  return label;
}));
byId("symptoms").addEventListener("change", renderAdvice);
byId("error-text").addEventListener("input", renderError);
byId("forget").addEventListener("click", () => {
  if (!forget(localStorage)) return;
  byId("history").hidden = true;
  updateReport();
});
byId("milconnect").addEventListener("click", () => startSignIn("MilConnect"));
for (const id of ["office", "card-office"]) byId(id).addEventListener("click", () => openPage("IdCardOffice"));
byId("copy").addEventListener("click", copyReport);
byId("refresh").addEventListener("click", () => {
  retries = 0;
  refresh();
});
byId("test-btn").addEventListener("click", testAuthentication);
byId("login").addEventListener("click", () => startSignIn("SignIn"));
byId("help").addEventListener("click", () => openPage("Help"));
byId("success").addEventListener("click", () => {
  clearSignIn();
  setSignIn("worked");
  summary("Sign-in worked", "You confirmed access to that site. Other sites may have separate access requirements.");
  // The card may already be out of the reader, so use the last one checked.
  byId("feedback").textContent = save(localStorage, snapshot({ ...lastScan, reader: cardReader ?? lastScan.reader }, today()))
    ? "Saved. If sign-in stops working, CAC Helper can show what changed."
    : "Sign-in confirmed by you for this session.";
  byId("history").hidden = true;
  updateReport();
});
byId("failure").addEventListener("click", () => {
  setSignIn("failed");
  // The user may have entered a wrong PIN in the browser, so the last count and the key test are out of date.
  if (lastScan) {
    const { pin, printed } = guide(lastScan, "Unavailable");
    renderPrinted(printed);
    renderPin(pin);
    byId("pin").className = "";
    if (!byId("test-btn").hidden) {
      byId("test-btn").hidden = true;
      byId("test-hint").textContent = "Select Check again before you run this test. A failed sign-in can use PIN tries.";
    }
  }
  byId("trouble").hidden = false;
  summary("Sign-in didn’t work", lastReport?.first?.result[2] || "Check the symptoms below, then try again.");
  byId("feedback").replaceChildren();
  updateReport();
});
window.__TAURI__?.app.getVersion().then(value => { version = value; }, () => {})
  .then(() => lastScan && updateReport());
// Opening a check or resizing the window moves the steps.
const observer = new ResizeObserver(draw);
for (const id of ["app", "detail", "sign-in"]) observer.observe(byId(id));
byId("chip").addEventListener("pointermove", light);
byId("chip").addEventListener("pointerleave", () => light());
drawPattern();
emptyChip();
refresh().then(watchReader);
