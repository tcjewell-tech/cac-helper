import { explain } from "./errors.js";
import { firefoxLines, guide } from "./guide.js";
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

const ICONS = { pass: "M6 12.5l4 4 8-9", warn: "M12 6.5v6.5M12 17v.01", wait: "M8 12h8", fail: "M8 8l8 8M16 8l-8 8" };
function badge(state) {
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

// One trace runs from the chip to each check. Gold means that the check passed,
// a gap means that it found a problem, and dashes mean that the user must confirm it.
function drawBoard() {
  const board = byId("board").getBoundingClientRect();
  const scale = board.width / 168;
  const inserted = byId("app").dataset.card === "in";
  const rows = [...byId("checks").children];
  byId("reader").setAttribute("transform", "scale(" + scale + ")");
  [...byId("traces").children].forEach((trace, i) => {
    const row = rows[i];
    const state = row?.className ?? "none";
    trace.setAttribute("class", state + (inserted ? " live" : ""));
    const [rest, lit] = trace.children;
    if (!row) return;
    const box = row.firstChild.getBoundingClientRect();
    const x = (105 - 14 * i) * scale;
    const y = box.top + box.height / 2 - board.top;
    const start = "M" + x + " " + 130 * scale;
    const bend = 12 * scale;
    const end = "V" + (y - bend) + "l" + bend + " " + bend + "H" + board.width;
    const broken = inserted && ["warn", "fail"].includes(state);
    rest.setAttribute("d", broken ? "M" + x + " " + (y - bend - 8) + end : start + end);
    lit.setAttribute("d", broken ? start + "V" + (y - bend - 24) : start + end);
  });
}

const today = () => new Date().toLocaleDateString("en-CA");

async function openPage(page) {
  byId("link-error").textContent = "";
  try {
    await invoke("open_page", { page });
  } catch (err) {
    byId("link-error").textContent = String(err);
  }
}

function pageButton(title, page) {
  const button = el("button", title);
  button.type = "button";
  button.addEventListener("click", () => openPage(page));
  return button;
}

function renderCheck(check, expanded, windows, shown) {
  const [state, title, hint] = check.result;
  const row = el("details", null, state);
  const heading = el("summary");
  heading.append(badge(state), el("span", check.label, "label"), el("span", title, "description"));
  const body = el("div", null, "body");
  // The top of the page already shows the first problem’s hint, so start with its steps.
  if (hint !== shown || !check.steps?.length) body.append(el("p", hint));
  if (check.readerHelp) {
    body.append(el("p", "If it’s already plugged in, try a different USB port. Look under Smart card readers in Device Manager."));
  }
  if (check.steps?.length) {
    const steps = list("ol", check.steps);
    steps.className = "steps";
    body.append(steps);
  }
  if (check.path?.length) {
    body.append(el("p", "Who issued your certificate:"));
    const path = list("ol", check.path);
    path.className = "path";
    body.append(path);
  }
  for (const [name, status] of check.details) {
    const line = el("div", null, "evidence");
    line.append(el("span", name), el("strong", status));
    body.append(line);
  }
  if (check.tools || check.help || check.office) {
    const buttons = el("div", null, "actions");
    if (check.tools) buttons.append(pageButton(windows ? "Find DISA InstallRoot ↗" : "DoD PKI tools ↗", "Tools"));
    if (check.help) buttons.append(pageButton("DoD PKI help ↗", "Help"));
    if (check.office) buttons.append(pageButton("Find an ID card office ↗", "IdCardOffice"));
    body.append(buttons);
  }
  row.append(heading, body);
  row.open = expanded;
  return row;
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

function renderSignIn(data, model) {
  const browser = model.windows ? "Chrome or Edge" : "Safari";
  byId("open-site").textContent = "Use " + browser + " to sign in to the site you need, or try Login with DoD CAC at www.cyber.mil. " + browserHint(data, model.windows);
  byId("tip").textContent = model.tip || "Choose the PIV Authentication certificate.";
  byId("cert-list").replaceChildren(...model.certificates.map(cert => {
    const item = el("li", null, cert.pick ? "pick" : "");
    item.append(el("strong", cert.name), el("p", cert.use), el("p", cert.status));
    return item;
  }));
  // The number of tries is the part to notice.
  byId("pin").replaceChildren(...model.pin.replace(/(\d)\.$/, "$1").split(/(\d+)/).map((part, i) => i % 2 ? el("b", part) : part));
  byId("pin").className = model.lowTries && !model.test ? "low" : "";
  byId("sign-in").hidden = model.stop;
}

function renderHistory(data) {
  const saved = load(localStorage);
  byId("history").hidden = !saved;
  if (!saved) return;
  const changed = changes(saved, data);
  byId("history-text").textContent = "You confirmed a sign-in on " + saved.date + ". " + (changed.length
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

let lastReport;
let lastScan;
let lastScanTime = 0;
let cardReader = null;
let signIn = null;
let version = "";
function render(data, result = null) {
  const model = guide(data, result);
  summary(model.next, model.hint);
  byId("checks").replaceChildren(...model.checks.map(check =>
    renderCheck(check, (check === model.first && !model.ready) || check.help, model.windows, model.hint)
  ));
  byId("app").dataset.card = NO_CARD[data.reader.outcome] ?? "in";
  drawBoard();
  if (!result) byId("checked").textContent = "Checked " + new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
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
    if (["PinRejected", "PinBlocked"].includes(result)) status.append(pageButton("Find an ID card office ↗", "IdCardOffice"));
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
}

// Keeps the selected answer visible on its button.
function setSignIn(value) {
  signIn = value;
  byId("success").setAttribute("aria-pressed", value === "worked");
  byId("failure").setAttribute("aria-pressed", value === "failed");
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

function clearResults() {
  for (const id of ["sign-in", "extra", "key-test", "notes", "history", "support"]) byId(id).hidden = true;
  for (const id of ["checks", "checked", "link-error", "test-result"]) byId(id).replaceChildren();
  byId("test-result").className = "";
}

async function testAuthentication() {
  const button = byId("test-btn");
  if (!lastReport?.canTest || button.disabled || byId("refresh").disabled) return;
  button.disabled = true;
  byId("refresh").disabled = true;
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
    byId("refresh").disabled = false;
    byId("sign-in").inert = false;
  }
  render(lastScan, result);
}

// An automatic check keeps the last results on screen until new ones arrive.
async function refresh(automatic = false) {
  const button = byId("refresh");
  if (button.disabled) return;
  button.disabled = true;
  button.textContent = "Checking…";
  if (!automatic) {
    byId("app").classList.add("checking");
    byId("checked").textContent = "";
    byId("link-error").textContent = "";
    summary("Checking your setup…", "No PIN needed.");
  }
  // These buttons need results, and the last results stay on screen during a check.
  byId("sign-in").inert = true;
  clearSignIn();
  lastReport = null;
  lastScan = null;
  try {
    render(await invoke("check_all"));
  } catch {
    clearResults();
    byId("app").dataset.card = "unplugged";
    drawBoard();
    summary("Couldn’t finish the checks", "Run CAC Helper as a desktop app. Reconnect the reader and try again.");
  } finally {
    button.disabled = false;
    button.textContent = "Check again";
    byId("app").classList.remove("checking");
    byId("sign-in").inert = false;
    lastScanTime = Date.now();
  }
}

let retries = 0;
async function watchReader() {
  const idle = () => lastScan && !document.hidden && !byId("refresh").disabled;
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
byId("milconnect").addEventListener("click", () => openPage("MilConnect"));
byId("office").addEventListener("click", () => openPage("IdCardOffice"));
byId("copy").addEventListener("click", copyReport);
byId("refresh").addEventListener("click", () => {
  retries = 0;
  refresh();
});
byId("test-btn").addEventListener("click", testAuthentication);
byId("login").addEventListener("click", () => openPage("SignIn"));
byId("help").addEventListener("click", () => openPage("Help"));
byId("success").addEventListener("click", () => {
  clearSignIn();
  setSignIn("worked");
  summary("Sign-in worked", "You confirmed access to that site. Other sites may have separate access requirements.");
  // The card may already be out of the reader, so use the last one checked.
  byId("feedback").textContent = save(localStorage, snapshot({ ...lastScan, reader: cardReader ?? lastScan.reader }, today()))
    ? "Saved. If sign-in stops working, CAC Helper can show what changed."
    : "Sign-in confirmed by you for this session.";
  renderHistory(lastScan);
  updateReport();
});
byId("failure").addEventListener("click", () => {
  setSignIn("failed");
  byId("trouble").hidden = false;
  summary("Sign-in didn’t work", lastReport?.first?.result[2] || "Check the symptoms below, then try again.");
  byId("feedback").replaceChildren();
  updateReport();
});
window.__TAURI__?.app.getVersion().then(value => { version = value; }, () => {})
  .then(() => lastScan && updateReport());
// Opening a check or resizing the window moves the rows.
new ResizeObserver(drawBoard).observe(byId("app"));
refresh().then(watchReader);
