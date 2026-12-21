import { guide } from "./guide.js";

const byId = id => document.getElementById(id);
const invoke = (cmd, args) => window.__TAURI__.core.invoke(cmd, args);

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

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

function renderCheck(check, expanded, windows) {
  const [state, title, hint] = check.result;
  const row = el("details", null, state);
  const heading = el("summary");
  const label = el("span", check.label, "label");
  label.append(el("span", title, "description"));
  const badge = el("span", { pass: "✓", warn: "!", wait: "–", fail: "×" }[state], "badge");
  badge.setAttribute("aria-hidden", "true");
  heading.append(badge, label);
  const body = el("div", null, "body");
  body.append(el("p", hint));
  if (check.readerHelp) {
    body.append(el("p", "If it’s already plugged in, try a different USB port. Look under Smart card readers in Device Manager and check the Smart Card service in Services."));
  }
  for (const [name, status] of check.details) {
    const line = el("div", null, "evidence");
    line.append(el("span", name), el("strong", status));
    body.append(line);
  }
  if (check.tools || check.help) {
    const buttons = el("div", null, "actions");
    if (check.tools) buttons.append(pageButton(windows ? "Find DISA InstallRoot ↗" : "DoD PKI tools ↗", "Tools"));
    if (check.help) buttons.append(pageButton("DoD PKI help ↗", "Help"));
    body.append(buttons);
  }
  row.append(heading, body);
  row.open = expanded;
  return row;
}

function optional(data) {
  const f = data.firefox;
  const lines = [];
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
  lines.push("Firefox version and managed policies aren’t checked.");
  if (data.platform !== "windows" && data.middleware.length) {
    lines.push("Middleware files found: " + data.middleware.join(", ") + ". The libraries weren’t loaded.");
  }
  byId("optional").replaceChildren(...lines.map(line => el("p", line)));
  byId("extra").hidden = false;
}

function summary(eyebrow, title, hint) {
  byId("eyebrow").textContent = eyebrow;
  byId("next").textContent = title;
  byId("hint").textContent = hint;
}

let lastReport;
let lastScan;
function render(data, result = null) {
  const model = guide(data, result);
  summary(model.ready ? "Ready for browser sign-in" : "Next step", model.next, model.hint);
  byId("checks").replaceChildren(...model.checks.map(check =>
    renderCheck(check, (check === model.first && !model.ready) || check.help, model.windows)
  ));
  if (!result) byId("checked").textContent = "Checked " + new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  byId("key-test").hidden = !model.windows;
  byId("test-btn").hidden = !model.canTest;
  const hint = byId("test-hint");
  hint.hidden = !!model.test && !model.canTest;
  hint.textContent = model.canTest
    ? "Check your CAC key without opening a website. After you confirm, Windows may prompt for your PIN. A cached PIN may skip the prompt."
    : model.multiple ? "Leave just one PIV card inserted and check again."
    : "Available when one PIV card matches a Microsoft smart card provider.";
  const status = byId("test-result");
  status.className = "";
  status.replaceChildren();
  if (model.test) {
    const [state, title, detail] = model.test;
    status.className = state;
    status.append(el("strong", title), el("p", detail));
  }
  const browser = model.windows ? "Chrome or Edge" : "Safari";
  byId("instructions").textContent = "Use " + browser + " to sign in to the site you need, or try Login with DoD CAC at www.cyber.mil. Choose the PIV Authentication certificate. Enter your PIN only in the system smart card prompt. The link opens in your default browser.";
  byId("sign-in").hidden = model.stop;
  optional(data);
  lastReport = model;
  lastScan = data;
}

async function testAuthentication() {
  const button = byId("test-btn");
  if (!lastReport?.canTest || button.disabled || byId("refresh").disabled) return;
  button.disabled = true;
  byId("refresh").disabled = true;
  byId("sign-in").inert = true;
  byId("trouble").hidden = true;
  byId("feedback").replaceChildren();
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

async function refresh() {
  const button = byId("refresh");
  if (button.disabled) return;
  button.disabled = true;
  button.textContent = "Checking…";
  summary("Local checks", "Checking your setup…", "No PIN needed.");
  for (const id of ["sign-in", "extra", "trouble", "key-test"]) byId(id).hidden = true;
  for (const id of ["checks", "checked", "feedback", "link-error", "test-result"]) byId(id).replaceChildren();
  byId("test-result").className = "";
  lastReport = null;
  lastScan = null;
  try {
    render(await invoke("check_all"));
  } catch {
    summary("Check unavailable", "Couldn’t finish the checks", "Run CAC Helper as a desktop app. Reconnect the reader and try again.");
  } finally {
    button.disabled = false;
    button.textContent = "Check again";
  }
}

byId("refresh").addEventListener("click", refresh);
byId("test-btn").addEventListener("click", testAuthentication);
byId("login").addEventListener("click", () => openPage("SignIn"));
byId("help").addEventListener("click", () => openPage("Help"));
byId("success").addEventListener("click", () => {
  byId("trouble").hidden = true;
  summary("Your result", "Sign-in worked", "You confirmed access to that site. Other sites may have separate access requirements.");
  byId("feedback").textContent = "Sign-in confirmed by you for this session.";
});
byId("failure").addEventListener("click", () => {
  byId("trouble").hidden = false;
  summary("Your result", "Sign-in didn’t work", lastReport?.first?.result[2] || "Check the symptoms below, then try again.");
  byId("feedback").textContent = "What happened when you signed in?";
});
refresh();
