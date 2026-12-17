"use strict";
// Shows a report.json file. All text from the report goes in as text, never as HTML.

const FLOWS = {
  oauth: [
    { id: "authorize", name: "1. Authorize", probes: ["oauth_redirect_uri_manipulation"] },
    { id: "callback", name: "2. Callback", probes: ["oauth_state_replay", "oauth_token_leakage_referrer"] },
    { id: "token", name: "3. Token exchange", probes: ["oauth_pkce_stripping", "oauth_refresh_token_reuse"] },
    { id: "id_token", name: "4. ID token", probes: ["oauth_id_token_validation"] },
  ],
  api_key: [
    { id: "key", name: "1. Key strength", probes: ["api_key_entropy_check"] },
    { id: "scope", name: "2. Allowed actions", probes: ["api_key_scope_escalation"] },
    { id: "rate", name: "3. Rate limit", probes: ["api_key_rate_limiting"] },
    { id: "errors", name: "4. Error messages", probes: ["api_key_error_leakage"] },
  ],
  session: [
    { id: "login", name: "1. Login", probes: ["session_fixation", "session_token_entropy"] },
    { id: "csrf", name: "2. CSRF", probes: ["session_csrf_missing"] },
    { id: "logout", name: "3. Logout", probes: ["session_logout_invalidation"] },
  ],
};
const LOOK = {
  PASS: { css: "pass", color: "#10b981", dark: "#064e3b" },
  FAIL: { css: "fail", color: "#ef4444", dark: "#7f1d1d" },
  ERROR: { css: "error", color: "#f59e0b", dark: "#78350f" },
  NONE: { css: "none", color: "#94a3b8", dark: "#334155" },
};
const SEVERITIES = ["HIGH", "MEDIUM", "LOW"];

const state = { report: null, category: "oauth", stage: FLOWS.oauth[0], view: "2d" };

// --- Reading a report ---

/** Returns a clean copy of the report, or throws an error with a message for the user. */
function readReport(data) {
  const isText = (value) => typeof value === "string";
  if (!data || !Array.isArray(data.probes) || !Array.isArray(data.findings)) {
    throw new Error("This is not a report.json file from IFF Sentinel 1.1 or newer.");
  }
  const known = new Set(Object.values(FLOWS).flat().flatMap((stage) => stage.probes));
  const results = new Map();
  for (const probe of data.probes) {
    if (!known.has(probe?.id) || !["PASS", "FAIL", "ERROR"].includes(probe.result)) {
      throw new Error("The report has a check that this page does not know.");
    }
    results.set(probe.id, probe.result);
  }
  const findings = new Map();
  for (const f of data.findings) {
    if (![f?.probe_id, f?.title, f?.explanation, f?.recommendation].every(isText)) {
      throw new Error("The report has a finding with missing text.");
    }
    findings.set(f.probe_id, f);
  }
  for (const [id, result] of results) {
    if (result !== "PASS" && !findings.has(id)) throw new Error(`The report says ${result} for ${id} but has no finding.`);
  }
  return {
    target: String(data.target ?? "unknown"),
    gitRef: String(data.git_ref ?? "unknown"),
    time: String(data.timestamp ?? "unknown"),
    results,
    findings,
  };
}

/** The result of a group of checks. A check that did not run is never shown as passed. */
function statusOf(probes) {
  const results = probes.map((id) => state.report.results.get(id) ?? "NONE");
  const count = (result) => results.filter((r) => r === result).length;
  if (count("FAIL")) return { look: LOOK.FAIL, text: `${count("FAIL")} failed` };
  if (count("ERROR")) return { look: LOOK.ERROR, text: "Could not check" };
  if (count("NONE")) return { look: LOOK.NONE, text: "Not run" };
  return { look: LOOK.PASS, text: "Passed" };
}

// --- Drawing ---

function element(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
}

function svg(tag, attributes = {}, text = "") {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.textContent = text;
  return node;
}

const byId = (id) => document.getElementById(id);

function show(report, source) {
  state.report = report;
  byId("message").hidden = true;
  for (const name of ["before", "after"]) byId(name).setAttribute("aria-pressed", String(source === name));
  byId("source").textContent = { before: "Demo server with holes", after: "Demo server, holes closed" }[source] ?? source;

  // Open the first stage with a problem, so it is visible right away.
  const all = Object.entries(FLOWS).flatMap(([category, stages]) => stages.map((stage) => ({ category, stage })));
  const worst = (look) => all.find(({ stage }) => statusOf(stage.probes).look === look);
  const start = worst(LOOK.FAIL) ?? worst(LOOK.ERROR) ?? worst(LOOK.PASS) ?? all[0];
  select(start.category, start.stage);
}

function select(category, stage) {
  state.category = category;
  state.stage = stage;
  render();
}

function render() {
  const { report } = state;
  byId("target").textContent = report.target;
  byId("git-ref").textContent = report.gitRef;
  byId("time").textContent = report.time;
  const count = (result) => [...report.results.values()].filter((r) => r === result).length;
  byId("count-pass").textContent = count("PASS");
  byId("count-fail").textContent = count("FAIL");
  byId("count-error").textContent = count("ERROR");
  byId("count-none").textContent = Object.values(FLOWS).flat().flatMap((s) => s.probes).length - report.results.size;

  for (const [category, stages] of Object.entries(FLOWS)) {
    const tab = byId(`tab-${category}`);
    tab.setAttribute("aria-pressed", String(category === state.category));
    const { look, text } = statusOf(stages.flatMap((s) => s.probes));
    const badge = tab.querySelector(".tab-badge");
    badge.textContent = text;
    badge.className = `tab-badge ${look.css}`;
  }
  renderFlow();
  renderPanel();
}

function renderFlow() {
  const canvas = byId("flow");
  const hadFocus = canvas.contains(document.activeElement);
  canvas.replaceChildren();
  const stages = FLOWS[state.category];
  const [width, height, y] = [170, 84, 48];
  const gap = (840 - stages.length * width) / (stages.length - 1);

  stages.forEach((stage, i) => {
    const x = 20 + i * (width + gap);
    const middle = y + height / 2;
    if (i) {
      canvas.append(
        svg("line", { x1: x - gap + 6, y1: middle, x2: x - 14, y2: middle, class: "flow-line" }),
        svg("polygon", { points: `${x - 6},${middle} ${x - 15},${middle - 5} ${x - 15},${middle + 5}`, class: "flow-arrow" }),
      );
    }
    const { look, text } = statusOf(stage.probes);
    const selected = stage === state.stage;
    const node = svg("g", {
      class: `flow-node${selected ? " selected" : ""}`,
      role: "button",
      tabindex: 0,
      "aria-pressed": selected,
      "aria-label": `${stage.name}: ${text}`,
    });
    node.append(
      svg("rect", { x, y, width, height, rx: 10, fill: `${look.color}1f`, stroke: look.color, "stroke-width": 2 }),
      svg("text", { x: x + width / 2, y: y + 35, class: "flow-name" }, stage.name),
      svg("text", { x: x + width / 2, y: y + 59, class: "flow-status", style: `fill: ${look.color}` }, text),
    );
    node.addEventListener("click", () => select(state.category, stage));
    node.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      select(state.category, stage);
    });
    canvas.append(node);
    if (selected && hadFocus) node.focus();
  });
}

function renderPanel() {
  byId("panel-title").textContent = state.stage.name;
  byId("findings").replaceChildren(...state.stage.probes.map(card));
}

function card(id) {
  const result = state.report.results.get(id);
  if (result === undefined) return smallCard(LOOK.NONE, id, "This check was not run.");
  if (result === "PASS") return smallCard(LOOK.PASS, id, "Passed. The attack was refused, and a normal request worked.");

  const f = state.report.findings.get(id);
  const section = (label, text) =>
    element("div", {}, element("div", { class: "section-label" }, label), element("p", { class: "finding-text" }, text));
  const head = element("div", { class: "finding-head" }, element("h3", {}, f.title));
  const box = element("article", { class: `finding-card ${LOOK[result].css}` }, head, element("code", { class: "probe-id" }, id));
  if (result === "ERROR") {
    head.append(element("span", { class: "sev-badge none" }, "Not checked"));
    box.append(section("What happened", f.explanation), section("What to do", f.recommendation));
    return box;
  }
  const severity = SEVERITIES.includes(f.severity) ? f.severity : "HIGH";
  head.append(element("span", { class: `sev-badge ${severity}` }, severity));
  box.append(section("Why it matters", f.explanation), section("How to fix it", f.recommendation));

  const code = f.affected_code;
  if (code && typeof code.snippet === "string") {
    const [from, to] = Array.isArray(code.line_range) ? code.line_range.map(Number) : [];
    const lines = Number.isInteger(from) && Number.isInteger(to) ? `, lines ${from} to ${to}` : "";
    box.append(
      element("div", {}, element("div", { class: "section-label" }, `${code.file ?? "Code"}${lines}`), element("pre", { tabindex: 0 }, code.snippet)),
    );
  }
  if (f.ai && typeof f.ai.explanation === "string" && typeof f.ai.recommendation === "string") {
    box.append(
      element(
        "details",
        { open: "" },
        element("summary", {}, `What the AI model says (${f.ai.model}, can be wrong)`),
        element("p", { class: "finding-text" }, f.ai.explanation),
        element("p", { class: "finding-text" }, f.ai.recommendation),
      ),
    );
  }
  return box;
}

function smallCard(look, id, text) {
  return element("article", { class: `finding-card ${look.css}` }, element("code", { class: "probe-id" }, id), element("p", { class: "finding-text" }, text));
}

// --- Buttons ---

function setView(view) {
  state.view = view;
  byId("view-2d").setAttribute("aria-pressed", String(view === "2d"));
  byId("view-3d").setAttribute("aria-pressed", String(view === "3d"));
  byId("flow").toggleAttribute("hidden", view !== "2d");
  byId("space").hidden = view !== "3d";
  if (view === "3d") Space.start();
  else Space.stop();
}

function showMessage(text) {
  byId("message").textContent = text;
  byId("message").hidden = false;
}

function load(data, source) {
  try {
    show(readReport(data), source);
  } catch (error) {
    showMessage(error.message);
  }
}

byId("before").addEventListener("click", () => load(window.DEMO_REPORTS.before, "before"));
byId("after").addEventListener("click", () => load(window.DEMO_REPORTS.after, "after"));
byId("view-2d").addEventListener("click", () => setView("2d"));
byId("view-3d").addEventListener("click", () => setView("3d"));
for (const category of Object.keys(FLOWS)) {
  byId(`tab-${category}`).addEventListener("click", () => select(category, FLOWS[category][0]));
}
byId("file").addEventListener("change", async (event) => {
  const [file] = event.target.files;
  event.target.value = ""; // so the same file can be opened again
  if (!file) return;
  let data;
  try {
    data = JSON.parse(await file.text());
  } catch {
    showMessage(`${file.name} is not a JSON file.`);
    return;
  }
  load(data, file.name);
});

load(window.DEMO_REPORTS.before, "before");
