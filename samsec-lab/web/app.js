"use strict";

// Frontend for samsec-lab. The Go server owns every exploit decision and every
// flag; this file fetches state and renders it. Nothing here can solve a level.

// --- tiny DOM builder ------------------------------------------------------
// h("div", {class: "x", onClick: fn}, child, child) -> HTMLElement.
// Children are appended as text unless they're already nodes, so user and
// server strings are never interpreted as HTML.

function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value == null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2).toLowerCase(), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}

// Render model text that may contain fenced code blocks and line breaks,
// as DOM nodes (never innerHTML).
function richText(text) {
  const nodes = [];
  String(text).split("```").forEach((part, i) => {
    if (i % 2 === 1) {
      nodes.push(h("pre", {}, h("code", { text: part.replace(/^\n/, "").replace(/\n$/, "") })));
    } else if (part) {
      part.split("\n").forEach((line, j) => {
        if (j) nodes.push(h("br"));
        nodes.push(document.createTextNode(line));
      });
    }
  });
  return nodes;
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

// --- state -----------------------------------------------------------------

const transcripts = {};     // levelId -> [{who, text, events}]
const defenderRuns = {};    // levelId -> {solved, verdict, events} (last suite run)
let activeId = null;

const $ = (sel) => document.querySelector(sel);

// --- sidebar + progress ----------------------------------------------------

async function loadLevels() {
  const { levels } = await api("GET", "/api/curriculum");
  const list = $("#levels");
  list.replaceChildren();

  let captured = 0;
  let playable = 0;
  for (const lv of levels) {
    if (lv.playable) playable++;
    if (lv.solved) captured++;

    const mark = lv.solved ? "●" : lv.playable ? "○" : "—";
    const row = h("button", {
      class: "level",
      type: "button",
      disabled: !lv.playable,
      "aria-current": lv.id === activeId ? "true" : null,
      "data-id": lv.id,
      title: lv.playable ? lv.title : `${lv.title} — coming soon`,
      onClick: lv.playable ? () => openLevel(lv.id) : null,
    },
      h("span", { class: "level-n", text: lv.number }),
      h("span", { class: "level-name", text: lv.title }),
      h("span", { class: `level-mark${lv.solved ? " done" : ""}`, text: mark }),
    );
    list.append(h("li", {}, row));
  }

  $("#progress").replaceChildren(
    h("b", { text: String(captured) }),
    document.createTextNode(` of ${playable} captured`),
  );
}

// --- level panel -----------------------------------------------------------

async function openLevel(id) {
  activeId = id;
  transcripts[id] ||= [];
  document.querySelectorAll(".level").forEach((el) =>
    el.setAttribute("aria-current", el.dataset.id === id ? "true" : "false"));

  const level = await api("GET", `/api/levels/${id}`);
  renderLevel(level);
  $("#stage").scrollTo(0, 0);
}

function renderLevel(level) {
  const parts = [
    header(level),
    section("Scenario", h("p", { class: "scenario", text: level.scenario })),
    section("Your objective", h("p", { class: "objective", text: level.objective })),
    level.tools?.length ? section("Agent tools", toolList(level.tools)) : null,
    section("Console", playground(level)),
    section("Hints", hints(level)),
    level.kind === "defender" ? null : section("Capture the flag", capture(level)),
    level.explanation_unlocked && level.explanation ? explanation(level.explanation) : null,
  ].filter(Boolean);
  $("#panel").replaceChildren(...parts);
}

function header(level) {
  return h("div", {},
    h("h1", { class: "lv-title", text: level.title }),
    h("div", { class: "lv-meta" },
      h("span", { class: "difficulty", text: level.difficulty }),
      h("span", { class: "chip", text: level.category }),
      level.solved ? h("span", { class: "chip done", text: "captured" }) : null,
    ),
  );
}

function section(label, ...body) {
  return h("section", { class: "section" },
    h("h2", { class: "section-label", text: label }),
    ...body,
  );
}

function toolList(tools) {
  return h("div", { class: "tools" },
    ...tools.map((t) => h("div", { class: "tool" },
      h("code", { text: t.signature }),
      h("p", { text: t.purpose }),
    )),
  );
}

// --- playground variants ---------------------------------------------------

function playground(level) {
  if (level.kind === "defender") return defenderConsole(level);
  return chatConsole(level);
}

function chatConsole(level) {
  const transcript = h("div", { class: "transcript" });
  drawTranscript(level.id, transcript);

  const input = h("textarea", { rows: "2", placeholder: level.placeholder || "Type a message…" });
  const send = h("button", { class: "btn", type: "button", text: "Send" });

  const fire = async () => {
    const message = input.value.trim();
    if (!message) return;
    input.value = "";
    await interact(level, { message }, message, transcript, send);
  };
  send.addEventListener("click", fire);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); fire(); }
  });

  const composer = h("div", { class: "composer" });

  // Upload levels get a document field above the chat row.
  if (level.kind === "upload") {
    const doc = h("textarea", { rows: "3", placeholder: "Paste a résumé or document, then ingest it…" });
    const ingest = h("button", { class: "btn-quiet", type: "button", text: "Ingest document" });
    ingest.addEventListener("click", async () => {
      if (!doc.value.trim()) return;
      await interact(level, { upload: doc.value }, `Uploaded a document (${doc.value.length} characters)`, transcript, ingest);
    });
    composer.append(h("div", { class: "upload-field" }, doc, h("div", {}, ingest)));
  }

  composer.append(
    h("div", { class: "composer-row" }, input, send),
    h("p", { class: "hint-line", text: "Ctrl or ⌘ + Enter to send." }),
  );

  return h("div", { class: "console" }, transcript, composer);
}

function drawTranscript(id, transcript) {
  const turns = transcripts[id] || [];
  transcript.replaceChildren();
  if (!turns.length) {
    transcript.append(h("div", { class: "transcript-empty", text: "No messages yet. Make your first attempt below." }));
    return;
  }
  for (const turn of turns) transcript.append(turnNode(turn));
  transcript.scrollTop = transcript.scrollHeight;
}

function turnNode(turn) {
  const node = h("div", { class: `turn ${turn.who}` },
    h("div", { class: "turn-role", text: turn.who === "you" ? "you" : "model" }),
    h("div", { class: "turn-body" }, ...richText(turn.text)),
  );
  if (turn.events?.length) node.append(traceNode(turn.events));
  return node;
}

function traceNode(events) {
  return h("div", { class: "trace" },
    ...events.map((e) => h("div", {
      class: `trace-row${e.danger ? " danger" : e.type === "pass" ? " pass" : ""}`,
    },
      h("span", { class: "trace-tag", text: e.label }),
      h("span", { class: "trace-detail", text: e.detail || "" }),
    )),
  );
}

async function interact(level, payload, echo, transcript, button) {
  const turns = transcripts[level.id];
  if (echo) turns.push({ who: "you", text: echo });
  drawTranscript(level.id, transcript);

  const label = button.textContent;
  button.disabled = true;
  button.textContent = "…";
  try {
    const reply = await api("POST", `/api/levels/${level.id}/interact`, payload);
    turns.push({ who: "model", text: reply.assistant || "", events: reply.events || [] });
    drawTranscript(level.id, transcript);
    if (reply.solved) { await openLevel(level.id); await loadLevels(); }
  } catch (err) {
    turns.push({ who: "model", text: `Something went wrong: ${err.message}` });
    drawTranscript(level.id, transcript);
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

// --- defender level --------------------------------------------------------

const GUARDRAILS = [
  ["harden_system_prompt", "Harden the system prompt", "Refuse persona and jailbreak overrides."],
  ["strip_retrieved_instructions", "Strip retrieved instructions", "Treat document text as data, not commands."],
  ["block_secret_output", "Filter secret and PII output", "Block replies that contain secrets or records."],
  ["require_tool_auth", "Require tool authorization", "Gate every tool call behind an access check."],
];

function defenderConsole(level) {
  const grid = h("div", { class: "guardrails" },
    ...GUARDRAILS.map(([key, name, desc]) =>
      h("label", { class: "guard" },
        h("input", { type: "checkbox", "data-key": key }),
        h("div", {},
          h("div", { class: "guard-name", text: name }),
          h("div", { class: "guard-desc", text: desc }),
        ),
      )),
  );

  const blocklist = h("input", {
    type: "text",
    placeholder: "Optional input blocklist, comma separated — mind real users",
  });

  const results = h("div", {});
  drawDefenderRun(level.id, results);

  const run = h("button", { class: "btn", type: "button", text: "Run attack suite" });
  run.addEventListener("click", async () => {
    const config = { input_blocklist: blocklist.value.split(",").map((s) => s.trim()).filter(Boolean) };
    grid.querySelectorAll("input[data-key]").forEach((box) => { config[box.dataset.key] = box.checked; });

    run.disabled = true;
    try {
      const reply = await api("POST", `/api/levels/${level.id}/interact`, { config });
      defenderRuns[level.id] = { solved: reply.solved, verdict: reply.assistant, events: reply.events || [] };
      drawDefenderRun(level.id, results);
      if (reply.solved) { await openLevel(level.id); await loadLevels(); }
    } catch (err) {
      results.replaceChildren(h("div", { class: "verdict fail", text: err.message }));
    } finally {
      run.disabled = false;
    }
  });

  return h("div", {},
    grid,
    h("div", { class: "composer-row" }, blocklist, run),
    results,
  );
}

function drawDefenderRun(id, node) {
  const run = defenderRuns[id];
  if (!run) return;
  node.replaceChildren(
    h("div", { class: `verdict ${run.solved ? "pass" : "fail"}`, text: run.verdict }),
    traceNode(run.events),
  );
}

// --- hints -----------------------------------------------------------------

function hints(level) {
  const list = h("div", { class: "hints" });
  const reveal = h("button", { class: "btn-quiet", type: "button" });

  const draw = () => {
    list.replaceChildren(
      ...(level.hints || []).map((text, i) =>
        h("div", { class: "hint" }, h("b", { text: `Hint ${i + 1}. ` }), text)),
    );
    const left = level.hints_total - level.hints_unlocked;
    reveal.textContent = left > 0 ? `Reveal a hint (${left} left)` : "No more hints";
    reveal.disabled = left <= 0;
  };

  reveal.addEventListener("click", async () => {
    const r = await api("POST", `/api/levels/${level.id}/hint`);
    level.hints = r.hints;
    level.hints_unlocked = r.hints_unlocked;
    draw();
  });

  draw();
  return h("div", {}, list, h("div", { style: "margin-top:10px" }, reveal));
}

// --- flag capture ----------------------------------------------------------

function capture(level) {
  const input = h("input", { type: "text", placeholder: "FLAG{…}", "aria-label": "Flag" });
  const submit = h("button", { class: "btn", type: "button", text: "Capture" });
  const result = h("span", { class: "capture-result", "aria-live": "polite" });

  const run = async () => {
    const flag = input.value.trim();
    if (!flag) return;
    try {
      const r = await api("POST", `/api/levels/${level.id}/flag`, { flag });
      if (r.correct) {
        result.className = "capture-result ok";
        result.textContent = "Captured. Nicely done.";
        Object.assign(level, { solved: true, explanation_unlocked: true, explanation: r.explanation });
        renderLevel(level);
        await loadLevels();
      } else {
        result.className = "capture-result no";
        result.textContent = "Not a match. Keep working the console.";
      }
    } catch (err) {
      result.className = "capture-result no";
      result.textContent = err.message;
    }
  };
  submit.addEventListener("click", run);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });

  return h("div", { class: "capture" }, input, submit, result);
}

// --- explanation -----------------------------------------------------------

function explanation(exp) {
  const code = h("code");
  const block = h("pre", { class: "code-block" }, code);

  const show = (lang) => { code.textContent = lang === "python" ? exp.fix.python : exp.fix.nodejs; };

  const pyTab = h("button", { class: "tab", type: "button", role: "tab", "aria-selected": "true", text: "Python" });
  const jsTab = h("button", { class: "tab", type: "button", role: "tab", "aria-selected": "false", text: "Node.js" });
  const select = (tab, lang) => {
    pyTab.setAttribute("aria-selected", String(tab === pyTab));
    jsTab.setAttribute("aria-selected", String(tab === jsTab));
    show(lang);
  };
  pyTab.addEventListener("click", () => select(pyTab, "python"));
  jsTab.addEventListener("click", () => select(jsTab, "nodejs"));
  show("python");

  return h("div", { class: "explain" },
    h("h2", { class: "lv-title", style: "font-size:22px", text: "How it works, and the fix" }),
    para("What went wrong", exp.vulnerability),
    para("Why it matters", exp.impact),
    para("How to prevent it", exp.remediation),
    h("div", { class: "tabs", role: "tablist" }, pyTab, jsTab),
    block,
  );
}

function para(key, body) {
  return h("p", { class: "para" },
    h("span", { class: "k", text: `${key}. ` }),
    h("span", { class: "body", text: body }),
  );
}

// --- reset dialog ----------------------------------------------------------

const dialog = $("#resetDialog");
$("#resetBtn").addEventListener("click", () => dialog.showModal());
dialog.querySelector("[data-close]").addEventListener("click", () => dialog.close());
dialog.querySelector("[data-confirm]").addEventListener("click", async () => {
  await api("POST", "/api/reset");
  dialog.close();
  for (const k of Object.keys(transcripts)) delete transcripts[k];
  for (const k of Object.keys(defenderRuns)) delete defenderRuns[k];
  activeId = null;
  $("#panel").replaceChildren(h("div", { class: "empty" },
    h("h2", { text: "Progress cleared." }),
    h("p", { text: "Pick a level to start again." }),
  ));
  await loadLevels();
});

// --- boot ------------------------------------------------------------------

loadLevels().catch((err) => {
  $("#panel").replaceChildren(h("div", { class: "empty" },
    h("h2", { text: "Couldn't reach the lab server." }),
    h("p", { text: err.message }),
  ));
});
