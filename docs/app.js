// Plays back a real recorded mcpfuzz run (docs/samples.json) as an interactive
// walkthrough: each tool is probed in turn and a confirmed finding reveals its
// probe, payload, real evidence and the exact tools/call repro.
import { $, $$ } from "./ui.js";

const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
const wait = (ms) => new Promise((r) => setTimeout(r, reduce ? 0 : ms));

const data = await fetch("./samples.json").then((r) => r.json());
$("#ver").textContent = data.version;

// index findings by the tool they were confirmed on
const hit = new Map(data.findings.map((f) => [f.tool, f]));
const toolsEl = $("#tools");
const statusEl = $("#status");
const runBtn = $("#run");
const resetBtn = $("#reset");

function card(tool) {
  const el = document.createElement("div");
  el.className = "tool";
  el.dataset.tool = tool.name;
  el.innerHTML = `
    <div class="tool-head">
      <span class="tool-name">${tool.name}</span>
      <span class="tool-desc">${esc(tool.description)}</span>
    </div>
    <span class="badge" data-badge hidden></span>
    <div class="tool-state"><span class="dot"></span><span data-state>idle</span></div>
    <div class="detail" data-detail hidden></div>`;
  return el;
}

const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

function render() {
  toolsEl.replaceChildren(...data.tools.map(card));
}
render();

function detailHtml(f) {
  const repro = JSON.stringify({ name: f.tool, arguments: f.args }, null, 2);
  return `
    <dl>
      <dt>Bug</dt><dd><b>${f.title}</b> · field <code>${esc(f.field)}</code> · CVSS ~${f.cvss}</dd>
      <dt>Probe</dt><dd>${esc(f.probe)}</dd>
      <dt>Payload</dt><dd><code>${esc(f.payload)}</code></dd>
      <dt>Signal</dt><dd>${esc(f.signal)}</dd>
      <dt>Evidence</dt><dd class="evidence">${esc(f.evidence)}</dd>
    </dl>
    <div class="cmd-box">
      <pre class="mono">${esc(repro)}</pre>
    </div>`;
}

let running = false;

async function run() {
  if (running) return;
  running = true;
  runBtn.disabled = true;
  render();
  let found = 0;

  for (const tool of data.tools) {
    const el = toolsEl.querySelector(`[data-tool="${tool.name}"]`);
    const state = $("[data-state]", el);
    const f = hit.get(tool.name);

    el.classList.add("scanning");
    const bank = f ? f.payloads_in_bank : 6;
    statusEl.innerHTML = `Fuzzing <b>${tool.name}</b> — splicing payloads into <code>${esc(stringField(tool))}</code>, probe armed…`;
    state.textContent = f
      ? `trying payloads, watching the probe…`
      : `trying payloads…`;
    await wait(reduce ? 0 : 850);

    el.classList.remove("scanning");
    if (f) {
      found++;
      el.classList.add("hit");
      const badge = $("[data-badge]", el);
      badge.hidden = false;
      badge.className = "badge hit";
      badge.textContent = f.title;
      state.innerHTML = `<b style="color:var(--bad)">confirmed</b> — ${esc(f.signal)}`;
      const d = $("[data-detail]", el);
      d.hidden = false;
      d.innerHTML = detailHtml(f);
      addCopy(d);
    } else {
      el.classList.add("safe");
      state.textContent = "no side effect fired — nothing reported";
    }
    await wait(reduce ? 0 : 450);
  }

  statusEl.innerHTML = `Done. <b>${found} confirmed</b> of ${data.tools.length} tools, from ${data.total_payloads} payloads across four classes — each proven by a side effect, not by matching the reply.`;
  runBtn.hidden = true;
  resetBtn.hidden = false;
  running = false;
}

function stringField(tool) {
  const f = hit.get(tool.name);
  if (f) return f.field;
  const props = (tool.schema && tool.schema.properties) || {};
  return Object.keys(props)[0] || "input";
}

function addCopy(scope) {
  const box = $(".cmd-box", scope);
  if (!box || $(".copy", box)) return;
  const b = document.createElement("button");
  b.className = "copy";
  b.type = "button";
  b.textContent = "Copy";
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("pre", box).innerText); b.textContent = "Copied"; }
    catch { getSelection().selectAllChildren($("pre", box)); b.textContent = "Selected"; }
    setTimeout(() => (b.textContent = "Copy"), 1500);
  });
  box.append(b);
}

runBtn.addEventListener("click", run);
resetBtn.addEventListener("click", () => {
  render();
  runBtn.hidden = false;
  resetBtn.hidden = true;
  statusEl.innerHTML = "A deliberately vulnerable server with four tools. Press <b>Fuzz the server</b> to watch each probe confirm a bug by its side effect.";
});
