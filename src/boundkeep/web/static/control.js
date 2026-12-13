// boundkeep web --control: the approval page and the policy editor (spec §11 "Web 控制台的写操作",
// revision 70; docs/web-threat-model.md).
//
// The page token arrives in the fragment of the login redirect and is kept in sessionStorage, which
// browsers keep apart by port; the write token stays in this script's memory and is gone with a
// reload. Everything the agent, a model or the policy wrote is shown by shown.js, as text.
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const { textNodes, asText, el, lookalikes, startTheme } = bkShown;
  const ARM_MS = 1100;  // the server refuses an answer sooner than a second after the content

  const state = {
    page: null, write: null, unlocked: false, dead: null, relocked: null, connected: false,
    cards: new Map(), adding: Promise.resolve(), policy: null, plan: null, preview: null,
    answer: null, waitingFor: null, view: "questions", busy: 0, cardsTop: null,
  };

  function takePageToken() {
    const given = location.hash.slice(1);
    if (given) history.replaceState(null, "", location.pathname);
    try {
      if (given) sessionStorage.setItem("bk-page", given);
      state.page = given || sessionStorage.getItem("bk-page");
    } catch (e) {
      state.page = given || null;
    }
  }

  function say(id, text, error) {
    const node = $(id);
    node.replaceChildren(textNodes(text || ""));
    node.classList.toggle("error", Boolean(error));
    settle();
  }

  // Something above the cards may have grown or shrunk, so that another button is under the mouse:
  // then a second again before any card can be answered.
  function settle() {
    const top = $("cards").offsetTop;
    if (top === state.cardsTop) return;
    state.cardsTop = top;
    rearm();
  }

  // ------------------------------------------------------------------------------------ requests

  function headers(more) {
    const out = { "X-Boundkeep-Page": state.page || "", ...more };
    if (state.write) out["X-Boundkeep-Write"] = state.write;
    return out;
  }

  async function read(response) {
    const text = await response.text();
    let data = {};
    try { data = JSON.parse(text); } catch (e) { data = { error: text.trim() }; }
    if (!response.ok) {
      const error = new Error(String(data.error || "error " + response.status));
      error.status = response.status;
      throw error;
    }
    return data;
  }

  const get = async (path) => read(await fetch(path, { credentials: "same-origin", headers: headers() }));
  const post = async (path, body, more) => {
    try {
      return await read(await fetch(path, {
        method: "POST", credentials: "same-origin",
        headers: headers({ "Content-Type": "application/json", ...more }), body: JSON.stringify(body || {}),
      }));
    } catch (error) {
      if (error.status === 403) {  // our write token is void: another page was unlocked since
        state.write = null;
        refreshControls();
      }
      throw error;
    }
  };
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  // ------------------------------------------------------------------------------------ the lock

  function refreshControls() {
    const over = state.dead !== null || !state.connected;
    const open = !over && state.unlocked && state.write !== null;
    $("unlock").disabled = over || open || state.waitingFor !== null;
    $("lock").disabled = over || !state.unlocked;
    $("preview").disabled = $("check").disabled = !open || state.busy > 0;
    $("undo").disabled = !open || state.busy > 0;
    $("write").disabled = !open || state.busy > 0 || state.waitingFor !== null;
    if (state.dead !== null) {
      say("lock-state", "This console is over: " + state.dead + ". Start boundkeep web --control again and use its new link.", true);
    } else if (!state.connected) {
      say("lock-state", "No connection to boundkeep web.", true);
    } else if (open) {
      say("lock-state", "Unlocked. You can answer here. A browser or desktop tool used by any session locks it, and so does an MCP tool boundkeep does not know.");
    } else if (state.unlocked) {
      say("lock-state", "Unlocked, but not for this page (it was reloaded, or another page unlocked it). Unlock it here to answer.");
    } else if (state.relocked) {
      say("lock-state", "Locked: " + state.relocked + ". Questions are only asked in Claude Code. A new code unlocks it again.");
    } else {
      say("lock-state", "Locked. Questions are only asked in Claude Code.");
    }
    settle();
  }

  // shows a code and waits until it was typed; resolves to the action's result
  async function withCode(made) {
    state.waitingFor = made.id;
    $("code").textContent = made.code.slice(0, 4) + " " + made.code.slice(4);
    $("code-box").hidden = false;
    say("message", "");
    refreshControls();
    try {
      for (;;) {
        await sleep(700);
        const now = await get("/api/control/codes/" + encodeURIComponent(made.id));
        if (now.state === "done") return now.result;
        if (now.state !== "waiting") throw new Error(now.detail || "the code is void");
        $("code-left").textContent = now.needs_yes
          ? "The terminal asks for a yes." : "Good for " + now.left_s + " more seconds.";
      }
    } finally {
      state.waitingFor = null;
      $("code-box").hidden = true;
      $("code").textContent = "";
      refreshControls();
    }
  }

  async function unlock() {
    try {
      const result = await withCode(await post("/api/control/unlock"));
      state.write = result.write_token || null;
      state.unlocked = state.write !== null;
      say("message", state.write ? "Unlocked." : "The unlock went to another page.");
    } catch (error) {
      say("message", "Not unlocked: " + error.message, true);
    }
    refreshControls();
  }

  async function lock() {
    try {
      await post("/api/control/lock");
      state.write = null;
      state.unlocked = false;
    } catch (error) {
      say("message", error.message, true);
    }
    refreshControls();
  }

  // ------------------------------------------------------------------------------- the questions

  const AUTHORS = {
    rule: "A rule of your policy says", model: "The LLM audit (a model) says",
    boundkeep: "boundkeep says",
  };
  const TAGS = {
    exec: "run code", network_egress: "reach the network", file_write: "write files",
    secret_access: "read secrets", config_tamper: "change configuration",
  };
  const ENDS = {
    allow: "Approved.", deny: "Refused.", elsewhere: "Over: answered in Claude Code, or given up there.",
    timeout: "Over: nobody answered here in time. Claude Code still asks.",
    locked: "Over: the console was locked. Claude Code still asks.",
    closed: "Over: the console was closed. Claude Code still asks.",
    ambiguous: "Over: two identical calls were waiting. Claude Code asks for each.",
  };

  function block(label, text, className) {
    return el("div", { className: "block" }, el("div", { className: "label", text: label }),
      el("pre", { className: className || null, text }));
  }

  function inputBlocks(item) {
    const input = item.input && typeof item.input === "object" ? item.input : { input: item.input };
    const shell = item.tool === "Bash" || item.tool === "PowerShell";
    const out = [];
    for (const [key, value] of Object.entries(input)) {
      const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
      if (shell && key === "command") out.unshift(block("Command, all of it", text, "what"));
      else if (shell && key === "description") out.push(block("The agent's own description", text));
      else out.push(block(key, text, shell ? null : "what"));
    }
    return out;
  }

  function fillCard(card, item) {
    const facts = el("dl");
    const add = (term, value) => {
      if (value === undefined || value === null || value === "" || value === false) return;
      facts.append(el("dt", { text: term }), el("dd", { text: asText(value, ", ") }));
    };
    add("Working directory", item.cwd);
    if (item.project_dir !== item.cwd) add("Project", item.project_dir);
    add("Session", item.session);
    if (item.agent) add("Sub-agent", item.agent_type ? item.agent_type + " (" + item.agent + ")" : item.agent);
    add("Rules", item.rules && item.rules.length ? item.rules : null);
    add("What it can do", item.risk_tags && item.risk_tags.length ? item.risk_tags.map((tag) => TAGS[tag] || tag) : null);
    add("The model's risk, 0 to 3", item.risk);
    add("Note", item.tainted ? "this session read untrusted content a moment ago" : null);
    // the description of a shell command is for reading: what it says is not run
    const shell = item.tool === "Bash" || item.tool === "PowerShell";
    const read = (key, value) => (shell && key === "description" ? undefined : value);
    const odd = lookalikes([JSON.stringify(item.input, read), item.cwd, item.project_dir].join(" "));
    add("Look twice", odd ? "characters that can pass for others: " + odd : null);
    card.body.replaceChildren(
      el("h3", { text: item.tool }), ...inputBlocks(item),
      el("div", { className: "block" }, el("div", { className: "label", text: (AUTHORS[item.author] || "Reason") + ":" }), el("div", { text: item.why.replace(/^boundkeep(?: \([^)]*\))?: /, "") })),
      facts,
    );
    if (item.intents && item.intents.length) {
      card.body.append(block("Your latest prompts in this session, shortened, newest last", item.intents.join("\n\n")));
    }
    if (item.gray_reasons && item.gray_reasons.length) {
      card.body.append(el("div", { className: "muted", text: "What boundkeep could not settle (may repeat the agent's words): " + asText(item.gray_reasons, "; ") }));
    }
  }

  function arm(card) {
    clearTimeout(card.timer);
    card.yes.disabled = card.no.disabled = true;
    if (card.over) return;
    card.timer = setTimeout(() => {
      if (!card.over && !card.sent) card.yes.disabled = card.no.disabled = false;
    }, ARM_MS);
  }

  // the cards have moved on the page: a second again before any of them can be answered
  function rearm() {
    for (const card of state.cards.values()) if (card.node && !card.over && !card.sent) arm(card);
  }

  async function answer(card, verdict) {
    card.sent = true;
    card.yes.disabled = card.no.disabled = true;
    say2(card, verdict === "allow" ? "Approving…" : "Refusing…");
    try {
      await post("/api/control/decide", { ref: card.ref, answer: verdict });
      say2(card, (verdict === "allow" ? "Approved" : "Refused") + ", handing it to Claude Code…");
    } catch (error) {
      card.sent = false;
      say2(card, error.status === undefined || error.status === 503
        ? "No reply, so it may or may not have counted: look at Claude Code. (" + error.message + ")"
        : "Not answered: " + error.message);
      if (state.write) arm(card);
    }
  }

  function say2(card, text) {
    card.note.replaceChildren(textNodes(text));
  }

  // one after the other, content first: a card that grows later would move the ones below it
  async function addCard(card) {
    let item = null;
    try { item = (await get("/api/control/items/" + encodeURIComponent(card.ref))).item; } catch (e) { /* tried again below */ }
    if (state.cards.get(card.ref) !== card) return;  // given up, and made again, meanwhile
    if (!item) { state.cards.delete(card.ref); return; }  // the next message makes it again if it still waits
    card.body = el("div");
    card.note = el("p", { className: "muted" });
    card.yes = el("button", { type: "button", className: "approve", text: "Approve once" });
    card.no = el("button", { type: "button", className: "refuse", text: "Refuse" });
    card.yes.addEventListener("click", () => answer(card, "allow"));
    card.no.addEventListener("click", () => answer(card, "deny"));
    fillCard(card, item);
    card.node = el("li", { className: "card" }, card.body, el("div", { className: "buttons" }, card.yes, card.no), card.note);
    $("cards").append(card.node);
    arm(card);
    if (card.end) endCard(card, card.end);
    count();
  }

  function endCard(card, entry) {
    card.over = true;
    card.end = entry;
    if (!card.node) return;
    card.yes.disabled = card.no.disabled = true;
    card.node.classList.add("over");
    let text = ENDS[entry.result] || "Over.";
    if (entry.result === "allow") text += entry.ran ? " It ran." : " It has not been seen to run yet.";
    say2(card, text);
    count();
  }

  function count() {
    const open = [...state.cards.values()].filter((card) => card.node && !card.over).length;
    const over = [...state.cards.values()].filter((card) => card.node && card.over).length;
    $("no-cards").hidden = open + over > 0;
    $("clear").hidden = over === 0;
    document.title = (open ? "(" + open + ") " : "") + "boundkeep — console";
  }

  function clearFinished() {
    for (const [ref, card] of [...state.cards]) {
      if (!card.node || !card.over) continue;
      card.node.remove();
      state.cards.delete(ref);
    }
    rearm();
    count();
  }

  function show(snapshot) {
    state.dead = snapshot.dead || null;
    if (snapshot.ok) {
      state.unlocked = Boolean(snapshot.unlocked);
      state.relocked = snapshot.relocked ? asText(snapshot.relocked.why) : null;
    }
    if (state.dead !== null || (snapshot.ok && !state.unlocked)) state.write = null;
    if (snapshot.ok) {
      const waiting = new Set(snapshot.items.map((entry) => entry.ref));
      for (const entry of snapshot.items) {
        const known = state.cards.get(entry.ref);
        if (known && !known.over) continue;
        if (known && known.node) known.node.remove();  // given up here too early: it still waits
        const card = { ref: entry.ref, over: false, sent: false, node: null };
        state.cards.set(entry.ref, card);
        state.adding = state.adding.then(() => addCard(card)).catch(() => state.cards.delete(entry.ref));
      }
      const ended = new Map(snapshot.recent.map((entry) => [entry.ref, entry]));
      for (const [ref, card] of state.cards) {
        if (!waiting.has(ref) && ended.has(ref)) endCard(card, ended.get(ref));
      }
      const list = $("terminal-only");
      list.replaceChildren(...snapshot.terminal_only.map((entry) =>
        el("li", { text: new Date(entry.at).toLocaleTimeString() + "  " + entry.tool + ": " + entry.why })));
      if (!snapshot.terminal_only.length) list.append(el("li", { className: "muted", text: "None lately." }));
    } else {
      if (state.dead) for (const card of state.cards.values()) if (!card.over) endCard(card, { result: "locked" });
      if (!state.dead) say("message", snapshot.why, true);
    }
    refreshControls();
  }

  // A request that stays open, not a timer: browsers slow the timers of a tab in the background
  // down to one a minute, and a page that does not report is treated as closed.
  async function listen() {
    for (;;) {
      let refused = null;
      try {
        const response = await fetch("/api/control/stream", { credentials: "same-origin", headers: headers() });
        if (!response.ok) refused = (await response.text()).trim() || String(response.status);
        else {
          state.connected = true;
          const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
          let rest = "";
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            rest += value;
            const lines = rest.split("\n");
            rest = lines.pop();
            for (const line of lines) if (line) show(JSON.parse(line));
          }
        }
      } catch (e) { /* connection lost: try again below */ }
      state.connected = false;
      if (refused !== null) {
        state.dead = refused;
        refreshControls();
        return;
      }
      for (const card of state.cards.values()) if (!card.over) endCard(card, { result: "closed" });
      refreshControls();
      await sleep(1500);
    }
  }

  // ---------------------------------------------------------------------------------- the policy

  async function loadPolicy() {
    try {
      state.policy = await get("/api/control/policy");
    } catch (error) {
      say("policy-where", error.message, true);
      return;
    }
    const policy = state.policy;
    say("policy-where", policy.path + " · mode " + policy.mode + " · " + policy.rules.length + " rules, " + policy.tests + " tests");
    $("rules").replaceChildren(...policy.rules.map((rule) => el("tr", null,
      el("td", { text: rule.id }), el("td", { className: "verdict-" + rule.action, text: rule.action }),
      el("td", { text: (rule.tool.join(", ") || "any tool") + (rule.platform.length ? " (" + rule.platform.join(", ") + " only)" : "") }),
      el("td", null, el("code", { text: Object.entries(rule.match).map(([k, v]) => k + ": " + asText(v, ", ")).join("\n") })),
      el("td", { text: rule.reason }))));
    const undo = policy.undo;
    $("undo").hidden = !undo || undo.changed_since;
    say("undo-text", !undo ? "No write of boundkeep policy to take back."
      : "Last write: " + undo.ts + ", from " + undo.source + ": " + (undo.rules.join(", ") || "no rules") + ", " + undo.tests + " tests."
        + (undo.changed_since ? " The file was changed after it, so it can only be taken back in a terminal (boundkeep policy undo)." : ""));
    refreshControls();
  }

  async function working(text, work) {
    state.busy += 1;
    say("message", text);
    refreshControls();
    try {
      await work();
    } catch (error) {
      say("message", error.message, true);
      if (error.status === 412) loadPolicy();
    } finally {
      state.busy -= 1;
      refreshControls();
    }
  }

  const preview = () => working("", async () => {
    const shown = await post("/api/control/policy/preview", { sentence: $("sentence").value });
    state.preview = shown.ident;
    say("to-send-where", "To " + shown.host + " (model " + shown.model + "), together with the ids of your " + shown.rule_ids + " rules and nothing else:");
    $("to-send-text").replaceChildren(textNodes(shown.request));
    $("to-send").hidden = false;
  });

  const send = () => working("Waiting for the backend…", async () => {
    $("to-send").hidden = true;
    const got = await post("/api/control/policy/send", { ident: state.preview });
    state.answer = got.answer;
    $("proposal").value = got.text;
    say("message", "The backend answered. Read it, change it if you like, then check it.");
  });

  function lines(title, entries) {
    return entries.length ? [el("h4", { text: title }), el("ul", { className: "plain" }, ...entries.map((text) => el("li", { text })))] : [];
  }

  function replayParts(sections) {
    const out = [];
    for (const section of sections) {
      if (!section.available) { out.push(section.name + ": " + section.note); continue; }
      out.push(section.name + ": " + section.judged + " judged, " + section.tighter + " newly asked or denied, " + section.looser + " looser");
      for (const c of section.looser_shown) out.push("  looser: " + c.label + " (" + c.old + " → " + c.new + ")");
      for (const c of section.tighter_shown) out.push("  stricter: " + c.label + " (" + c.old + " → " + c.new + ")");
    }
    return lines("Replay of past calls", out);
  }

  function report(title, parts, plan, etag) {
    state.plan = plan ? { ident: plan, etag } : null;
    say("report-title", title);
    $("report-body").replaceChildren(...parts);
    $("report").hidden = false;
    $("write").hidden = !plan;
  }

  const check = () => working("Checking: every rule, the policy's tests, a replay. This takes a while…", async () => {
    $("report").hidden = true;
    const r = await post("/api/control/policy/check", { text: $("proposal").value, answer: state.answer });
    const parts = [];
    if (r.allow_rules.length) {
      parts.push(el("p", { className: "loud", text: "Allowed from now on, without a question: " + r.allow_rules.join(", ") }));
    }
    if (r.summary) parts.push(el("p", { text: "The proposer says: " + r.summary }));
    if (r.impact) parts.push(el("p", { text: "Impact, in the proposer's words: " + r.impact }));
    parts.push(...lines("Findings", r.findings.map((f) => ({ refuse: "REFUSED", warn: "Warning", note: "Note" }[f.level]) + " [" + f.code + "] " + f.message)));
    parts.push(el("h4", { text: r.refused ? "Rules as proposed (not written)" : "Rules to add" }), el("pre", { text: r.rules }));
    if (r.tests) parts.push(el("h4", { text: r.refused ? "Tests as proposed (not written)" : "Tests to add" }), el("pre", { text: r.tests }));
    parts.push(...lines("Existing tests whose expected verdict becomes stricter", r.rewritten.map((t) => "#" + t.index + " " + t.test + ": " + t.old + " → " + t.new)));
    parts.push(...replayParts(r.replay));
    report(r.refused ? "Refused: nothing can be written" : "Checked", parts, r.plan, r.etag);
    say("message", "");
  });

  const undo = () => working("Comparing with the earlier policy. This takes a while…", async () => {
    $("report").hidden = true;
    const r = await post("/api/control/policy/undo");
    const looser = r.looser_tests_shown.map((t) => t.label + " (" + t.old + " → " + t.new + ")");
    if (r.looser_tests > looser.length) looser.push("… and " + (r.looser_tests - looser.length) + " more");
    report("Take back the write of " + r.ts, [
      el("p", { text: "It added " + (r.rules.join(", ") || "no rules") + " and " + r.tests + " tests, from " + r.source + "." }),
      ...(r.guards.length ? [el("p", { className: "loud", text: "These denied or asked about something until now: " + r.guards.join(", ") })] : []),
      ...(r.rules_text ? [el("h4", { text: "Rules that go away" }), el("pre", { text: r.rules_text })] : []),
      ...lines("Tests of the policy that get a looser verdict", looser), ...replayParts(r.replay),
    ], r.plan, r.etag);
    say("message", "");
  });

  async function write() {
    const plan = state.plan;
    if (!plan) return;
    try {
      const made = await post("/api/control/policy/write", { plan: plan.ident }, { "If-Match": '"' + plan.etag + '"' });
      const result = await withCode(made);
      $("report").hidden = true;
      state.plan = null;
      say("message", "Written." + (result.note ? " " + result.note : ""));
    } catch (error) {
      say("message", "Not written: " + error.message, true);
    }
    loadPolicy();
  }

  // ---------------------------------------------------------------------------------- start

  function view(name) {
    state.view = name;
    for (const tab of ["questions", "policy"]) {
      const selected = tab === name;
      $("tab-" + tab).setAttribute("aria-selected", String(selected));
      $("tab-" + tab).tabIndex = selected ? 0 : -1;
      $("view-" + tab).hidden = !selected;
    }
    settle();
    if (name === "policy") loadPolicy();
  }

  document.addEventListener("DOMContentLoaded", () => {
    takePageToken();
    startTheme();
    const tabs = ["questions", "policy"];
    for (const name of tabs) $("tab-" + name).addEventListener("click", () => view(name));
    $("tabs").addEventListener("keydown", (event) => {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
      const next = tabs[(tabs.indexOf(state.view) + 1) % tabs.length];
      view(next);
      $("tab-" + next).focus();
    });
    $("unlock").addEventListener("click", unlock);
    $("lock").addEventListener("click", lock);
    $("clear").addEventListener("click", clearFinished);
    $("preview").addEventListener("click", preview);
    $("send").addEventListener("click", send);
    $("check").addEventListener("click", check);
    $("undo").addEventListener("click", undo);
    $("write").addEventListener("click", write);
    window.addEventListener("resize", () => { state.cardsTop = null; settle(); });
    if (!state.page) {
      state.dead = "this page has no token (it was opened by hand, or in another tab)";
      refreshControls();
      return;
    }
    listen();
  });
})();
