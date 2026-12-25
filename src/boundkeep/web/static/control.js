// The questions and the policy editor of boundkeep web --control (spec §11 "Web 控制台的写操作",
// revisions 70 to 75; docs/web-threat-model.md).
//
// The page token arrives in the fragment of the login redirect and is kept in sessionStorage, which
// browsers keep apart by port; the write token stays in this script's memory and is gone with a
// reload. Everything the agent, a model or the policy wrote is shown by shown.js, as text.
"use strict";

const bkControl = (function () {
  const $ = (id) => document.getElementById(id);
  const { textNodes, asText, el, lookalikes } = bkShown;
  const { t } = bkText;
  const ARM_MS = 1100;  // the server refuses an answer sooner than a second after the content

  const state = {
    page: null, write: null, unlocked: false, dead: null, relocked: null, connected: false,
    cards: new Map(), adding: Promise.resolve(), policy: null, plan: null, preview: null,
    answer: null, waitingFor: null, busy: 0, cardsTop: null, told: new Map(),
    terminalOnly: [], report: null, waiting: () => {}, started: false,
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

  // Put what ``make`` gives into a place of its own, now and again when the language changes.
  function tell(id, make, error) {
    state.told.set(id, [make, error]);
    const node = $(id);
    node.replaceChildren(textNodes(make() || ""));
    node.classList.toggle("error", Boolean(error));
    settle();
  }
  const say = (id, key, values, error) => tell(id, () => (key ? t(key, values) : ""), error);
  const fail = (error) => tell("message", () => bkText.say(error.message), true);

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
    $("pinned").classList.toggle("open", open);
    $("unlock").hidden = open;
    $("lock").hidden = !state.unlocked;
    if (state.dead !== null) say("lock-state", "lock-over", { why: state.dead }, true);
    else if (!state.connected) say("lock-state", "lock-no-connection", null, true);
    else if (open) say("lock-state", "lock-open");
    else if (state.unlocked) say("lock-state", "lock-other-page");
    else if (state.relocked) say("lock-state", "lock-again", { why: state.relocked });
    else say("lock-state", "lock-closed");
    state.waiting(waitingCards(), open);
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
        if (now.needs_yes) say("code-left", "code-yes");
        else say("code-left", "code-left", { seconds: now.left_s });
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
      say("message", state.write ? "" : "unlocked-elsewhere");
    } catch (error) {
      say("message", "not-unlocked", { why: error.message }, true);
    }
    refreshControls();
  }

  async function lock() {
    try {
      await post("/api/control/lock");
      state.write = null;
      state.unlocked = false;
    } catch (error) {
      fail(error);
    }
    refreshControls();
  }

  // ------------------------------------------------------------------------------- the questions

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
      if (shell && key === "command") out.unshift(block(t("what-command"), text, "what"));
      else if (shell && key === "description") out.push(block(t("what-description"), text));
      else out.push(block(key, text, shell ? null : "what"));
    }
    return out;
  }

  function fillCard(card) {
    const item = card.item;
    const facts = el("dl");
    const add = (term, value) => {
      if (value === undefined || value === null || value === "" || value === false) return;
      facts.append(el("dt", { text: t("fact-" + term) }), el("dd", { text: asText(value, ", ") }));
    };
    add("cwd", item.cwd);
    if (item.project_dir !== item.cwd) add("project", item.project_dir);
    add("session", item.session);
    if (item.agent) add("agent", item.agent_type ? item.agent_type + " (" + item.agent + ")" : item.agent);
    add("rules", item.rules && item.rules.length ? item.rules : null);
    add("tags", item.risk_tags && item.risk_tags.length ? item.risk_tags.map((tag) => bkText.code("tag", tag)) : null);
    add("risk", item.risk);
    add("note", item.tainted ? t("fact-tainted") : null);
    // the description of a shell command is for reading: what it says is not run
    const shell = item.tool === "Bash" || item.tool === "PowerShell";
    const skip = (key, value) => (shell && key === "description" ? undefined : value);
    // the hint is not the input: its file names are the agent's words as well
    const odd = lookalikes([JSON.stringify(item.input, skip), item.cwd, item.project_dir, item.hint].join(" "));
    add("odd", odd ? t("fact-odd-text", { chars: odd }) : null);
    const author = bkText.has("author-" + item.author) ? "author-" + item.author : "author-other";
    const why = item.why.replace(/^boundkeep(?: \([^)]*\))?: /, "");
    card.body.replaceChildren(
      el("h3", { text: item.tool }), ...inputBlocks(item),
      el("div", { className: "block" }, el("div", { className: "label", text: t(author) }),
        el("div", { text: item.author === "boundkeep" ? bkText.say(why) : why })),
      facts,
    );
    // from the content scan, not from a rule: the file names in it are the agent's words
    if (item.hint) card.body.append(block(t("scan-hint"), item.hint));
    if (item.intents && item.intents.length) {
      card.body.append(block(t("fact-prompts"), item.intents.join("\n\n")));
    }
    if (item.gray_reasons && item.gray_reasons.length) {
      card.body.append(el("div", { className: "muted", text: t("fact-unsettled", { what: asText(item.gray_reasons, "; ") }) }));
    }
    card.yes.replaceChildren(t("approve"));
    card.no.replaceChildren(t("refuse"));
    if (card.told) say2(card, ...card.told);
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
    const yes = verdict === "allow";
    card.sent = true;
    card.yes.disabled = card.no.disabled = true;
    say2(card, yes ? "approving" : "refusing");
    try {
      await post("/api/control/decide", { ref: card.ref, answer: verdict });
      say2(card, yes ? "approved-handing" : "refused-handing");
    } catch (error) {
      card.sent = false;
      say2(card, error.status === undefined || error.status === 503 ? "no-reply" : "not-answered", { why: error.message });
      if (state.write) arm(card);
    }
  }

  function say2(card, key, values) {
    card.told = [key, values];
    card.note.replaceChildren(textNodes(t(key, values)));
  }

  // one after the other, content first: a card that grows later would move the ones below it
  async function addCard(card) {
    let item = null;
    try { item = (await get("/api/control/items/" + encodeURIComponent(card.ref))).item; } catch (e) { /* tried again below */ }
    if (state.cards.get(card.ref) !== card) return;  // given up, and made again, meanwhile
    if (!item) { state.cards.delete(card.ref); return; }  // the next message makes it again if it still waits
    card.item = item;
    card.body = el("div");
    card.note = el("p", { className: "muted" });
    card.yes = el("button", { type: "button", className: "approve" });
    card.no = el("button", { type: "button", className: "refuse" });
    card.yes.addEventListener("click", () => answer(card, "allow"));
    card.no.addEventListener("click", () => answer(card, "deny"));
    fillCard(card);
    card.node = el("li", { className: "card" }, card.body, el("div", { className: "buttons" }, card.yes, card.no), card.note);
    // Questions of one session that follow each other stand under one heading. Only ever at the
    // end: one put back among the earlier ones would move the button the user is about to press.
    const last = $("cards").lastElementChild;
    if (last === null || last.dataset.session !== String(item.session)) {
      card.heading = el("li", { className: "segment" });
      nameSegment(card);
      $("cards").append(card.heading);
    }
    card.node.dataset.session = String(item.session);
    $("cards").append(card.node);
    arm(card);
    if (card.end) endCard(card, card.end);
    count();
  }

  function nameSegment(card) {
    const folder = asText(card.item.project_dir || card.item.cwd) || "?";
    card.heading.replaceChildren(textNodes(t("segment", { session: String(card.item.session).slice(0, 8), folder })));
  }

  // a heading with no card left under it goes
  function tidy() {
    for (const heading of $("cards").querySelectorAll(".segment")) {
      const next = heading.nextElementSibling;
      if (next === null || next.classList.contains("segment")) heading.remove();
    }
  }

  function endCard(card, entry) {
    card.over = true;
    card.end = entry;
    if (!card.node) return;
    card.yes.disabled = card.no.disabled = true;
    card.node.classList.add("over");
    const ran = entry.result === "allow" && entry.ran;
    const key = "end-" + entry.result + (ran ? "-ran" : "");
    say2(card, bkText.has(key) ? key : "end-other");
    count();
  }

  const waitingCards = () => [...state.cards.values()].filter((card) => card.node && !card.over).length;

  function count() {
    const open = waitingCards();
    const over = [...state.cards.values()].filter((card) => card.node && card.over).length;
    $("no-cards").hidden = open + over > 0;
    $("clear").hidden = over === 0;
    $("badge").hidden = open === 0;
    $("badge").textContent = String(open);
    document.title = (open ? "(" + open + ") " : "") + "boundkeep";
    state.waiting(open, state.write !== null && state.unlocked);
  }

  function clearFinished() {
    for (const [ref, card] of [...state.cards]) {
      if (!card.node || !card.over) continue;
      card.node.remove();
      state.cards.delete(ref);
    }
    tidy();
    rearm();
    count();
  }

  function showTerminalOnly() {
    const list = $("terminal-only");
    list.replaceChildren(...state.terminalOnly.map((entry) => el("li", {
      text: new Date(entry.at).toLocaleTimeString(bkText.locale()) + "  " + entry.tool + ": " + bkText.say(entry.why),
    })));
    if (!state.terminalOnly.length) list.append(el("li", { className: "muted", text: t("terminal-only-none") }));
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
        tidy();
        const card = { ref: entry.ref, over: false, sent: false, node: null };
        state.cards.delete(entry.ref);
        state.cards.set(entry.ref, card);
        state.adding = state.adding.then(() => addCard(card)).catch(() => state.cards.delete(entry.ref));
      }
      const ended = new Map(snapshot.recent.map((entry) => [entry.ref, entry]));
      for (const [ref, card] of state.cards) {
        if (!waiting.has(ref) && ended.has(ref)) endCard(card, ended.get(ref));
      }
      state.terminalOnly = snapshot.terminal_only;
      showTerminalOnly();
    } else {
      if (state.dead) for (const card of state.cards.values()) if (!card.over) endCard(card, { result: "locked" });
      if (!state.dead) tell("message", () => bkText.say(snapshot.why), true);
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
      tell("policy-where", () => bkText.say(error.message), true);
      return;
    }
    showPolicy();
    refreshControls();
  }

  function showPolicy() {
    const policy = state.policy;
    if (policy === null) return;
    say("policy-where", "policy-where", { path: policy.path, mode: policy.mode, rules: policy.rules.length, tests: policy.tests });
    $("rules").replaceChildren(...policy.rules.map((rule) => el("tr", null,
      el("td", { text: rule.id }), el("td", { className: "verdict-" + rule.action, text: bkText.code("v", rule.action) }),
      el("td", { text: (rule.tool.join(", ") || t("any-tool")) + (rule.platform.length ? " " + t("only-on", { platforms: rule.platform.join(", ") }) : "") }),
      el("td", null, el("code", { text: Object.entries(rule.match).map(([k, v]) => k + ": " + asText(v, ", ")).join("\n") })),
      el("td", { text: rule.reason }))));
    const undo = policy.undo;
    $("undo").hidden = !undo || undo.changed_since;
    tell("undo-text", () => (!undo ? t("policy-undo-none")
      : t("policy-undo-last", { ts: undo.ts, source: undo.source, rules: undo.rules.join(", ") || t("policy-no-rules"), tests: undo.tests })
        + (undo.changed_since ? " " + t("policy-undo-changed") : "")));
  }

  async function working(key, work) {
    state.busy += 1;
    say("message", key);
    refreshControls();
    try {
      await work();
    } catch (error) {
      fail(error);
      if (error.status === 412) loadPolicy();
    } finally {
      state.busy -= 1;
      refreshControls();
    }
  }

  const preview = () => working("", async () => {
    const shown = await post("/api/control/policy/preview", { sentence: $("sentence").value });
    state.preview = shown.ident;
    say("to-send-where", "policy-send-where", { host: shown.host, model: shown.model, count: shown.rule_ids });
    $("to-send-text").replaceChildren(textNodes(shown.request));
    $("to-send").hidden = false;
  });

  const send = () => working("waiting-backend", async () => {
    $("to-send").hidden = true;
    const got = await post("/api/control/policy/send", { ident: state.preview });
    state.answer = got.answer;
    $("proposal").value = got.text;
    say("message", "backend-answered");
  });

  function lines(title, entries) {
    return entries.length ? [el("h4", { text: title }), el("ul", { className: "plain" }, ...entries.map((text) => el("li", { text })))] : [];
  }

  function replayParts(sections) {
    const out = [];
    for (const section of sections) {
      if (!section.available) { out.push(section.name + ": " + section.note); continue; }
      out.push(t("replay-line", section));
      for (const c of section.looser_shown) out.push("  " + t("replay-looser") + ": " + c.label + " (" + c.old + " → " + c.new + ")");
      for (const c of section.tighter_shown) out.push("  " + t("replay-stricter") + ": " + c.label + " (" + c.old + " → " + c.new + ")");
    }
    return lines(t("replay-title"), out);
  }

  // ``make`` gives the title and the parts, once now and again when the language changes
  function report(make, plan, etag) {
    state.plan = plan ? { ident: plan, etag } : null;
    state.report = make;
    showReport();
    $("report").hidden = false;
    $("write").hidden = !plan;
  }

  function showReport() {
    if (state.report === null) return;
    const [title, parts] = state.report();
    $("report-title").replaceChildren(textNodes(title));
    $("report-body").replaceChildren(...parts);
  }

  const check = () => working("checking", async () => {
    $("report").hidden = true;
    const r = await post("/api/control/policy/check", { text: $("proposal").value, answer: state.answer });
    report(() => {
      const parts = [];
      if (r.allow_rules.length) {
        parts.push(el("p", { className: "loud", text: t("allowed-from-now", { rules: r.allow_rules.join(", ") }) }));
      }
      if (r.summary) parts.push(el("p", { text: t("proposer-says", { text: r.summary }) }));
      if (r.impact) parts.push(el("p", { text: t("proposer-impact", { text: r.impact }) }));
      parts.push(...lines(t("findings"), r.findings.map((f) => t("level-" + f.level) + " [" + f.code + "] " + f.message)));
      parts.push(el("h4", { text: t(r.refused ? "rules-proposed" : "rules-to-add") }), el("pre", { text: r.rules }));
      if (r.tests) parts.push(el("h4", { text: t(r.refused ? "tests-proposed" : "tests-to-add") }), el("pre", { text: r.tests }));
      parts.push(...lines(t("tests-stricter"), r.rewritten.map((one) => "#" + one.index + " " + one.test + ": " + one.old + " → " + one.new)));
      parts.push(...replayParts(r.replay));
      return [t(r.refused ? "report-refused" : "report-checked"), parts];
    }, r.plan, r.etag);
    say("message", "");
  });

  const undo = () => working("comparing", async () => {
    $("report").hidden = true;
    const r = await post("/api/control/policy/undo");
    report(() => {
      const looser = r.looser_tests_shown.map((one) => one.label + " (" + one.old + " → " + one.new + ")");
      if (r.looser_tests > looser.length) looser.push(t("and-more", { count: r.looser_tests - looser.length }));
      return [t("undo-title", { ts: r.ts }), [
        el("p", { text: t("undo-added", { rules: r.rules.join(", ") || t("policy-no-rules"), tests: r.tests, source: r.source }) }),
        ...(r.guards.length ? [el("p", { className: "loud", text: t("undo-guards", { rules: r.guards.join(", ") }) })] : []),
        ...(r.rules_text ? [el("h4", { text: t("undo-rules") }), el("pre", { text: r.rules_text })] : []),
        ...lines(t("undo-looser"), looser), ...replayParts(r.replay),
      ]];
    }, r.plan, r.etag);
    say("message", "");
  });

  async function write() {
    const plan = state.plan;
    if (!plan) return;
    try {
      const made = await post("/api/control/policy/write", { plan: plan.ident }, { "If-Match": '"' + plan.etag + '"' });
      const result = await withCode(made);
      $("report").hidden = true;
      state.plan = state.report = null;
      tell("message", () => t("written") + (result.note ? " " + result.note : ""));
    } catch (error) {
      say("message", "not-written", { why: error.message }, true);
    }
    loadPolicy();
  }

  // ---------------------------------------------------------------------------------- start

  function relabel() {
    for (const [id, [make, error]] of [...state.told]) tell(id, make, error);
    for (const card of state.cards.values()) {
      if (!card.node) continue;
      fillCard(card);
      if (card.heading && card.heading.isConnected) nameSegment(card);
    }
    showTerminalOnly();
    showPolicy();
    showReport();
    rearm();
  }

  function start({ waiting }) {
    state.waiting = waiting;
    state.started = true;
    $("pinned").hidden = false;
    takePageToken();
    for (const [id, act] of [["unlock", unlock], ["lock", lock], ["clear", clearFinished], ["preview", preview],
      ["send", send], ["check", check], ["undo", undo], ["write", write]]) $(id).addEventListener("click", act);
    window.addEventListener("resize", () => { state.cardsTop = null; settle(); });
    bkText.onChange(relabel);
    if (!state.page) {
      state.dead = "this page has no token (it was opened by hand, or in another tab)";
      refreshControls();
      return;
    }
    listen();
  }

  return {
    start,
    settle: () => { if (state.started) settle(); },
    shown: (view) => { if (view === "policy") loadPolicy(); },
    left: () => {},
  };
})();
