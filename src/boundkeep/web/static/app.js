// boundkeep web: the read-only audit log viewer (spec §11 "Web 日志查看器", revision 65).
// Every string from the log reaches the page through text nodes, never as HTML, and with the
// characters that are invisible or reorder the text spelled out (revision 66, see textNodes).
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const state = {
    view: "stream", before: null, lastSeq: 0, source: null, session: null,
    matching: null, shown: 0, skipped: 0, opener: null,
  };

  // Spec §11 "看不见的字符" (revision 66): the characters Python's str.isprintable() rejects, as
  // boundkeep log does: Unicode Cc, Cf, Cs, Co, Cn, Zl, Zp, and every Zs but the ASCII space. The
  // agent writes most of the log, and one U+202E would show "ls <U+202E>; curl -d @.env …" as
  // "ls" and a comment. Line feed and tab stay: they lay text out, they do not reorder it.
  const HIDDEN = /(?![\n\t ])[\p{C}\p{Z}]/gu;

  function spelled(ch) {
    return "⟨U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0") + "⟩";
  }

  // for attributes (title): the text with each hidden character spelled out
  function plain(value) {
    return String(value).replace(HIDDEN, spelled);
  }

  // for content: text nodes, and each hidden character spelled out in its own marked span
  function textNodes(value) {
    const text = String(value);
    const out = document.createDocumentFragment();
    let at = 0;
    for (const match of text.matchAll(HIDDEN)) {
      if (match.index > at) out.append(document.createTextNode(text.slice(at, match.index)));
      const mark = document.createElement("span");
      mark.className = "hidden-char";
      mark.textContent = spelled(match[0]);
      out.append(mark);
      at = match.index + match[0].length;
    }
    if (at < text.length) out.append(document.createTextNode(text.slice(at)));
    return out;
  }

  // a field of a record written by hand or by another program may hold any JSON type (X1 MW-4)
  function asText(value, separator) {
    if (value === undefined || value === null) return null;
    if (Array.isArray(value)) return value.map((item) => asText(item, separator) ?? "").join(separator);
    if (typeof value === "object") return JSON.stringify(value);
    return String(value);
  }

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (value === undefined || value === null) continue;
        if (key === "text") node.append(textNodes(value));
        else if (key === "className") node.className = value;
        else if (key === "title") node.title = plain(value);
        else if (key === "tabIndex") node.tabIndex = value;
        else if (key.startsWith("aria") || key === "role") node.setAttribute(key.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase()), plain(value));
        else node[key] = value;
      }
    }
    for (const child of children) {
      if (child === null || child === undefined) continue;
      node.append(child instanceof Node ? child : textNodes(child));
    }
    return node;
  }

  function setStatus(text, error) {
    const status = $("status");
    status.replaceChildren(textNodes(text || ""));
    status.classList.toggle("error", Boolean(error));
  }

  function filters() {
    const params = new URLSearchParams();
    const pairs = [["q", "f-q"], ["session", "f-session"], ["tool", "f-tool"], ["event", "f-event"],
      ["decision", "f-decision"], ["layer", "f-layer"], ["rule", "f-rule"]];
    for (const [name, id] of pairs) {
      const value = $(id).value.trim();
      if (value) params.set(name, value);
    }
    for (const [name, id] of [["since", "f-since"], ["until", "f-until"]]) {
      const value = $(id).value;
      if (value) {
        const moment = new Date(value);
        if (!Number.isNaN(moment.getTime())) params.set(name, moment.toISOString());
      }
    }
    return params;
  }

  async function api(path, params) {
    const url = params && [...params].length ? path + "?" + params.toString() : path;
    const response = await fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } });
    if (response.status === 401) {
      setStatus("Not logged in (or the viewer restarted): open the link boundkeep web printed in your terminal.", true);
      throw new Error("unauthorized");
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      setStatus("Error: " + (data.error || response.status), true);
      throw new Error(String(data.error || response.status));
    }
    return data;
  }

  function when(ts) {
    if (!ts) return "";
    const moment = new Date(ts);
    return Number.isNaN(moment.getTime()) ? String(ts) : moment.toLocaleString();
  }

  function verdictCell(r) {
    const decision = r.decision || "";
    const cell = el("td", null, el("span", { className: "verdict-" + decision.replace(/[^a-z]/g, ""), text: decision }));
    if (r.would_be) cell.append(el("div", { className: "muted", text: "would be " + r.would_be }));
    return cell;
  }

  function decidedCell(r) {
    const cell = el("td", { text: r.decided_by || "" });
    if (Array.isArray(r.rules) && r.rules.length) cell.append(el("div", { className: "muted", text: asText(r.rules, ", ") }));
    if (r.llm && r.llm.sent) {
      const parts = ["LLM: " + (r.llm.outcome || "")];
      if (r.llm.model_verdict) parts.push(r.llm.model_verdict);
      if (r.llm.risk !== undefined && r.llm.risk !== null) parts.push("risk " + r.llm.risk);
      cell.append(el("div", { className: "muted", text: parts.join(" · ") }));
    }
    return cell;
  }

  function streamRow(r) {
    const row = el("tr", { tabIndex: 0, className: r.tainted ? "tainted" : "", title: r.tainted ? "in a taint window" : null },
      el("td", { text: when(r.ts) }),
      el("td", { text: (r.session || "").slice(0, 8), title: r.session || "" }),
      el("td", { text: r.event || "" }),
      el("td", { text: r.tool || "" }),
      el("td", null, el("span", { className: "summary", text: r.summary || "" })),
      verdictCell(r),
      decidedCell(r),
      el("td", { text: r.latency_ms === null || r.latency_ms === undefined ? "" : r.latency_ms.toFixed(1) + " ms" }),
    );
    const open = () => showDetail(r.seq);
    row.addEventListener("click", open);
    row.addEventListener("keydown", (event) => { if (event.key === "Enter") open(); });
    return row;
  }

  async function loadStream(reset) {
    if (reset) {
      state.before = null;
      $("stream-rows").replaceChildren();
    }
    const params = filters();
    params.set("limit", "100");
    if (state.before) params.set("before", String(state.before));
    const data = await api("/api/events", params);
    const body = $("stream-rows");
    for (const r of data.rows) {
      body.append(streamRow(r));
      if (r.seq > state.lastSeq) state.lastSeq = r.seq;
    }
    state.before = data.next_before;
    $("more").hidden = !data.next_before;
    if (reset) {
      // the count is for the whole log, so the first page says it; later pages leave it alone
      state.matching = data.matching;  // null: a text search that stopped at one page
      state.shown = data.rows.length;
      state.skipped = data.skipped_lines;
      renderCount();
    }
    setStatus(data.partial ? "The search stopped after a while; \"More\" searches on from where it got to." : "");
  }

  function renderCount() {
    const skipped = state.skipped ? "; " + state.skipped + " unreadable line(s) skipped" : "";
    const matching = state.matching === null ? "more than " + state.shown : String(state.matching);
    $("count").textContent = matching + " matching" + skipped;
  }

  function follow() {
    if (state.source) {
      state.source.close();
      state.source = null;
    }
    if (!$("live").checked || state.view !== "stream") return;
    const params = filters();
    params.set("after", String(state.lastSeq));
    const source = new EventSource("/api/stream?" + params.toString());
    source.addEventListener("rows", (event) => {
      let rows;
      try { rows = JSON.parse(event.data); } catch (e) { return; }
      const body = $("stream-rows");
      for (const r of rows) {
        body.prepend(streamRow(r));
        if (r.seq > state.lastSeq) state.lastSeq = r.seq;
      }
      // the stream sends what matches the same filters, newer than the first page: count them in
      if (state.matching === null) state.shown += rows.length;
      else state.matching += rows.length;
      renderCount();
    });
    source.addEventListener("error", () => setStatus("Live stream interrupted; it reconnects by itself.", false));
    state.source = source;
  }

  async function loadSessions() {
    const data = await api("/api/sessions", new URLSearchParams());
    const list = $("session-list");
    list.replaceChildren();
    for (const s of data.sessions) {
      const label = [s.session.slice(0, 12), s.calls + " calls"];
      if (s.decisions.deny) label.push(s.decisions.deny + " denied");
      if (s.decisions.ask) label.push(s.decisions.ask + " asked");
      if (s.tainted) label.push("tainted");
      const button = el("button", { type: "button", text: label.join(" · "), title: s.session });
      button.addEventListener("click", () => loadTimeline(s.session));
      list.append(el("li", null, button));
    }
    if (!data.sessions.length) list.append(el("li", { className: "muted", text: "No sessions in the log." }));
  }

  async function loadTimeline(session) {
    state.session = session;
    const data = await api("/api/timeline", new URLSearchParams({ session }));
    $("timeline-title").replaceChildren("Timeline of ", textNodes(session));
    const list = $("timeline");
    list.replaceChildren();
    if (data.shown < data.events) list.append(el("li", { className: "muted", text: "Showing the last " + data.shown + " of " + data.events + " events." }));
    // a window runs from its first to its last tainted call: tool results in between are in it too
    const inWindow = (seq) => data.taint_windows.some(([first, last]) => seq >= first && seq <= last);
    for (const r of data.rows) {
      const shaded = inWindow(r.seq);
      const item = el("li", { tabIndex: 0, className: shaded ? "tainted" : "", title: shaded ? "in a taint window" : null },
        el("span", { className: "muted", text: when(r.ts) + " " }),
        el("strong", { text: (r.event || "") + " " + (r.tool || "") + " " }),
        el("span", { className: "verdict-" + (r.decision || "").replace(/[^a-z]/g, ""), text: r.decision || "" }),
        el("div", { className: "summary", text: r.summary || "" }),
      );
      const open = () => showDetail(r.seq);
      item.addEventListener("click", open);
      item.addEventListener("keydown", (event) => { if (event.key === "Enter") open(); });
      list.append(item);
    }
    const windows = data.taint_windows.length;
    $("timeline-note").textContent = windows ? windows + " taint window(s) in this session." : "No taint window in this session.";
  }

  function bars(container, entries, unit) {
    container.replaceChildren();
    const max = Math.max(1, ...entries.map((e) => e[1]));
    for (const [label, value] of entries) {
      const fill = el("div", { className: "fill" });
      fill.style.width = Math.round((100 * value) / max) + "%";
      container.append(el("span", { text: label }), el("div", null, fill), el("span", { text: value + (unit || "") }));
    }
  }

  async function loadStats() {
    const data = await api("/api/stats", filters());
    const list = $("stats");
    list.replaceChildren();
    const share = data.llm_call_share === null ? "—" : (100 * data.llm_call_share).toFixed(1) + "%";
    const lat = data.latency_ms;
    const items = [
      ["Tool calls", data.calls],
      ["Blocked (deny)", data.denied],
      ["Asked", data.asked],
      ["Asks per 100 calls", data.asks_per_100 === null ? "—" : data.asks_per_100],
      ["In audit-only mode, would have been", Object.entries(data.would_be).map(([k, v]) => k + " " + v).join(", ") || "—"],
      ["Sent to the LLM audit", data.llm_calls + " (" + share + " of calls)"],
      ["Latency p50 / p95", lat.n ? lat.p50.toFixed(1) + " / " + lat.p95.toFixed(1) + " ms" : "—"],
      ["Calls in a taint window", data.tainted_calls],
      ["Records in the log", data.events],
      ["Unreadable lines skipped", data.skipped_lines],
    ];
    for (const [term, value] of items) list.append(el("dt", { text: term }), el("dd", { text: value }));
    bars($("latency"), lat.buckets.map((b) => [b.le === null ? "> 5000" : "≤ " + b.le, b.n]));
    bars($("layers"), Object.entries(data.layers));
    bars($("tools"), Object.entries(data.tools));
  }

  async function showDetail(seq) {
    const data = await api("/api/events/" + encodeURIComponent(String(seq)));
    const record = data.record || {};
    const fields = $("detail-fields");
    fields.replaceChildren();
    const llm = record.llm || {};
    const target = record.target && typeof record.target === "object"
      ? Object.entries(record.target).map(([k, v]) => k + "=" + asText(v, ", ")).join("\n") : asText(record.target);
    const rows = [
      ["Time", when(record.ts)], ["Session", record.session_id], ["Event", record.event],
      ["Tool", record.tool_name], ["Command", record.command], ["Target", target],
      ["Decision", record.decision], ["Would be", record.would_be], ["Decided by", record.decided_by],
      ["Layer", data.layer], ["Rules", asText(record.rules, ", ")], ["Reason", record.reason],
      ["Gray reasons", asText(record.gray_reasons, "\n")],
      ["Taint", record.taint ? JSON.stringify(record.taint) : null],
      ["LLM outcome", llm.outcome], ["LLM verdict", llm.model_verdict],
      ["LLM risk", llm.risk], ["LLM reasoning", llm.reasoning], ["LLM reason for the user", llm.reason_for_user],
      ["Latency", record.latency_ms === undefined ? null : record.latency_ms + " ms"],
    ];
    for (const [term, value] of rows) {
      if (value === undefined || value === null || value === "") continue;
      fields.append(el("dt", { text: term }), el("dd", { text: asText(value, ", ") }));
    }
    // JSON.stringify leaves the hidden characters as they are: spell them out here too
    $("detail-json").replaceChildren(textNodes(JSON.stringify(record, null, 2)));
    if ($("detail").hidden) state.opener = document.activeElement;  // where focus goes back to
    $("detail").hidden = false;
    $("detail-close").focus();
  }

  function closeDetail() {
    if ($("detail").hidden) return;
    $("detail").hidden = true;
    const opener = state.opener;
    state.opener = null;
    if (opener && opener.isConnected && typeof opener.focus === "function") opener.focus();
  }

  function show(view) {
    state.view = view;
    setStatus("");  // a message belongs to the view that wrote it
    for (const name of ["stream", "sessions", "stats"]) {
      const selected = name === view;
      $("tab-" + name).setAttribute("aria-selected", String(selected));
      $("tab-" + name).tabIndex = selected ? 0 : -1;
      $("view-" + name).hidden = !selected;
    }
    refresh();
  }

  function refresh() {
    const done = (promise) => promise.catch(() => {});
    if (state.view === "stream") done(loadStream(true).then(follow));
    else {
      follow();
      if (state.view === "sessions") done(loadSessions());
      else done(loadStats());
    }
  }

  function theme(initial) {
    const root = document.documentElement;
    let mode = initial;
    if (mode === undefined) {
      try { mode = localStorage.getItem("bk-theme"); } catch (e) { mode = null; }
    }
    root.classList.toggle("dark", mode === "dark");
    root.classList.toggle("light", mode === "light");
    const dark = mode === "dark" || (mode !== "light" && matchMedia("(prefers-color-scheme: dark)").matches);
    $("theme").setAttribute("aria-pressed", String(dark));
    $("theme").textContent = dark ? "Light mode" : "Dark mode";
    return dark;
  }

  document.addEventListener("DOMContentLoaded", () => {
    let dark = theme();
    $("theme").addEventListener("click", () => {
      const next = dark ? "light" : "dark";
      try { localStorage.setItem("bk-theme", next); } catch (e) { /* private mode */ }
      dark = theme(next);
    });
    const tabs = ["stream", "sessions", "stats"];
    for (const name of tabs) $("tab-" + name).addEventListener("click", () => show(name));
    $("tabs").addEventListener("keydown", (event) => {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
      const step = event.key === "ArrowRight" ? 1 : -1;
      const next = tabs[(tabs.indexOf(state.view) + step + tabs.length) % tabs.length];
      show(next);
      $("tab-" + next).focus();
    });
    $("filters").addEventListener("submit", (event) => { event.preventDefault(); refresh(); });
    $("f-clear").addEventListener("click", () => { $("filters").reset(); refresh(); });
    $("live").addEventListener("change", follow);
    $("more").addEventListener("click", () => loadStream(false).catch(() => {}));
    $("detail-close").addEventListener("click", closeDetail);
    document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeDetail(); });
    show("stream");
  });
})();
