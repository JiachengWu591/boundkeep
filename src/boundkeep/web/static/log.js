// The audit log (spec §11 "Web 日志查看器", revision 65): events, sessions, statistics. Read-only.
// Every string from the log reaches the page through text nodes, never as HTML, and with the
// characters that are invisible or reorder the text spelled out (revision 66, see shown.js).
"use strict";

const bkLog = (function () {
  const $ = (id) => document.getElementById(id);
  const { textNodes, asText, el } = bkShown;
  const { t } = bkText;
  const VIEWS = ["stream", "sessions", "stats"];
  const state = {
    view: "stream", visible: false, before: null, lastSeq: 0, source: null, session: null,
    matching: null, shown: 0, skipped: 0, opener: null, status: null, detail: null,
  };

  function setStatus(key, values, error) {
    state.status = [key, values, error];
    const status = $("status");
    status.replaceChildren(textNodes(key ? t(key, values) : ""));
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
      setStatus("not-logged-in", null, true);
      throw new Error("unauthorized");
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      setStatus("error", { why: data.error || response.status }, true);
      throw new Error(String(data.error || response.status));
    }
    return data;
  }

  function when(ts) {
    if (!ts) return "";
    const moment = new Date(ts);
    return Number.isNaN(moment.getTime()) ? String(ts) : moment.toLocaleString(bkText.locale());
  }

  // The codes of the log in the language of the page. Two columns show them; the details show the
  // record as it is.
  const verdict = (value) => (typeof value === "string" && value ? bkText.code("v", value) : "");
  const event = (value) => (typeof value === "string" && value ? bkText.code("e", value) : "");

  function verdictCell(r) {
    const decision = r.decision || "";
    const cell = el("td", null, el("span", { className: "verdict-" + decision.replace(/[^a-z]/g, ""), text: verdict(decision) }));
    if (r.would_be) cell.append(el("div", { className: "muted", text: t("would-be", { verdict: verdict(r.would_be) }) }));
    return cell;
  }

  function decidedCell(r) {
    const cell = el("td", { text: r.decided_by || "" });
    if (Array.isArray(r.rules) && r.rules.length) cell.append(el("div", { className: "muted", text: asText(r.rules, ", ") }));
    if (r.llm && r.llm.sent) {
      const parts = [t("llm-line", { outcome: r.llm.outcome || "" })];
      if (r.llm.model_verdict) parts.push(r.llm.model_verdict);
      if (r.llm.risk !== undefined && r.llm.risk !== null) parts.push(t("risk", { risk: r.llm.risk }));
      cell.append(el("div", { className: "muted", text: parts.join(" · ") }));
    }
    return cell;
  }

  function streamRow(r) {
    const row = el("tr", { tabIndex: 0, className: r.tainted ? "tainted" : "", title: r.tainted ? t("in-taint") : null },
      el("td", { text: when(r.ts) }),
      el("td", { text: (r.session || "").slice(0, 8), title: r.session || "" }),
      el("td", { text: event(r.event) }),
      el("td", { text: r.tool || "" }),
      el("td", null, el("span", { className: "summary", text: r.summary || "" })),
      verdictCell(r),
      decidedCell(r),
      el("td", { text: r.latency_ms === null || r.latency_ms === undefined ? "" : r.latency_ms.toFixed(1) + " ms" }),
    );
    const open = () => showDetail(r.seq);
    row.addEventListener("click", open);
    row.addEventListener("keydown", (pressed) => { if (pressed.key === "Enter") open(); });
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
    setStatus(data.partial ? "search-stopped" : null);
  }

  function renderCount() {
    const matching = state.matching === null ? t("count-more", { count: state.shown }) : t("count", { count: state.matching });
    $("count").textContent = matching + (state.skipped ? t("count-skipped", { count: state.skipped }) : "");
  }

  function follow() {
    if (state.source) {
      state.source.close();
      state.source = null;
    }
    if (!state.visible || !$("live").checked || state.view !== "stream") return;
    const params = filters();
    params.set("after", String(state.lastSeq));
    const source = new EventSource("/api/stream?" + params.toString());
    source.addEventListener("rows", (message) => {
      let rows;
      try { rows = JSON.parse(message.data); } catch (e) { return; }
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
    source.addEventListener("error", () => setStatus("stream-interrupted"));
    state.source = source;
  }

  async function loadSessions() {
    const data = await api("/api/sessions", new URLSearchParams());
    const list = $("session-list");
    list.replaceChildren();
    for (const s of data.sessions) {
      const label = [s.session.slice(0, 12), t("session-calls", { count: s.calls })];
      if (s.decisions.deny) label.push(t("session-denied", { count: s.decisions.deny }));
      if (s.decisions.ask) label.push(t("session-asked", { count: s.decisions.ask }));
      if (s.tainted) label.push(t("session-tainted"));
      const button = el("button", { type: "button", text: label.join(" · "), title: s.session });
      button.addEventListener("click", () => loadTimeline(s.session));
      list.append(el("li", null, button));
    }
    if (!data.sessions.length) list.append(el("li", { className: "muted", text: t("sessions-none") }));
  }

  async function loadTimeline(session) {
    state.session = session;
    const data = await api("/api/timeline", new URLSearchParams({ session }));
    if (state.session !== session) return;  // another one was chosen meanwhile
    $("timeline-title").replaceChildren(t("timeline-of") + " ", textNodes(session));
    const list = $("timeline");
    list.replaceChildren();
    if (data.shown < data.events) list.append(el("li", { className: "muted", text: t("timeline-shown", data) }));
    // a window runs from its first to its last tainted call: tool results in between are in it too
    const inWindow = (seq) => data.taint_windows.some(([first, last]) => seq >= first && seq <= last);
    for (const r of data.rows) {
      const shaded = inWindow(r.seq);
      const item = el("li", { tabIndex: 0, className: shaded ? "tainted" : "", title: shaded ? t("in-taint") : null },
        el("span", { className: "muted", text: when(r.ts) + " " }),
        el("strong", { text: event(r.event) + " " + (r.tool || "") + " " }),
        el("span", { className: "verdict-" + (r.decision || "").replace(/[^a-z]/g, ""), text: verdict(r.decision) }),
        el("div", { className: "summary", text: r.summary || "" }),
      );
      const open = () => showDetail(r.seq);
      item.addEventListener("click", open);
      item.addEventListener("keydown", (pressed) => { if (pressed.key === "Enter") open(); });
      list.append(item);
    }
    const windows = data.taint_windows.length;
    $("timeline-note").textContent = windows ? t("taint-windows", { count: windows }) : t("taint-none");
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
      ["calls", data.calls],
      ["denied", data.denied],
      ["asked", data.asked],
      ["per-100", data.asks_per_100 === null ? "—" : data.asks_per_100],
      ["would", Object.entries(data.would_be).map(([k, v]) => verdict(k) + " " + v).join(", ") || "—"],
      ["llm", t("s-llm-value", { count: data.llm_calls, share })],
      ["latency", lat.n ? lat.p50.toFixed(1) + " / " + lat.p95.toFixed(1) + " ms" : "—"],
      ["tainted", data.tainted_calls],
      ["events", data.events],
      ["skipped", data.skipped_lines],
    ];
    for (const [term, value] of items) list.append(el("dt", { text: t("s-" + term) }), el("dd", { text: value }));
    bars($("latency"), lat.buckets.map((b) => [b.le === null ? "> 5000" : "≤ " + b.le, b.n]));
    bars($("layers"), Object.entries(data.layers).map(([name, n]) => [bkText.code("l", name), n]));
    bars($("tools"), Object.entries(data.tools));
  }

  async function showDetail(seq) {
    state.detail = await api("/api/events/" + encodeURIComponent(String(seq)));
    renderDetail();
    if ($("detail").hidden) state.opener = document.activeElement;  // where focus goes back to
    $("detail").hidden = false;
    $("detail-close").focus();
  }

  function renderDetail() {
    const data = state.detail;
    const record = data.record || {};
    const fields = $("detail-fields");
    fields.replaceChildren();
    const llm = record.llm || {};
    const target = record.target && typeof record.target === "object"
      ? Object.entries(record.target).map(([k, v]) => k + "=" + asText(v, ", ")).join("\n") : asText(record.target);
    const rows = [
      ["time", when(record.ts)], ["session", record.session_id], ["event", record.event],
      ["tool", record.tool_name], ["command", record.command], ["target", target],
      ["decision", record.decision], ["would", record.would_be], ["by", record.decided_by],
      ["layer", data.layer], ["rules", asText(record.rules, ", ")], ["reason", record.reason],
      ["gray", asText(record.gray_reasons, "\n")],
      ["scan-result", record.result], ["scan-score", record.score],
      ["scan-lines", record.lines ? asText(record.lines, "-") : null],
      ["taint", record.taint ? JSON.stringify(record.taint) : null],
      ["llm-outcome", llm.outcome], ["llm-verdict", llm.model_verdict],
      ["llm-risk", llm.risk], ["llm-reasoning", llm.reasoning], ["llm-user", llm.reason_for_user],
      ["latency", record.latency_ms === undefined ? null : record.latency_ms + " ms"],
    ];
    for (const [term, value] of rows) {
      if (value === undefined || value === null || value === "") continue;
      fields.append(el("dt", { text: t("d-" + term) }), el("dd", { text: asText(value, ", ") }));
    }
    // JSON.stringify leaves the hidden characters as they are: spell them out here too
    $("detail-json").replaceChildren(textNodes(JSON.stringify(record, null, 2)));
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
    setStatus(null);  // a message belongs to the view that wrote it
    for (const name of VIEWS) {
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
      if (state.view === "sessions") {
        done(loadSessions());
        // its title went back to the plain word if the language was changed meanwhile
        if (state.session !== null) done(loadTimeline(state.session));
      } else done(loadStats());
    }
  }

  function relabel() {
    if (!state.visible) return;  // it is loaded again when it is shown
    if (state.detail !== null && !$("detail").hidden) renderDetail();
    refresh();
  }

  function start() {
    for (const name of VIEWS) $("tab-" + name).addEventListener("click", () => show(name));
    $("log-tabs").addEventListener("keydown", (pressed) => {
      if (pressed.key !== "ArrowRight" && pressed.key !== "ArrowLeft") return;
      const step = pressed.key === "ArrowRight" ? 1 : -1;
      const next = VIEWS[(VIEWS.indexOf(state.view) + step + VIEWS.length) % VIEWS.length];
      show(next);
      $("tab-" + next).focus();
    });
    $("filters").addEventListener("submit", (sent) => { sent.preventDefault(); refresh(); });
    $("f-clear").addEventListener("click", () => { $("filters").reset(); refresh(); });
    $("live").addEventListener("change", follow);
    $("more").addEventListener("click", () => loadStream(false).catch(() => {}));
    $("detail-close").addEventListener("click", closeDetail);
    document.addEventListener("keydown", (pressed) => { if (pressed.key === "Escape") closeDetail(); });
    bkText.onChange(relabel);
  }

  return {
    start,
    shown: () => { state.visible = true; show(state.view); },
    left: () => { state.visible = false; closeDetail(); follow(); },
  };
})();
