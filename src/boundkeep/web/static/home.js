// The home page (spec §11 "首页", revision 75): does the protection work, when was it last seen at
// work, what did it do today. It only shows; there is no button that changes anything. The server
// gives codes, this script the words. "Protected" is said only for the state "on".
"use strict";

const bkHome = (function () {
  const $ = (id) => document.getElementById(id);
  const { textNodes, asText, el } = bkShown;
  const { t } = bkText;
  const EVERY_MS = 10000;
  const LIMIT_S = 5;  // a request that hangs must not leave an old "Protected" standing
  const STATES = ["on", "audit-only", "asks", "unsure", "off"];

  const state = { found: null, error: null, stats: null, last: undefined, recent: [], visible: false, control: false, waiting: null, go: null };

  async function get(path) {
    const late = new AbortController();
    const timer = setTimeout(() => late.abort(), LIMIT_S * 1000);
    try {
      const response = await fetch(path, { credentials: "same-origin", headers: { Accept: "application/json" }, signal: late.signal });
      if (response.status === 401) throw new Error(t("not-logged-in"));
      const data = await response.json().catch((error) => { if (late.signal.aborted) throw error; return {}; });
      if (!response.ok) throw new Error(String(data.error || response.status));
      return data;
    } catch (error) {
      throw late.signal.aborted ? new Error(t("home-no-answer", { count: LIMIT_S })) : error;
    } finally {
      clearTimeout(timer);
    }
  }

  const put = (id, text) => $(id).replaceChildren(textNodes(text || ""));

  function ago(ts) {
    const seconds = (Date.now() - new Date(ts).getTime()) / 1000;
    if (!Number.isFinite(seconds)) return asText(ts) || "";
    if (seconds < 60) return t("ago-now");
    if (seconds < 3600) return t("ago-minutes", { count: Math.floor(seconds / 60) });
    if (seconds < 86400) return t("ago-hours", { count: Math.floor(seconds / 3600) });
    return t("ago-days", { count: Math.floor(seconds / 86400) });
  }

  const scope = (one) => (one.scope === "user" ? t("scope-user") : t("scope-project", { folder: one.folder }));

  // one line: what, and the command that helps
  function line(text, command) {
    const item = el("li", null, el("div", { text }));
    if (command) item.append(el("div", { className: "run" }, el("span", { className: "muted", text: t("run-this") + " " }), el("code", { text: command })));
    return item;
  }

  function reason(entry) {
    const known = "r-" + entry.code;
    return line(bkText.has(known) ? t(known) : t("r-other", { code: entry.code }), entry.command);
  }

  function note(entry) {
    const known = "n-" + entry.code;
    return line(bkText.has(known) ? t(known, entry) : entry.code, entry.command);
  }

  function showState() {
    const found = state.found;
    // an error now counts, whatever the last answer was; so does a state this page does not know
    const name = !state.error && found && STATES.includes(found.state) ? found.state : "unsure";
    for (const one of STATES) $("hero").classList.toggle("state-" + one, (found || state.error) ? one === name : false);
    if (state.error) {
      put("state-title", t("state-unsure"));
      put("state-text", t("home-failed", { why: state.error }));
      for (const id of ["state-scope", "state-reasons", "installs", "stale", "notes"]) $(id).replaceChildren();
      $("others").hidden = $("old").hidden = $("reminders").hidden = true;
      return;
    }
    if (!found) return;
    const first = found.installs[0];
    put("state-title", t("state-" + name));
    put("state-text", first || name !== "off" ? t("state-" + name + "-text") : t("state-none-text"));
    put("state-scope", first ? scope(first) : "");
    $("state-reasons").replaceChildren(...found.reasons.map(reason));
    const others = found.installs.slice(1);
    $("others").hidden = !others.length;
    $("installs").replaceChildren(...others.map((one) => el("li", null,
      el("strong", { className: "tone-" + one.state, text: t("state-" + one.state) }), " ", el("span", { text: scope(one) }),
      el("ul", { className: "reasons" }, ...one.reasons.map(reason)))));
    $("old").hidden = !found.stale.length;
    $("stale").replaceChildren(...found.stale.map((one) => line(one.folder, one.command)));
    $("reminders").hidden = !found.notes.length;
    $("notes").replaceChildren(...found.notes.map(note));
  }

  function showLog() {
    const audit = state.found !== null && state.found.mode === "audit-only";
    if (state.last !== undefined) {
      put("last-text", state.last ? t("last-text", { ago: ago(state.last.ts), tool: state.last.tool || "?" }) : t("last-none"));
    }
    const stats = state.stats;
    if (stats) {
      const would = stats.would_be || {};
      const denied = audit ? would.deny || 0 : stats.denied;
      const asked = audit ? (would.ask || 0) + (would.gray || 0) : stats.asked;
      const passed = Math.max(0, stats.calls - denied - asked);
      $("today").replaceChildren(...[["denied", denied], ["asked", asked], ["passed", passed]].map(([name, count]) =>
        el("div", { className: "number n-" + name }, el("dd", { text: String(count) }), el("dt", { text: t("today-" + name) }))));
      put("today-note", audit ? t("today-would") : "");
    }
    put("recent-title", t(audit ? "recent-would-title" : "recent-title"));
    $("recent").replaceChildren(...state.recent.map((r) => el("li", null,
      el("span", { className: "muted", text: ago(r.ts) }), el("strong", { text: r.tool || "" }),
      el("span", { className: "summary", text: r.summary || "" }),
      el("span", { className: "muted", text: asText(r.rules, ", ") || r.decided_by || "" }))));
    if (!state.recent.length) $("recent").append(el("li", { className: "muted", text: t("recent-none") }));
  }

  function showWaiting() {
    const waiting = state.waiting;
    $("tile-waiting").hidden = !state.control;
    const count = waiting ? waiting.count : 0;
    put("waiting-text", count ? t("waiting-some", { count }) : t("waiting-none"));
    put("waiting-note", waiting && !waiting.open ? t("waiting-locked") : "");
    $("waiting-go").hidden = !count;
    $("tile-waiting").classList.toggle("calls", count > 0);
  }

  function relabel() {
    showState();
    showLog();
    showWaiting();
  }

  async function look() {
    if (!state.visible || document.hidden) return;
    try {
      state.found = await get("/api/home");
      state.error = null;
    } catch (error) {
      state.error = error.message;
    }
    showState();
    try {
      const midnight = new Date();
      midnight.setHours(0, 0, 0, 0);
      const audit = state.found !== null && state.found.mode === "audit-only";
      const [last, stats, recent] = await Promise.all([
        get("/api/events?event=pre&limit=1"),
        get("/api/stats?event=pre&since=" + encodeURIComponent(midnight.toISOString())),
        get("/api/events?event=pre&limit=" + (audit ? "200" : "5&decision=deny")),
      ]);
      state.last = last.rows[0] || null;
      state.stats = stats;
      state.recent = (audit ? recent.rows.filter((r) => r.would_be === "deny") : recent.rows).slice(0, 5);
    } catch (error) { /* the log's own tab says what is wrong with it */ }
    showLog();
  }

  function start({ control, go }) {
    state.control = control;
    state.go = go;
    $("waiting-go").addEventListener("click", () => go("questions"));
    bkText.onChange(relabel);
    setInterval(look, EVERY_MS);
    document.addEventListener("visibilitychange", look);
  }

  return {
    start,
    shown: () => { state.visible = true; look(); },
    left: () => { state.visible = false; },
    waiting: (count, open) => { state.waiting = { count, open }; showWaiting(); },
  };
})();
