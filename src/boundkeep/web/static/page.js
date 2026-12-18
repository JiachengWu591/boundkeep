// The one page of boundkeep web (spec §11 "一个页面", revision 75): home, questions, rules, log. One
// page and not four, because a change of page would lose the write token, which lives in memory.
// Without --control there are only the home page and the log.
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const { startTheme } = bkShown;
  const { t } = bkText;
  const PARTS = { home: bkHome, questions: bkControl, policy: bkControl, log: bkLog };
  let tabs = [];
  let view = null;

  function show(name) {
    const before = view;
    view = name;
    for (const tab of tabs) {
      const selected = tab === name;
      $("tab-" + tab).setAttribute("aria-selected", String(selected));
      $("tab-" + tab).tabIndex = selected ? 0 : -1;
      $("view-" + tab).hidden = !selected;
    }
    if (before !== null && before !== name) PARTS[before].left(before);
    PARTS[name].shown(name);
    bkControl.settle();  // the cards may be somewhere else now
  }

  function startTabs() {
    for (const name of tabs) {
      $("tab-" + name).hidden = false;
      $("tab-" + name).addEventListener("click", () => show(name));
    }
    $("tabs").addEventListener("keydown", (event) => {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
      const step = event.key === "ArrowRight" ? 1 : -1;
      const next = tabs[(tabs.indexOf(view) + step + tabs.length) % tabs.length];
      show(next);
      $("tab-" + next).focus();
    });
  }

  function keptLanguage() {
    try { return sessionStorage.getItem("bk-lang"); } catch (e) { return null; }
  }

  function startLanguage(given) {
    $("lang").addEventListener("click", () => {
      const next = bkText.current() === "zh" ? "en" : "zh";
      try { sessionStorage.setItem("bk-lang", next); } catch (e) { /* this window only anyway */ }
      bkText.set(next);
    });
    // the name of the other language, in that language
    bkText.onChange(() => { $("lang").textContent = bkText.current() === "zh" ? "English" : "中文"; });
    bkText.set(keptLanguage() || given);
  }

  async function start() {
    const asked = fetch("/api/page", { credentials: "same-origin" }).then((response) => response.json());
    const [info] = await Promise.all([asked, bkText.load()]);
    if (info.home) tabs.push("home");
    if (info.control) tabs.push("questions", "policy");
    tabs.push("log");
    bkHome.start({ control: info.control, go: show });
    if (info.control) bkControl.start({ waiting: bkHome.waiting });
    bkLog.start();
    startLanguage(info.lang);
    startTheme(() => ({ dark: t("theme-dark"), light: t("theme-light") }), bkText.onChange);
    startTabs();
    show(tabs[0]);
  }

  document.addEventListener("DOMContentLoaded", () => {
    start().catch((error) => { $("main").textContent = "boundkeep: " + error.message; });
  });
})();
