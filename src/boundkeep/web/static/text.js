// What the page says, in Chinese or in English (spec §11 "语言", revision 75). The texts are in
// text.json; a test compares the two languages. Where somebody else's words come in (a path, a
// tool's name, a reason) the caller still shows the result as text, with shown.js.
"use strict";

const bkText = (function () {
  const LANGS = ["en", "zh"];
  let table = { texts: {}, phrases: [] };
  let lang = "en";
  const changed = [];

  async function load() {
    const response = await fetch("/static/text.json", { credentials: "same-origin" });
    if (!response.ok) throw new Error("text.json: " + response.status);
    table = await response.json();
    table.phrases = table.phrases.map((phrase) => ({
      ...phrase,
      find: new RegExp("^" + phrase.en.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\{\d\}/g, "([^]*)") + "$"),
    }));
  }

  function fill(text, values) {
    return text.replace(/\{(\w+)\}/g, (all, name) =>
      values && Object.hasOwn(values, name) ? String(values[name]) : all);
  }

  // a text of the table; ``why`` is what the server said, in English
  function t(key, values) {
    const entry = Object.hasOwn(table.texts, key) ? table.texts[key] : null;
    if (entry === null) return key;
    const given = values && values.why !== undefined ? { ...values, why: say(values.why) } : values;
    return fill(entry[lang], given);
  }

  const has = (key) => Object.hasOwn(table.texts, key);

  // a sentence the server wrote in English: the translation of it, or the sentence as it is
  function say(english) {
    const text = String(english);
    if (lang === "en") return text;
    for (const phrase of table.phrases) {
      const found = phrase.find.exec(text);
      if (found) return fill(phrase.zh, found.slice(1).map((part) => say(part)));
    }
    return text;
  }

  // a code of the log (a verdict, an event, a layer) by its name in the table, else as it is
  const code = (kind, value) => (has(kind + "-" + value) ? t(kind + "-" + value) : value);

  function apply() {
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    for (const node of document.querySelectorAll("[data-t]")) node.textContent = t(node.dataset.t);
    for (const node of document.querySelectorAll("[data-t-title]")) node.title = t(node.dataset.tTitle);
    for (const node of document.querySelectorAll("[data-t-label]")) node.setAttribute("aria-label", t(node.dataset.tLabel));
  }

  function set(wanted) {
    if (LANGS.includes(wanted)) lang = wanted;
    apply();
    for (const again of changed) again();
  }

  return {
    load, t, has, say, code, set,
    current: () => lang,
    locale: () => (lang === "zh" ? "zh-CN" : "en-GB"),
    onChange: (again) => changed.push(again),
  };
})();
