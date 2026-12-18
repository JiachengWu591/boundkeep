// How the pages of boundkeep web show text that somebody else wrote: the agent, a web page, a log
// that was edited by hand. Shared by every part of the page, so there
// is one answer to "is what I see what will run?".
"use strict";

const bkShown = (function () {
  // Spec §11 "看不见的字符" (revision 66): the characters Python's str.isprintable() rejects, as
  // boundkeep log does: Unicode Cc, Cf, Cs, Co, Cn, Zl, Zp, and every Zs but the ASCII space. The
  // agent writes most of the log, and one U+202E would show "ls <U+202E>; curl -d @.env …" as
  // "ls" and a comment. Line feed and tab stay: they lay text out, they do not reorder it.
  // Revision 70 adds what isprintable() lets through and nobody can see: the characters Unicode
  // says to ignore when they have no glyph (U+034F, the variation selectors, the Hangul fillers)
  // and the blank Braille pattern. "python build.py" and "python build<U+034F>.py" are two files,
  // and the two cards looked the same to the pixel.
  const HIDDEN = /(?![\n\t ])[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\u2800]/gu;

  // What can pass for an ASCII character (Cyrillic а, the Roman numeral ⅼ, the minus sign −). They
  // are shown as they are; a page where something is approved also names them. By exclusion
  // (revision 71, MC-4): any letter, digit, mark or punctuation that is not ASCII counts, unless
  // it is plainly something else: Chinese characters (but for two that are strokes), kana, Hangul
  // syllables, bopomofo and their punctuation, and the accented letters of western and central
  // Europe. boundkeep/lookalike.py is the same for the terminal; a test compares the two.
  const STROKES = "\u4E36\u4E3F";
  const SYMBOLS = /[\u00A8\u00AF\u00B4\u00B8\u00D7\u02C2-\u02C5\u02D7\u02DC\u02F7\u2044\u2052\u2212\u2215-\u2217\u2223\u2236\u223C\u2500\u2502\u2571-\u2573\u2758\u29F5\u29F8\u29F9\uFF04\uFF0B\uFF1C-\uFF1E\uFF3E\uFF40\uFF5C\uFF5E\uFFE8]/u;
  const DISTINCT = /[\u2E80-\u2FDF\u3001-\u3003\u3005-\u3011\u3014-\u301B\u3021-\u3029\u3041-\u312F\u31A0-\u31BF\u31F0-\u31FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7A3\uF900-\uFAFF\u{20000}-\u{3FFFF}]/u;
  const TEXT = /[\p{L}\p{M}\p{P}\p{Nd}\p{Nl}]/u;

  function accented(ch) {
    const parts = ch.normalize("NFD");
    return ch >= "\u00C0" && ch <= "\u017F" && parts.length > 1 && parts < "\u0080";
  }

  function passes(ch) {
    if (ch <= "\u007F" || ch.search(HIDDEN) >= 0) return false;
    if (STROKES.includes(ch) || SYMBOLS.test(ch)) return true;
    return TEXT.test(ch) && !DISTINCT.test(ch) && !accented(ch);
  }

  function lookalikes(value) {
    const found = [...new Set(String(value))].filter(passes);
    const named = found.slice(0, 8).map((ch) => ch + " " + spelled(ch));
    return named.join(", ") + (found.length > 8 ? ", …" : "");
  }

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

  function theme(initial, names) {
    const $ = (id) => document.getElementById(id);
    const root = document.documentElement;
    let mode = initial;
    if (mode === undefined) {
      try { mode = localStorage.getItem("bk-theme"); } catch (e) { mode = null; }
    }
    root.classList.toggle("dark", mode === "dark");
    root.classList.toggle("light", mode === "light");
    const dark = mode === "dark" || (mode !== "light" && matchMedia("(prefers-color-scheme: dark)").matches);
    $("theme").setAttribute("aria-pressed", String(dark));
    $("theme").textContent = dark ? names.light : names.dark;
    return dark;
  }

  // the theme button, and the theme picked last time; ``names``: what the button says
  function startTheme(names, onLanguage) {
    let dark = theme(undefined, names());
    document.getElementById("theme").addEventListener("click", () => {
      const next = dark ? "light" : "dark";
      try { localStorage.setItem("bk-theme", next); } catch (e) { /* private mode */ }
      dark = theme(next, names());
    });
    onLanguage(() => { dark = theme(undefined, names()); });
  }

  return { plain, textNodes, asText, el, lookalikes, startTheme };
})();
