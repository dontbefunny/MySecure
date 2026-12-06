"use strict";
/*
 * MySecure i18n
 *
 * The source language is Turkish: the engine and the UI write Turkish text.
 * When another language is selected, every text node and the title/placeholder
 * attributes are translated as they reach the page, using a catalog
 * (ui/i18n/<lang>.json) whose keys are the Turkish strings.
 *
 * Catalog keys may contain "{}" placeholders that match any text, e.g.
 *   "{} dosya Çöp Sepeti'ne taşındı": "{} files moved to the Trash"
 * Use "{1}", "{2}" in the value to reorder: "{} / {} kayıt": "{2} records of {1}".
 * Captured values are translated too, when they are themselves catalog entries.
 * A "{}" never spans a line break or a " · " separator.
 *
 * Text that cannot be matched as a whole is split into lines, " · " parts and
 * sentences, and each part is tried alone. Turkish text that is still left
 * untranslated is reported to the engine and written to
 * ~/.mysecure/i18n_missing.txt, so missing catalog entries are easy to find.
 */
(function () {
  const LANG = document.documentElement.lang || "tr";
  window.LANG = LANG;
  window.tr = (s) => s;
  if (LANG === "tr" || !window.I18N_CATALOG) return;

  const exact = new Map();
  const patterns = [];
  const norm = (s) => s.replace(/[ \t\r]+/g, " ").replace(/ ?\n ?/g, "\n").replace(/\n{2,}/g, "\n\n").trim();
  const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  for (const [k, v] of Object.entries(window.I18N_CATALOG)) {
    const key = norm(k);
    if (!key.includes("{}")) { exact.set(key, v); continue; }
    const lits = key.split("{}");
    if (!lits.some((l) => /\p{L}/u.test(l))) continue; // a pattern needs at least one word
    const longest = lits.reduce((a, b) => (b.length > a.length ? b : a), "");
    patterns.push({ re: new RegExp("^" + lits.map(reEsc).join("((?:(?! · )[^\\n])+?)") + "$"), hint: longest, value: v });
  }
  patterns.sort((a, b) => b.hint.length - a.hint.length); // most specific first

  const cache = new Map();
  const TURKISH = /[çğıöşüÇĞİÖŞÜ]/;
  const missing = new Set();
  let reported = new Set();

  function fill(value, groups) {
    let i = 0;
    return value.replace(/\{(\d*)\}/g, (_, n) => {
      const g = n ? groups[+n - 1] : groups[i++];
      return g === undefined ? "" : translate(g);
    });
  }

  // Leading symbols such as "ℹ️ ", "⚠ ", "✓ ", "🕘 " are kept as they are.
  const PREFIX = /^([^\p{Script=Latin}\p{N}~/"'(]+)(.+)$/su;
  function whole(s) {
    const m = PREFIX.exec(s);
    const forms = m ? [[s, ""], [m[2], m[1]]] : [[s, ""]];
    for (const [x, pre] of forms) if (exact.has(x)) return pre + exact.get(x);
    for (const [x, pre] of forms) {
      for (const p of patterns) {
        if (p.hint && !x.includes(p.hint)) continue;
        const r = p.re.exec(x);
        if (r) return pre + fill(p.value, r.slice(1));
      }
    }
    return null;
  }

  function splitBy(s, re) {
    const parts = s.split(re);
    if (parts.length < 2) return null;
    let changed = false;
    const out = parts.map((p, i) => {
      if (i % 2 === 1) return p; // separator (captured)
      if (!p.trim()) return p;
      const t = translate(p);
      if (t !== p) changed = true;
      return t;
    });
    return changed ? out.join("") : null;
  }

  function translate(raw) {
    const s = norm(raw);
    if (!s || !/\p{L}/u.test(s)) return raw;
    if (cache.has(s)) return cache.get(s);
    let t = whole(s);
    if (t === null) t = splitBy(s, /(\n+)/) ?? splitBy(s, /( · )/) ?? splitBy(s, /((?<=[.!?:;])\s+)/);
    if (t === null) {
      t = s;
      if (TURKISH.test(s) && s.length < 400) missing.add(s);
    }
    cache.set(s, t);
    return t;
  }

  function translateNodeText(node) {
    const v = node.nodeValue;
    if (!v || !/\p{L}/u.test(v)) return;
    const t = translate(v);
    if (t !== norm(v)) {
      const lead = v.match(/^\s*/)[0], trail = v.match(/\s*$/)[0];
      node.nodeValue = (lead ? " " : "") + t + (trail ? " " : "");
    }
  }

  const ATTRS = ["title", "placeholder", "aria-label"];
  function translateEl(el) {
    for (const a of ATTRS) {
      const v = el.getAttribute && el.getAttribute(a);
      if (v) { const t = translate(v); if (t !== norm(v)) el.setAttribute(a, t); }
    }
  }

  function walk(root) {
    if (root.nodeType === 3) return translateNodeText(root);
    if (root.nodeType !== 1) return;
    if (root.closest && root.closest("[data-no-i18n], code, script, style")) return;
    translateEl(root);
    const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT, {
      acceptNode: (n) => (n.nodeType === 1 && n.matches("[data-no-i18n], code, script, style, svg")
        ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
    });
    let n;
    while ((n = w.nextNode())) (n.nodeType === 3 ? translateNodeText(n) : translateEl(n));
  }

  window.tr = translate;
  document.addEventListener("DOMContentLoaded", () => {
    walk(document.body);
    document.title = translate(document.title);
    new MutationObserver((muts) => {
      for (const m of muts) {
        if (m.type === "characterData") translateNodeText(m.target);
        else if (m.type === "attributes") translateEl(m.target);
        else m.addedNodes.forEach(walk);
      }
    }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  });

  // Report untranslated Turkish text to the engine (written to ~/.mysecure/i18n_missing.txt).
  setInterval(() => {
    const fresh = [...missing].filter((s) => !reported.has(s));
    if (!fresh.length) return;
    fresh.forEach((s) => reported.add(s));
    const token = document.querySelector('meta[name="mysecure-token"]').content;
    fetch("/api/i18n_missing", { method: "POST", headers: { "X-Token": token, "Content-Type": "application/json" },
      body: JSON.stringify({ lang: LANG, strings: fresh }) }).catch(() => {});
  }, 5000);
})();
