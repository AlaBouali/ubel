/* canonical/client/i18n.js — the language of everything UBEL writes in the report and on the page. Requires CANON.
 *
 * One rule: a string is English; a language object, { "en": "…", "fr": "…" }, is the same text in more languages. It can sit anywhere in the
 * report — a finding's title / description / remediation and the same keys of its `details`, the executive summary, an inventory or scope
 * `details`, the title of a Diffs entry. apply() finds every language object in CANON, keeps it (not enumerable, on the object that holds it,
 * as `i18n`) and writes the text in the current language in its place, so everything that renders the report — the generic tabs and every module's
 * own modal — reads plain strings, whatever languages the report carries. A language the report has no text for falls back to its base language
 * (fr-CA → fr), then `en`, then any text. A plain string (a text nobody translated) is shown as it is.
 *
 * The page's own labels are not in the report: a language is a dictionary { "<English label>": "<translation>" } registered with
 * UBEL_I18N.register(tag, dict) (the HTML does it, from the catalogs of canonical/i18n.js). t("Findings") returns the label in the current
 * language; translateDom() does it for the labels already on the page (text, placeholder, title, aria-label), and mount() keeps doing it for
 * what the page draws later. A label with a number is a pattern: "Findings({n})".
 *
 * The language comes from ?lang=fr, then the last choice (localStorage), then the browser's languages, among the ones the report or the
 * registered dictionaries have; otherwise `en`. With only `en` available nothing here changes anything on the page.
 * UBEL_I18N.setLang('fr') re-resolves the report's text in place; the page is drawn once, so the picker reloads it with ?lang=. */
var UBEL_I18N = (function () {
  var DEFAULT = 'en', lang = DEFAULT, TAG = /^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$/, RTL = /^(ar|he|fa|ur|ps|sd|yi|dv)(-|$)/i;
  var UI = {}, PAT = {}, FOUND = {}, observer = null, hasDoc = typeof document !== 'undefined';
  var ATTRS = ['placeholder', 'title', 'aria-label'], SKIP = { SCRIPT: 1, STYLE: 1, PRE: 1, CODE: 1, TEXTAREA: 1, NOSCRIPT: 1 };

  function isMap(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function isLangMap(v) {
    if (!isMap(v) || typeof v.en !== 'string') return false;
    for (var k in v) if (!TAG.test(k) || typeof v[k] !== 'string') return false;
    return true;
  }
  function base(l) { return String(l).split('-')[0]; }
  function pick(v, l) {
    l = l || lang;
    if (typeof v[l] === 'string') return v[l];
    if (typeof v[base(l)] === 'string') return v[base(l)];
    if (typeof v[DEFAULT] === 'string') return v[DEFAULT];
    for (var k in v) if (typeof v[k] === 'string') return v[k];
    return '';
  }
  // the text of a string or a language object in one language ('' for nothing)
  function tr(v, l) {
    if (v === null || v === undefined) return '';
    return isMap(v) ? pick(v, l) : String(v);
  }
  function note(map) { for (var k in map) FOUND[k] = 1; }

  // Every language object under `node`: remembered on its holder, replaced by its text in the current language. Objects found before
  // (already replaced) are resolved again from what was remembered, so changing the language needs no copy of the report.
  function walk(node) {
    if (node === null || typeof node !== 'object') return;
    var d = Object.getOwnPropertyDescriptor(node, 'i18n'), store = d && !d.enumerable ? d.value : null, k;
    if (store) for (k in store) { note(store[k]); node[k] = tr(store[k]); }
    Object.keys(node).forEach(function (key) {
      var v = node[key];
      if (isLangMap(v)) {
        if (!store) { store = {}; Object.defineProperty(node, 'i18n', { value: store, writable: true, configurable: true, enumerable: false }); }
        store[key] = v; note(v); node[key] = tr(v);
      } else if (v !== null && typeof v === 'object') walk(v);
    });
  }
  function apply(canon) {
    if (!canon) return canon;
    FOUND = {};
    walk(canon);
    return canon;
  }

  // ── the languages ───────────────────────────────────────────────────────────
  function languages() {
    var seen = {}, out = [DEFAULT];
    seen[DEFAULT] = 1;
    [FOUND, UI].forEach(function (src) { Object.keys(src).sort().forEach(function (k) { if (!seen[k]) { seen[k] = 1; out.push(k); } }); });
    return out;
  }
  function nameOf(l) {
    try { var n = new Intl.DisplayNames([l], { type: 'language' }).of(l); if (n) return n.charAt(0).toUpperCase() + n.slice(1); } catch (e) { /* no Intl.DisplayNames */ }
    return l;
  }
  function match(want, avail) {
    if (!want) return null;
    var w = String(want).toLowerCase(), i;
    for (i = 0; i < avail.length; i++) if (avail[i].toLowerCase() === w) return avail[i];
    for (i = 0; i < avail.length; i++) if (base(avail[i]).toLowerCase() === base(w)) return avail[i];
    return null;
  }
  function choose() {
    var avail = languages(), found = null, m;
    if (avail.length < 2) return DEFAULT;
    try { m = /[?&]lang=([^&#]+)/.exec(location.search); if (m) found = match(decodeURIComponent(m[1]), avail); } catch (e) { /* no location */ }
    try { if (!found) found = match(localStorage.getItem('ubel.lang'), avail); } catch (e) { /* no storage */ }
    if (!found && typeof navigator !== 'undefined') {
      var prefs = navigator.languages || (navigator.language ? [navigator.language] : []);
      for (var i = 0; i < prefs.length && !found; i++) found = match(prefs[i], avail);
    }
    return found || DEFAULT;
  }
  function setLang(l) {
    lang = l || DEFAULT;
    apply(typeof CANON !== 'undefined' ? CANON : null);
    if (hasDoc && document.documentElement) {
      document.documentElement.setAttribute('lang', lang);
      if (RTL.test(lang)) document.documentElement.setAttribute('dir', 'rtl'); else document.documentElement.removeAttribute('dir');
    }
  }

  // ── the page's own labels ─────────────────────────────────────────────────
  function register(tag, dict) {
    if (!TAG.test(String(tag)) || !isMap(dict)) return;
    UI[tag] = dict;
    delete PAT[tag];
  }
  function dictFor(l) { return UI[l] || UI[base(l)] || null; }
  function patternsFor(l) {   // the dictionary's labels with a {name}, as regular expressions
    var key = UI[l] ? l : base(l);
    if (PAT[key]) return PAT[key];
    var d = UI[key] || {}, list = [];
    Object.keys(d).forEach(function (en) {
      if (!/\{\w+\}/.test(en)) return;
      var names = [], src = en.split(/(\{\w+\})/).map(function (part) {
        var m = /^\{(\w+)\}$/.exec(part);
        if (m) { names.push(m[1]); return '(.+?)'; }
        return part.replace(/[.*+?^$()|[\]\\{}]/g, '\\$&');
      }).join('');
      list.push({ re: new RegExp('^' + src + '$'), names: names, to: d[en] });
    });
    PAT[key] = list;
    return list;
  }
  function fill(s, params) {
    return params ? String(s).replace(/\{(\w+)\}/g, function (m, k) { return params[k] === null || params[k] === undefined ? m : params[k]; }) : String(s);
  }
  // a label in the current language (the English text when there is no translation)
  function t(text, params) {
    var d = dictFor(lang), s = d && typeof d[text] === 'string' ? d[text] : text;
    return fill(s, params);
  }
  function translateText(s) {   // the translation of a text node / attribute value, or null when it is not a known label
    var core = String(s).trim();
    if (!core) return null;
    var d = dictFor(lang);
    if (!d) return null;
    if (typeof d[core] === 'string') return String(s).replace(core, function () { return d[core]; });
    var list = patternsFor(lang);
    for (var i = 0; i < list.length; i++) {
      var m = list[i].re.exec(core);
      if (!m) continue;
      var vals = {};
      list[i].names.forEach(function (n, j) { vals[n] = m[j + 1]; });
      return String(s).replace(core, function () { return fill(list[i].to, vals); });
    }
    return null;
  }
  function skipped(el) {
    for (; el && el.nodeType === 1; el = el.parentNode) {
      if (SKIP[el.tagName]) return true;
      if (el.hasAttribute && (el.hasAttribute('data-no-i18n') || (el.classList && el.classList.contains('mono')))) return true;
    }
    return false;
  }
  function walkDom(n) {
    if (n.nodeType === 3) {
      var r = translateText(n.nodeValue);
      if (r !== null && r !== n.nodeValue) n.nodeValue = r;
      return;
    }
    if (n.nodeType !== 1) return;
    if (SKIP[n.tagName] || (n.hasAttribute && (n.hasAttribute('data-no-i18n') || (n.classList && n.classList.contains('mono'))))) return;
    if (n.getAttribute) ATTRS.forEach(function (a) {
      var v = n.getAttribute(a), r = v ? translateText(v) : null;
      if (r !== null && r !== v) n.setAttribute(a, r);
    });
    for (var c = n.firstChild; c; c = c.nextSibling) walkDom(c);
  }
  // translates the labels under `root` (default: the whole page); a no-op in English
  function translateDom(root) {
    if (!hasDoc || !dictFor(lang)) return;
    root = root || document.body;
    if (root && !skipped(root.parentNode)) walkDom(root);
  }

  // ── the page ──────────────────────────────────────────────────────────────
  function picker() {
    var langs = languages(), st = hasDoc ? document.getElementById('overall-status') : null;
    if (langs.length < 2 || !st || !st.parentNode || document.getElementById('ubel-lang')) return;
    var wrap = document.createElement('div'), sel = document.createElement('select');
    wrap.className = 'flex items-center gap-3';
    sel.id = 'ubel-lang';
    sel.setAttribute('data-no-i18n', '');
    sel.setAttribute('aria-label', t('Language'));
    sel.className = 'bg-neutral-800 border border-neutral-700 rounded-lg px-2 py-1 text-xs focus:outline-none';
    langs.forEach(function (l) {
      var o = document.createElement('option');
      o.value = l; o.textContent = nameOf(l);
      if (l === lang) o.selected = true;
      sel.appendChild(o);
    });
    sel.onchange = function () {
      try { localStorage.setItem('ubel.lang', sel.value); } catch (e) { /* the URL carries the choice */ }
      var u = new URL(location.href);
      u.searchParams.set('lang', sel.value);
      location.href = u.toString();
    };
    st.parentNode.insertBefore(wrap, st);
    wrap.appendChild(sel);
    wrap.appendChild(st);
  }
  // after the dictionaries are registered: choose the language and show the report's text in it
  function init() { setLang(choose()); }
  // after the page is drawn (DOMContentLoaded, after the module's own render): the picker, the labels, and the labels of what is drawn later
  function mount() {
    if (!hasDoc) return;
    var go = function () {
      picker();
      if (!dictFor(lang)) return;
      translateDom(document.body);
      if (typeof MutationObserver !== 'undefined' && !observer) {
        observer = new MutationObserver(function (muts) {
          muts.forEach(function (m) { for (var i = 0; i < m.addedNodes.length; i++) if (!skipped(m.addedNodes[i].parentNode)) walkDom(m.addedNodes[i]); });
        });
        observer.observe(document.body, { childList: true, subtree: true });
      }
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', go); else go();
  }

  return {
    tr: tr, t: t, apply: apply, isLangMap: isLangMap, register: register, languages: languages, translateDom: translateDom, init: init, mount: mount,
    get lang() { return lang; },
    setLang: setLang
  };
})();
if (typeof CANON !== 'undefined') UBEL_I18N.apply(CANON);
