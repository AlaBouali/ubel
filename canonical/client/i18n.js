/* canonical/client/i18n.js — the language of the report text. Requires CANON.
 *
 * A finding's title / description / remediation (and the title of a Diffs entry) are language objects in the canonical JSON: { "en": "…" },
 * with more keys as languages are added. A plain string (a report written before this) is read as the default language.
 * The same keys of a finding's `details` (title, description, remediation, fix — where the module's record has them) are language objects too.
 * apply() keeps the objects on `f.i18n` / `f.details.i18n` (not enumerable) and writes the text in the current language back to those keys,
 * so everything that renders a finding — the generic tabs and every module's own modal — reads plain strings, whatever languages the report carries. Changing the language is
 * UBEL_I18N.setLang('fr') and rendering the tabs again; a language the report has no text for falls back to `en`, then to any text. */
var UBEL_I18N = (function () {
  var DEFAULT = 'en', lang = DEFAULT, FIELDS = ['title', 'description', 'remediation'], DETAIL_FIELDS = ['title', 'description', 'remediation', 'fix'];
  function isMap(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function tr(v, l) {
    if (v === null || v === undefined) return '';
    if (!isMap(v)) return String(v);
    l = l || lang;
    if (typeof v[l] === 'string') return v[l];
    if (typeof v[DEFAULT] === 'string') return v[DEFAULT];
    for (var k in v) if (typeof v[k] === 'string') return v[k];
    return '';
  }
  // one entry (a finding, its details, a diff row): remember the objects once (not enumerable, so a dump of the entry stays clean), then show the current language
  function entry(e, fields) {
    if (!e || typeof e !== 'object') return;
    var src = e.i18n;
    if (!src) {
      src = {}; fields.forEach(function (k) { if (isMap(e[k]) || typeof e[k] === 'string') src[k] = e[k]; });
      Object.defineProperty(e, 'i18n', { value: src, writable: true, configurable: true, enumerable: false });
    }
    fields.forEach(function (k) {
      if (!(k in src)) return;
      e[k] = (src[k] === null || src[k] === undefined) ? null : tr(src[k]);
    });
  }
  function rows(o) {   // diffs.canonical / diffs.observations: { new: [], existing|unchanged: [], fixed|removed: [] }
    if (!o || typeof o !== 'object') return;
    Object.keys(o).forEach(function (k) { if (Array.isArray(o[k])) o[k].forEach(function (e) { entry(e, ['title']); }); });
  }
  function apply(canon) {
    if (!canon) return canon;
    (canon.findings || []).forEach(function (f) { entry(f, FIELDS); entry(f.details, DETAIL_FIELDS); });
    if (canon.diffs) { rows(canon.diffs.canonical); rows(canon.diffs.observations); }
    return canon;
  }
  return {
    tr: tr,
    apply: apply,
    get lang() { return lang; },
    setLang: function (l) { lang = l || DEFAULT; apply(typeof CANON !== 'undefined' ? CANON : null); }
  };
})();
if (typeof CANON !== 'undefined') UBEL_I18N.apply(CANON);
