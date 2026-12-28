/* canonical/client/mcp.js — ubel-mcp-client, ubel-mcp-server, ubel-agent-skill (a skill, agent or command is an `agent_skill` entry where a server is a `remote_mpc_server`).
 * MCP is not an app scan, so none of the mobile app modals apply: its inventory has exactly three kinds of component, and every finding sits on one of them:
 *   remote_mpc_server   a server (id = its URL), with every configuration / launch / endpoint / process finding about it
 *   remote_mpc_tool     what a live server offers the model (id = "<url>:<tool>" or "<url>:<tool>/<parameter>"; resources, prompts and instructions too)
 *   code_mcp_component  a chunk of code (id = chunk id, flat SAST-style chunks), tool issues in the code included, and the packages a launcher fetches
 * This bundle opens each as a modal of its own, with the findings on it and the entries under it. The compliance and diff renderers (between the
 * "extracted verbatim" markers) are the ones the app scanners' reports use.
 * Requires the CANON constant (the canonical report) and shell.js (cn* helpers). */

// ── data: indexes over the canonical report ──
const MCP_SERVER = 'remote_mpc_server', MCP_TOOL = 'remote_mpc_tool', MCP_CODE = 'code_mcp_component', MCP_SKILL = 'agent_skill';
const invIndex = new Map(), childrenOf = new Map(), findingsOn = new Map(), obsOn = new Map();
CANON.inventory.forEach(function (c, i) {
  invIndex.set(c.component_id, i);
  if (c.parent_component_id != null) { if (!childrenOf.has(c.parent_component_id)) childrenOf.set(c.parent_component_id, []); childrenOf.get(c.parent_component_id).push(i); }
});
CANON.findings.forEach(function (f, i) {
  const on = f.observation ? obsOn : findingsOn;
  if (!on.has(f.affected_component_id)) on.set(f.affected_component_id, []);
  on.get(f.affected_component_id).push(i);
});
const isAdvisory = function (f) { return f.type === 'sc_vuln' || f.type === 'sc_infection'; };
// the findings the compliance view counts: every finding that is not an observation, as the module's own detail objects
const allCanon = CANON.findings.filter(function (f) { return !f.observation && !isAdvisory(f); });
const allFindings = allCanon.map(function (f) { return Object.assign({}, f.details, { title: f.title, severity: f.severity }); });
const reportData = { compliance_summary: CANON.compliance_summary, diffs: CANON.diffs || { enabled: false } };

// ── extracted verbatim from mobile/lib/report.js (compliance and diff renderers, with the helpers they call) ──
function escH(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch])); }

function closeModal() { document.getElementById('modal-overlay').style.display = 'none'; document.body.style.overflow = 'auto'; }

function openModal(html) { document.getElementById('modal-body').innerHTML = html; document.getElementById('modal-overlay').style.display = 'flex'; document.body.style.overflow = 'hidden'; }

function modalMetaRow(label, value) { return '<div class="flex justify-between border-b border-neutral-800 pb-2 gap-4"><span class="text-neutral-500 text-xs">' + escH(label) + '</span><span class="mono text-xs text-right text-neutral-200 break-all">' + escH(value == null || value === '' ? '—' : value) + '</span></div>'; }

const CATEGORY_LABEL = { vulnerability: 'Vulnerability', secret: 'Secret', misconfiguration: 'Misconfiguration' };

function mobileComplianceMatches(frameworkName, controlId) {
  return allFindings.filter(f => !f.is_ignored && (f.compliance?.frameworks || []).some(fw =>
    fw.name === frameworkName && (fw.controls || []).some(control => control.id === controlId)));
}

function mobileComplianceFrameworkMatches(frameworkName) {
  return allFindings.filter(f => !f.is_ignored && (f.compliance?.frameworks || []).some(fw => fw.name === frameworkName));
}

function renderCompliance() {
  const cs = reportData.compliance_summary;
  const disclaimer = document.getElementById('compliance-disclaimer');
  const grid = document.getElementById('compliance-frameworks-grid');
  const empty = document.getElementById('compliance-empty');
  disclaimer.textContent = cs?.disclaimer || '';
  if (!cs || !Array.isArray(cs.frameworks) || !cs.frameworks.length) {
    empty.classList.remove('hidden');
    grid.innerHTML = '';
    return;
  }
  empty.classList.add('hidden');
  grid.innerHTML = cs.frameworks.map((fw, fwIdx) => {
    const frameworkCount = mobileComplianceFrameworkMatches(fw.name).length;
    const controls = (fw.controls || []).map((control, controlIdx) => {
      const count = mobileComplianceMatches(fw.name, control.id).length;
      return '<div class="flex items-start justify-between gap-2 text-xs border-b border-neutral-800 pb-1.5 last:border-0 cursor-pointer hover:bg-neutral-800/40 rounded px-1 -mx-1 transition-colors" onclick="openComplianceModal(' + fwIdx + ',' + controlIdx + ')">' +
        '<div class="flex flex-col min-w-0"><span class="mono text-red-400">' + escH(control.id) + '</span><span class="text-neutral-500">' + escH(control.title || control.id) + '</span></div>' +
        '<div class="flex flex-col items-end gap-0.5 whitespace-nowrap shrink-0"><span class="mono text-neutral-200">' + count + ' issue' + (count === 1 ? '' : 's') + '</span></div></div>';
    }).join('');
    return '<div class="glass p-6 rounded-xl space-y-4"><div class="flex items-start justify-between gap-3"><h3 class="text-sm font-semibold uppercase tracking-widest text-neutral-300">' + escH(fw.name) + '</h3><div class="flex flex-col items-end gap-0.5 whitespace-nowrap shrink-0"><span class="mono text-red-400 font-semibold text-xs">' + frameworkCount + ' issue' + (frameworkCount === 1 ? '' : 's') + '</span></div></div>' +
      '<div class="space-y-1.5 max-h-64 overflow-y-auto pr-1">' + (controls || '<p class="text-xs text-neutral-500 italic">No mapped controls.</p>') + '</div></div>';
  }).join('');
}

function openComplianceModal(fwIdx, controlIdx) {
  const cs = reportData.compliance_summary;
  const fw = cs && cs.frameworks && cs.frameworks[fwIdx];
  const control = fw && fw.controls && fw.controls[controlIdx];
  if (!fw || !control) return;
  const matches = mobileComplianceMatches(fw.name, control.id);
  const rows = matches.map(f => {
    const index = allFindings.indexOf(f);
    const severity = String(f.severity || 'unknown').toLowerCase();
    return '<div class="flex items-center justify-between py-2 border-b border-neutral-800 last:border-0 cursor-pointer hover:bg-neutral-800/40 px-2 rounded transition-colors" onclick="openFindingModal(' + index + ')">' +
      '<div class="flex items-center gap-3 min-w-0"><span class="px-2 py-0.5 rounded border text-[10px] uppercase font-bold severity-' + escH(severity) + '">' + escH(severity) + '</span><span class="text-xs text-white">' + escH(f.title || f.rule || 'Mobile issue') + '</span></div>' +
      '<div class="flex items-center gap-3 shrink-0"><span class="mono text-[10px] text-neutral-500">' + escH(f.artifact || '') + '</span><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="text-neutral-500"><polyline points="9 18 15 12 9 6"></polyline></svg></div></div>';
  }).join('');
  const body = rows || '<p class="text-sm text-neutral-500 italic py-2">No issues mapped to this control.</p>';
  openModal('<div class="space-y-4"><div><div class="flex items-center gap-3 mb-1 flex-wrap"><span class="mono text-red-400 text-sm">' + escH(control.id) + '</span><h2 class="text-lg font-semibold text-white">' + escH(control.title || control.id) + '</h2></div><p class="text-xs text-neutral-500">' + escH(fw.name) + (fw.version ? ' · ' + escH(fw.version) : '') + ' — ' + matches.length + ' issue' + (matches.length === 1 ? '' : 's') + '</p></div><div class="glass rounded-xl p-3 space-y-1">' + body + '</div></div>');
}

// The module's diff groups, flattened into the three lists the severity view (client/diffs.js) splits by severity.
const DIFF_KINDS = [['vulnerabilities', 'Vulnerability'], ['secrets', 'Secret'], ['misconfigs', 'Misconfiguration'], ['observations', 'Observation']];
const DIFF_LIST_MAP = [['new', 'new'], ['unchanged', 'existing'], ['removed', 'fixed']];

function diffLists(d) {
  const out = { new: [], existing: [], fixed: [] };
  DIFF_KINDS.forEach(function (kind) {
    DIFF_LIST_MAP.forEach(function (m) {
      ((d[kind[0]] && d[kind[0]][m[0]]) || []).forEach(function (item) {
        out[m[1]].push({ title: item.title || item.rule || 'Untitled issue', type: item.type || kind[1], severity: item.type === 'sc_infection' ? 'infection' : item.severity });
      });
    });
  });
  return out;
}

function renderDiffs() {
  const section = document.getElementById('section-diffs');
  const d = reportData.diffs;
  if (UBEL_DIFFS.hasCanonical()) {
    // the finding-level comparison covers every finding of the Findings tab: it stands on its own when the module's own comparison is missing
    if (!d || !d.enabled || !d.previous || !d.counts) { section.innerHTML = UBEL_DIFFS.standaloneHtml(); return; }
  }
  if (!d || !d.enabled || !d.previous || !d.counts) {
    section.innerHTML = '<div class="flex flex-col md:flex-row gap-2 justify-between items-start md:items-center"><h2 class="text-xl font-bold">Diffs</h2></div><div class="glass rounded-xl p-6 text-sm text-neutral-400">No previous report found for this asset, so there is nothing to compare against.</div>';
    return;
  }
  let html = '<div class="flex flex-col md:flex-row gap-2 justify-between items-start md:items-center"><h2 class="text-xl font-bold">Diffs</h2><p class="text-xs text-neutral-500 mono">vs previous report ' + escH(d.previous.report_id || d.previous_file || 'previous report') + (d.previous.generated_at ? ' (' + escH(d.previous.generated_at) + ')' : '') + '</p></div>';
  html += '<div class="pt-4">' + UBEL_DIFFS.sectionHtml(diffLists(d), { observationsCompared: !!d.observations, hint: (d.observations ? 'Every finding and observation of the Findings tab' : 'Vulnerabilities, secrets and misconfigurations') + ' compared with the previous report, split by severity level. Select a count to list them.' }) + '</div>';
  const compliance = d.compliance && d.compliance.frameworks || [];
  if (compliance.length) {
    html += '<h3 class="text-lg font-bold pt-4">Compliance</h3><p class="text-xs text-neutral-500">Issues mapped to each framework, compared with the previous report.</p><div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">';
    compliance.forEach((fw, fwIdx) => {
      html += '<div class="glass rounded-xl p-5 space-y-3"><div><p class="font-semibold text-sm">' + escH(fw.name) + '</p>' + (fw.version ? '<p class="text-[10px] text-neutral-500 mono">' + escH(fw.version) + '</p>' : '') + '</div><div class="grid grid-cols-3 gap-2">';
      [['new', 'New', 'text-red-400'], ['unchanged', 'Existing', 'text-yellow-400'], ['removed', 'Resolved', 'text-green-400']].forEach(status => {
        html += '<button type="button" onclick="openMobileComplianceDiffModal(' + fwIdx + ',&quot;' + status[0] + '&quot;)" class="bg-neutral-900 border border-neutral-800 hover:border-neutral-500 rounded-lg p-3 text-left transition-colors"><span class="block text-[9px] uppercase tracking-widest text-neutral-500 font-bold">' + status[1] + '</span><span class="block text-2xl font-bold mono ' + status[2] + '">' + ((fw[status[0]] || []).length) + '</span></button>';
      });
      html += '</div></div>';
    });
    html += '</div>';
  }
  section.innerHTML = html;
}

function openMobileComplianceDiffModal(fwIdx, list) {
  const frameworks = reportData.diffs && reportData.diffs.compliance && reportData.diffs.compliance.frameworks || [];
  const fw = frameworks[fwIdx];
  if (!fw) return;
  const labels = { new: 'New', unchanged: 'Still existing', removed: 'Resolved' };
  const items = fw[list] || [];
  const rows = items.map(item => '<tr><td class="py-2 pr-4 text-neutral-400">' + escH(item.kind === 'secret' ? 'Secret' : item.kind === 'misconfig' ? 'Misconfiguration' : 'Vulnerability') + '</td><td class="py-2 pr-4 mono">' + escH(item.id || '') + '</td><td class="py-2 pr-4 uppercase text-[10px] font-bold severity-' + escH(String(item.severity || 'unknown').toLowerCase()) + '">' + escH(item.severity || 'unknown') + '</td><td class="py-2 pr-4 font-medium">' + escH(item.title || '') + '</td><td class="py-2 pr-4 mono text-neutral-400">' + escH(item.where || '') + '</td><td class="py-2 pr-4 mono text-neutral-500">' + escH(item.controls || '') + '</td></tr>').join('');
  const body = rows ? '<div class="overflow-auto max-h-[60vh]"><table class="w-full text-left text-xs"><thead class="text-neutral-500 uppercase text-[10px] tracking-widest"><tr>' + ['Type', 'ID', 'Severity', 'Title', 'Component / File', 'Controls'].map(label => '<th class="pb-2 pr-4 font-bold">' + label + '</th>').join('') + '</tr></thead><tbody class="divide-y divide-neutral-800">' + rows + '</tbody></table></div>' : '<p class="text-sm text-neutral-500 italic">None.</p>';
  openModal('<h3 class="text-lg font-bold mb-1">' + escH(fw.name) + ' — ' + labels[list] + '</h3><p class="text-xs text-neutral-500 mb-6">' + items.length + ' item(s)</p>' + body);
}

// ── glue: canonical entry → modal ──
const SEV_COLOR = { critical: '#ef4444', high: '#f87171', medium: '#fb923c', low: '#60a5fa', info: '#a3a3a3' };
const KIND_LABEL = { remote_mpc_server: 'MCP server', agent_skill: 'Agent skill', remote_mpc_tool: 'MCP tool', code_mcp_component: 'Code component' };

function mcSec(title, inner) { return '<div><h4 class="text-xs font-semibold uppercase tracking-widest text-neutral-400 mb-3">' + escH(title) + '</h4>' + inner + '</div>'; }
function mcPara(t) { return '<p class="text-sm text-neutral-300 leading-relaxed whitespace-pre-line">' + escH(t) + '</p>'; }
function mcBox(inner) { return '<div class="bg-neutral-900 rounded-lg p-3 border border-neutral-800">' + inner + '</div>'; }
function mcFacts(rows) {
  const r = rows.filter(function (x) { return x[1] !== null && x[1] !== undefined && x[1] !== ''; });
  return r.length ? '<div class="grid grid-cols-2 md:grid-cols-4 gap-3">' + r.map(function (x) { return '<div class="bg-neutral-900 rounded-lg p-3 border border-neutral-800"><p class="text-[10px] uppercase text-neutral-500 font-bold mb-1">' + escH(x[0]) + '</p><p class="mono text-xs break-all">' + escH(x[1]) + '</p></div>'; }).join('') + '</div>' : '';
}
function mcInvLink(id, label) {
  const i = invIndex.get(id);
  if (i === undefined) return '<span class="mono text-xs">' + escH(label || id) + '</span>';
  return '<a href="#" class="mono text-xs text-red-400 hover:underline break-all" onclick="event.preventDefault();cnOpenInventory(' + i + ')">' + escH(label || CANON.inventory[i].component_name) + '</a>';
}
function mcFindingRows(idxs) {
  if (!idxs || !idxs.length) return '<p class="text-xs text-neutral-500 italic">None.</p>';
  return '<div class="space-y-1">' + idxs.map(function (i) {
    const f = CANON.findings[i], d = f.details || {};
    return '<div class="flex items-center justify-between gap-3 py-2 px-2 border-b border-neutral-800 last:border-0 cursor-pointer hover:bg-neutral-800/40 rounded transition-colors" onclick="cnOpenFinding(' + i + ')">'
      + '<div class="flex items-center gap-3 min-w-0">' + cnSevBadge(f.severity) + '<span class="text-xs text-white truncate">' + escH(f.title) + '</span></div>'
      + '<span class="mono text-[10px] text-neutral-500 shrink-0">' + escH((d.file ? d.file : '') + (d.line ? ':' + d.line : '') + (d.unit ? ' · ' + d.unit : '')) + '</span></div>';
  }).join('') + '</div>';
}
function mcChildRows(idxs) {
  if (!idxs || !idxs.length) return '';
  return '<div class="space-y-1">' + idxs.map(function (i) {
    const c = CANON.inventory[i], n = c.finding_count;
    return '<div class="flex items-center justify-between gap-3 py-2 px-2 border-b border-neutral-800 last:border-0 cursor-pointer hover:bg-neutral-800/40 rounded transition-colors" onclick="cnOpenInventory(' + i + ')">'
      + '<div class="flex items-center gap-3 min-w-0">' + cnTypeChip(c.type) + '<span class="text-xs text-white truncate">' + escH(c.component_name) + '</span></div>'
      + '<span class="mono text-[10px] ' + (n ? 'text-red-400' : 'text-neutral-500') + ' shrink-0">' + (n ? n + ' finding' + (n === 1 ? '' : 's') : escH(c.state || c.status || '')) + '</span></div>';
  }).join('') + '</div>';
}

// the finding: where it is (server, component, file, chunk, line, definition), what was found, what to do
function openMcpFinding(i) {
  const f = CANON.findings[i];
  if (isAdvisory(f)) {
    if (window.UBEL_SC_VULN && f.details && window.UBEL_SC_VULN.open(f.details)) return true;
    return false;
  }
  if (f.observation) return false;
  const d = f.details || {};
  const comp = CANON.inventory[invIndex.get(f.affected_component_id)] || {};
  // the server the finding is about: the one the component is, the one a tool is under, or the one whose record (details.app) the finding came from
  const parentOf = comp.parent_component_id != null ? CANON.inventory[invIndex.get(comp.parent_component_id)] : null;
  const app = comp.type === MCP_SERVER || comp.type === MCP_SKILL ? comp
    : comp.type === MCP_TOOL ? (parentOf && parentOf.type === MCP_TOOL && parentOf.parent_component_id != null ? CANON.inventory[invIndex.get(parentOf.parent_component_id)] : parentOf)
    : (d.app != null ? CANON.inventory.find(function (c) { return (c.type === MCP_SERVER || c.type === MCP_SKILL) && (c.details || {}).id === d.app; }) : null);
  const ev = Array.isArray(d.evidence) ? d.evidence : [];
  const fw = d.compliance && d.compliance.frameworks ? d.compliance.frameworks : [];
  const where = [
    [app && app.type === MCP_SKILL ? 'Skill' : 'Server', app ? mcInvLink(app.component_id) : null],
    ['Component', mcInvLink(f.affected_component_id, f.affected_component_name)],
    d.file ? ['File', escH(d.file)] : null,
    d.chunk_id && comp.type === MCP_CODE ? ['Chunk', mcInvLink(f.affected_component_id, d.chunk_id)] : null,
    d.line ? ['Line', escH(d.line)] : null,
    d.unit ? ['Definition', escH(d.unit)] : null,
  ].filter(Boolean);
  openModal('<div class="space-y-6"><div><div class="flex flex-wrap items-center gap-3 mb-2">' + cnSevBadge(f.severity) + cnTypeChip(f.type) + cnStatusCell(f)
    + (f.violate_policy ? '<span class="text-red-400 text-xs font-semibold">POLICY VIOLATION</span>' : '') + (f.confidence ? '<span class="text-[10px] uppercase text-neutral-500">confidence: ' + escH(f.confidence) + '</span>' : '') + '</div>'
    + '<h2 class="text-xl font-bold pr-8">' + escH(f.title) + '</h2><p class="mono text-[11px] text-neutral-500 break-all">' + escH(f.rule_id) + (d.cwe ? ' · ' + escH(d.cwe) : '') + '</p></div>'
    + mcSec('Where', mcBox(where.map(function (w) { return '<div class="flex justify-between gap-4 py-1 border-b border-neutral-800 last:border-0"><span class="text-neutral-500 text-xs">' + escH(w[0]) + '</span><span class="text-right mono text-xs text-neutral-200 break-all">' + w[1] + '</span></div>'; }).join('')))
    + (d.description ? mcSec('What was found', mcPara(d.description)) : '')
    + (ev.length ? mcSec('Evidence', '<ul class="bg-neutral-900 rounded-lg p-3 border border-neutral-800 mono text-[11px] text-neutral-300 space-y-1">' + ev.map(function (e) { return '<li class="break-all">' + escH(e) + '</li>'; }).join('') + '</ul>') : '')
    + (d.remediation ? mcSec('How to fix it', mcPara(d.remediation)) : '')
    + (fw.length ? mcSec('Compliance', mcBox(fw.map(function (x) { return '<div class="text-xs text-neutral-300"><span class="font-semibold">' + escH(x.name) + '</span>: ' + (x.controls || []).map(function (c) { return escH(c.id); }).join(', ') + '</div>'; }).join(''))) : '')
    + '</div>');
  return true;
}
function openFindingModal(index) {
  const f = allCanon[index]; if (!f) return;
  openMcpFinding(CANON.findings.indexOf(f));
}

function mcDetailsFacts(c) {
  const d = c.details || {};
  const skip = { description: 1, app: 1, application: 1, id: 1, name: 1, key: 1 };
  const rows = [];
  Object.keys(d).forEach(function (k) {
    const v = d[k];
    if (skip[k] || v === null || v === undefined || v === '' || typeof v === 'object') return;
    rows.push([k.replace(/_/g, ' '), v]);
  });
  return mcFacts(rows);
}
function mcNested(c, keys) {
  const d = c.details || {};
  return keys.filter(function (k) { return d[k] && typeof d[k] === 'object' && (Array.isArray(d[k]) ? d[k].length : Object.keys(d[k]).length); })
    .map(function (k) { return mcSec(k.replace(/_/g, ' '), mcBox('<pre class="mono text-[11px] text-neutral-300 whitespace-pre-wrap break-all">' + escH(JSON.stringify(d[k], null, 2)) + '</pre>')); }).join('');
}

function openMcpInventory(i) {
  const c = CANON.inventory[i];
  const d = c.details || {};
  const own = findingsOn.get(c.component_id) || [], seen = obsOn.get(c.component_id) || [];
  const kids = childrenOf.get(c.component_id) || [];
  const byType = {};
  kids.forEach(function (k) { const t = CANON.inventory[k].type; (byType[t] = byType[t] || []).push(k); });
  const parent = c.parent_component_id != null ? invIndex.get(c.parent_component_id) : undefined;
  const desc = d.description ? mcSec('Description', mcPara(d.description)) : '';
  const lines = c.type === MCP_CODE ? mcFacts([['File', d.file], ['Kind', d.type], ['Class', d.class], ['Name', d.name], ['Lines', d.startLine != null ? d.startLine + '–' + d.endLine : null], ['Language', d.language]]) : '';
  openModal('<div class="space-y-6"><div><div class="flex flex-wrap items-center gap-3 mb-2"><span class="text-[10px] uppercase font-bold text-neutral-300 border border-current px-2 py-0.5 rounded">' + escH(KIND_LABEL[c.type] || c.type) + '</span>'
    + cnPolicyCell(c.violate_policy) + '<span class="text-[10px] uppercase text-neutral-500">' + escH(c.status || '') + '</span></div>'
    + '<h2 class="text-xl font-bold pr-8 break-all">' + escH(c.component_name) + '</h2><p class="mono text-[11px] text-neutral-500 break-all">' + escH(c.component_id) + '</p></div>'
    + (parent !== undefined ? mcSec('Inside', mcBox(mcInvLink(c.parent_component_id))) : '')
    + desc + lines
    + (c.type === MCP_CODE ? '' : mcDetailsFacts(c))
    + mcNested(c, ['launch', 'remote', 'server_info', 'source', 'definitions', 'params', 'annotations', 'capabilities', 'listening', 'cmdline'])
    + (own.length ? mcSec('Findings (' + own.length + ')', mcFindingRows(own)) : '')
    + (!own.length ? mcSec('Findings', '<p class="text-xs text-neutral-500 italic">None.</p>') : '')
    + Object.keys(byType).map(function (t) { return mcSec((KIND_LABEL[t] || t) + 's (' + byType[t].length + ')', mcChildRows(byType[t])); }).join('')
    + (seen.length ? mcSec('Observations (' + seen.length + ')', mcFindingRows(seen)) : '')
    + '</div>');
  return true;
}

const FAMILY = {
  openFinding: openMcpFinding,
  openInventory: openMcpInventory,
  executive: null,   // server-rendered by the module (see canonical/html.js)
  compliance: function () { renderCompliance(); },
  diffs: function () { renderDiffs(); },
  bind: function () {},
};
