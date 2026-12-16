"""Self-contained, enterprise-style HTML software audit report generator for aicode."""

from __future__ import annotations

import html
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from aicode import __version__
from aicode.models import Category, Finding, ScanResult, Severity

_REPORT_CSS = """
:root {
  --bg: #f1f5f9;
  --surface: #ffffff;
  --surface-subtle: #f8fafc;
  --surface-hover: #f1f5f9;
  --code-bg: #0f172a;
  --code-gutter: #1e293b;
  --code-text: #e2e8f0;
  --border: #dce3ec;
  --border-strong: #cbd5e1;
  --text: #0f172a;
  --text-secondary: #334155;
  --text-muted: #64748b;
  --navy: #0f2942;
  --accent: #1d4ed8;
  --accent-soft: #eff6ff;
  --accent-border: #bfdbfe;
  --critical: #b91c1c;
  --critical-bg: #fef2f2;
  --critical-border: #fecaca;
  --high: #c2410c;
  --high-bg: #fff7ed;
  --high-border: #fed7aa;
  --medium: #a16207;
  --medium-bg: #fefce8;
  --medium-border: #fde047;
  --low: #0369a1;
  --low-bg: #f0f9ff;
  --low-border: #bae6fd;
  --info: #3730a3;
  --info-bg: #eef2ff;
  --info-border: #c7d2fe;
  --success: #15803d;
  --success-bg: #f0fdf4;
  --success-border: #bbf7d0;
  --warn-bg: #fffbeb;
  --warn-border: #fcd34d;
  --warn-text: #92400e;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem 1.25rem 3.5rem;
  font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.container { max-width: 1180px; margin: 0 auto; }
.report-header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-top: 5px solid var(--navy);
  border-radius: 10px;
  padding: 1.5rem 1.75rem;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
}
.header-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 1rem;
  margin-bottom: 1.1rem;
}
.eyebrow {
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  color: var(--accent);
  margin-bottom: 0.25rem;
}
h1 { margin: 0; font-size: 1.65rem; font-weight: 700; color: var(--navy); letter-spacing: -0.01em; }
.project-subtitle { margin: 0.2rem 0 0; font-size: 0.94rem; color: var(--text-secondary); font-weight: 500; }
.header-badges { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
.version-tag {
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--navy);
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  border-radius: 6px;
  padding: 0.28rem 0.65rem;
}
.mode-tag {
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--text-secondary);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0.28rem 0.65rem;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 0.85rem 1.25rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
  font-size: 0.86rem;
}
.meta-item { min-width: 0; }
.meta-label {
  display: block;
  font-size: 0.7rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  margin-bottom: 0.15rem;
}
.meta-value { color: var(--text); font-weight: 500; word-break: break-word; }
.meta-value code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.81rem;
  background: var(--surface-subtle);
  padding: 0.12rem 0.4rem;
  border-radius: 4px;
  border: 1px solid var(--border);
}
.warning-banner {
  background: var(--warn-bg);
  border: 1px solid var(--warn-border);
  border-left: 4px solid #d97706;
  color: var(--warn-text);
  border-radius: 8px;
  padding: 0.9rem 1.15rem;
  margin-top: 1rem;
  font-size: 0.88rem;
}
.warning-banner ul { margin: 0.35rem 0 0 1.2rem; padding: 0; }
.section-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin: 1.75rem 0 0.7rem;
}
.section-title {
  font-size: 0.84rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--navy);
  margin: 0;
}
.section-note { font-size: 0.8rem; color: var(--text-muted); }
.summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
  gap: 0.75rem;
}
.stat-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.95rem 1.05rem;
  text-align: left;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}
button.stat-card { cursor: pointer; font-family: inherit; width: 100%; }
button.stat-card:hover { border-color: var(--accent); background: var(--surface-subtle); }
button.stat-card.active { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(29, 78, 216, 0.18); }
.stat-label {
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}
.stat-value {
  font-size: 1.7rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  margin-top: 0.2rem;
  color: var(--navy);
}
.stat-sub { font-size: 0.76rem; color: var(--text-muted); margin-top: 0.15rem; }
.stat-critical { border-top: 3px solid var(--critical); }
.stat-high { border-top: 3px solid var(--high); }
.stat-medium { border-top: 3px solid var(--medium); }
.stat-low { border-top: 3px solid var(--low); }
.stat-info { border-top: 3px solid var(--info); }
.stat-total { border-top: 3px solid var(--navy); }
.dist-bar {
  display: flex;
  height: 8px;
  border-radius: 999px;
  overflow: hidden;
  background: var(--border);
  margin: 0.85rem 0 0.75rem;
}
.dist-seg { height: 100%; }
.summary-meta-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.75rem;
}
.category-bar { display: flex; flex-wrap: wrap; gap: 0.5rem; }
.cat-chip {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0.35rem 0.7rem;
  font-size: 0.82rem;
  color: var(--text-secondary);
  font-variant-numeric: tabular-nums;
  cursor: pointer;
  font-family: inherit;
}
.cat-chip:hover { border-color: var(--accent); background: var(--surface-subtle); }
.cat-chip.active { border-color: var(--accent); background: var(--accent-soft); color: var(--navy); }
.cat-chip strong { color: var(--navy); margin-left: 0.25rem; }
.fix-kpi-strip { display: flex; flex-wrap: wrap; gap: 0.5rem; }
.kpi-pill {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0.35rem 0.7rem;
  font-size: 0.81rem;
  color: var(--text-secondary);
  font-variant-numeric: tabular-nums;
}
.kpi-pill strong { color: var(--navy); }
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem 1.25rem;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
}
.table-wrap { overflow-x: auto; }
table.audit-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
  font-variant-numeric: tabular-nums;
}
.audit-table th, .audit-table td {
  text-align: left;
  padding: 0.6rem 0.75rem;
  border-bottom: 1px solid var(--border);
}
.audit-table th {
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  background: var(--surface-subtle);
}
.audit-table tbody tr:hover { background: var(--surface-subtle); }
.audit-table tr:last-child td { border-bottom: none; }
.file-filter-btn {
  background: none;
  border: none;
  padding: 0;
  color: var(--accent);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.83rem;
  font-weight: 600;
  cursor: pointer;
  text-align: left;
}
.file-filter-btn:hover { text-decoration: underline; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.6rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.8rem 1rem;
  margin-bottom: 1rem;
  position: sticky;
  top: 0.5rem;
  z-index: 10;
  box-shadow: 0 2px 6px rgba(15, 23, 42, 0.05);
}
.toolbar input, .toolbar select {
  background: var(--surface-subtle);
  color: var(--text);
  border: 1px solid var(--border-strong);
  border-radius: 6px;
  padding: 0.45rem 0.68rem;
  font-size: 0.85rem;
  font-family: inherit;
}
.toolbar input { flex: 1 1 220px; min-width: 190px; }
.toolbar button {
  background: var(--surface);
  color: var(--text-secondary);
  border: 1px solid var(--border-strong);
  border-radius: 6px;
  padding: 0.44rem 0.72rem;
  font-size: 0.82rem;
  font-weight: 600;
  cursor: pointer;
  font-family: inherit;
}
.toolbar button:hover { background: var(--surface-subtle); color: var(--navy); border-color: var(--accent); }
.active-file-chip {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  color: var(--navy);
  font-size: 0.8rem;
  font-weight: 600;
  padding: 0.25rem 0.6rem;
  border-radius: 999px;
}
.visible-count {
  font-size: 0.82rem;
  color: var(--text-muted);
  margin-left: auto;
  font-variant-numeric: tabular-nums;
}
.finding-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 4px solid var(--border-strong);
  border-radius: 8px;
  margin-bottom: 0.85rem;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
  break-inside: avoid;
  max-width: 100%;
  overflow: hidden;
}
.sev-critical { border-left-color: var(--critical); }
.sev-high { border-left-color: var(--high); }
.sev-medium { border-left-color: var(--medium); }
.sev-low { border-left-color: var(--low); }
.sev-info { border-left-color: var(--info); }
.finding-details > summary {
  list-style: none;
  cursor: pointer;
  padding: 0.95rem 1.2rem;
}
.finding-details > summary::-webkit-details-marker { display: none; }
.finding-summary-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 0.5rem 1rem;
}
.finding-title-group { display: flex; align-items: baseline; flex-wrap: wrap; gap: 0.45rem; }
.finding-index { font-size: 0.82rem; font-weight: 700; color: var(--text-muted); font-variant-numeric: tabular-nums; }
.rule-id-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.82rem;
  font-weight: 700;
  color: var(--navy);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.08rem 0.4rem;
}
.rule-title { font-size: 0.98rem; font-weight: 600; color: var(--text); }
.location-wrap { display: inline-flex; align-items: center; gap: 0.35rem; }
.location {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.79rem;
  color: var(--text-secondary);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  padding: 0.16rem 0.48rem;
  border-radius: 4px;
}
.copy-btn {
  background: var(--surface);
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: 4px;
  padding: 0.14rem 0.45rem;
  font-size: 0.72rem;
  font-weight: 600;
  cursor: pointer;
}
.copy-btn:hover { color: var(--navy); border-color: var(--accent); }
.badge-row { display: flex; align-items: center; flex-wrap: wrap; gap: 0.4rem; margin-top: 0.5rem; }
.pill {
  display: inline-block;
  font-size: 0.69rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  padding: 0.15rem 0.5rem;
  border-radius: 4px;
  border: 1px solid transparent;
}
.sev-pill-critical { background: var(--critical-bg); color: var(--critical); border-color: var(--critical-border); }
.sev-pill-high { background: var(--high-bg); color: var(--high); border-color: var(--high-border); }
.sev-pill-medium { background: var(--medium-bg); color: var(--medium); border-color: var(--medium-border); }
.sev-pill-low { background: var(--low-bg); color: var(--low); border-color: var(--low-border); }
.sev-pill-info { background: var(--info-bg); color: var(--info); border-color: var(--info-border); }
.cat-pill { background: var(--surface-subtle); color: var(--text-secondary); border-color: var(--border); }
.conf-pill { background: var(--accent-soft); color: var(--navy); border-color: var(--accent-border); text-transform: none; }
.badge-fixable { background: var(--low-bg); color: var(--low); border-color: var(--low-border); }
.badge-fixed { background: var(--success-bg); color: var(--success); border-color: var(--success-border); }
.badge-manual { background: var(--surface-subtle); color: var(--text-muted); border-color: var(--border); }
.finding-body {
  padding: 0 1.2rem 1.1rem;
  border-top: 1px solid var(--border);
  min-width: 0;
}
.message { margin: 0.8rem 0 0.65rem; color: var(--text); font-size: 0.94rem; font-weight: 500; }
.snippet-wrap { margin-top: 0.55rem; min-width: 0; max-width: 100%; }
.snippet-label {
  font-size: 0.7rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  margin-bottom: 0.25rem;
}
.snippet-box {
  display: flex;
  max-width: 100%;
  background: var(--code-bg);
  color: var(--code-text);
  border-radius: 6px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.83rem;
}
.snippet-line-no {
  background: var(--code-gutter);
  color: #94a3b8;
  padding: 0.68rem 0.7rem;
  user-select: none;
  border-right: 1px solid #334155;
  text-align: right;
  min-width: 3.1rem;
  flex-shrink: 0;
}
.snippet-code { margin: 0; padding: 0.68rem 0.9rem; white-space: pre; flex: 1; min-width: 0; overflow-x: auto; }
.evidence-box {
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  border-radius: 6px;
  padding: 0.75rem 0.95rem;
  margin-top: 0.75rem;
}
.box-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.4rem;
  margin-bottom: 0.45rem;
  font-size: 0.74rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--navy);
}
.kv-grid {
  display: grid;
  grid-template-columns: 145px 1fr;
  gap: 0.35rem 0.85rem;
  font-size: 0.87rem;
}
.kv-key { font-weight: 600; color: var(--text); }
.kv-val { color: var(--text-secondary); word-break: break-word; }
.kv-val code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.81rem;
  background: var(--surface);
  border: 1px solid var(--border);
  padding: 0.08rem 0.35rem;
  border-radius: 4px;
}
.guidance-box {
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0.8rem 0.95rem;
  margin-top: 0.75rem;
}
.source-tag {
  font-size: 0.72rem;
  font-weight: 600;
  text-transform: none;
  letter-spacing: normal;
  color: var(--text-secondary);
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.1rem 0.45rem;
}
.fallback-note { font-size: 0.78rem; color: var(--text-muted); margin-bottom: 0.45rem; }
.empty-state {
  background: var(--success-bg);
  border: 1px solid var(--success-border);
  color: var(--success);
  padding: 1.5rem;
  border-radius: 8px;
  text-align: center;
  font-weight: 600;
  margin-top: 1rem;
}
.report-footer {
  margin-top: 2rem;
  padding-top: 0.9rem;
  border-top: 1px solid var(--border);
  font-size: 0.8rem;
  color: var(--text-muted);
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 0.5rem;
}
@media (max-width: 720px) {
  body { padding: 1rem 0.75rem 2rem; }
  .toolbar { position: static; }
  .kv-grid { grid-template-columns: 1fr; }
}
@media print {
  body { background: #ffffff; padding: 0; }
  .toolbar, .copy-btn, .summary-note-interactive { display: none !important; }
  .finding-card, .report-header, .stat-card, .panel { box-shadow: none; }
  .finding-details > summary { padding-bottom: 0.6rem; }
}
"""

_REPORT_JS = """
const listEl = document.getElementById('findingsList');
const searchBox = document.getElementById('searchBox');
const sevFilter = document.getElementById('severityFilter');
const catFilter = document.getElementById('categoryFilter');
const confFilter = document.getElementById('confidenceFilter');
const statusFilter = document.getElementById('statusFilter');
const sortSelect = document.getElementById('sortBy');
const resetBtn = document.getElementById('resetFilters');
const expandAllBtn = document.getElementById('expandAllBtn');
const collapseAllBtn = document.getElementById('collapseAllBtn');
const visibleCount = document.getElementById('visibleCount');
const noMatchBanner = document.getElementById('noMatchBanner');
const activeFileChip = document.getElementById('activeFileChip');
const activeFileName = document.getElementById('activeFileName');
const clearFileBtn = document.getElementById('clearFileFilter');
const cards = Array.from(document.querySelectorAll('.finding-card'));
const sevCards = Array.from(document.querySelectorAll('[data-sev-card]'));
const catChips = Array.from(document.querySelectorAll('[data-cat-chip]'));
let activeFile = '';

function syncActiveHighlights() {
  for (const el of sevCards) {
    el.classList.toggle('active', sevFilter && sevFilter.value === el.dataset.sevCard);
  }
  for (const el of catChips) {
    el.classList.toggle('active', catFilter && catFilter.value === el.dataset.catChip);
  }
  if (activeFileChip && activeFileName) {
    activeFileChip.style.display = activeFile ? 'inline-flex' : 'none';
    activeFileName.textContent = activeFile ? `File: ${activeFile}` : '';
  }
}

function applySort() {
  if (!listEl || !sortSelect || cards.length === 0) return;
  const mode = sortSelect.value;
  const sorted = [...cards].sort((a, b) => {
    if (mode === 'file') {
      return a.dataset.file.localeCompare(b.dataset.file)
        || (Number(a.dataset.line) - Number(b.dataset.line))
        || (Number(b.dataset.sevRank) - Number(a.dataset.sevRank));
    }
    if (mode === 'rule') {
      return a.dataset.rule.localeCompare(b.dataset.rule)
        || a.dataset.file.localeCompare(b.dataset.file)
        || (Number(a.dataset.line) - Number(b.dataset.line));
    }
    return (Number(b.dataset.sevRank) - Number(a.dataset.sevRank))
      || a.dataset.file.localeCompare(b.dataset.file)
      || (Number(a.dataset.line) - Number(b.dataset.line));
  });
  for (const card of sorted) {
    listEl.insertBefore(card, noMatchBanner);
  }
}

function applyFilters() {
  if (!searchBox) return;
  const query = searchBox.value.trim().toLowerCase();
  const sev = sevFilter.value;
  const cat = catFilter.value;
  const conf = confFilter.value;
  const status = statusFilter.value;
  let shown = 0;

  for (const card of cards) {
    const matchSev = sev === 'all' || card.dataset.severity === sev;
    const matchCat = cat === 'all' || card.dataset.category === cat;
    const matchConf = conf === 'all' || card.dataset.confidence === conf;
    const matchStatus = status === 'all' || card.dataset.status === status;
    const matchFile = !activeFile || card.dataset.file === activeFile;
    const matchText = !query || (card.dataset.search || '').toLowerCase().includes(query);
    const visible = matchSev && matchCat && matchConf && matchStatus && matchFile && matchText;
    card.style.display = visible ? '' : 'none';
    if (visible) shown += 1;
  }

  if (visibleCount) {
    visibleCount.textContent = `Showing ${shown} of ${cards.length} findings`;
  }
  if (noMatchBanner && cards.length > 0) {
    noMatchBanner.style.display = shown === 0 ? '' : 'none';
  }
  syncActiveHighlights();
}

for (const el of sevCards) {
  el.addEventListener('click', () => {
    if (!sevFilter) return;
    const val = el.dataset.sevCard;
    sevFilter.value = sevFilter.value === val ? 'all' : val;
    applyFilters();
  });
}

for (const el of catChips) {
  el.addEventListener('click', () => {
    if (!catFilter) return;
    const val = el.dataset.catChip;
    catFilter.value = catFilter.value === val ? 'all' : val;
    applyFilters();
  });
}

for (const btn of document.querySelectorAll('.file-filter-btn')) {
  btn.addEventListener('click', () => {
    activeFile = btn.dataset.fileTarget || '';
    applyFilters();
    if (listEl) listEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
}

for (const btn of document.querySelectorAll('.copy-btn')) {
  btn.addEventListener('click', (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    const val = btn.dataset.copy || '';
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val).then(() => {
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = 'Copy'; }, 1200);
      }).catch(() => {});
    }
  });
}

if (clearFileBtn) {
  clearFileBtn.addEventListener('click', () => { activeFile = ''; applyFilters(); });
}
if (expandAllBtn) {
  expandAllBtn.addEventListener('click', () => {
    for (const d of document.querySelectorAll('.finding-details')) d.open = true;
  });
}
if (collapseAllBtn) {
  collapseAllBtn.addEventListener('click', () => {
    for (const d of document.querySelectorAll('.finding-details')) d.open = false;
  });
}
if (sortSelect) {
  sortSelect.addEventListener('change', () => { applySort(); applyFilters(); });
}
for (const el of [searchBox, sevFilter, catFilter, confFilter, statusFilter]) {
  if (el) el.addEventListener(el === searchBox ? 'input' : 'change', applyFilters);
}
if (resetBtn) {
  resetBtn.addEventListener('click', () => {
    searchBox.value = '';
    sevFilter.value = 'all';
    catFilter.value = 'all';
    confFilter.value = 'all';
    statusFilter.value = 'all';
    sortSelect.value = 'severity';
    activeFile = '';
    applySort();
    applyFilters();
  });
}
window.addEventListener('beforeprint', () => {
  for (const d of document.querySelectorAll('.finding-details')) d.open = true;
});
applyFilters();
"""


def _format_duration(ms: float) -> str:
    if ms < 1000.0:
        return f"{ms:.1f} ms"
    secs = ms / 1000.0
    if secs < 60.0:
        return f"{secs:.2f} s"
    mins = int(secs // 60)
    rem = secs - (mins * 60)
    return f"{mins}m {rem:.1f}s"


def _project_name(target_path: str) -> str:
    name = Path(target_path).name
    return name or target_path


def _mode_description(result: ScanResult) -> str:
    if result.explain_enabled and result.provider == "claude":
        return "Claude AI (minimal snippets only)"
    if result.explain_enabled and result.provider == "ollama":
        return "Ollama Local AI (100% offline)"
    if result.explain_enabled:
        return "Local Rule Guide (100% offline)"
    return "Static Rules Only (100% offline)"


def _source_badge(finding: Finding) -> tuple[str, str | None]:
    exp = finding.explanation
    if exp is None:
        return "", None
    if exp.source in {"claude", "ollama"}:
        title = exp.source.capitalize()
        return (f"{title} (cached)" if exp.cached else title), None
    if exp.source == "fallback":
        return "Local Fallback", exp.fallback_reason or "AI provider unavailable"
    return "Local Rule Guide", None


def _render_header(result: ScanResult, generated_at: str) -> str:
    project = html.escape(_project_name(result.target_path))
    mode_text = html.escape(_mode_description(result))
    duration_text = html.escape(_format_duration(result.duration_ms))

    ai_meta = ""
    if result.explain_enabled and result.provider in {"claude", "ollama"}:
        ai_meta = (
            '<div class="meta-item"><span class="meta-label">AI Telemetry</span>'
            f'<span class="meta-value">{result.ai_calls} API calls &bull; '
            f'{result.ai_cached} cached &bull; {result.ai_fallbacks} fallbacks</span></div>'
        )

    return f"""
    <header class="report-header">
      <div class="header-top">
        <div>
          <div class="eyebrow">Enterprise Software Security &amp; Quality Audit</div>
          <h1>aicode Audit Report</h1>
          <p class="project-subtitle">Project: <strong>{project}</strong></p>
        </div>
        <div class="header-badges">
          <span class="version-tag">aicode v{html.escape(__version__)}</span>
          <span class="mode-tag">{mode_text}</span>
        </div>
      </div>
      <div class="meta-grid">
        <div class="meta-item">
          <span class="meta-label">Target Directory</span>
          <span class="meta-value"><code>{html.escape(result.target_path)}</code></span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Scan Time (UTC)</span>
          <span class="meta-value">{generated_at}</span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Scan Coverage</span>
          <span class="meta-value">{result.files_scanned} scanned &bull; {result.files_skipped} skipped</span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Duration</span>
          <span class="meta-value">{duration_text}</span>
        </div>
        {ai_meta}
      </div>
    </header>
    """


def _render_warnings(result: ScanResult) -> str:
    if not result.errors:
        return ""
    items = "".join(f"<li>{html.escape(err)}</li>" for err in result.errors)
    return (
        '<div class="warning-banner">'
        f"<strong>Scan Notices ({len(result.errors)})</strong>"
        f"<ul>{items}</ul>"
        "</div>"
    )


def _fix_counts(result: ScanResult) -> tuple[int, int, int]:
    applied = sum(1 for f in result.findings if f.fixed)
    available = sum(1 for f in result.findings if f.fixable and not f.fixed)
    manual = sum(1 for f in result.findings if not f.fixable and not f.fixed)
    return applied, available, manual


def _render_summary(result: ScanResult) -> str:
    sev_counts = result.counts_by_severity()
    cat_counts = result.counts_by_category()
    total = len(result.findings)
    affected_files = len({f.file_path for f in result.findings})
    applied, available, manual = _fix_counts(result)

    cards = [
        '<div class="stat-card stat-total">'
        '<div class="stat-label">Total Findings</div>'
        f'<div class="stat-value">{total}</div>'
        f'<div class="stat-sub">{affected_files} of {result.files_scanned} files affected</div>'
        "</div>"
    ]
    for sev in Severity:
        key = sev.value
        cards.append(
            f'<button type="button" class="stat-card stat-{key}" data-sev-card="{key}">'
            f'<div class="stat-label">{sev.name.title()}</div>'
            f'<div class="stat-value" style="color:var(--{key})">{sev_counts[key]}</div>'
            '<div class="stat-sub">Click to filter</div>'
            "</button>"
        )

    bar_segs = "".join(
        f'<div class="dist-seg" style="width:{(sev_counts[sev.value] / total) * 100:.2f}%; '
        f'background:var(--{sev.value});" title="{sev.name.title()}: {sev_counts[sev.value]}"></div>'
        for sev in Severity
        if total > 0 and sev_counts[sev.value] > 0
    )

    cat_chips = "".join(
        f'<button type="button" class="cat-chip" data-cat-chip="{cat.value}">'
        f'{cat.value.title()}:<strong>{cat_counts[cat.value]}</strong></button>'
        for cat in Category
    )

    fix_pills = (
        '<div class="fix-kpi-strip">'
        f'<span class="kpi-pill">Applied fixes: <strong>{applied}</strong></span>'
        f'<span class="kpi-pill">Auto-fixable: <strong>{available}</strong></span>'
        f'<span class="kpi-pill">Manual review: <strong>{manual}</strong></span>'
        "</div>"
    )

    return (
        '<div class="section-head"><h2 class="section-title">Executive Summary</h2>'
        '<span class="section-note summary-note-interactive">Click any severity card or category to filter findings</span></div>'
        f'<section class="summary-grid">{"".join(cards)}</section>'
        f'<div class="dist-bar">{bar_segs}</div>'
        f'<div class="summary-meta-row"><div class="category-bar">{cat_chips}</div>{fix_pills}</div>'
    )


def _render_affected_files(result: ScanResult) -> str:
    if not result.findings:
        return ""
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for finding in result.findings:
        by_file[finding.file_path].append(finding)

    ranked_files = sorted(
        by_file.items(),
        key=lambda item: (-max(f.severity.rank for f in item[1]), -len(item[1]), item[0]),
    )
    rows: list[str] = []
    for file_path, items in ranked_files:
        top_sev = max(items, key=lambda f: f.severity.rank).severity
        crit_high = sum(1 for f in items if f.severity >= Severity.HIGH)
        fixable = sum(1 for f in items if f.fixable and not f.fixed)
        fixed = sum(1 for f in items if f.fixed)
        esc_path = html.escape(file_path, quote=True)
        rows.append(
            "<tr>"
            f'<td><button type="button" class="file-filter-btn" data-file-target="{esc_path}">{html.escape(file_path)}</button></td>'
            f"<td>{len(items)}</td>"
            f'<td><span class="pill sev-pill-{top_sev.value}">{top_sev.value.upper()}</span></td>'
            f"<td>{crit_high}</td>"
            f"<td>{fixable} fixable / {fixed} fixed</td>"
            "</tr>"
        )

    return (
        '<div class="section-head"><h2 class="section-title">Affected Files</h2>'
        f'<span class="section-note">{len(ranked_files)} file(s) with findings &bull; Click a file path to filter</span></div>'
        '<section class="panel table-wrap"><table class="audit-table">'
        "<thead><tr><th>File</th><th>Findings</th><th>Highest Severity</th><th>Critical / High</th><th>Auto-Fix Status</th></tr></thead>"
        f'<tbody>{"".join(rows)}</tbody></table></section>'
    )


def _render_fixes_section(result: ScanResult) -> str:
    applied, available, manual = _fix_counts(result)
    if not result.findings and not result.fixes:
        return ""

    summary_line = (
        f'<div class="fix-kpi-strip" style="margin-bottom:{0.85 if result.fixes else 0}rem;">'
        f'<span class="kpi-pill">Applied fixes: <strong>{applied}</strong></span>'
        f'<span class="kpi-pill">Available auto-fixes: <strong>{available}</strong></span>'
        f'<span class="kpi-pill">Manual interventions required: <strong>{manual}</strong></span>'
        "</div>"
    )

    table_html = ""
    if result.fixes:
        rows: list[str] = []
        for fix in result.fixes:
            status_cls = "badge-fixed" if fix.applied else "badge-fixable"
            status_lbl = "APPLIED" if fix.applied else "DRY-RUN PREVIEW"
            rows.append(
                "<tr>"
                f"<td><code>{html.escape(fix.file_path)}:{fix.line}</code></td>"
                f"<td><code>{html.escape(fix.rule_id)}</code></td>"
                f"<td>{html.escape(fix.description)}</td>"
                f'<td><span class="pill {status_cls}">{status_lbl}</span></td>'
                "</tr>"
            )
        table_html = (
            '<div class="table-wrap"><table class="audit-table">'
            "<thead><tr><th>Location</th><th>Rule</th><th>Action</th><th>Status</th></tr></thead>"
            f'<tbody>{"".join(rows)}</tbody></table></div>'
        )

    return (
        '<div class="section-head"><h2 class="section-title">Auto-Fix Summary</h2></div>'
        f'<section class="panel">{summary_line}{table_html}</section>'
    )


def _render_evidence(finding: Finding) -> str:
    if not finding.evidence:
        return ""
    rows: list[str] = []
    if finding.evidence.get("taint_origin"):
        rows.append(
            '<div class="kv-key">Taint Origin</div>'
            f'<div class="kv-val"><code>{html.escape(str(finding.evidence["taint_origin"]))}</code></div>'
        )
    if finding.evidence.get("sink"):
        rows.append(
            '<div class="kv-key">Target Sink</div>'
            f'<div class="kv-val"><code>{html.escape(str(finding.evidence["sink"]))}</code></div>'
        )
    if finding.evidence.get("correlated_rules"):
        corr = ", ".join(str(r) for r in finding.evidence["correlated_rules"])
        rows.append(
            '<div class="kv-key">Correlated Rules</div>'
            f'<div class="kv-val"><code>{html.escape(corr)}</code></div>'
        )
    for key, value in finding.evidence.items():
        if key in {"taint_origin", "sink", "correlated_rules"} or value is None:
            continue
        rows.append(
            f'<div class="kv-key">{html.escape(str(key).replace("_", " ").title())}</div>'
            f'<div class="kv-val">{html.escape(str(value))}</div>'
        )
    if not rows:
        return ""
    return (
        '<div class="evidence-box">'
        '<div class="box-head"><span>Technical Evidence</span></div>'
        f'<div class="kv-grid">{"".join(rows)}</div>'
        "</div>"
    )


def _render_guidance(finding: Finding) -> str:
    if finding.explanation is None:
        return ""
    exp = finding.explanation
    badge, fallback_reason = _source_badge(finding)
    note_html = (
        f'<div class="fallback-note">Fallback reason: {html.escape(fallback_reason)}</div>'
        if fallback_reason
        else ""
    )
    return f"""
    <div class="guidance-box">
      <div class="box-head">
        <span>Remediation Guidance</span>
        <span class="source-tag">{html.escape(badge)}</span>
      </div>
      {note_html}
      <div class="kv-grid">
        <div class="kv-key">Explanation</div>
        <div class="kv-val">{html.escape(exp.summary)}</div>
        <div class="kv-key">Why It Matters</div>
        <div class="kv-val">{html.escape(exp.impact)}</div>
        <div class="kv-key">How to Fix</div>
        <div class="kv-val">{html.escape(exp.fix)}</div>
      </div>
    </div>
    """


def _build_search_blob(finding: Finding) -> str:
    parts = [
        finding.rule_id,
        finding.rule_name,
        finding.file_path,
        finding.message,
        finding.snippet,
        finding.category.value,
        finding.severity.value,
        finding.confidence,
    ]
    if finding.evidence:
        parts.extend(str(v) for v in finding.evidence.values())
    if finding.explanation is not None:
        parts.extend([finding.explanation.summary, finding.explanation.impact, finding.explanation.fix])
    return html.escape(" ".join(p for p in parts if p), quote=True)


def _render_finding_card(idx: int, finding: Finding) -> str:
    sev = html.escape(finding.severity.value, quote=True)
    cat = html.escape(finding.category.value, quote=True)
    conf = html.escape(finding.confidence, quote=True)
    status = "fixed" if finding.fixed else ("fixable" if finding.fixable else "manual")
    loc_text = f"{finding.file_path}:{finding.line}:{finding.column}"

    status_badge = (
        '<span class="pill badge-fixed">FIXED</span>'
        if finding.fixed
        else (
            '<span class="pill badge-fixable">AUTO-FIXABLE</span>'
            if finding.fixable
            else '<span class="pill badge-manual">MANUAL REVIEW</span>'
        )
    )

    snippet_html = ""
    if finding.snippet:
        snippet_html = (
            '<div class="snippet-wrap">'
            '<div class="snippet-label">Source Snippet</div>'
            '<div class="snippet-box">'
            f'<span class="snippet-line-no">{finding.line}</span>'
            f'<pre class="snippet-code"><code>{html.escape(finding.snippet)}</code></pre>'
            "</div></div>"
        )

    return f"""
    <article class="finding-card sev-{sev}" data-severity="{sev}" data-sev-rank="{finding.severity.rank}" data-category="{cat}" data-confidence="{conf}" data-status="{status}" data-file="{html.escape(finding.file_path, quote=True)}" data-line="{finding.line}" data-rule="{html.escape(finding.rule_id, quote=True)}" data-search="{_build_search_blob(finding)}">
      <details class="finding-details" open>
        <summary>
          <div class="finding-summary-top">
            <div class="finding-title-group">
              <span class="finding-index">#{idx}</span>
              <code class="rule-id-code">{html.escape(finding.rule_id)}</code>
              <strong class="rule-title">{html.escape(finding.rule_name)}</strong>
            </div>
            <div class="location-wrap">
              <code class="location">{html.escape(loc_text)}</code>
              <button type="button" class="copy-btn" data-copy="{html.escape(loc_text, quote=True)}">Copy</button>
            </div>
          </div>
          <div class="badge-row">
            <span class="pill sev-pill-{sev}">{sev.upper()}</span>
            <span class="pill cat-pill">{cat}</span>
            <span class="pill conf-pill">Confidence: {conf}</span>
            {status_badge}
          </div>
        </summary>
        <div class="finding-body">
          <p class="message">{html.escape(finding.message)}</p>
          {snippet_html}
          {_render_evidence(finding)}
          {_render_guidance(finding)}
        </div>
      </details>
    </article>
    """


def _render_workspace(result: ScanResult) -> str:
    if not result.findings:
        return (
            '<div class="empty-state">'
            "No issues detected. Your scanned codebase passed all active checks."
            "</div>"
        )

    cards_html = "\n".join(
        _render_finding_card(idx, finding) for idx, finding in enumerate(result.findings, start=1)
    )
    return f"""
    <div class="section-head"><h2 class="section-title">Findings Workspace</h2></div>
    <section class="toolbar">
      <input id="searchBox" type="search" placeholder="Search by rule ID, file path, code, taint, or fix..." />
      <select id="severityFilter" aria-label="Filter by severity">
        <option value="all">All Severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
      <select id="categoryFilter" aria-label="Filter by category">
        <option value="all">All Categories</option>
        <option value="secret">Secret</option>
        <option value="security">Security</option>
        <option value="bug">Bug</option>
        <option value="performance">Performance</option>
        <option value="smell">Smell</option>
      </select>
      <select id="confidenceFilter" aria-label="Filter by confidence">
        <option value="all">All Confidence</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      <select id="statusFilter" aria-label="Filter by fix status">
        <option value="all">All Statuses</option>
        <option value="fixable">Auto-Fixable</option>
        <option value="fixed">Fixed</option>
        <option value="manual">Manual Review</option>
      </select>
      <select id="sortBy" aria-label="Sort findings">
        <option value="severity">Sort: Severity</option>
        <option value="file">Sort: File Path</option>
        <option value="rule">Sort: Rule ID</option>
      </select>
      <button id="expandAllBtn" type="button">Expand All</button>
      <button id="collapseAllBtn" type="button">Collapse All</button>
      <button id="resetFilters" type="button">Reset</button>
      <span id="activeFileChip" class="active-file-chip" style="display:none;">
        <span id="activeFileName"></span>
        <button id="clearFileFilter" type="button" style="padding:0 0.35rem; border:none; background:none;">&times;</button>
      </span>
      <span id="visibleCount" class="visible-count"></span>
    </section>
    <main id="findingsList">
      {cards_html}
      <div id="noMatchBanner" class="panel" style="display:none; text-align:center; color:var(--text-muted);">
        No findings match the current search or filter criteria.
      </div>
    </main>
    """


def format_html_report(result: ScanResult) -> str:
    """Render ScanResult into a standalone, enterprise-style, offline-safe HTML document."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>aicode Software Audit Report &mdash; {html.escape(_project_name(result.target_path))}</title>
  <style>{_REPORT_CSS}</style>
</head>
<body>
  <div class="container">
    {_render_header(result, generated_at)}
    {_render_warnings(result)}
    {_render_summary(result)}
    {_render_affected_files(result)}
    {_render_fixes_section(result)}
    {_render_workspace(result)}
    <footer class="report-footer">
      <span>Generated locally by <strong>aicode</strong> &mdash; deterministic rules detect, optional AI only explains.</span>
      <span>Self-contained offline audit report &bull; Print-ready (Ctrl/Cmd+P)</span>
    </footer>
  </div>
  <script>{_REPORT_JS}</script>
</body>
</html>
"""
