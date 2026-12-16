"""Self-contained, formal HTML software audit report generator for aicode."""

from __future__ import annotations

import html
from datetime import datetime, timezone

from aicode import __version__
from aicode.models import Category, Finding, ScanResult, Severity

_REPORT_CSS = """
:root {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --surface-subtle: #f8fafc;
  --code-bg: #0f172a;
  --code-text: #e2e8f0;
  --border: #dce3ec;
  --border-strong: #cbd5e1;
  --text: #0f172a;
  --text-secondary: #475569;
  --text-muted: #64748b;
  --accent: #1d4ed8;
  --critical: #dc2626;
  --critical-bg: #fef2f2;
  --critical-border: #fecaca;
  --high: #ea580c;
  --high-bg: #fff7ed;
  --high-border: #fed7aa;
  --medium: #b45309;
  --medium-bg: #fffbeb;
  --medium-border: #fde68a;
  --low: #0369a1;
  --low-bg: #f0f9ff;
  --low-border: #bae6fd;
  --info: #4338ca;
  --info-bg: #eef2ff;
  --info-border: #c7d2fe;
  --success: #15803d;
  --success-bg: #f0fdf4;
  --success-border: #bbf7d0;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem 1.5rem 3rem;
  font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.container { max-width: 1120px; margin: 0 auto; }
.report-header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-top: 4px solid var(--accent);
  border-radius: 8px;
  padding: 1.5rem 1.75rem;
  margin-bottom: 1.25rem;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
}
.header-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 1rem;
  margin-bottom: 1rem;
}
.eyebrow {
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--accent);
  margin-bottom: 0.25rem;
}
h1 { margin: 0; font-size: 1.55rem; font-weight: 700; color: var(--text); }
.version-tag {
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--text-secondary);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0.25rem 0.6rem;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 0.75rem 1.25rem;
  padding-top: 0.9rem;
  border-top: 1px solid var(--border);
  font-size: 0.86rem;
}
.meta-item { min-width: 0; }
.meta-label {
  display: block;
  font-size: 0.72rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
}
.meta-value {
  color: var(--text);
  font-weight: 500;
  word-break: break-word;
}
.meta-value code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.82rem;
  background: var(--surface-subtle);
  padding: 0.1rem 0.35rem;
  border-radius: 4px;
  border: 1px solid var(--border);
}
.section-title {
  font-size: 0.82rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-secondary);
  margin: 1.5rem 0 0.65rem;
}
.summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 0.75rem;
}
.stat-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.9rem 1rem;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
}
.stat-label {
  font-size: 0.74rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
}
.stat-value {
  font-size: 1.65rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  margin-top: 0.2rem;
}
.stat-critical { border-top: 3px solid var(--critical); }
.stat-high { border-top: 3px solid var(--high); }
.stat-medium { border-top: 3px solid var(--medium); }
.stat-low { border-top: 3px solid var(--low); }
.stat-info { border-top: 3px solid var(--info); }
.category-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.6rem;
  margin-top: 0.75rem;
}
.cat-chip {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0.35rem 0.7rem;
  font-size: 0.82rem;
  color: var(--text-secondary);
  font-variant-numeric: tabular-nums;
}
.cat-chip strong { color: var(--text); margin-left: 0.25rem; }
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem 1.25rem;
  margin-top: 1rem;
}
table.audit-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.86rem;
}
.audit-table th, .audit-table td {
  text-align: left;
  padding: 0.55rem 0.65rem;
  border-bottom: 1px solid var(--border);
}
.audit-table th {
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  background: var(--surface-subtle);
}
.audit-table tr:last-child td { border-bottom: none; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.65rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.75rem 1rem;
  margin-bottom: 1rem;
}
.toolbar input, .toolbar select {
  background: var(--surface-subtle);
  color: var(--text);
  border: 1px solid var(--border-strong);
  border-radius: 6px;
  padding: 0.45rem 0.7rem;
  font-size: 0.88rem;
}
.toolbar input { flex: 1; min-width: 220px; }
.toolbar button {
  background: var(--surface);
  color: var(--text-secondary);
  border: 1px solid var(--border-strong);
  border-radius: 6px;
  padding: 0.45rem 0.75rem;
  font-size: 0.84rem;
  font-weight: 600;
  cursor: pointer;
}
.toolbar button:hover { background: var(--surface-subtle); color: var(--text); }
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
  padding: 1.1rem 1.25rem;
  margin-bottom: 0.9rem;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
  break-inside: avoid;
}
.sev-critical { border-left-color: var(--critical); }
.sev-high { border-left-color: var(--high); }
.sev-medium { border-left-color: var(--medium); }
.sev-low { border-left-color: var(--low); }
.sev-info { border-left-color: var(--info); }
.card-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: 0.5rem 1rem;
}
.card-badges { display: flex; align-items: center; flex-wrap: wrap; gap: 0.4rem; }
.pill {
  display: inline-block;
  font-size: 0.7rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  padding: 0.16rem 0.52rem;
  border-radius: 4px;
  border: 1px solid transparent;
}
.sev-pill-critical { background: var(--critical-bg); color: var(--critical); border-color: var(--critical-border); }
.sev-pill-high { background: var(--high-bg); color: var(--high); border-color: var(--high-border); }
.sev-pill-medium { background: var(--medium-bg); color: var(--medium); border-color: var(--medium-border); }
.sev-pill-low { background: var(--low-bg); color: var(--low); border-color: var(--low-border); }
.sev-pill-info { background: var(--info-bg); color: var(--info); border-color: var(--info-border); }
.cat-pill { background: var(--surface-subtle); color: var(--text-secondary); border-color: var(--border); }
.badge-fixable { background: var(--low-bg); color: var(--low); border-color: var(--low-border); }
.badge-fixed { background: var(--success-bg); color: var(--success); border-color: var(--success-border); }
.rule-title { font-size: 0.98rem; font-weight: 600; color: var(--text); margin-left: 0.2rem; }
.location {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.8rem;
  color: var(--text-secondary);
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  padding: 0.18rem 0.5rem;
  border-radius: 4px;
}
.message { margin: 0.65rem 0 0.5rem; color: var(--text-secondary); font-size: 0.93rem; }
.snippet-wrap { margin-top: 0.55rem; }
.snippet-label {
  font-size: 0.7rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  margin-bottom: 0.2rem;
}
.snippet {
  background: var(--code-bg);
  color: var(--code-text);
  border-radius: 6px;
  padding: 0.7rem 0.9rem;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.84rem;
  margin: 0;
}
.guidance-box {
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0.85rem 1rem;
  margin-top: 0.8rem;
}
.guidance-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 0.55rem;
  font-size: 0.78rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--accent);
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
.guidance-grid {
  display: grid;
  grid-template-columns: 140px 1fr;
  gap: 0.4rem 0.9rem;
  font-size: 0.89rem;
}
.guidance-key { font-weight: 600; color: var(--text); }
.guidance-val { color: var(--text-secondary); }
.empty-state {
  background: var(--success-bg);
  border: 1px solid var(--success-border);
  color: var(--success);
  padding: 1.5rem;
  border-radius: 8px;
  text-align: center;
  font-weight: 600;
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
@media (max-width: 640px) {
  .guidance-grid { grid-template-columns: 1fr; }
}
@media print {
  body { background: #ffffff; padding: 0; }
  .toolbar { display: none !important; }
  .finding-card, .report-header, .stat-card, .panel { box-shadow: none; }
}
"""

_REPORT_JS = """
const searchBox = document.getElementById('searchBox');
const sevFilter = document.getElementById('severityFilter');
const catFilter = document.getElementById('categoryFilter');
const resetBtn = document.getElementById('resetFilters');
const visibleCount = document.getElementById('visibleCount');
const cards = Array.from(document.querySelectorAll('.finding-card'));
const noMatchBanner = document.getElementById('noMatchBanner');

function applyFilters() {
  const query = searchBox.value.trim().toLowerCase();
  const sev = sevFilter.value;
  const cat = catFilter.value;
  let shown = 0;

  for (const card of cards) {
    const matchSev = sev === 'all' || card.dataset.severity === sev;
    const matchCat = cat === 'all' || card.dataset.category === cat;
    const matchText = !query || card.textContent.toLowerCase().includes(query);
    const visible = matchSev && matchCat && matchText;
    card.style.display = visible ? '' : 'none';
    if (visible) shown += 1;
  }

  if (visibleCount) {
    visibleCount.textContent = `Showing ${shown} of ${cards.length} findings`;
  }
  if (noMatchBanner && cards.length > 0) {
    noMatchBanner.style.display = shown === 0 ? '' : 'none';
  }
}

searchBox.addEventListener('input', applyFilters);
sevFilter.addEventListener('change', applyFilters);
catFilter.addEventListener('change', applyFilters);
resetBtn.addEventListener('click', () => {
  searchBox.value = '';
  sevFilter.value = 'all';
  catFilter.value = 'all';
  applyFilters();
});
applyFilters();
"""


def _mode_description(result: ScanResult) -> str:
    if result.explain_enabled and result.provider == "claude":
        return "Claude AI (minimal snippets only)"
    if result.explain_enabled and result.provider == "ollama":
        return "Ollama Local AI (100% offline)"
    if result.explain_enabled:
        return "Local Rule Guide (100% offline)"
    return "Static Rules Only (100% offline)"


def _source_label(finding: Finding) -> str:
    exp = finding.explanation
    if exp is None:
        return ""
    if exp.source in {"claude", "ollama"}:
        title = exp.source.capitalize()
        return f"{title} (cached)" if exp.cached else title
    if exp.source == "fallback":
        return f"Local Fallback ({exp.fallback_reason or 'provider unavailable'})"
    return "Local Rule Guide"


def _render_header(result: ScanResult, generated_at: str) -> str:
    mode_text = html.escape(_mode_description(result))
    ai_meta = ""
    if result.explain_enabled and result.provider in {"claude", "ollama"}:
        ai_meta = (
            f'<div class="meta-item"><span class="meta-label">AI Usage</span>'
            f'<span class="meta-value">{result.ai_calls} calls &bull; '
            f'{result.ai_cached} cached &bull; {result.ai_fallbacks} fallbacks</span></div>'
        )
    return f"""
    <header class="report-header">
      <div class="header-top">
        <div>
          <div class="eyebrow">Software Security &amp; Quality Audit</div>
          <h1>aicode Audit Report</h1>
        </div>
        <span class="version-tag">aicode v{html.escape(__version__)}</span>
      </div>
      <div class="meta-grid">
        <div class="meta-item">
          <span class="meta-label">Target Path</span>
          <span class="meta-value"><code>{html.escape(result.target_path)}</code></span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Analysis Mode</span>
          <span class="meta-value">{mode_text}</span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Coverage &amp; Speed</span>
          <span class="meta-value">{result.files_scanned} scanned, {result.files_skipped} skipped &bull; {result.duration_ms:.1f} ms</span>
        </div>
        <div class="meta-item">
          <span class="meta-label">Generated</span>
          <span class="meta-value">{generated_at}</span>
        </div>
        {ai_meta}
      </div>
    </header>
    """


def _render_summary(result: ScanResult) -> str:
    sev_counts = result.counts_by_severity()
    cat_counts = result.counts_by_category()

    sev_cards = [
        f'<div class="stat-card"><div class="stat-label">Total Findings</div>'
        f'<div class="stat-value">{len(result.findings)}</div></div>'
    ]
    for sev in Severity:
        key = sev.value
        sev_cards.append(
            f'<div class="stat-card stat-{key}">'
            f'<div class="stat-label">{sev.name.title()}</div>'
            f'<div class="stat-value" style="color:var(--{key})">{sev_counts[key]}</div>'
            f"</div>"
        )

    cat_chips = [
        f'<span class="cat-chip">{cat.value.title()}:<strong>{cat_counts[cat.value]}</strong></span>'
        for cat in Category
    ]

    return (
        '<h2 class="section-title">Executive Summary</h2>'
        f'<section class="summary-grid">{"".join(sev_cards)}</section>'
        f'<div class="category-bar">{"".join(cat_chips)}</div>'
    )


def _render_fixes_section(result: ScanResult) -> str:
    if not result.fixes:
        return ""
    rows: list[str] = []
    for fix in result.fixes:
        status_cls = "badge-fixed" if fix.applied else "badge-fixable"
        status_lbl = "APPLIED" if fix.applied else "WOULD FIX"
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(fix.file_path)}:{fix.line}</code></td>"
            f"<td>{html.escape(fix.rule_id)}</td>"
            f"<td>{html.escape(fix.description)}</td>"
            f'<td><span class="pill {status_cls}">{status_lbl}</span></td>'
            "</tr>"
        )
    return (
        '<h2 class="section-title">Auto-Fix Summary</h2>'
        '<section class="panel"><table class="audit-table">'
        "<thead><tr><th>Location</th><th>Rule</th><th>Action</th><th>Status</th></tr></thead>"
        f'<tbody>{"".join(rows)}</tbody></table></section>'
    )


def _render_finding_card(idx: int, finding: Finding) -> str:
    sev = html.escape(finding.severity.value)
    cat = html.escape(finding.category.value)
    rule_id = html.escape(finding.rule_id)
    rule_name = html.escape(finding.rule_name)
    loc = html.escape(f"{finding.file_path}:{finding.line}:{finding.column}")
    msg = html.escape(finding.message)

    badges: list[str] = []
    if finding.fixed:
        badges.append('<span class="pill badge-fixed">FIXED</span>')
    elif finding.fixable:
        badges.append('<span class="pill badge-fixable">AUTO-FIXABLE</span>')

    snippet_html = ""
    if finding.snippet:
        snippet_html = (
            '<div class="snippet-wrap">'
            '<div class="snippet-label">Source Snippet</div>'
            f'<pre class="snippet"><code>{html.escape(finding.snippet)}</code></pre>'
            "</div>"
        )

    guidance_html = ""
    if finding.explanation is not None:
        exp = finding.explanation
        src_label = html.escape(_source_label(finding))
        guidance_html = f"""
        <div class="guidance-box">
          <div class="guidance-head">
            <span>Remediation Guidance</span>
            <span class="source-tag">{src_label}</span>
          </div>
          <div class="guidance-grid">
            <div class="guidance-key">Explanation</div>
            <div class="guidance-val">{html.escape(exp.summary)}</div>
            <div class="guidance-key">Why It Matters</div>
            <div class="guidance-val">{html.escape(exp.impact)}</div>
            <div class="guidance-key">How to Fix</div>
            <div class="guidance-val">{html.escape(exp.fix)}</div>
          </div>
        </div>
        """

    return f"""
    <article class="finding-card sev-{sev}" data-severity="{sev}" data-category="{cat}">
      <div class="card-top">
        <div class="card-badges">
          <span class="pill sev-pill-{sev}">{sev.upper()}</span>
          <span class="pill cat-pill">{cat}</span>
          {"".join(badges)}
          <strong class="rule-title">#{idx} {rule_id}: {rule_name}</strong>
        </div>
        <code class="location">{loc}</code>
      </div>
      <p class="message">{msg}</p>
      {snippet_html}
      {guidance_html}
    </article>
    """


def format_html_report(result: ScanResult) -> str:
    """Render ScanResult into a standalone, formal, offline-safe HTML document."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cards_html = "\n".join(
        _render_finding_card(idx, finding) for idx, finding in enumerate(result.findings, start=1)
    )
    findings_body = (
        cards_html
        if cards_html
        else '<div class="empty-state">No issues detected. Your scanned codebase looks clean!</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>aicode Software Audit Report</title>
  <style>{_REPORT_CSS}</style>
</head>
<body>
  <div class="container">
    {_render_header(result, generated_at)}
    {_render_summary(result)}
    {_render_fixes_section(result)}
    <h2 class="section-title">Detailed Findings</h2>
    <section class="toolbar">
      <input id="searchBox" type="search" placeholder="Search by rule ID, file path, or description..." />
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
      <button id="resetFilters" type="button">Reset</button>
      <span id="visibleCount" class="visible-count"></span>
    </section>
    <main id="findingsList">
      {findings_body}
      <div id="noMatchBanner" class="panel" style="display:none; text-align:center; color:var(--text-muted);">
        No findings match the current search or filter criteria.
      </div>
    </main>
    <footer class="report-footer">
      <span>Generated locally by <strong>aicode</strong> &mdash; static rules detect, optional AI only explains.</span>
      <span>Standalone offline HTML report</span>
    </footer>
  </div>
  <script>{_REPORT_JS}</script>
</body>
</html>
"""
