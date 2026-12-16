"""Finding deduplication and cross-rule correlation."""

from __future__ import annotations

from collections import defaultdict

from aicode.models import Finding

_TAINT_SUBSUMABLE_RULES = frozenset({"PY-SEC-001", "PY-SEC-002", "PY-SEC-003", "PY-SEC-005"})

_TAINT_SINK_TO_SEC: dict[str, set[str]] = {
    "eval()": {"PY-SEC-001"},
    "exec()": {"PY-SEC-001"},
    "os.system()": {"PY-SEC-002"},
    "os.popen()": {"PY-SEC-002"},
    "subprocess": {"PY-SEC-002"},
    "pickle.loads()": {"PY-SEC-003"},
    "cPickle.loads()": {"PY-SEC-003"},
    ".execute()": {"PY-SEC-005"},
    ".executemany()": {"PY-SEC-005"},
    ".executescript()": {"PY-SEC-005"},
    ".raw()": {"PY-SEC-005"},
}


def _matching_sec_rule_ids(taint_finding: Finding) -> set[str]:
    sink = str((taint_finding.evidence or {}).get("sink", ""))
    for prefix, rule_ids in _TAINT_SINK_TO_SEC.items():
        if sink.startswith(prefix):
            return rule_ids
    return _TAINT_SUBSUMABLE_RULES


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate identical findings and merge overlapping taint + sink findings on the same line."""
    # Step 1: exact (rule_id, file_path, line) deduplication keeping earliest column
    unique_by_loc: dict[tuple[str, str, int], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.line)
        existing = unique_by_loc.get(key)
        if existing is None or finding.column < existing.column:
            unique_by_loc[key] = finding

    # Step 2: correlate PY-TAINT-001 with overlapping non-fixable PY-SEC-* on the same (file, line)
    by_file_line: dict[tuple[str, int], list[Finding]] = defaultdict(list)
    for finding in unique_by_loc.values():
        by_file_line[(finding.file_path, finding.line)].append(finding)

    deduped: list[Finding] = []
    for group in by_file_line.values():
        taints = [f for f in group if f.rule_id == "PY-TAINT-001"]
        if not taints:
            deduped.extend(group)
            continue

        suppressed_sec_ids: set[str] = set()
        for taint in taints:
            expected_secs = _matching_sec_rule_ids(taint)
            matched = sorted(
                f.rule_id
                for f in group
                if f.rule_id in expected_secs
            )
            if matched:
                suppressed_sec_ids.update(matched)
                evidence = dict(taint.evidence or {})
                existing_corr = list(evidence.get("correlated_rules", []))
                evidence["correlated_rules"] = sorted(set(existing_corr) | set(matched))
                taint.evidence = evidence

        for finding in group:
            if finding.rule_id in suppressed_sec_ids:
                continue
            deduped.append(finding)

    return deduped
