"""Human and JSON report rendering."""
from __future__ import annotations

import json

from .models import ScanResult, Severity

_ICON = {Severity.CRITICAL: "⛔", Severity.HIGH: "🔴", Severity.MEDIUM: "🟠",
         Severity.LOW: "🟡", Severity.INFO: "🔵"}


def render_text(result: ScanResult, fail_on: Severity | None = None) -> str:
    lines: list[str] = []
    if not result.findings:
        lines.append("✅ No findings.")
    for f in result.findings:
        lines.append(
            f"{_ICON[f.severity]} [{f.severity.name}] {f.rule_id} {f.title}")
        lines.append(f"   {f.source}:{f.line}:{f.column}  ({f.owasp} · {f.cwe})")
        lines.append(f"   {f.message}")
        if f.snippet:
            lines.append(f"   > {f.snippet}")
        lines.append(f"   Fix: {f.suggestion}")
        lines.append(f"   fingerprint: {f.fingerprint}")
        lines.append("")
    summary = result.summary()
    lines.append(
        f"Scanned {result.files_scanned} file(s), {result.bytes_scanned} byte(s). "
        f"Findings: {len(result.findings)} "
        f"(critical={summary['critical']} high={summary['high']} "
        f"medium={summary['medium']} low={summary['low']} info={summary['info']})")
    if fail_on is not None and result.max_severity is not None:
        verdict = "FAIL" if result.max_severity.value >= fail_on.value else "PASS"
        lines.append(f"Gate (--fail-on {fail_on.name.lower()}): {verdict}")
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
