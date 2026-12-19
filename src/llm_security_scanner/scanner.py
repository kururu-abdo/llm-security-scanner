"""Scanning engine: text, files, and directory trees."""
from __future__ import annotations

import json
from pathlib import Path

from .models import Finding, ScanResult, Severity
from .redaction import safe_snippet
from .rules import DEFAULT_RULES, Rule

TEXT_SUFFIXES = {
    ".txt", ".md", ".markdown", ".json", ".jsonl", ".yaml", ".yml", ".py",
    ".js", ".ts", ".tsx", ".jsx", ".html", ".xml", ".csv", ".log", ".env",
    ".prompt", ".jinja", ".jinja2", ".toml", ".ini", ".cfg",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 2_000_000
CONTEXTS = ("auto", "prompt", "document", "output")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


class Scanner:
    def __init__(self, rules: list[Rule] | None = None,
                 extra_rules: list[Rule] | None = None):
        self.rules = list(rules if rules is not None else DEFAULT_RULES)
        if extra_rules:
            self.rules.extend(extra_rules)

    def scan_text(self, text: str, source: str = "<stdin>",
                  context: str = "auto") -> list[Finding]:
        if context not in CONTEXTS:
            raise ValueError(f"context must be one of {CONTEXTS}")
        findings: list[Finding] = []
        lines = text.splitlines() or [""]
        for rule in self.rules:
            for match in rule.pattern.finditer(text):
                if rule.rule_id == "LLM02-008":  # card: confirm with Luhn
                    digits = "".join(c for c in match.group() if c.isdigit())
                    if not _luhn_ok(digits):
                        continue
                line_no = text.count("\n", 0, match.start()) + 1
                line_start = text.rfind("\n", 0, match.start()) + 1
                severity = rule.severity
                if context in rule.escalate_in:
                    severity = severity.bumped()
                findings.append(Finding(
                    rule_id=rule.rule_id, title=rule.title, severity=severity,
                    category=rule.category, owasp=rule.owasp, cwe=rule.cwe,
                    message=rule.message, suggestion=rule.suggestion,
                    source=source, line=line_no,
                    column=match.start() - line_start + 1,
                    snippet=safe_snippet(lines[line_no - 1]),
                    context=context,
                ))
        # One finding per rule per line: overlapping alternatives in a regex
        # should not double-report the same line.
        seen: set[tuple[str, int, str]] = set()
        unique: list[Finding] = []
        for finding in findings:
            key = (finding.rule_id, finding.line, finding.snippet)
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        unique.sort(key=lambda f: (-f.severity.value, f.source, f.line, f.rule_id))
        return unique

    def scan_paths(self, paths: list[str | Path], context: str = "auto",
                   recursive: bool = True) -> ScanResult:
        result = ScanResult()
        for raw in paths:
            path = Path(raw)
            if path.is_dir():
                files = sorted(
                    p for p in (path.rglob("*") if recursive else path.glob("*"))
                    if p.is_file()
                    and not (set(p.parts) & SKIP_DIRS)
                    and p.suffix.lower() in TEXT_SUFFIXES
                )
            elif path.is_file():
                files = [path]
            else:
                raise FileNotFoundError(f"no such file or directory: {path}")
            for file in files:
                data = file.read_bytes()[:MAX_FILE_BYTES]
                if b"\x00" in data[:4096]:
                    continue  # binary
                text = data.decode("utf-8", errors="replace")
                result.files_scanned += 1
                result.bytes_scanned += len(data)
                result.findings.extend(
                    self.scan_text(text, source=str(file), context=context))
        result.findings.sort(
            key=lambda f: (-f.severity.value, f.source, f.line, f.rule_id))
        return result


# ---------------------------------------------------------------------------
# Baseline / allowlist
# ---------------------------------------------------------------------------

def load_baseline(path: str | Path) -> set[str]:
    """Load accepted fingerprints (and/or rule ids) from a baseline file.

    Format: {"fingerprints": ["abc123..."], "rules": ["LLM02-007"]}
    A bare JSON list of fingerprints is also accepted.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return set(data)
    accepted = set(data.get("fingerprints", []))
    accepted.update(f"rule:{r}" for r in data.get("rules", []))
    return accepted


def apply_baseline(findings: list[Finding], baseline: set[str]) -> list[Finding]:
    return [f for f in findings
            if f.fingerprint not in baseline and f"rule:{f.rule_id}" not in baseline]


def write_baseline(findings: list[Finding], path: str | Path) -> None:
    payload = {
        "comment": "Accepted llm-security-scanner findings. Review before committing.",
        "fingerprints": sorted({f.fingerprint for f in findings}),
        "rules": [],
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
