"""Core data models for llm-security-scanner."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(Enum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(
                f"unknown severity {value!r}; expected one of "
                + ", ".join(s.name.lower() for s in cls)
            ) from None

    def bumped(self) -> "Severity":
        return Severity(min(self.value + 1, Severity.CRITICAL.value))


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    owasp: str
    cwe: str
    message: str
    suggestion: str
    source: str = "<stdin>"
    line: int = 1
    column: int = 1
    snippet: str = ""
    context: str = "auto"
    fingerprint: str = field(default="", init=False)

    def __post_init__(self) -> None:
        raw = f"{self.rule_id}|{self.source}|{self.snippet.strip().lower()}"
        self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name.lower()
        return data


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.value)

    def summary(self) -> dict[str, int]:
        counts = {s.name.lower(): 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.name.lower()] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "schema_version": "1.0",
            "tool": "llm-security-scanner",
            "files_scanned": self.files_scanned,
            "bytes_scanned": self.bytes_scanned,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }
