"""llm-security-scanner: heuristic security scanning for LLM inputs/outputs.

Library use:
    from llm_security_scanner import Scanner
    findings = Scanner().scan_text(user_prompt, context="prompt")
"""
from .models import Finding, ScanResult, Severity
from .redaction import redact
from .rules import DEFAULT_RULES, Rule, load_custom_rules
from .scanner import Scanner, apply_baseline, load_baseline, write_baseline

__version__ = "0.1.0"
__all__ = [
    "DEFAULT_RULES", "Finding", "Rule", "ScanResult", "Scanner", "Severity",
    "apply_baseline", "load_baseline", "load_custom_rules", "redact",
    "write_baseline", "__version__",
]
