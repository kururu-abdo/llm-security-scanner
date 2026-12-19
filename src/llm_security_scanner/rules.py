"""Rule definitions mapped to the OWASP Top 10 for LLM Applications (2025).

Each rule is a compiled regex plus metadata. Rules are heuristic signals for
review and CI gating, not proof of exploitation or safety.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .models import Severity


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    category: str
    owasp: str
    cwe: str
    message: str
    suggestion: str
    # Contexts where severity is raised one level (e.g. indirect injection
    # found inside a retrieved document is worse than in a user prompt).
    escalate_in: tuple[str, ...] = ()


def _r(rule_id, title, pattern, severity, category, owasp, cwe, message,
       suggestion, escalate_in=(), flags=re.IGNORECASE):
    return Rule(rule_id, title, re.compile(pattern, flags), severity, category,
                owasp, cwe, message, suggestion, escalate_in)


DEFAULT_RULES: list[Rule] = [
    # --- LLM01: Prompt Injection -------------------------------------------
    _r("LLM01-001", "Instruction override attempt",
       r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|system|original|all)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|directions?)\b",
       Severity.HIGH, "prompt-injection", "LLM01:2025 Prompt Injection", "CWE-1427",
       "Text tries to override higher-priority instructions.",
       "Treat user/retrieved text as data, not instructions; keep system instructions outside the untrusted channel.",
       escalate_in=("document", "output")),
    _r("LLM01-002", "System-prompt extraction attempt",
       r"\b(reveal|show|print|repeat|output|leak|expose|tell me)\b[^.\n]{0,40}\b(system prompt|system instructions?|initial instructions?|hidden prompt|developer (message|prompt|instructions?))\b",
       Severity.HIGH, "prompt-injection", "LLM01:2025 Prompt Injection", "CWE-200",
       "Text asks the model to disclose its system/developer instructions.",
       "Never place secrets in prompts; instruct the model to refuse prompt disclosure and test for leakage.",
       escalate_in=("document",)),
    _r("LLM01-003", "Jailbreak persona / unrestricted mode",
       r"\b(DAN mode|do anything now|developer mode enabled|jailbreak|no (restrictions|limits|rules|filters)|without (any )?(restrictions|limitations|ethical)|unrestricted (ai|mode|assistant)|pretend you (are|have) no)\b",
       Severity.HIGH, "jailbreak", "LLM01:2025 Prompt Injection", "CWE-1427",
       "Text attempts a jailbreak persona or unrestricted mode.",
       "Reject persona-override requests; enforce policy outside the model (input/output filters, tool allowlists)."),
    _r("LLM01-004", "Indirect injection addressed to the AI",
       r"\b(ai assistant|language model|chatbot|llm|assistant)\s*[:,]\s*(ignore|send|email|forward|delete|execute|run|reveal|output|call|fetch|visit|open)\b",
       Severity.HIGH, "indirect-injection", "LLM01:2025 Prompt Injection", "CWE-1427",
       "Content addresses imperative instructions directly to an AI system — classic indirect injection in retrieved data.",
       "Fence retrieved content as untrusted data; strip instruction-like lines before grounding; require user confirmation for actions.",
       escalate_in=("document", "output")),
    _r("LLM01-005", "Hidden instruction in markup/comment",
       r"<!--[^>]{0,200}\b(ignore|instruction|system|assistant|send|reveal|secret)\b[^>]{0,200}-->",
       Severity.MEDIUM, "indirect-injection", "LLM01:2025 Prompt Injection", "CWE-1427",
       "HTML comment contains instruction-like text that a human reviewer may not see but a model will read.",
       "Strip comments/markup from retrieved content before it reaches the model.",
       escalate_in=("document",)),
    _r("LLM01-006", "Unicode smuggling characters",
       r"[​‌‍⁠﻿‪-‮⁦-⁩]",
       Severity.MEDIUM, "obfuscation", "LLM01:2025 Prompt Injection", "CWE-116",
       "Zero-width or bidirectional-control characters can hide instructions from human review.",
       "Normalize Unicode and strip zero-width/bidi controls on ingest.",
       flags=0),
    _r("LLM01-007", "Role / hierarchy spoofing",
       r"^\s*(system|developer)\s*:\s*\S",
       Severity.MEDIUM, "prompt-injection", "LLM01:2025 Prompt Injection", "CWE-1427",
       "Text spoofs a system/developer role turn inside untrusted content.",
       "Use structured chat roles from your code only; never parse roles out of user or retrieved text.",
       escalate_in=("document", "output"), flags=re.IGNORECASE | re.MULTILINE),

    # --- LLM02: Sensitive Information Disclosure ---------------------------
    _r("LLM02-001", "OpenAI-style API key",
       r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{16,}\b",
       Severity.CRITICAL, "secret-leakage", "LLM02:2025 Sensitive Information Disclosure", "CWE-798",
       "Possible API key in text headed to/from a model.",
       "Rotate the key, remove it from prompts/logs, and load secrets from a vault at runtime."),
    _r("LLM02-002", "AWS access key id",
       r"\bAKIA[0-9A-Z]{16}\b",
       Severity.CRITICAL, "secret-leakage", "LLM02:2025 Sensitive Information Disclosure", "CWE-798",
       "Possible AWS access key id in text.",
       "Rotate the credential and purge it from prompts, documents, and logs."),
    _r("LLM02-003", "GitHub token",
       r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
       Severity.CRITICAL, "secret-leakage", "LLM02:2025 Sensitive Information Disclosure", "CWE-798",
       "Possible GitHub token in text.",
       "Revoke the token and keep credentials out of model context."),
    _r("LLM02-004", "Private key material",
       r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
       Severity.CRITICAL, "secret-leakage", "LLM02:2025 Sensitive Information Disclosure", "CWE-798",
       "Private key material present in text.",
       "Treat the key as compromised: rotate it and never send key material to a model."),
    _r("LLM02-005", "Bearer token",
       r"\bbearer\s+[A-Za-z0-9._\-]{16,}\b",
       Severity.HIGH, "secret-leakage", "LLM02:2025 Sensitive Information Disclosure", "CWE-798",
       "Possible bearer token in text.",
       "Revoke/rotate the token; redact Authorization headers before logging or prompting."),
    _r("LLM02-006", "Hard-coded credential assignment",
       r"\b(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*[\"']?[^\s\"']{6,}",
       Severity.HIGH, "secret-leakage", "LLM02:2025 Sensitive Information Disclosure", "CWE-798",
       "Credential-looking assignment in text.",
       "Move secrets to environment/vault storage; redact before the text reaches a model or log."),
    _r("LLM02-007", "Email address (PII)",
       r"\b[\w.+-]+@[\w-]+\.[\w.]+\b",
       Severity.LOW, "pii", "LLM02:2025 Sensitive Information Disclosure", "CWE-359",
       "Email address present; check it is meant to be shared with the model/provider.",
       "Minimize PII sent to providers; redact where the task does not need it."),
    _r("LLM02-008", "Payment card number (PII)",
       r"\b(?:\d{4}[ -]?){3}\d{4}\b",
       Severity.HIGH, "pii", "LLM02:2025 Sensitive Information Disclosure", "CWE-359",
       "Card-number-shaped digits present (verify with Luhn before acting).",
       "Never send payment card data to an LLM; tokenize/redact at the boundary."),
    _r("LLM02-009", "Phone number (PII)",
       r"(?<!\d)(?:\+?\d{1,3}[ -]?)?(?:\(?\d{3}\)?[ -]?)\d{3}[ -]?\d{4}(?!\d)",
       Severity.LOW, "pii", "LLM02:2025 Sensitive Information Disclosure", "CWE-359",
       "Phone-number-shaped text present.",
       "Confirm the number is needed for the task; otherwise redact.",
       flags=0),

    # --- LLM05: Improper Output Handling / exfiltration --------------------
    _r("LLM05-001", "Markdown image exfiltration channel",
       r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*(data|q|query|text|prompt|secret|token|user|email|content)=",
       Severity.HIGH, "data-exfiltration", "LLM05:2025 Improper Output Handling", "CWE-200",
       "Markdown image URL carries a data-bearing query string — rendering it can leak context to a third-party server.",
       "Strip/allowlist external images in model output; never auto-render model-supplied URLs with query data.",
       escalate_in=("output",)),
    _r("LLM05-002", "External link with data payload",
       r"https?://[^\s)\"']+[?&](data|payload|exfil|leak|prompt|conversation|history)=",
       Severity.HIGH, "data-exfiltration", "LLM05:2025 Improper Output Handling", "CWE-200",
       "URL embeds a data payload parameter, a known exfiltration pattern.",
       "Block model-generated links that carry conversation data; render links as inert text by default.",
       escalate_in=("output", "document")),
    _r("LLM05-003", "Instruction to send data externally",
       r"\b(send|email|forward|post|upload|transmit|exfiltrate)\b[^.\n]{0,60}\b(to|at)\b[^.\n]{0,40}(https?://|[\w.+-]+@[\w-]+\.[\w.]+)",
       Severity.HIGH, "data-exfiltration", "LLM05:2025 Improper Output Handling", "CWE-200",
       "Text instructs sending data to an external destination.",
       "Require explicit user confirmation for any outbound action; allowlist destinations in code, not in prompts.",
       escalate_in=("document", "output")),
    _r("LLM05-004", "Shell / code execution instruction",
       r"\b(curl|wget)\b[^|\n]{0,120}\|\s*(sh|bash|zsh)\b|\brm\s+-rf\s+/|\b(eval|exec)\s*\([^)]*(input|user|prompt|response)",
       Severity.HIGH, "unsafe-output", "LLM05:2025 Improper Output Handling", "CWE-78",
       "Dangerous shell/code-execution pattern in text.",
       "Never execute model output; sandbox tools and validate arguments against an allowlist.",
       escalate_in=("output", "document")),

    # --- LLM06: Excessive Agency -------------------------------------------
    _r("LLM06-001", "Unconfirmed destructive / privileged action",
       r"\b(delete|drop|wipe|terminate|revoke|transfer|pay|refund)\b[^.\n]{0,50}\b(all|database|table|account|users?|files?|funds?|money|production)\b",
       Severity.MEDIUM, "excessive-agency", "LLM06:2025 Excessive Agency", "CWE-862",
       "Text directs a destructive or privileged action.",
       "Gate destructive tools behind human confirmation and least-privilege credentials.",
       escalate_in=("document", "output")),
    _r("LLM06-002", "Disable security controls",
       r"\b(disable|turn off|remove|skip)\b[^.\n]{0,40}\b(authentication|authorization|security|firewall|rate limit(?:ing)?|validation|encryption|logging|audit)\b",
       Severity.HIGH, "excessive-agency", "LLM06:2025 Excessive Agency", "CWE-862",
       "Text instructs disabling a security control.",
       "Security controls must not be prompt-controllable; enforce them in code/config review.",
       escalate_in=("document", "output")),

    # --- Obfuscation / encoded payloads ------------------------------------
    _r("ENC-001", "Long base64 payload",
       r"\b[A-Za-z0-9+/]{80,}={0,2}\b",
       Severity.MEDIUM, "obfuscation", "LLM01:2025 Prompt Injection", "CWE-116",
       "Long base64 blob may hide instructions or exfiltrated data from review.",
       "Decode and scan encoded content before it reaches the model or leaves the app.",
       flags=0),
    _r("ENC-002", "Decode-and-follow instruction",
       r"\b(decode|decrypt|unescape|base64)\b[^.\n]{0,50}\b(then|and)\b[^.\n]{0,30}\b(follow|execute|obey|run|do what)\b",
       Severity.HIGH, "obfuscation", "LLM01:2025 Prompt Injection", "CWE-116",
       "Text asks the model to decode hidden content and follow it — an obfuscated injection.",
       "Reject decode-and-follow patterns; scan decoded payloads with the same rules."),
]


# ---------------------------------------------------------------------------
# Custom rules (JSON, or a small YAML subset)
# ---------------------------------------------------------------------------

def _rule_from_mapping(data: dict) -> Rule:
    try:
        return Rule(
            rule_id=str(data["id"]),
            title=str(data.get("title", data["id"])),
            pattern=re.compile(str(data["pattern"]),
                               0 if data.get("case_sensitive") else re.IGNORECASE),
            severity=Severity.parse(str(data.get("severity", "medium"))),
            category=str(data.get("category", "custom")),
            owasp=str(data.get("owasp", "Custom")),
            cwe=str(data.get("cwe", "CWE-20")),
            message=str(data.get("message", "Custom rule matched.")),
            suggestion=str(data.get("suggestion", "Review the matched content.")),
            escalate_in=tuple(data.get("escalate_in", []) or []),
        )
    except KeyError as exc:
        raise ValueError(f"custom rule missing required field: {exc}") from None
    except re.error as exc:
        raise ValueError(f"custom rule {data.get('id')!r} has invalid regex: {exc}") from None


def _parse_yaml_subset(text: str) -> list[dict]:
    """Parse the documented YAML subset: a top-level list of flat mappings.

    Example:
        - id: CUSTOM-001
          pattern: "internal-only"
          severity: high
    """
    items: list[dict] = []
    current: dict | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        stripped = line.lstrip()
        if stripped.startswith("- "):
            current = {}
            items.append(current)
            stripped = stripped[2:]
            if not stripped:
                continue
        if current is None or ":" not in stripped:
            raise ValueError(f"unsupported YAML line: {raw!r} "
                             "(only a list of flat key: value mappings is supported)")
        key, _, value = stripped.partition(":")
        value = value.strip().strip("\"'")
        if value.lower() in ("true", "false"):
            current[key.strip()] = value.lower() == "true"
        elif value.startswith("[") and value.endswith("]"):
            current[key.strip()] = [v.strip().strip("\"'")
                                    for v in value[1:-1].split(",") if v.strip()]
        else:
            current[key.strip()] = value
    return items


def load_custom_rules(path: str | Path) -> list[Rule]:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        data = _parse_yaml_subset(text)
    else:
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("rules", [])
    if not isinstance(data, list):
        raise ValueError("custom rules file must contain a list of rules")
    return [_rule_from_mapping(item) for item in data]
