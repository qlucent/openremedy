"""Secret and PII detection & redaction gate for prompts, patches, and telemetry logs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_PLACEHOLDER_VALUES = {
    "changeme",
    "replace_me",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your_token",
    "example",
    "dummy",
    "placeholder",
    "redacted",
    "none",
    "null",
    "true",
    "false",
    "test",
    "testing",
    "sample",
    "xxx",
    "xxxx",
}

# High-precision secret detectors: (label, compiled_regex, replacement_mode)
# replacement_mode: "full" replaces entire match; "group2" preserves group(1) key/prefix and redacts group(2)
_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        "full",
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
        "full",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        "full",
    ),
    (
        "GITLAB_TOKEN",
        re.compile(r"\bglpat-[A-Za-z0-9_\-]{16,}\b"),
        "full",
    ),
    (
        "SLACK_TOKEN",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
        "full",
    ),
    (
        "GCP_API_KEY",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "full",
    ),
    (
        "STRIPE_KEY",
        re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"),
        "full",
    ),
    (
        "OPENAI_API_KEY",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"),
        "full",
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        "full",
    ),
    (
        "DB_URL_SECRET",
        re.compile(r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s]+)(@)"),
        "db_url",
    ),
    (
        "GENERIC_SECRET",
        re.compile(
            r"""(?i)(\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|password|passwd|db_password)\b\s*[:=]\s*["'])([^"'\r\n]{8,})(["'])"""
        ),
        "quoted_assignment",
    ),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "users.noreply.github.com", "localhost")


@dataclass(slots=True)
class RedactionFinding:
    kind: str
    preview: str


@dataclass(slots=True)
class RedactionResult:
    redacted_text: str
    findings: list[RedactionFinding] = field(default_factory=list)

    @property
    def redaction_count(self) -> int:
        return len(self.findings)

    @property
    def finding_types(self) -> list[str]:
        return sorted({f.kind for f in self.findings})


class SecretRedactor:
    """Detects and redacts credentials, tokens, private keys, and optional PII."""

    def __init__(self, redact_pii: bool = True) -> None:
        self.redact_pii = redact_pii

    def scan(self, text: str) -> list[RedactionFinding]:
        return self.redact(text).findings

    def redact(self, text: str) -> RedactionResult:
        if not text:
            return RedactionResult(redacted_text=text)

        findings: list[RedactionFinding] = []
        current = text

        for kind, pattern, mode in _SECRET_RULES:
            if mode == "full":
                def _repl_full(match: re.Match[str], _kind: str = kind) -> str:
                    findings.append(RedactionFinding(kind=_kind, preview=_mask_preview(match.group(0))))
                    return f"[REDACTED:{_kind}]"

                current = pattern.sub(_repl_full, current)

            elif mode == "db_url":
                def _repl_db(match: re.Match[str], _kind: str = kind) -> str:
                    secret_val = match.group(2)
                    if _is_placeholder(secret_val):
                        return match.group(0)
                    findings.append(RedactionFinding(kind=_kind, preview=_mask_preview(secret_val)))
                    return f"{match.group(1)}[REDACTED:{_kind}]{match.group(3)}"

                current = pattern.sub(_repl_db, current)

            elif mode == "quoted_assignment":
                def _repl_assign(match: re.Match[str], _kind: str = kind) -> str:
                    secret_val = match.group(2)
                    if _is_placeholder(secret_val):
                        return match.group(0)
                    findings.append(RedactionFinding(kind=_kind, preview=_mask_preview(secret_val)))
                    return f"{match.group(1)}[REDACTED:{_kind}]{match.group(3)}"

                current = pattern.sub(_repl_assign, current)

        if self.redact_pii:
            def _repl_email(match: re.Match[str]) -> str:
                addr = match.group(0)
                domain = addr.rsplit("@", 1)[-1].lower()
                if any(domain == safe or domain.endswith(f".{safe}") for safe in _SAFE_EMAIL_DOMAINS):
                    return addr
                findings.append(RedactionFinding(kind="EMAIL", preview=_mask_preview(addr)))
                return "[REDACTED:EMAIL]"

            current = _EMAIL_RE.sub(_repl_email, current)

        return RedactionResult(redacted_text=current, findings=findings)


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    lower = stripped.lower()
    if lower in _PLACEHOLDER_VALUES:
        return True
    if stripped.startswith(("[REDACTED:", "${", "{{", "<", "$")):
        return True
    return len(set(lower)) <= 2  # e.g., "********" or "aaaaaaaa"


def _mask_preview(value: str) -> str:
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}...{value[-2:]}"
