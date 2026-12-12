"""What a secret looks like.

Provider-specific patterns first (precise: a match is almost certainly real), then a
conservative generic rule that only fires on `NAME=value` assignments whose name says
it's a secret and whose value doesn't look like a placeholder.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterator

CRITICAL, HIGH, MEDIUM, LOW = "critical", "high", "medium", "low"
SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}


@dataclass(frozen=True)
class Detector:
    id: str
    name: str
    severity: str
    pattern: re.Pattern
    group: int = 0  # capture group holding the secret itself
    rotate: str = ""  # where to revoke/rotate it


def _d(id, name, severity, regex, group=0, rotate="", flags=0):
    return Detector(id, name, severity, re.compile(regex, flags), group, rotate)


DETECTORS: list[Detector] = [
    # --- private keys ---------------------------------------------------------
    _d("private-key", "Private key", CRITICAL,
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    # --- AI providers -------------------------------------------------------------
    _d("anthropic", "Anthropic API key", HIGH, r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{32,}",
       rotate="https://console.anthropic.com/settings/keys"),
    _d("openrouter", "OpenRouter API key", HIGH, r"\bsk-or-v1-[a-f0-9]{64}\b",
       rotate="https://openrouter.ai/settings/keys"),
    _d("openai", "OpenAI API key", HIGH,
       r"\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_\-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b",
       rotate="https://platform.openai.com/api-keys"),
    _d("groq", "Groq API key", HIGH, r"\bgsk_[A-Za-z0-9]{52}\b", rotate="https://console.groq.com/keys"),
    _d("xai", "xAI API key", HIGH, r"\bxai-[A-Za-z0-9]{70,90}\b", rotate="https://console.x.ai"),
    _d("perplexity", "Perplexity API key", HIGH, r"\bpplx-[A-Za-z0-9]{48}\b"),
    _d("huggingface", "Hugging Face token", HIGH, r"\bhf_[A-Za-z0-9]{34,40}\b",
       rotate="https://huggingface.co/settings/tokens"),
    _d("replicate", "Replicate API token", HIGH, r"\br8_[A-Za-z0-9]{37}\b"),
    # --- code hosting & package registries ----------------------------------------
    _d("github", "GitHub token", CRITICAL, r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{82}\b",
       rotate="https://github.com/settings/tokens"),
    _d("gitlab", "GitLab token", CRITICAL, r"\bglpat-[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_\-])"),
    _d("npm", "npm token", CRITICAL, r"\bnpm_[A-Za-z0-9]{36}\b", rotate="https://www.npmjs.com/settings/~/tokens"),
    _d("pypi", "PyPI token", CRITICAL, r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}",
       rotate="https://pypi.org/manage/account/token/"),
    # --- cloud ----------------------------------------------------------------------
    _d("aws-key-id", "AWS access key ID", HIGH, r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
       rotate="https://console.aws.amazon.com/iam/home#/security_credentials"),
    _d("aws-secret", "AWS secret access key", CRITICAL,
       r"(?i)aws_?secret_?access_?key[\"']?\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", group=1,
       rotate="https://console.aws.amazon.com/iam/home#/security_credentials"),
    _d("google-api", "Google API key", HIGH, r"\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])",
       rotate="https://console.cloud.google.com/apis/credentials"),
    _d("google-refresh", "Google OAuth refresh token", HIGH, r"\b1//0[A-Za-z0-9_\-]{30,}"),
    _d("digitalocean", "DigitalOcean token", CRITICAL, r"\bdo[po]_v1_[a-f0-9]{64}\b"),
    _d("supabase", "Supabase secret", CRITICAL, r"\bsbp_[a-f0-9]{40}\b|\bsb_secret_[A-Za-z0-9_\-]{20,}"),
    # --- payments & messaging -------------------------------------------------------
    _d("stripe-live", "Stripe live secret key", CRITICAL, r"\b[sr]k_live_[A-Za-z0-9]{24,}\b",
       rotate="https://dashboard.stripe.com/apikeys"),
    _d("stripe-test", "Stripe test key", LOW, r"\b[sr]k_test_[A-Za-z0-9]{24,}\b"),
    _d("slack-token", "Slack token", HIGH, r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    _d("slack-webhook", "Slack webhook", MEDIUM, r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
    _d("discord-webhook", "Discord webhook", MEDIUM,
       r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{40,}"),
    _d("telegram", "Telegram bot token", HIGH, r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}(?![A-Za-z0-9_\-])"),
    _d("sendgrid", "SendGrid API key", HIGH, r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])"),
    _d("twilio", "Twilio API key", HIGH, r"\bSK[0-9a-f]{32}\b"),
    _d("mailgun", "Mailgun API key", HIGH, r"\bkey-[a-f0-9]{32}\b"),
    _d("linear", "Linear API key", MEDIUM, r"\blin_api_[A-Za-z0-9]{40}\b"),
    _d("notion", "Notion token", MEDIUM, r"\b(?:secret_|ntn_)[A-Za-z0-9]{43,}\b"),
    _d("shopify", "Shopify token", HIGH, r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    # --- connection strings -----------------------------------------------------------
    _d("db-url", "Database URL with password", HIGH,
       r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^:\s/@'\"]+:([^@\s/'\"]{4,})@[^\s'\"]+",
       group=1),
]

GENERIC = _d(
    "generic", "Secret assignment", MEDIUM,
    r"(?i)(?:^|[\s;'\"{,]|export\s+)((?:[A-Z][A-Z0-9_]*)?(?:API_?KEY|SECRET(?:_?KEY)?|_TOKEN|AUTH_?TOKEN|ACCESS_?KEY|PASSWORD|PASSWD|PRIVATE_?KEY))"
    r"[\"']?\s*[=:]\s*[\"']?([^\s\"'#,}()\[\];]{12,})(?![(\[.])", group=2)

_PLACEHOLDER = re.compile(
    r"^(?:x{4,}|\*{3,}|\.{3,}|<.*>|\{\{.*\}\}|\$.*|%.*%|your[_-].*|.*example.*|.*placeholder.*|change[_-]?me.*|"
    r"dummy.*|fake.*|test.*|sample.*|todo|none|null|true|false|redacted.*|\[redacted\].*|secret|password)$", re.I)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def looks_like_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'")
    if _PLACEHOLDER.match(v) or v.startswith(("/", "~", "./", "http://localhost", "file:")):
        return True
    if len(set(v)) <= 3 or entropy(v) < 3.0:
        return True
    has_alpha, has_digit = any(c.isalpha() for c in v), any(c.isdigit() for c in v)
    return not (has_alpha and has_digit)


def mask(secret: str) -> str:
    """Show just enough to recognise a key, never enough to use it."""
    if len(secret) <= 8:
        return "•" * 6
    head = 7 if secret.startswith(("sk-", "ghp_", "gho_", "hf_", "npm_", "AKIA", "AIza", "xox", "glpat")) else 4
    head = min(head, len(secret) // 3)
    return secret[:head] + "•" * 6 + secret[-2:]


@dataclass(frozen=True)
class Match:
    detector: Detector
    secret: str
    start: int
    end: int


def find(text: str, generic: bool = True) -> Iterator[Match]:
    """All non-overlapping secrets in `text`, specific detectors taking precedence."""
    taken: list[tuple[int, int]] = []

    def free(a, b):
        return all(b <= s or a >= e for s, e in taken)

    for det in DETECTORS:
        for m in det.pattern.finditer(text):
            a, b = m.span(det.group)
            secret = m.group(det.group)
            if det.id == "db-url" and looks_like_placeholder(secret):
                continue
            if free(a, b):
                taken.append((a, b))
                yield Match(det, secret, a, b)
    if generic:
        for m in GENERIC.pattern.finditer(text):
            a, b = m.span(2)
            secret = m.group(2)
            if free(a, b) and not looks_like_placeholder(secret):
                taken.append((a, b))
                yield Match(GENERIC, secret, a, b)
