"""Detecting and masking literal credential material shared by checks and evidence.

This module is dependency-free (standard library only) so that
:func:`mcp_config_audit.models.make_finding` can redact every finding at the
single choke point through which all evidence flows.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

TOKEN_PREFIXES: tuple[str, ...] = (
    "sk-ant-",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AKIA",
    "ASIA",
    "AIza",
    "hf_",
    "npm_",
    "pypi-",
    "SG.",
    "sq0atp-",
)
MIN_RANDOM_LENGTH = 24
ENTROPY_THRESHOLD = 3.9

#: Characters a credential token may consist of; ``=`` appears in base64 padding.
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_+./=-]+")
#: A credential prefix starts a token: the character before it must not be
#: alphanumeric, so ``--token=ghp_...``, ``Bearer sk-...`` and ``xoxb-...``
#: alike are recognised wherever the token begins.
_PREFIXED_TOKEN = re.compile(
    "(?<![A-Za-z0-9])(" + "|".join(re.escape(prefix) for prefix in TOKEN_PREFIXES) + ")"
    r"[A-Za-z0-9_+./=-]{10,}"
)
#: An environment reference ($VAR, ${VAR} or %VAR%) anywhere in the value marks
#: it as a reference, not literal credential material.
_REFERENCE = re.compile(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%")
#: scheme://user:password@... — the userinfo part is credential material.
_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)((?:[^/@:\s]+(?::[^@/\s]*)?|:[^@/\s]+))@")


def shannon_entropy(text: str) -> float:
    """Shannon entropy of the string, in bits per character."""
    if not text:
        return 0.0
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in Counter(text).values())


def mask(value: str) -> str:
    """Evidence placeholder showing only that a literal was found and its length."""
    return f"<redacted literal, {len(value)} chars>"


def contains_reference(value: str) -> bool:
    """Whether the value embeds a $VAR/${VAR}/%VAR% environment reference."""
    return bool(_REFERENCE.search(value))


def secret_reason(value: str) -> str | None:
    """Return why the value looks like a secret, or None when it seems benign.

    A prefix match anywhere in the value counts (``--token=ghp_...``,
    ``Bearer sk-ant-...``); the entropy heuristic skips runs containing ``/``
    so ordinary filesystem paths are not reported.
    """
    if contains_reference(value):
        return None
    match = _PREFIXED_TOKEN.search(value)
    if match:
        for prefix in TOKEN_PREFIXES:
            if match.group(1) == prefix:
                return f"credential prefix {prefix!r}"
    for run in _TOKEN_RUN.findall(value):
        if "/" in run:
            continue
        if len(run) >= MIN_RANDOM_LENGTH and shannon_entropy(run) >= ENTROPY_THRESHOLD:
            return "high-entropy literal token"
    return None


def url_userinfo_reason(url: str) -> str | None:
    """Whether a URL carries credentials in its userinfo (``scheme://user:pass@``)."""
    if contains_reference(url):
        return None
    parsed = urlparse(url)
    if parsed.username or parsed.password:
        return "URL userinfo credential"
    return None


def redact(text: str) -> str:
    """Mask credential-looking substrings so evidence can be filed safely.

    URL userinfo, prefixed tokens and long high-entropy runs (filesystem paths
    excluded) are replaced with placeholders; plain text passes through.
    """
    if not text:
        return text
    replacements: list[tuple[int, int, str]] = []
    for match in _URL_USERINFO.finditer(text):
        replacements.append((match.start(2), match.end(2), "<redacted userinfo>"))
    for match in _PREFIXED_TOKEN.finditer(text):
        replacements.append((match.start(), match.end(), mask(match.group(0))))
    for match in _TOKEN_RUN.finditer(text):
        token = match.group(0)
        if "/" in token:
            continue
        if len(token) >= MIN_RANDOM_LENGTH and shannon_entropy(token) >= ENTROPY_THRESHOLD:
            replacements.append((match.start(), match.end(), mask(token)))
    return _splice(text, replacements)


def _splice(text: str, replacements: list[tuple[int, int, str]]) -> str:
    """Apply non-overlapping replacements, earlier-listed spans taking priority."""
    accepted: list[tuple[int, int, str]] = []
    for start, end, placeholder in replacements:
        if any(start < e and s < end for s, e, _ in accepted):
            continue
        accepted.append((start, end, placeholder))
    accepted.sort(reverse=True)
    for start, end, placeholder in accepted:
        text = text[:start] + placeholder + text[end:]
    return text
