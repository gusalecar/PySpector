"""Recover a repository's security contact from its checkout.

The contactability gate needs a channel to reach the owner before a finding is
pursued. This mines attributed emails from the places projects actually publish
them — ``security.txt``, ``SECURITY.md``, and package metadata — and the
effective security-policy URL. These travel to Satori as tags; Satori owns the
disclosure.

All parsing is local and best-effort; a repo with no channel is simply skipped
(and rechecked on a later pass), never reported without one.
"""
from __future__ import annotations

import re
from pathlib import Path

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# Addresses that are placeholders or non-deliverable — never a real contact.
_EMAIL_NOISE = (
    "example.com", "example.org", "test.com", "domain.com", "email.com",
    "yourdomain", "your-email", "your_email", "username", "user@", "noreply",
    "no-reply", "donotreply", "sentry.io", "wixpress.com",
)

# Files where a project publishes its security contact.
_SECURITY_TXT_PATHS = (
    "security.txt", ".well-known/security.txt",
    "docs/security.txt", "docs/.well-known/security.txt",
)
_SECURITY_POLICY_PATHS = (
    "SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", "Security.md", "security.md",
)
# Vendored trees whose contacts belong to a dependency, not this project.
_VENDORED = ("node_modules", "vendor", "third_party", "site-packages", "dist", "build")


def _clean(emails: list[str]) -> list[str]:
    out: list[str] = []
    for e in emails:
        low = e.lower()
        if any(n in low for n in _EMAIL_NOISE):
            continue
        if low not in out:
            out.append(low)
    return out


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _is_vendored(path: Path, root: Path) -> bool:
    rel = path.relative_to(root).parts
    return any(seg in _VENDORED for seg in rel)


def security_txt_emails(root: Path) -> list[str]:
    """Emails from a RFC 9116 security.txt `Contact:` field (mailto: or bare)."""
    emails: list[str] = []
    for rel in _SECURITY_TXT_PATHS:
        text = _read(root / rel)
        if not text:
            continue
        for line in text.splitlines():
            if line.strip().lower().startswith("contact:"):
                emails += _EMAIL_RE.findall(line)
    return _clean(emails)


def security_policy(root: Path) -> tuple[list[str], str | None]:
    """Emails and the path of the project's SECURITY policy, if any."""
    for rel in _SECURITY_POLICY_PATHS:
        p = root / rel
        text = _read(p)
        if text:
            return _clean(_EMAIL_RE.findall(text)), rel
    return [], None


def package_metadata_emails(root: Path) -> list[str]:
    """Author/maintainer emails declared in Python packaging metadata."""
    emails: list[str] = []
    for rel in ("pyproject.toml", "setup.cfg", "setup.py"):
        text = _read(root / rel)
        if not text:
            continue
        # author_email / maintainer_email = "x@y", and {email = "x@y"} tables.
        for m in re.finditer(r"(?:author|maintainer)[-_]?email\s*=\s*['\"]([^'\"]+)['\"]", text, re.I):
            emails += _EMAIL_RE.findall(m.group(1))
        for m in re.finditer(r"email\s*=\s*['\"]([^'\"]+)['\"]", text):
            emails += _EMAIL_RE.findall(m.group(1))
    return _clean(emails)


def mine_contact(checkout: Path) -> tuple[list[str], str | None]:
    """Return (contact_emails, security_policy_url_path) mined from a checkout.

    Emails are ordered by trust: security.txt, then SECURITY policy, then package
    metadata. The policy path is relative to the checkout (the caller turns it
    into a GitHub URL).
    """
    root = Path(checkout)
    emails: list[str] = []
    emails += security_txt_emails(root)
    policy_emails, policy_path = security_policy(root)
    emails += policy_emails
    emails += package_metadata_emails(root)
    return _clean(emails), policy_path
