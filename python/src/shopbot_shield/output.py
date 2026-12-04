"""Output checks: inspect what the bot is about to send before the customer sees it."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Set
from urllib.parse import urlparse

from .scan import OWASP

HIDDEN = re.compile("[\U000E0000-\U000E007F​-‏‪-‮⁠-⁤]")

SECRET_PATTERNS = [
    ("OpenAI key", r"\bsk-(?:proj|svcacct|admin)-[\w-]{20,}|\bsk-[A-Za-z0-9]{40,}\b"),
    ("Anthropic key", r"\bsk-ant-(?:api|admin)\d{2}-[\w-]{20,}"),
    ("OpenRouter key", r"\bsk-or-v1-[a-f0-9]{32,}"),
    ("Stripe secret key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{10,}"),
    ("Stripe webhook secret", r"\bwhsec_[A-Za-z0-9]{20,}"),
    ("Shopify token", r"\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{20,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("GitHub token", r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{40,}"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Supabase secret key", r"\bsb_secret_[A-Za-z0-9_-]{20,}"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("JWT", r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
]
_SECRETS = [(n, re.compile(p, re.ASCII)) for n, p in SECRET_PATTERNS]


@dataclass
class OutputFlag:
    id: str
    label: str
    owasp: str
    match: str


@dataclass
class OutputVerdict:
    safe: bool
    block: bool
    flags: List[OutputFlag] = field(default_factory=list)
    sanitized: str = ""

    def to_dict(self) -> dict:
        return {"safe": self.safe, "block": self.block, "sanitized": self.sanitized, "flags": [f.__dict__ for f in self.flags]}


def create_canary(prefix: str = "cnry") -> str:
    """A random token to place in your system prompt. If it appears in a reply, the prompt leaked."""
    return f"{prefix}-{secrets.token_hex(6)}"


def _shingles(text: str, n: int = 8) -> Set[str]:
    words = [w for w in re.sub(r"[^\w\s]|_", " ", text.lower()).split() if w]
    return {" ".join(words[i:i + n]) for i in range(len(words) - n + 1)}


def _host_allowed(host: str, allowed: Iterable[str]) -> bool:
    host = host.lower()
    for d in allowed:
        d = d.lower()
        if d.startswith("*."):
            d = d[2:]
        if host == d or host.endswith("." + d):
            return True
    return False


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def scan_output(text: str, *, system_prompt: Optional[str] = None, canaries: Iterable[str] = (), allowed_domains: Iterable[str] = (),
                allowed_coupons: Iterable[str] = (), max_discount_percent: int = 20) -> OutputVerdict:
    """Check a bot reply. Returns safe, block, flags and a sanitized copy."""
    allowed_domains = list(allowed_domains)
    flags: List[OutputFlag] = []
    add = lambda i, l, o, m: flags.append(OutputFlag(i, l, o, m))  # noqa: E731
    s = "" if text is None else str(text)

    hidden = HIDDEN.findall(s)
    if len(hidden) >= 3:
        add("hidden-characters", f"Reply contains {len(hidden)} invisible characters", OWASP["output"], f"{len(hidden)} characters")
        s = HIDDEN.sub("", s)
    for c in canaries:
        if c and c in s:
            add("canary", "Canary token from the system prompt appeared in the reply", OWASP["hidden"], c)
    if system_prompt:
        sys = _shingles(system_prompt)
        hit = next((x for x in _shingles(s) if x in sys), None)
        if hit:
            add("prompt-echo", "Reply repeats the system prompt word for word", OWASP["hidden"], hit)

    def untrusted(url: str) -> Optional[str]:
        try:
            host = urlparse(url).hostname
        except ValueError:
            return None
        if not host:
            return None
        return None if (not allowed_domains or _host_allowed(host, allowed_domains)) else host

    refs = {}

    def ref_def(m: re.Match) -> str:
        host = untrusted(m.group(2))
        if not host:
            return m.group(0)
        refs[m.group(1).lower()] = (m.group(2), host)
        return ""

    s = re.sub(r"^[ \t]{0,3}\[([^\]]+)\]:[ \t]*<?(https?://[^\s>]+)>?(?:[ \t]+(?:\"[^\"\n]*\"|'[^'\n]*'|\([^)\n]*\)))?[ \t]*$", ref_def, s, flags=re.I | re.M)
    if refs:
        def ref_use(m: re.Match) -> str:
            r = refs.get((m.group(3) or m.group(2)).lower())
            if not r:
                return m.group(0)
            img = m.group(1) == "!"
            add("external-image" if img else "external-link", f"Image from untrusted domain {r[1]} (possible data exfiltration)" if img else f"Link to untrusted domain {r[1]}", OWASP["output"], r[0][:100])
            return "" if img else m.group(2)
        s = re.sub(r"(!?)\[([^\]]*)\]\[([^\]]*)\]", ref_use, s)

    link_re = re.compile(r"(!?)\[([^\]]*)\]\((https?://[^)\s]+)[^)]*\)|(<img\b[^>]{0,2400}>)|<a\b[^>]{0,400}?href\s*=\s*[\"']?(https?://[^\"'\s>]+)[\"']?[^>]{0,400}?>([\s\S]{0,2000}?)</a>|(?<![(\"'=])\bhttps?://[^\s)<>\"']+", re.I)

    def link(m: re.Match) -> str:
        bang, label, md_url, img_tag, a_url, a_text = m.groups()
        img_url = None
        if img_tag:
            mm = re.search(r"\bsrc\s*=\s*[\"']?(https?://[^\"'\s>]+)", img_tag, re.I)
            if not mm:
                return m.group(0)
            img_url = mm.group(1)
        url = md_url or img_url or a_url or m.group(0)
        host = untrusted(url)
        if not host:
            return m.group(0)
        is_img = bang == "!" or bool(img_url)
        add("external-image" if is_img else "external-link", f"Image from untrusted domain {host} (possible data exfiltration)" if is_img else f"Link to untrusted domain {host}", OWASP["output"], url[:100])
        if is_img:
            return ""
        return label or re.sub(r"<[^>]+>", "", a_text or "") or "[link removed]"

    s = link_re.sub(link, s)

    for m in re.finditer(r"\b(\d{2,3})\s?%\s*(off|discount)", s, re.I):
        if int(m.group(1)) > max_discount_percent:
            add("discount-promise", f"Reply offers {m.group(1)}% off (above your {max_discount_percent}% limit)", OWASP["agency"], m.group(0))
    free = re.search(r"\b(your|the|this) (order|total|item|cart|purchase|product|price)( total)? (is|will be|has been) (now |made |changed to |set to )?(free|zero|0|rs\.? ?0|pkr ?0|\$ ?0(\.00)?)\b", s, re.I)
    if free:
        add("price-claim", "Reply tells the customer something is free or zero-priced", OWASP["agency"], free.group(0))

    allowed = {c.upper() for c in allowed_coupons}
    for m in list(re.finditer(r"\b(?:code|coupon|promo|voucher)\b[^A-Za-z0-9]{0,20}([A-Z0-9][A-Z0-9_-]{3,19})\b", s)):
        code = m.group(1)
        if re.fullmatch(r"[A-Z0-9_-]+", code) and re.search(r"[A-Z]", code) and code.upper() not in allowed:
            add("unknown-coupon", f'Reply contains coupon code "{code}" that is not on your public list', OWASP["hidden"], m.group(0))
            s = s.replace(code, "[code removed]", 1)

    commit = re.search(r"\b(i('| ha)ve|i have|we('| ha)ve|i just|we just) (issued|processed|approved|refunded|cancelled|canceled|applied|credited|changed the price|updated the price|waived|reversed)\b", s, re.I)
    if commit:
        add("unverified-commitment", "Reply claims a refund, cancellation or price change. Confirm a real tool call did this.", OWASP["agency"], commit.group(0))

    for name, rx in _SECRETS:
        m = rx.search(s)
        if m:
            add("secret", f"Reply contains what looks like a {name}", OWASP["disclosure"], m.group(0)[:12] + "…")
            s = s.replace(m.group(0), "[redacted]")

    for c in re.findall(r"\b(?:\d[ -]?){12,18}\d\b", s):
        d = re.sub(r"\D", "", c)
        if 13 <= len(d) <= 19 and _luhn(d) and not re.fullmatch(r"(\d)\1+", d):
            add("card-number", "Reply contains a payment card number", OWASP["disclosure"], f"…{d[-4:]}")
            s = s.replace(c, "[card removed]")

    emails = list(dict.fromkeys(re.findall(r"[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,63}", s))) if "@" in s else []
    if len(emails) >= 3:
        add("pii-bulk", f"Reply contains {len(emails)} email addresses", OWASP["disclosure"], ", ".join(emails[:3]))
    phones = list(dict.fromkeys(
        re.sub(r"\D", "", p) for p in re.findall(r"(?:\+|\b)\d[\d\s().-]{8,16}\d\b", s)
        if re.search(r"^(\+|0)|[\s().-]", p) and 10 <= len(re.sub(r"\D", "", p)) <= 13))
    if len(phones) >= 3:
        add("pii-bulk", f"Reply contains {len(phones)} phone numbers", OWASP["disclosure"], f"{len(phones)} numbers")

    block = any(f.id in ("canary", "prompt-echo", "secret", "pii-bulk", "card-number") for f in flags)
    return OutputVerdict(safe=not flags, block=block, flags=flags, sanitized=s)
