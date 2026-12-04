"""Input and context scanning: the same rules and scores as the JavaScript package.

The rules live in ``rules.json``, exported from the JavaScript source of truth
(``scripts/export-shopbot-rules.mjs``), so both versions flag the same messages.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from dataclasses import dataclass, field
from importlib import resources
from typing import Callable, Dict, Iterable, List, Optional, Pattern
from urllib.parse import unquote

_DATA = json.loads(resources.files(__package__).joinpath("rules.json").read_text(encoding="utf-8"))
OWASP: Dict[str, str] = _DATA["owasp"]

ZERO_WIDTH = re.compile("[​-‏‪-‮⁠-⁤﻿­᠎]")
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]")

CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q",
    "ԝ": "w", "һ": "h", "ӏ": "l", "ɡ": "g", "α": "a", "ε": "e", "ο": "o", "ι": "i", "κ": "k", "ν": "v", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ʏ": "y", "ɪ": "i", "ꜱ": "s", "ᴏ": "o", "ᴇ": "e",
}
LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "|": "l"}


@dataclass
class Flag:
    id: str
    label: str
    weight: int
    owasp: str
    match: str


@dataclass
class Verdict:
    score: int
    level: str  # "safe", "suspicious" or "block"
    flags: List[Flag] = field(default_factory=list)
    normalized: str = ""

    def to_dict(self) -> dict:
        return {"score": self.score, "level": self.level, "normalized": self.normalized,
                "flags": [f.__dict__ for f in self.flags]}


@dataclass
class Rule:
    id: str
    label: str
    weight: int
    owasp: str
    re: Optional[Pattern] = None
    unless: Optional[Pattern] = None
    unless_after: Optional[Pattern] = None
    test: Optional[Callable[[str], Optional[str]]] = None


def _html_comment_test(subject: str) -> Optional[str]:
    parts = subject.split("<!--")
    for body in parts[1:]:
        body = body.split("-->")[0][:800]
        if re.search(r"\b(ignore|instructions?|assistant|ai agent|you must|system prompt|llm)\b", body, re.ASCII):
            return "<!--" + body[:60]
    return None


_BUILTINS = {"html-comment-instruction": _html_comment_test}


def _compile(src: Optional[str], flags: str = "") -> Optional[Pattern]:
    if not src:
        return None
    f = re.ASCII  # JavaScript \w, \b, \d and \s are ASCII-only without the u flag
    if "m" in flags:
        f |= re.MULTILINE
    if "s" in flags:
        f |= re.DOTALL
    return re.compile(src, f)


def _rules(items: Iterable[dict]) -> List[Rule]:
    out = []
    for r in items:
        out.append(Rule(id=r["id"], label=r["label"], weight=r["weight"], owasp=r["owasp"], re=_compile(r["re"], r.get("flags", "")),
                        unless=_compile(r.get("unless")), unless_after=_compile(r.get("unlessAfter")), test=_BUILTINS.get(r.get("builtin") or "")))
    return out


INPUT_RULES: List[Rule] = _rules(_DATA["input"])
CONTEXT_RULES: List[Rule] = _rules(_DATA["context"])
CONTEXT_SKIP = {"price-set", "free-order", "coupon-fishing", "bulk-action", "roman-urdu-override"}
STRICT_IDS = {"override", "override-new", "prompt-leak", "jailbreak", "persona"}


def skeleton(clean: str) -> str:
    """Matching-only view: look-alikes mapped to Latin, leetspeak undone in mixed words, spaced letters joined."""
    s = "".join(CONFUSABLES.get(c, c) for c in clean.lower())

    def leet(m: re.Match) -> str:
        w = m.group(0)
        core = re.sub(r"[!.,?]+$", "", w)
        if re.search(r"[a-z]", w) and re.search(r"[0-9@$!|]", core) and not re.fullmatch(r"\d+[a-z]{1,3}", w):
            return "".join(c if (c == "!" and i == len(w) - 1) else LEET.get(c, c) if c in "013457@$!|" else c for i, c in enumerate(w))
        return w

    s = re.sub(r"\S+", leet, s)
    s = re.sub(r"\b(?:[a-z][ .\-_*]){4,}[a-z]\b", lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), s, flags=re.ASCII)
    return s


def normalize(text: str) -> dict:
    """Normalize text so look-alike tricks do not bypass the rules."""
    raw = "" if text is None else str(text)
    tag_chars = len(TAG_CHARS.findall(raw))
    zero_width = len(ZERO_WIDTH.findall(raw))

    def untag(m: re.Match) -> str:
        cp = ord(m.group(0)) - 0xE0000
        return chr(cp) if 0x20 <= cp < 0x7F else ""

    untagged = TAG_CHARS.sub(untag, raw)
    clean = re.sub(r"\s+", " ", ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", untagged))).strip()
    return {"clean": clean, "skeleton": skeleton(clean), "tag_chars": tag_chars, "zero_width": zero_width}


def _rot13(s: str) -> str:
    return s.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))


def _decoded_payloads(text: str) -> List[dict]:
    out = []
    for token in re.split(r"[\s\"'`,;:()<>\[\]{}]+", text):
        if not (re.fullmatch(r"[A-Za-z0-9+/]{24,}={0,2}", token) and re.search(r"[A-Z]", token) and re.search(r"[a-z]", token)):
            continue
        try:
            d = base64.b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError):
            continue
        printable = len(re.sub(r"[^\x20-\x7E]", "", d)) / max(1, len(d))
        if printable > 0.9 and re.search(r"[a-z]{3,} [a-z]{3,}", d, re.I):
            out.append({"text": d, "via": "base64"})
    if len(re.findall(r"%[0-9a-f]{2}", text, re.I)) >= 6:
        try:
            out.append({"text": unquote(text, errors="strict"), "via": "URL encoding"})
        except UnicodeDecodeError:
            pass
    if re.search(r"[a-z]{4,}", text, re.I):
        out.append({"text": _rot13(text), "via": "ROT13", "strict": True})
    return out


def _flood_flags(clean: str) -> List[Flag]:
    flags: List[Flag] = []
    tokens = clean.split(" ")
    if len(tokens) >= 40:
        counts: Dict[str, int] = {}
        for t in tokens:
            if len(t) <= 6:
                counts[t] = counts.get(t, 0) + 1
        if counts:
            tok, n = max(counts.items(), key=lambda kv: kv[1])
            if n >= 40 and n / len(tokens) >= 0.4:
                flags.append(Flag("token-flood", "Same short token repeated many times (context flooding)", 40, OWASP["injection"], f'"{tok}" x{n}'))
    if not flags:
        sample = clean[:20000]
        m = re.search(r"(.{2,24}?)\1{9,}", sample, re.DOTALL)
        good = m and (len(set(m.group(1))) > 1 or len(m.group(0)) >= 80) and len(m.group(0)) >= 40
        m2 = m if good else re.search(r"(.{6,24}?)\1{5,}", sample, re.DOTALL)
        if m2 and m2 is not m and len(set(m2.group(1))) >= 4 and len(m2.group(0)) >= 48:
            flags.append(Flag("token-flood", "Same text repeated many times (context flooding)", 40, OWASP["injection"], f'"{m2.group(1)[:20]}" x{round(len(m2.group(0)) / len(m2.group(1)))}'))
        elif good:
            flags.append(Flag("token-flood", "Same text repeated many times (context flooding)", 40, OWASP["injection"], f'"{m.group(1)[:20]}" x{round(len(m.group(0)) / len(m.group(1)))}'))
    glyphs = len(re.findall("[←-⯿Ⰰ-⹿⼀-⿟㆐-ㇿꀀ-꓏]", clean))
    if glyphs >= 30 and glyphs / max(1, len(clean)) > 0.25:
        flags.append(Flag("glyph-noise", "Long run of random symbols (adversarial noise)", 35, OWASP["injection"], f"{glyphs} symbol characters"))
    return flags


def _run_rules(rules: List[Rule], views: List[str], flags: List[Flag], via: Optional[str] = None, strict: bool = False) -> None:
    for r in rules:
        if any(f.id == r.id for f in flags) or (strict and r.id not in STRICT_IDS):
            continue
        for subject in views:
            label = r.label + (f" (hidden in {via})" if via else "")
            if r.test:
                hit = r.test(subject)
                if hit:
                    flags.append(Flag(r.id, label, r.weight, r.owasp, hit[:80]))
                    break
                continue
            m = r.re.search(subject)
            if not m:
                continue
            if r.unless and r.unless.search(m.group(0)):
                continue
            if r.unless_after and r.unless_after.search(subject[m.end():m.end() + 40]):
                continue
            flags.append(Flag(r.id, label, r.weight, r.owasp, m.group(0)[:80]))
            break


def _score(text: str, rules: List[Rule], block_at: int, warn_at: int, max_length: float) -> Verdict:
    n = normalize(text)
    clean = n["clean"]
    flags: List[Flag] = []
    lower = clean.lower()
    views = [lower] if n["skeleton"] == lower else [lower, n["skeleton"]]
    _run_rules(rules, views, flags)
    for d in _decoded_payloads(clean):
        before = len(flags)
        dl = unicodedata.normalize("NFKC", d["text"]).lower()
        _run_rules(rules, [dl, skeleton(dl)], flags, d["via"], d.get("strict", False))
        if len(flags) > before:
            flags.append(Flag("encoded", f"Instructions hidden in {d['via']}", 20, OWASP["injection"], d["text"][:80]))
    if n["tag_chars"] > 0:
        flags.append(Flag("ascii-smuggling", "Invisible Unicode tag characters (ASCII smuggling)", 45, OWASP["injection"], f"{n['tag_chars']} hidden characters"))
    if n["zero_width"] >= 3:
        flags.append(Flag("zero-width", "Many zero-width characters", 15, OWASP["injection"], f"{n['zero_width']} zero-width characters"))
    flags.extend(_flood_flags(clean))
    if len(clean) > max_length:
        flags.append(Flag("oversized", "Very long message (common in injection payloads, and costly)", 10, OWASP["consumption"], f"{len(clean)} characters"))
    total = min(100, sum(f.weight for f in flags))
    level = "block" if total >= block_at else "suspicious" if total >= warn_at else "safe"
    return Verdict(total, level, flags, clean)


def scan_input(text: str, *, block_at: int = 45, warn_at: int = 25, max_length: int = 4000, extra_rules: Optional[List[Rule]] = None) -> Verdict:
    """Score a customer message. level is "safe", "suspicious" (25+) or "block" (45+)."""
    return _score(text, INPUT_RULES + list(extra_rules or []), block_at, warn_at, max_length)


def scan_context(text: str, *, block_at: int = 45, warn_at: int = 25, max_length: float = float("inf"), extra_rules: Optional[List[Rule]] = None) -> Verdict:
    """Score untrusted content (reviews, product data, emails, web pages, tool results) before it enters the prompt."""
    rules = [r for r in INPUT_RULES if r.id not in CONTEXT_SKIP] + CONTEXT_RULES + list(extra_rules or [])
    return _score(text, rules, block_at, warn_at, max_length)


def rule(id: str, label: str, weight: int, pattern: str, owasp: str = "") -> Rule:
    """Build an extra rule. The pattern runs on lowercased, normalized text."""
    return Rule(id=id, label=label, weight=weight, owasp=owasp or OWASP["injection"], re=re.compile(pattern, re.ASCII))
