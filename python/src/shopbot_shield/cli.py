"""Command line: shopbot-shield "message" | --context "review" | --output "reply" | --file log.txt"""

from __future__ import annotations

import argparse
import json
import sys

from .output import scan_output
from .scan import scan_context, scan_input


def _show(text: str, v, as_json: bool) -> None:
    if as_json:
        print(json.dumps({"text": text, **v.to_dict()}, ensure_ascii=False))
        return
    tag = {"block": "BLOCK     ", "suspicious": "SUSPICIOUS", "safe": "safe      "}[v.level]
    print(f"{tag} {v.score:>3}  {text[:90]}")
    for f in v.flags:
        print(f"               - {f.label}: \"{f.match}\"")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="shopbot-shield", description="Prompt injection check for store chatbots.")
    p.add_argument("message", nargs="*", help="customer message to score")
    p.add_argument("--context", help="score untrusted content the bot will read (review, email, page)")
    p.add_argument("--output", help="check a bot reply")
    p.add_argument("--domains", default="", help="allowed link and image domains for --output, comma-separated")
    p.add_argument("--coupons", default="", help="public coupon codes for --output, comma-separated")
    p.add_argument("--file", help="score one message per line (add --as-context for content)")
    p.add_argument("--as-context", action="store_true")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)

    if a.output is not None:
        r = scan_output(a.output, allowed_domains=[d for d in a.domains.split(",") if d], allowed_coupons=[c for c in a.coupons.split(",") if c])
        if a.json:
            print(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
        else:
            print("BLOCK" if r.block else "safe" if r.safe else "WARN")
            for f in r.flags:
                print(f"  - {f.label}: \"{f.match}\"")
            if not r.safe:
                print(f"\nSanitized reply:\n{r.sanitized}")
        return 1 if r.block else 0
    if a.file:
        scan = scan_context if a.as_context else scan_input
        with open(a.file, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    _show(line.rstrip("\n"), scan(line), a.json)
        return 0
    if a.context is not None:
        v = scan_context(a.context)
        _show(a.context, v, a.json)
        return 1 if v.level == "block" else 0
    if not a.message:
        p.print_help()
        return 2
    text = " ".join(a.message)
    v = scan_input(text)
    _show(text, v, a.json)
    return 1 if v.level == "block" else 0


if __name__ == "__main__":
    sys.exit(main())
