#!/usr/bin/env python3
"""Build template.json for v2rayN 7.25.6 "Routing rules source URL".

The rules live in rules/*.json (v2rayN RulesItem format). They are embedded
as the inline `ruleSet` string of each routing item, so the customer's
v2rayN downloads only this one file (ConfigHandler.InitExternalRouting uses
`ruleSet` when present and only falls back to `url` otherwise).

usage: python3 build.py            -> writes template.json next to this file
"""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent

# v2rayN prefixes every imported item with "<version>-".
VERSION = "Shatranj"

ITEMS = [
    # First item = default on a fresh install that points at this template.
    ("فقط فیلترشده‌ها از VPN", "AsIs", "rules/filtered-only.json"),
    ("ایران مستقیم، بقیه VPN (رزرو)", "IPIfNonMatch", "rules/iran-direct.json"),
]


def load_rules(rel):
    rules = json.loads((ROOT / rel).read_text(encoding="utf-8"))
    assert isinstance(rules, list) and rules, rel
    for r in rules:
        assert r.get("outboundTag") in ("proxy", "direct", "block"), r
        for d in r.get("domain", []):
            # v2rayN's GenRoutingUserRule mishandles entries starting with '#'.
            assert not d.startswith("#"), d
    return rules


def main():
    items = []
    for remarks, strategy, rel in ITEMS:
        rules = load_rules(rel)
        items.append({
            "remarks": remarks,
            "domainStrategy": strategy,
            "ruleSet": json.dumps(rules, ensure_ascii=False, separators=(",", ":")),
        })
    template = {"version": VERSION, "routingItems": items}
    out = ROOT / "template.json"
    out.write_text(json.dumps(template, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes, {len(items)} items)")


if __name__ == "__main__":
    main()
