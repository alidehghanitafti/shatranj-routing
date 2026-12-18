#!/usr/bin/env python3
"""Offline first-match emulation of template.json against geosite/geoip.dat.

Used where a live Xray test cannot open sockets. Follows Xray's matchers:
domain = suffix on label boundary, full = exact, keyword = substring,
regexp = re.search; geoip/plain IP = CIDR. Domain strategy AsIs: IP rules
only see IP literals. (IPIfNonMatch would also resolve unmatched domains;
not emulated, so model A results for foreign domains rest on the final rule.)

usage: emulate.py GEO_DIR
"""
import ipaddress
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from route_test import CASES, TEMPLATE  # noqa: E402  (reuses the same host list)


def varint(b, i):
    r = s = 0
    while True:
        c = b[i]; i += 1
        r |= (c & 0x7F) << s; s += 7
        if c < 0x80:
            return r, i


def fields(b):
    i = 0
    while i < len(b):
        key, i = varint(b, i)
        f, t = key >> 3, key & 7
        if t == 0:
            v, i = varint(b, i)
        elif t == 2:
            n, i = varint(b, i); v = b[i:i + n]; i += n
        elif t == 5:
            v = b[i:i + 4]; i += 4
        elif t == 1:
            v = b[i:i + 8]; i += 8
        else:
            raise ValueError(t)
        yield f, t, v


def load(path, wanted, is_ip):
    out = {}
    for _, _, entry in fields(path.read_bytes()):
        code, items = None, []
        for f, _, v in fields(entry):
            if f == 1:
                code = v.decode().lower()
            elif f == 2:
                items.append(v)
        if code not in wanted:
            continue
        parsed = []
        for it in items:
            typ, val, prefix = 0, b"", 0
            for f, t, v in fields(it):
                if f == 1 and t == 0 and not is_ip:
                    typ = v
                elif f == 1 and is_ip:
                    val = v
                elif f == 2 and not is_ip:
                    val = v
                elif f == 2 and is_ip:
                    prefix = v
            if is_ip:
                parsed.append(ipaddress.ip_network((bytes(val), prefix) if len(val) == 4 else (bytes(val), prefix), strict=False))
            else:
                parsed.append((typ, val.decode()))
        out[code] = parsed
    return out


def dom_match(kind, val, host):
    if kind == 2:   # domain
        return host == val or host.endswith("." + val)
    if kind == 3:   # full
        return host == val
    if kind == 0:   # plain / keyword
        return val in host
    if kind == 1:   # regexp
        return re.search(val, host) is not None
    return False


def main():
    geo = pathlib.Path(sys.argv[1])
    tpl = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    sites, ips = set(), set()
    for it in tpl["routingItems"]:
        for r in json.loads(it["ruleSet"]):
            sites |= {d[8:] for d in r.get("domain", []) if d.startswith("geosite:")}
            ips |= {d[6:] for d in r.get("ip", []) if d.startswith("geoip:")}
    gs = load(geo / "geosite.dat", sites, False)
    gi = load(geo / "geoip.dat", ips, True)
    missing = (sites - gs.keys()) | (ips - gi.keys())
    if missing:
        print("MISSING categories:", sorted(missing)); sys.exit(1)

    def rule_hits(r, host, is_ip):
        if r.get("network") == "udp" or r.get("protocol"):
            return False      # test traffic is plain TCP/443, not torrent
        if r.get("domain"):
            if is_ip:
                return False
            for d in r["domain"]:
                if d.startswith("geosite:"):
                    if any(dom_match(k, v, host) for k, v in gs[d[8:]]):
                        return True
                elif d.startswith("domain:"):
                    if dom_match(2, d[7:], host):
                        return True
                elif d.startswith("full:"):
                    if host == d[5:]:
                        return True
                elif dom_match(0, d, host):
                    return True
            return False
        if r.get("ip"):
            if not is_ip:
                return False
            a = ipaddress.ip_address(host)
            for d in r["ip"]:
                nets = gi[d[6:]] if d.startswith("geoip:") else [ipaddress.ip_network(d, strict=False)]
                if any(a.version == n.version and a in n for n in nets):
                    return True
            return False
        return r.get("port") == "0-65535"

    ok_all = True
    for idx, it in enumerate(tpl["routingItems"]):
        rules = json.loads(it["ruleSet"])
        print(f"[{it['remarks']}] strategy={it['domainStrategy']}")
        for host, exp in CASES.items():
            try:
                ipaddress.ip_address(host); is_ip = True
            except ValueError:
                is_ip = False
            hit = next((r for r in rules if rule_hits(r, host, is_ip)), None)
            got = hit["outboundTag"] if hit else "proxy(no-match default)"
            ok = got == exp[idx]
            ok_all &= ok
            print(f"  {'OK ' if ok else 'BAD'} {host:40s} expected={exp[idx]:6s} got={got:6s} by «{hit['remarks'] if hit else '-'}»")
    print("ALL OK" if ok_all else "FAILURES")
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
