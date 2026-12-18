#!/usr/bin/env python3
"""Check which outbound each test host takes, using a real Xray core.

It converts every routing item in template.json the same way v2rayN 7.25.6
does (CoreConfigV2rayService.GenRoutingUserRule: one rule for domains, one
for IPs, else the rule as is), starts Xray with a SOCKS inbound whose three
outbounds (proxy/direct/block) are all blackholes, opens one connection per
host and reads the outbound Xray chose from its access log. No traffic
leaves the machine.

usage: route_test.py XRAY_BIN GEO_DIR [PORT]   (PORT 0 = use a Unix socket)
"""
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
TEMPLATE = HERE.parent / "template.json"

# host -> expected outbound for item 0 (filtered only) and item 1 (Iran direct)
CASES = {
    "digikala.com": ("direct", "direct"),
    "www.aparat.com": ("direct", "direct"),
    "snapp.ir": ("direct", "direct"),
    "bmi.ir": ("direct", "direct"),
    "divar.ir": ("direct", "direct"),
    "www.youtube.com": ("proxy", "proxy"),
    "twitter.com": ("proxy", "proxy"),
    "x.com": ("proxy", "proxy"),
    "www.instagram.com": ("proxy", "proxy"),
    "web.telegram.org": ("proxy", "proxy"),
    "chatgpt.com": ("proxy", "proxy"),
    "claude.ai": ("proxy", "proxy"),
    "developers.google.com": ("proxy", "proxy"),
    "github.com": ("proxy", "proxy"),
    "hub.docker.com": ("proxy", "proxy"),
    "www.bbc.com": ("proxy", "proxy"),
    "fa.wikipedia.org": ("proxy", "proxy"),
    "www.reddit.com": ("proxy", "proxy"),
    "www.linkedin.com": ("proxy", "proxy"),
    "stackoverflow.com": ("proxy", "proxy"),
    # in Chocolate4U "sanctioned" (parts of them refuse Iranian IPs): VPN
    "www.python.org": ("proxy", "proxy"),
    "www.apple.com": ("proxy", "proxy"),
    "www.microsoft.com": ("proxy", "proxy"),
    "www.zoom.us": ("proxy", "proxy"),
    # unfiltered, unsanctioned foreign sites: direct in model B, VPN in model A
    "www.w3.org": ("direct", "proxy"),
    "www.lemonde.fr": ("direct", "proxy"),
    "www.aljazeera.net": ("direct", "proxy"),
    "www.ikea.com": ("direct", "proxy"),
    "duckduckgo.com": ("direct", "proxy"),
    "www.unlisted-test-domain-xyz.com": ("direct", "proxy"),
    # IP literals
    "149.154.167.50": ("proxy", "proxy"),   # Telegram DC
    "1.1.1.1": ("proxy", "proxy"),          # foreign DNS
    "192.168.1.1": ("direct", "direct"),    # LAN
}


def convert(rules):
    """Mirror v2rayN GenRouting/GenRoutingUserRule for the fields we use."""
    out = []
    for r in rules:
        if r.get("enabled", True) is False:
            continue
        base = {k: v for k, v in r.items()
                if k in ("port", "network", "outboundTag", "protocol", "inboundTag") and v}
        base.setdefault("outboundTag", "proxy")
        has = False
        if r.get("domain"):
            out.append({**base, "type": "field", "domain": r["domain"]})
            has = True
        if r.get("ip"):
            out.append({**base, "type": "field", "ip": r["ip"]})
            has = True
        if not has and any(k in base for k in ("port", "network", "protocol", "inboundTag")):
            out.append({**base, "type": "field"})
    return out


def socks_connect(port, host):
    if isinstance(port, str):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(port)
    else:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    try:
        socket.inet_aton(host)
        addr = b"\x01" + socket.inet_aton(host)
    except OSError:
        addr = b"\x03" + bytes([len(host)]) + host.encode()
    s.sendall(b"\x05\x01\x00" + addr + struct.pack(">H", 443))
    try:
        s.recv(10)
    except OSError:
        pass
    s.close()


def socks_probe(port):
    if isinstance(port, str):
        if not os.path.exists(port):
            raise OSError("not yet")
        return
    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()


def run_item(xray, geo, port, item, idx):
    rules = convert(json.loads(item["ruleSet"]))
    work = pathlib.Path(tempfile.mkdtemp(prefix=f"route{idx}-"))
    log = work / "access.log"
    if port == 0:  # sandboxes without local TCP: listen on a Unix socket instead
        port = str(work / "socks.sock")
    cfg = {
        "log": {"access": str(log), "loglevel": "warning"},
        "inbounds": [{
            "tag": "socks", "protocol": "socks",
            **({"listen": port} if isinstance(port, str) else {"listen": "127.0.0.1", "port": port}),
            "settings": {"udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
        }],
        "outbounds": [
            {"tag": "proxy", "protocol": "blackhole"},
            {"tag": "direct", "protocol": "blackhole"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": item["domainStrategy"], "rules": rules},
    }
    (work / "config.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=1))
    env = dict(os.environ, XRAY_LOCATION_ASSET=str(geo))
    t = subprocess.run([xray, "run", "-test", "-c", str(work / "config.json")],
                       env=env, capture_output=True, text=True)
    print(f"[{item['remarks']}] xray -test exit={t.returncode} rules={len(rules)}")
    if t.returncode != 0:
        print(t.stdout[-2000:], t.stderr[-2000:])
        return False
    p = subprocess.Popen([xray, "run", "-c", str(work / "config.json")], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socks_probe(port)
                break
            except OSError:
                time.sleep(0.1)
        for host in CASES:
            socks_connect(port, host)
            time.sleep(0.05)
        time.sleep(0.5)
    finally:
        p.terminate()
        p.wait(5)
    seen = {}
    for line in log.read_text().splitlines():
        m = re.search(r"accepted tcp:([^ ]+):443 \[socks -> (\w+)\]", line)
        if m:
            seen[m.group(1)] = m.group(2)
    ok = True
    for host, exp in CASES.items():
        got = seen.get(host, "?")
        mark = "OK " if got == exp[idx] else "BAD"
        ok &= got == exp[idx]
        print(f"  {mark} {host:42s} expected={exp[idx]:6s} got={got}")
    return ok


def main():
    xray, geo = sys.argv[1], pathlib.Path(sys.argv[2])
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 10899
    tpl = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    results = [run_item(xray, geo, port + i if port else 0, it, i)
               for i, it in enumerate(tpl["routingItems"])]
    print("ALL OK" if all(results) else "FAILURES")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
