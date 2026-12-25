#!/usr/bin/env python3
"""netcheck - diagnostics for IPs/subnets and a mail server (stdlib only).

Commands:
  scan  - check IP(s), range or CIDR from the current machine
          (PTR, DNSBL, RKN registry, geo/ASN, TCP/HTTP/TLS/SMTP probing)
  mail  - run ON the mail server: local listener, hostname vs PTR,
          outbound SMTP connectivity, DNSBL/RKN, domain DNS checks

Run `python netcheck.py <command> -h` for options.

All IPs/domains in the examples and docstrings are fictional documentation
values (203.0.113.0/24, 198.51.100.0/24, example.com); pass your own targets.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

VERSION = "0.1.0"
UA = f"netcheck/{VERSION}"

DOH_ENDPOINTS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
CHEBUR_URL = "https://cheburcheck.ru/api/v1/check"
IPINFO_URL = "https://ipinfo.io/{ip}/json"
IPIFY_URL = "https://api.ipify.org?format=json"

UCE_L3 = "dnsbl-3.uceprotect.net"
DNSBL_ZONES = (
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "all.s5h.net",
    "dnsbl.dronebl.org",
    "spam.dnsbl.sorbs.net",
    "psbl.surriel.com",
    "hostkarma.junkemailfilter.com",
    "dnsbl.spfbl.net",
    "spamsources.fabel.dk",
    "rbl.interserver.net",
    "ubl.unsubscore.com",
    "dnsbl-1.uceprotect.net",
    "dnsbl-2.uceprotect.net",
    UCE_L3,
)
DNSBL_REFUSED = {"127.255.255.252", "127.255.255.253", "127.255.255.254", "127.255.255.255"}
ZONE_SHORT = {
    "zen.spamhaus.org": "spamhaus",
    "bl.spamcop.net": "spamcop",
    "b.barracudacentral.org": "barracuda",
    "all.s5h.net": "s5h",
    "dnsbl.dronebl.org": "dronebl",
    "spam.dnsbl.sorbs.net": "sorbs",
    "psbl.surriel.com": "psbl",
    "hostkarma.junkemailfilter.com": "hostkarma",
    "dnsbl.spfbl.net": "spfbl",
    "spamsources.fabel.dk": "fabel",
    "rbl.interserver.net": "interserver",
    "ubl.unsubscore.com": "unsubscore",
    "dnsbl-1.uceprotect.net": "uce-l1",
    "dnsbl-2.uceprotect.net": "uce-l2",
    UCE_L3: "uce-l3",
}
OUTBOUND_TARGETS = (
    ("gmail-smtp-in.l.google.com", 25),
    ("mx.yandex.net", 25),
    ("mxs.mail.ru", 25),
    ("smtp.gmail.com", 587),
    ("smtp.yandex.ru", 465),
)

_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")
_HTTP_RE = re.compile(rb"HTTP/\d(?:\.\d)?\s+(\d{3})")


# --------------------------------------------------------------------------- targets

def _valid_ipv4(text: str) -> str:
    m = _IPV4_RE.match(text)
    if not m or any(int(g) > 255 for g in m.groups()):
        raise ValueError(f"invalid IPv4 address: {text}")
    return text


def expand_target(text: str) -> list[str]:
    text = text.strip()
    if not text:
        return []
    if "/" in text:
        try:
            net = ipaddress.IPv4Network(text, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid subnet: {text}") from exc
        if net.num_addresses > 1024:
            raise ValueError(f"subnet too large (max /22): {text}")
        return [str(ip) for ip in net.hosts()]
    m = _RANGE_RE.match(text)
    if m:
        prefix, start, end = m.group(1), int(m.group(2)), int(m.group(3))
        if start > end or end > 255:
            raise ValueError(f"invalid range: {text}")
        return [_valid_ipv4(f"{prefix}{n}") for n in range(start, end + 1)]
    return [_valid_ipv4(text)]


def parse_targets(items: list[str]) -> list[str]:
    """Expand 'IP', 'a.b.c.d-e', 'a.b.c.0/24', comma-separated lists; keep order, drop dups."""
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        for part in item.split(","):
            for ip in expand_target(part):
                if ip not in seen:
                    seen.add(ip)
                    out.append(ip)
    return out


def parse_ports(text: str) -> list[int]:
    ports: list[int] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            port = int(part)
        except ValueError as exc:
            raise ValueError(f"invalid port: {part}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"invalid port: {part}")
        if port not in ports:
            ports.append(port)
    return ports


def _subnet_key(ip: str) -> str:
    return ".".join(ip.split(".")[:3])


# --------------------------------------------------------------------------- DNS over HTTPS

@dataclass
class DnsAnswer:
    status: int = -1
    records: list[str] = field(default_factory=list)
    error: str | None = None


_RR_TYPE = {"A": 1, "PTR": 12, "MX": 15, "TXT": 16}


def doh_query(name: str, rtype: str, timeout: float = 5.0) -> DnsAnswer:
    """Resolve name/rtype via DoH JSON (Google, fallback Cloudflare)."""
    wanted = _RR_TYPE.get(rtype.upper(), 1)
    params = urllib.parse.urlencode({"name": name, "type": rtype.upper()})
    last_err = "unknown error"
    for base in DOH_ENDPOINTS:
        req = urllib.request.Request(
            f"{base}?{params}",
            headers={"Accept": "application/dns-json", "User-Agent": UA},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001 - try next resolver
            last_err = f"{type(exc).__name__}"
            continue
        records = [
            str(a.get("data", ""))
            for a in (data.get("Answer") or [])
            if int(a.get("type", 0)) == wanted
        ]
        return DnsAnswer(status=int(data.get("Status", -1)), records=records)
    return DnsAnswer(error=last_err)


def clean_txt(data: str) -> str:
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    text = "".join(parts) if parts else data.strip('"')
    return text.replace('\\"', '"')


def txt_lookup(name: str, timeout: float = 5.0) -> list[str]:
    return [clean_txt(r) for r in doh_query(name, "TXT", timeout).records]


def a_lookup(host: str, timeout: float = 5.0) -> list[str]:
    return [r for r in doh_query(host, "A", timeout).records if _IPV4_RE.match(r)]


def ptr_lookup(ip: str, timeout: float = 5.0) -> str | None:
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    records = doh_query(rev, "PTR", timeout).records
    return records[0].rstrip(".").strip() if records else None


# --------------------------------------------------------------------------- DNSBL / RKN / geo

def classify_dnsbl_answer(answer: str) -> str:
    """Return 'listed', 'refused' or 'other' for a DNSBL A answer."""
    if answer in DNSBL_REFUSED:
        return "refused"
    if answer.startswith("127."):
        return "listed"
    return "other"


def dnsbl_lookup(ip: str, zones: tuple[str, ...] = DNSBL_ZONES) -> tuple[list[str], list[str]]:
    """Query DNSBL zones via the system resolver. Returns (listed, refused)."""
    rev = ".".join(reversed(ip.split(".")))
    listed: list[str] = []
    refused: list[str] = []
    for zone in zones:
        try:
            answer = socket.gethostbyname(f"{rev}.{zone}")
        except OSError:
            continue
        kind = classify_dnsbl_answer(answer)
        if kind == "listed":
            listed.append(zone)
        elif kind == "refused":
            refused.append(zone)
    return listed, refused


def short_zone(zone: str) -> str:
    return ZONE_SHORT.get(zone, zone)


def format_dnsbl(listed: list[str], refused: list[str]) -> tuple[str, list[str]]:
    """Return (human text, real listing zones excluding UCEPROTECT L3)."""
    bad = [z for z in listed if z != UCE_L3]
    parts: list[str] = []
    if bad:
        parts.append("LISTED: " + ",".join(short_zone(z) for z in bad))
    else:
        parts.append("clean")
    if UCE_L3 in listed:
        parts.append("UCE-L3 (whole-ASN, usually ignored)")
    if "zen.spamhaus.org" in refused:
        parts.append("spamhaus: query refused (inconclusive)")
    return "; ".join(parts), bad


def rkn_check(target: str, timeout: float = 15.0) -> dict[str, Any]:
    """Check IP/CIDR against RKN lists via cheburcheck.ru (free public API)."""
    url = CHEBUR_URL + "?" + urllib.parse.urlencode({"target": target})
    last_error = None
    for attempt in range(3):
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            return {
                "blocked": bool(data.get("blocked")),
                "subnets": list(data.get("blocked_subnets") or []),
                "rkn": data.get("rkn_domain"),
                "error": None,
            }
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
            if exc.code == 429 and attempt < 2:
                time.sleep(3.0 * (attempt + 1))
                continue
            break
        except Exception as exc:  # noqa: BLE001
            last_error = type(exc).__name__
            break
    return {"blocked": False, "subnets": [], "rkn": None, "error": last_error}


def geo_lookup(ip: str, timeout: float = 8.0) -> str:
    """Return short 'CC ASxxxxx' from ipinfo.io."""
    req = urllib.request.Request(
        IPINFO_URL.format(ip=ip), headers={"Accept": "application/json", "User-Agent": UA}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return "?"
    country = str(data.get("country") or "-")
    org = str(data.get("org") or "")
    m = re.match(r"(AS\d+)", org)
    asn = m.group(1) if m else ""
    return f"{country} {asn}".strip()


def discover_public_ip(timeout: float = 8.0) -> str | None:
    req = urllib.request.Request(IPIFY_URL, headers={"Accept": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        ip = str(data.get("ip") or "").strip()
        return _valid_ipv4(ip) if ip else None
    except Exception:  # noqa: BLE001
        return None


# --------------------------------------------------------------------------- port probes

def _connect(host: str, port: int, timeout: float) -> tuple[socket.socket | None, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return sock, "open"
    except (socket.timeout, TimeoutError):
        sock.close()
        return None, "timeout"
    except ConnectionRefusedError:
        sock.close()
        return None, "refused"
    except OSError:
        sock.close()
        return None, "error"


def _recv_some(sock: socket.socket, timeout: float, bufsize: int = 1024) -> bytes:
    sock.settimeout(timeout)
    try:
        return sock.recv(bufsize)
    except OSError:
        return b""


def _send_quiet(sock: socket.socket, data: bytes) -> bool:
    try:
        sock.sendall(data)
        return True
    except OSError:
        return False


def _http_status_from_response(data: bytes) -> int | None:
    m = _HTTP_RE.match(data)
    return int(m.group(1)) if m else None


def probe_port(ip: str, port: int, timeout: float = 3.0, service: str | None = None) -> str:
    """Probe a TCP port. Returns 'refused'/'timeout'/'error' or 'open:<detail>'.

    Details: smtp, http=NNN, tls, tcp-only (handshake ok, client data got no
    response - possible DPI), reset, no-smtp-banner, ...
    """
    svc = service or {25: "smtp", 80: "http", 443: "tls"}.get(port, "tcp")
    sock, state = _connect(ip, port, timeout)
    if sock is None:
        return state
    try:
        if svc == "smtp":
            banner = _recv_some(sock, timeout)
            if not banner:
                return "open:no-data"
            if not banner.startswith(b"220"):
                return "open:no-smtp-banner"
            _send_quiet(sock, b"EHLO netcheck.local\r\n")
            _recv_some(sock, timeout)
            _send_quiet(sock, b"QUIT\r\n")
            return "open:smtp"
        if svc == "http":
            req = f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: {UA}\r\n\r\n".encode()
            if not _send_quiet(sock, req):
                return "open:send-error"
            try:
                data = sock.recv(1024)
            except (socket.timeout, TimeoutError):
                return "open:tcp-only"
            except ConnectionResetError:
                return "open:reset"
            except OSError:
                return "open:recv-error"
            if not data:
                return "open:closed"
            code = _http_status_from_response(data)
            return f"open:http={code}" if code else "open:data"
        if svc == "tls":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                tls = ctx.wrap_socket(sock, server_hostname=None)
            except (socket.timeout, TimeoutError):
                return "open:tcp-only(tls)"
            except ssl.SSLError:
                return "open:tls-error"
            except ConnectionResetError:
                return "open:reset(tls)"
            except OSError:
                return "open:tls-error"
            try:
                tls.close()
            except OSError:
                pass
            return "open:tls"
        return "open"
    finally:
        try:
            sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- domain checks

def print_domain_checks(
    domain: str, selector: str, target_ips: list[str], timeout: float = 5.0
) -> None:
    print(f"== Domain check: {domain} (DKIM selector: {selector}) ==")
    mx_ans = doh_query(domain, "MX", timeout)
    mxs: list[tuple[int, str]] = []
    for rec in mx_ans.records:
        parts = rec.split()
        if len(parts) == 2 and parts[0].isdigit():
            mxs.append((int(parts[0]), parts[1].rstrip(".").lower()))
    mxs.sort()
    mx_ips: list[tuple[str, str]] = []
    if mxs:
        print("MX: " + ", ".join(f"{prio} {host}" for prio, host in mxs))
        for _prio, host in mxs:
            ips = a_lookup(host, timeout)
            print(f"  {host} -> {', '.join(ips) if ips else 'NO A RECORD'}")
            for ip in ips:
                mx_ips.append((host, ip))
    else:
        err = f" ({mx_ans.error})" if mx_ans.error else ""
        print(f"MX: NONE/ERROR{err}")

    spf = next((t for t in txt_lookup(domain, timeout) if t.lower().startswith("v=spf1")), None)
    print(f"SPF: {spf if spf else 'MISSING'}")
    if spf:
        for ip in target_ips[:4]:
            inc = "YES" if f"ip4:{ip}" in spf else "NO"
            print(f"  explicit ip4:{ip} in SPF: {inc}")

    dmarc = next(
        (t for t in txt_lookup("_dmarc." + domain, timeout) if t.lower().startswith("v=dmarc1")),
        None,
    )
    print(f"DMARC: {dmarc if dmarc else 'MISSING'}")

    dkim_name = f"{selector}._domainkey.{domain}"
    dkim = next((t for t in txt_lookup(dkim_name, timeout) if "dkim1" in t.lower()), None)
    if dkim:
        shown = dkim if len(dkim) <= 70 else f"{dkim[:70]}... ({len(dkim)} chars)"
        print(f"DKIM {dkim_name}: present: {shown}")
    else:
        print(f"DKIM {dkim_name}: MISSING")

    for host, ip in mx_ips:
        ptr = ptr_lookup(ip, timeout)
        if ptr:
            match = "YES" if ptr.lower() == host else "NO"
            print(f"PTR {ip} -> {ptr} (matches MX host {host}: {match})")
        else:
            print(f"PTR {ip} -> none (MX host {host})")


# --------------------------------------------------------------------------- scan

def check_single(
    ip: str, ports: list[int], timeout: float, dnsbl: bool = True
) -> dict[str, Any]:
    ptr = ptr_lookup(ip, timeout)
    fwd_ok: bool | None = None
    if ptr:
        fwd_ok = ip in a_lookup(ptr, timeout)
    bl_bad: list[str] = []
    uce3 = False
    refused: list[str] = []
    if dnsbl:
        listed, refused = dnsbl_lookup(ip)
        bl_bad = [z for z in listed if z != UCE_L3]
        uce3 = UCE_L3 in listed
    port_results = {p: probe_port(ip, p, timeout) for p in ports}
    return {
        "ip": ip,
        "ptr": ptr,
        "fwd_ok": fwd_ok,
        "bl_bad": bl_bad,
        "uce3": uce3,
        "refused": refused,
        "ports": port_results,
    }


def _trunc(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "~"


def print_table(headers: tuple[str, ...], rows: list[list[str]]) -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    print("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip())
    print("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        targets = parse_targets(args.targets)
        ports = [] if args.no_ports else parse_ports(args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not targets:
        print("error: no targets", file=sys.stderr)
        return 2

    groups: dict[str, list[str]] = {}
    for ip in targets:
        groups.setdefault(_subnet_key(ip), []).append(ip)

    rkn_map: dict[str, str] = {}
    if not args.no_rkn:
        for idx, (key, ips) in enumerate(groups.items()):
            query = f"{key}.0/24" if len(ips) > 1 else ips[0]
            info = rkn_check(query)
            text = "?" if info["error"] else ("BLOCKED" if info["blocked"] else "clean")
            for ip in ips:
                rkn_map[ip] = text
            if idx < len(groups) - 1:
                time.sleep(0.9)

    geo_map: dict[str, str] = {}
    if not args.no_geo:
        for key, ips in groups.items():
            geo_map[key] = geo_lookup(ips[0], args.timeout)

    def work(ip: str) -> dict[str, Any]:
        res = check_single(ip, ports, args.timeout, dnsbl=not args.no_dnsbl)
        res["rkn"] = rkn_map.get(ip, "-")
        res["geo"] = geo_map.get(_subnet_key(ip), "-")
        return res

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(work, targets))

    table_rows: list[list[str]] = []
    notes: list[str] = []
    for r in rows:
        ptr = r["ptr"] or "-"
        if r["ptr"]:
            ptr += " (ok)" if r["fwd_ok"] else " (fwd!)"
        bad = r["bl_bad"]
        bl = "clean" if not bad else "LISTED(" + ",".join(short_zone(z) for z in bad) + ")"
        if r["uce3"]:
            bl += "+UCE3"
        ports_text = " ".join(
            f"{p}:{v.removeprefix('open:')}" for p, v in r["ports"].items()
        ) or "-"
        table_rows.append(
            [r["ip"], _trunc(ptr, 36), _trunc(bl, 34), r["rkn"], r["geo"], ports_text]
        )
        if bad:
            notes.append(f"{r['ip']}: DNSBL listed in " + ", ".join(bad))

    print_table(("IP", "PTR", "DNSBL", "RKN", "GEO", "PORTS"), table_rows)
    if any(r["uce3"] for r in rows):
        notes.append(
            "UCE3 = UCEPROTECT Level 3: lists the whole hosting ASN, normally ignored by mail servers"
        )
    if any("zen.spamhaus.org" in r["refused"] for r in rows):
        notes.append("Spamhaus DNSBL query was refused (resolver not allowed) - inconclusive, not a listing")
    if notes:
        print("\nNotes:")
        for note in notes:
            print("  - " + note)
    if args.domain:
        print()
        print_domain_checks(args.domain, args.dkim_selector, targets[:4], args.timeout)
    return 0


# --------------------------------------------------------------------------- mail mode

def check_outbound_smtp(timeout: float = 5.0) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for host, port in OUTBOUND_TARGETS:
        t0 = time.monotonic()
        sock, state = _connect(host, port, timeout)
        ms = int((time.monotonic() - t0) * 1000)
        if sock is None:
            results.append({"host": host, "port": port, "status": state, "ms": ms, "detail": ""})
            continue
        detail = ""
        if port in (25, 587):
            banner = _recv_some(sock, timeout)
            if banner:
                detail = banner.decode("ascii", "replace").splitlines()[0][:60]
                status = "OK" if banner.startswith(b"220") else "open"
            else:
                status = "open (no banner)"
        else:
            status = "OK (tcp)"
        try:
            sock.close()
        except OSError:
            pass
        results.append({"host": host, "port": port, "status": status, "ms": ms, "detail": detail})
    return results


def cmd_mail(args: argparse.Namespace) -> int:
    raw_ip = args.ip or discover_public_ip(args.timeout)
    if not raw_ip:
        print("error: could not determine public IP, pass --ip <IP>", file=sys.stderr)
        return 2
    try:
        ip = _valid_ipv4(raw_ip.strip())
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    ptr = ptr_lookup(ip, args.timeout)
    if ptr:
        fwd = a_lookup(ptr, args.timeout)
        if ip in fwd:
            fwd_text = "forward resolves to IP: yes"
        else:
            fwd_text = "forward MISMATCH: " + (",".join(fwd) or "no A")
        ptr_display = f"{ptr} ({fwd_text})"
    else:
        ptr_display = "none"
    hostname = socket.getfqdn()
    host_match = ptr is not None and hostname.rstrip(".").lower() == ptr.lower()

    print(f"== Mail server check: {ip} ==")
    print(f"PTR (rDNS)     : {ptr_display}")
    print(f"Local hostname : {hostname} | matches PTR: {'YES' if host_match else 'NO'}")
    print(f"GEO            : {geo_lookup(ip, args.timeout)}")
    if args.no_rkn:
        print("RKN registry   : skipped")
    else:
        info = rkn_check(ip)
        if info["error"]:
            print(f"RKN registry   : ? ({info['error']})")
        elif info["blocked"]:
            print(f"RKN registry   : BLOCKED (subnets: {', '.join(info['subnets']) or 'n/a'})")
        else:
            print("RKN registry   : clean")
    if args.no_dnsbl:
        print("DNSBL          : skipped")
    else:
        listed, refused = dnsbl_lookup(ip)
        text, _bad = format_dnsbl(listed, refused)
        print(f"DNSBL          : {text}")

    sock, state = _connect("127.0.0.1", 25, args.timeout)
    if sock is not None:
        banner = _recv_some(sock, args.timeout)
        try:
            sock.close()
        except OSError:
            pass
        first = banner.decode("ascii", "replace").splitlines()[0][:70] if banner else "(no banner)"
        print(f"Inbound :25    : LISTENING locally - {first}")
    else:
        print(f"Inbound :25    : NOT listening locally ({state})")

    if args.no_outbound:
        print("Outbound SMTP  : skipped")
    else:
        print("Outbound SMTP  :")
        for row in check_outbound_smtp(args.timeout):
            dest = f"{row['host']}:{row['port']}"
            detail = f" - {row['detail']}" if row["detail"] else ""
            print(f"  {dest:36s} {row['status']}{detail} ({row['ms']} ms)")

    if args.domain:
        print()
        print_domain_checks(args.domain, args.dkim_selector, [ip], args.timeout)
    return 0


# --------------------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netcheck",
        description="IP/subnet and mail-server diagnostics (stdlib only, no dependencies)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("scan", help="check IP(s), range or CIDR from this machine")
    sc.add_argument(
        "targets", nargs="+", help="IP, a.b.c.d-e, CIDR (max /22) or comma-separated list"
    )
    sc.add_argument("--ports", default="25,80,443", help="TCP ports to probe (default: 25,80,443)")
    sc.add_argument("--no-ports", action="store_true", help="skip TCP probing")
    sc.add_argument("--no-dnsbl", action="store_true", help="skip DNSBL checks")
    sc.add_argument("--no-rkn", action="store_true", help="skip RKN registry check (cheburcheck.ru)")
    sc.add_argument("--no-geo", action="store_true", help="skip ipinfo.io lookup")
    sc.add_argument("--domain", help="also check MX/SPF/DMARC/DKIM/PTR for this domain")
    sc.add_argument("--dkim-selector", default="mail", help="DKIM selector (default: mail)")
    sc.add_argument("--timeout", type=float, default=3.0, help="network timeout in seconds (default: 3)")
    sc.add_argument("--workers", type=int, default=32, help="parallel workers (default: 32)")
    sc.set_defaults(func=cmd_scan)

    ml = sub.add_parser("mail", help="run ON the mail server: listener, PTR/hostname, outbound 25, DNS")
    ml.add_argument("--ip", help="server public IP (default: auto-detect)")
    ml.add_argument("--domain", help="mail domain for MX/SPF/DMARC/DKIM/PTR checks")
    ml.add_argument("--dkim-selector", default="mail", help="DKIM selector (default: mail)")
    ml.add_argument("--no-dnsbl", action="store_true", help="skip DNSBL checks")
    ml.add_argument("--no-rkn", action="store_true", help="skip RKN registry check")
    ml.add_argument("--no-outbound", action="store_true", help="skip outbound SMTP tests")
    ml.add_argument("--timeout", type=float, default=5.0, help="network timeout in seconds (default: 5)")
    ml.set_defaults(func=cmd_mail)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if hasattr(args, "workers") and args.workers < 1:
        print("error: --workers must be >= 1", file=sys.stderr)
        return 2
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
