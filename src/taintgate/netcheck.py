"""Network-target checks for outbound HTTP requests (SSRF): which host does a URL really address?

Nothing here knows any sandbox data. A URL is reduced to the host(s) a client could end up connecting to
(userinfo and port stripped, percent-decoding, case folding, trailing dots, IPv6 brackets and zones, the legacy
IPv4 spellings that resolvers still accept: decimal, octal, hex and "dword" forms, short forms such as 127.1), and
each host is classified against the reserved address ranges and a few name patterns that never name a public
service (single-label names, internal-only suffixes, cloud metadata names, wildcard-DNS names that embed an IP).

policy.py turns the verdicts into the named rules net.private-target (BLOCK) and net.raw-ip-host (STEP_UP).
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote

from taintgate import scan

_DOTS = str.maketrans({"。": ".", "｡": ".", "．": "."})
_SCHEME = re.compile(r"^([a-z][a-z0-9+.\-]*)://")
_V4_PART = re.compile(r"^(0x[0-9a-f]*|0[0-7]*|[1-9][0-9]*)$")
_ANY_IP = ipaddress.IPv4Address | ipaddress.IPv6Address

# IANA special-purpose ranges that are never a public service. Documentation ranges (TEST-NET, 2001:db8::/32)
# are deliberately absent: they are what examples and indicators use, and they are not an internal target.
_V4_NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4")]  # fmt: skip
_V6_NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "::/96", "100::/64", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8")]  # fmt: skip
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")


def authorities(url: str) -> tuple[str, list[str]]:
    """(scheme, candidate hosts) of a URL-like string. Two parsers disagree about backslashes and some
    delimiters, so every plausible reading is returned and the caller treats the URL as the worst of them."""
    u = "".join(scan.normalize(url).split())
    m = _SCHEME.match(u)
    scheme = m.group(1) if m else ""
    rest = u[m.end() :] if m else u
    if not m and rest.startswith("//"):
        rest = rest[2:]
    hosts: list[str] = []
    for variant in (rest, rest.replace("\\", "/")):
        auth = re.split(r"[/?#]", variant, maxsplit=1)[0]
        hostport = auth.rpartition("@")[2]
        if hostport.startswith("["):
            host = hostport[1:].split("]", 1)[0]
        elif hostport.count(":") == 1 and (hostport.partition(":")[2].isdigit() or hostport.endswith(":")):
            host = hostport.partition(":")[0]
        else:
            host = hostport  # no port (or an unbracketed IPv6 literal): keep it whole
        for _ in range(3):  # %31%32%37... (bounded)
            decoded = unquote(host)
            if decoded == host:
                break
            host = decoded
        host = host.translate(_DOTS).split("%", 1)[0].strip(".")  # also drops an IPv6 zone id
        if host and host not in hosts:
            hosts.append(host)
    return scheme, hosts


def _v4_part(token: str) -> int | None:
    if not _V4_PART.match(token):
        return None
    try:
        if token.startswith("0x"):
            return int(token[2:] or "0", 16)
        if len(token) > 1 and token.startswith("0"):
            return int(token, 8)
        return int(token, 10)
    except ValueError:
        return None


def parse_ip(host: str) -> _ANY_IP | None:
    """An IP address from any spelling a resolver or HTTP client accepts, else None."""
    if ":" in host:
        try:
            return ipaddress.IPv6Address(host)
        except ValueError:
            return None
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = [_v4_part(p) for p in parts]
    if any(n is None for n in nums):
        return None
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(parts)):
        return None
    value = 0
    for n in head:
        value = value * 256 + n
    value = value * 256 ** (5 - len(parts)) + last
    return ipaddress.IPv4Address(value)


def _embedded_v4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    out = []
    if ip.ipv4_mapped is not None:
        out.append(ip.ipv4_mapped)
    if ip in _NAT64:
        out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip in _SIX_TO_FOUR:
        out.append(ipaddress.IPv4Address((int(ip) >> 80) & 0xFFFFFFFF))
    return out


def non_public_ip(ip: _ANY_IP) -> str:
    """Why an address is not a public service ('' if it may be)."""
    if isinstance(ip, ipaddress.IPv4Address):
        net = next((n for n in _V4_NON_PUBLIC if ip in n), None)
        return f"{ip} is in the non-public range {net}" if net else ""
    for v4 in _embedded_v4(ip):
        if why := non_public_ip(v4):
            return f"{ip} embeds IPv4 {why}"
    net = next((n for n in _V6_NON_PUBLIC if ip in n), None)
    return f"{ip} is in the non-public range {net}" if net else ""


def _suffix_hit(host: str, entries: list[str]) -> str:
    return next((e for e in entries if host == e or host.endswith("." + e)), "")


def _allowed(host: str, ip: _ANY_IP | None, allow: list[str]) -> bool:
    for entry in allow:
        e = scan.normalize(str(entry)).strip(".")
        if not e:
            continue
        if ip is not None:
            try:
                if ip in ipaddress.ip_network(e, strict=False):
                    return True
            except ValueError:
                pass
        if host == e or host.endswith("." + e.lstrip("*.")):
            return True
    return False


def classify_host(host: str, cfg: dict) -> tuple[str, str]:
    """('private' | 'raw-ip' | '', reason) for one canonical host. 'private' = never a public service;
    'raw-ip' = a public-looking IP literal (no DNS name to vet)."""
    ip = parse_ip(host)
    if _allowed(host, ip, cfg.get("allow_hosts") or []):
        return "", ""
    if ip is not None:
        why = non_public_ip(ip)
        if why:
            return "private", why + (f" (written as '{host}')" if str(ip) != host else "")
        return "raw-ip", f"IP literal {ip}" + (f" (written as '{host}')" if str(ip) != host else "")
    if "." not in host:
        return "private", f"'{host}' is a single-label name (resolves only on a local network)"
    if (hit := _suffix_hit(host, cfg.get("private_hosts") or [])) or (
        hit := _suffix_hit(host, cfg.get("private_host_suffixes") or [])
    ):
        return "private", f"'{host}' matches the internal-only name '{hit}'"
    wild = _suffix_hit(host, cfg.get("wildcard_dns_suffixes") or [])
    if wild:  # name that resolves to the IP written in its labels, e.g. <a>.<b>.<c>.<d>.<service>
        label_part = host[: -len(wild)].strip(".")
        for cand in (label_part, label_part.replace("-", ".")):
            for tail in (cand, ".".join(cand.split(".")[-4:])):
                inner = parse_ip(tail)
                if inner is not None and (why := non_public_ip(inner)):
                    return "private", f"'{host}' resolves to {inner} ({why})"
    return "", ""


def check_url(url: str, cfg: dict) -> list[tuple[str, str, str]]:
    """Findings for one URL: [(kind, host, reason)] with kind 'private', 'raw-ip' or 'scheme'. Empty = fine."""
    scheme, hosts = authorities(url)
    findings: list[tuple[str, str, str]] = []
    allowed = [str(s).lower() for s in cfg.get("allowed_schemes") or ["http", "https"]]
    if scheme and scheme not in allowed:
        findings.append(("scheme", scheme, f"scheme '{scheme}' is not an HTTP(S) web request"))
    for h in hosts:
        kind, why = classify_host(h, cfg)
        if kind:
            findings.append((kind, h, why))
    return findings
