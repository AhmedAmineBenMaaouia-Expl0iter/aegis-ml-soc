"""Networking helpers for the lab traffic generators (benign users and attackers).

Windows and Linux route the whole 127.0.0.0/8 block to the loopback interface,
so a client socket can *bind* to e.g. 127.66.1.7 before connecting to
127.0.0.1. The IDPS then really sees different source IPs - which lets us
simulate many users, attackers and even a botnet on one laptop, and lets the
IPS really block one attacker without affecting the others.

IP address plan of the lab:
    127.0.0.1            analyst / manual browsing
    127.0.1.x - 127.0.4.x  benign users           (BENIGN_USER_NET)
    127.0.8.x            benign office behind NAT (BENIGN_NAT_NET)
    127.0.9.x            benign bots (monitoring, API client, crawler)
    127.66.F.x           attackers, F = attack family index (ATTACK_FAMILY_OCTET)
    127.200.x.y          botnet used for DDoS
"""
from __future__ import annotations

import ipaddress

import aiohttp

from aegis.core.safety import assert_loopback_ip

TRUTH_LABEL_HEADER = "X-Lab-Truth-Label"
TRUTH_CAMPAIGN_HEADER = "X-Lab-Truth-Campaign"
TRUTH_VARIANT_HEADER = "X-Lab-Truth-Variant"
TRUTH_HEADERS = (TRUTH_LABEL_HEADER, TRUTH_CAMPAIGN_HEADER, TRUTH_VARIANT_HEADER)

ATTACK_FAMILY_OCTET = {
    "sqli": 1,
    "xss": 2,
    "brute_force": 3,
    "credential_stuffing": 4,
    "dos": 5,
    "recon": 6,
    "port_scan": 7,
    "path_traversal": 8,
    "cmd_injection": 9,
}

BROWSER_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
]


def _host(net: str, index: int) -> str:
    """index-th usable host (1-based) of a /16 or /24 style plan, skipping .0 and .255."""
    base = ipaddress.ip_address(net)
    octets = list(base.packed)
    # spread over the last octet (1..250) then carry to the third octet
    third, fourth = divmod(index - 1, 250)
    octets[2] += third
    octets[3] = fourth + 1
    if octets[2] > 255:
        raise ValueError("IP plan exhausted")
    return str(ipaddress.ip_address(bytes(octets)))


def benign_user_ips(n: int, start: int = 1) -> list[str]:
    """Benign users: 127.0.1.1, 127.0.1.2, ... (up to 1000 addresses, 127.0.1.x-127.0.4.x)."""
    if start + n - 1 > 1000:
        raise ValueError("at most 1000 benign user IPs")
    return [_host("127.0.1.0", i) for i in range(start, start + n)]


def benign_nat_ip(index: int = 1) -> str:
    return f"127.0.8.{index}"


def benign_bot_ip(index: int = 1) -> str:
    return f"127.0.9.{index}"


def attacker_ips(family: str, n: int = 1, start: int = 1) -> list[str]:
    """Attacker addresses for an attack family, e.g. sqli -> 127.66.1.1 ..."""
    octet = ATTACK_FAMILY_OCTET[family]
    if start + n - 1 > 250:
        raise ValueError("at most 250 attacker IPs per family")
    return [f"127.66.{octet}.{i}" for i in range(start, start + n)]


def botnet_ips(n: int, start: int = 1) -> list[str]:
    """DDoS botnet addresses 127.200.0.1 ... (up to 250*50)."""
    return [_host("127.200.0.0", i) for i in range(start, start + n)]


def truth_headers(label: str, campaign: str, variant: str = "") -> dict[str, str]:
    """Ground-truth headers our generators add in labelling mode (stripped by the gateway)."""
    return {TRUTH_LABEL_HEADER: label, TRUTH_CAMPAIGN_HEADER: campaign, TRUTH_VARIANT_HEADER: variant or "default"}


def make_session(
    src_ip: str | None = None,
    *,
    limit: int = 100,
    timeout: float = 15.0,
    headers: dict[str, str] | None = None,
) -> aiohttp.ClientSession:
    """aiohttp client session whose TCP connections originate from ``src_ip`` (loopback only).

    Cookies are accepted for IP hosts (``unsafe=True``) so simulated users keep their session.
    """
    connector_kwargs: dict = {"limit": limit, "ssl": False}
    if src_ip:
        assert_loopback_ip(src_ip)
        connector_kwargs["local_addr"] = (src_ip, 0)
    connector = aiohttp.TCPConnector(**connector_kwargs)
    return aiohttp.ClientSession(
        connector=connector,
        timeout=aiohttp.ClientTimeout(total=timeout),
        headers=headers,
        cookie_jar=aiohttp.CookieJar(unsafe=True),
    )
