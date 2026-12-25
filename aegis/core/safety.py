"""Lab safety guards.

The attack simulators and the vulnerable lab application are only allowed to
talk to loopback addresses (127.0.0.0/8 and ::1). Every attack tool calls
:func:`assert_loopback_url` before sending anything, so the code cannot be
pointed at a real machine by mistake.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit


class UnsafeTargetError(ValueError):
    """Raised when a tool is pointed at something that is not a loopback address."""


def is_loopback_host(host: str) -> bool:
    """True if ``host`` (IP literal or hostname) only resolves to loopback addresses."""
    if not host:
        return False
    host = host.strip("[]")
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    if host.lower() != "localhost":
        # Only "localhost" is accepted as a hostname: resolving arbitrary names
        # could be spoofed (DNS) and would make the guard depend on the network.
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    return bool(infos) and all(ipaddress.ip_address(info[4][0]).is_loopback for info in infos)


def assert_loopback_ip(ip: str) -> str:
    """Return ``ip`` if it is a loopback IP literal, else raise :class:`UnsafeTargetError`."""
    try:
        ok = ipaddress.ip_address(ip).is_loopback
    except ValueError:
        ok = False
    if not ok:
        raise UnsafeTargetError(f"refusing non-loopback address {ip!r}: the AEGIS lab only runs on 127.0.0.0/8")
    return ip


def assert_loopback_url(url: str) -> str:
    """Return ``url`` if its host is loopback, else raise :class:`UnsafeTargetError`."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise UnsafeTargetError(f"unsupported URL scheme in {url!r}")
    if not is_loopback_host(parts.hostname or ""):
        raise UnsafeTargetError(
            f"refusing target {url!r}: attack simulators only target loopback (127.0.0.0/8, ::1, localhost)"
        )
    return url


def assert_loopback_bind(host: str) -> str:
    """Servers of the lab (vulnerable app, IDPS, SOC) may only bind to loopback."""
    if not is_loopback_host(host):
        raise UnsafeTargetError(f"refusing to listen on {host!r}: lab services must bind to 127.0.0.1")
    return host
