"""Honeyports: decoy TCP services (deception-based detection).

Nothing legitimate ever connects to these ports, so ANY connection is a strong
signal of reconnaissance (port scanning). This gives a network-level detector
with almost zero false positives and no packet capture. Each decoy answers with
a plausible banner (SSH, FTP, Redis ...) to look real to a scanner, then hangs up.
"""
from __future__ import annotations

import asyncio
import logging

from aegis.core.safety import assert_loopback_bind
from aegis.idps.runtime import AegisRuntime

log = logging.getLogger("aegis.honeyports")

BANNERS = {
    2121: b"220 (vsFTPd 3.0.5)\r\n",
    2222: b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n",
    2323: b"\r\nUbuntu 22.04.4 LTS\r\nlogin: ",
    4444: b"",
    5901: b"RFB 003.008\n",
    6380: b"-NOAUTH Authentication required.\r\n",
    9201: b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="security"\r\nContent-Length: 0\r\n\r\n',
    27018: b"",
}


class Honeyports:
    def __init__(self, runtime: AegisRuntime, host: str = "127.0.0.1", ports: list[int] | None = None) -> None:
        self.runtime = runtime
        self.host = assert_loopback_bind(host)
        self.ports = list(ports or BANNERS)
        self.servers: list[asyncio.base_events.Server] = []
        self.listening: list[int] = []

    async def start(self) -> list[int]:
        for port in self.ports:
            try:
                server = await asyncio.start_server(self._make_handler(port), self.host, port)
            except OSError as exc:
                log.warning("honeyport %s unavailable (%s) - skipped", port, exc)
                continue
            self.servers.append(server)
            self.listening.append(port)
        return self.listening

    def _make_handler(self, port: int):
        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
            try:
                allowed = self.runtime.on_honeyport(peer[0], int(peer[1]), port)
                if allowed and BANNERS.get(port):
                    writer.write(BANNERS[port])
                    await writer.drain()
                    try:
                        await asyncio.wait_for(reader.read(1024), timeout=2.0)
                    except (asyncio.TimeoutError, ConnectionError):
                        pass
            except Exception:  # noqa: BLE001
                log.debug("honeyport handler error", exc_info=True)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except (ConnectionError, OSError):
                    pass
        return handler

    async def stop(self) -> None:
        for server in self.servers:
            server.close()
            await server.wait_closed()
        self.servers.clear()
