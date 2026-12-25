"""Where a block is enforced.

* ``inline``   - the AEGIS gateway itself refuses the traffic (default; works in the lab).
* ``windows``  - Windows Defender Firewall rule via ``netsh advfirewall``.
* ``iptables`` - Linux netfilter rule (typical for a real gateway / router).

The OS firewall enforcers run in DRY-RUN mode by default: they only produce the
exact command an administrator would run, shown in the SOC. Applying them needs
administrator rights and changes the machine's security settings, so it is an
explicit opt-in (``prevention.firewall.dry_run: false``). Note that loopback
traffic (127.0.0.0/8, our lab) is never filtered by the Windows firewall, which is
why the lab relies on inline enforcement.

Security note: IP addresses are validated with :mod:`ipaddress` before being put
in a command line, and commands are passed as argument lists (no shell), so an
attacker-controlled string can never be injected into the command.
"""
from __future__ import annotations

import ipaddress
import logging
import subprocess

log = logging.getLogger("aegis.prevention.enforcers")


def _validated(ip: str) -> str:
    return str(ipaddress.ip_address(ip))


class Enforcer:
    name = "inline"

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run

    def block_command(self, ip: str) -> list[str] | None:
        return None

    def unblock_command(self, ip: str) -> list[str] | None:
        return None

    def _run(self, cmd: list[str] | None) -> dict:
        if cmd is None:
            return {"enforcer": self.name, "applied": True, "where": "AEGIS gateway (inline)"}
        printable = " ".join(f'"{c}"' if " " in c else c for c in cmd)
        if self.dry_run:
            return {"enforcer": self.name, "applied": False, "dry_run": True, "command": printable}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)  # noqa: S603
            ok = proc.returncode == 0
            if not ok:
                log.warning("firewall command failed (%s): %s", proc.returncode, proc.stderr.strip()[:200])
            return {"enforcer": self.name, "applied": ok, "dry_run": False, "command": printable,
                    "returncode": proc.returncode}
        except (OSError, subprocess.SubprocessError) as exc:
            return {"enforcer": self.name, "applied": False, "dry_run": False, "command": printable, "error": str(exc)}

    def on_block(self, ip: str, ttl_s: float | None = None) -> dict:
        return self._run(self.block_command(_validated(ip)))

    def on_unblock(self, ip: str) -> dict:
        return self._run(self.unblock_command(_validated(ip)))


class InlineEnforcer(Enforcer):
    name = "inline"


class WindowsFirewallEnforcer(Enforcer):
    name = "windows"

    def block_command(self, ip: str) -> list[str]:
        return ["netsh", "advfirewall", "firewall", "add", "rule", f"name=AEGIS-BLOCK-{ip}", "dir=in",
                "action=block", f"remoteip={ip}"]

    def unblock_command(self, ip: str) -> list[str]:
        return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name=AEGIS-BLOCK-{ip}"]


class IptablesEnforcer(Enforcer):
    name = "iptables"

    def block_command(self, ip: str) -> list[str]:
        return ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", "AEGIS"]

    def unblock_command(self, ip: str) -> list[str]:
        return ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", "AEGIS"]


def make_enforcer(firewall_cfg: dict | None) -> Enforcer:
    cfg = firewall_cfg or {}
    kind = cfg.get("enforcer", "inline")
    dry = bool(cfg.get("dry_run", True))
    return {"windows": WindowsFirewallEnforcer, "iptables": IptablesEnforcer}.get(kind, InlineEnforcer)(dry)
