"""AEGIS Shop - the deliberately vulnerable web shop protected by the AEGIS IDPS.

=============================================================================
WARNING - INTENTIONALLY VULNERABLE TRAINING TARGET. NEVER EXPOSE IT.
=============================================================================
Like DVWA or OWASP Juice Shop, this application contains security holes ON
PURPOSE, so that attacks can be simulated, detected (IDS) and blocked (IPS):

    Vulnerability                  Endpoint                CWE     OWASP Top 10 (2021)
    SQL injection, numeric         GET  /product?id=       CWE-89  A03 Injection
    SQL injection, string / UNION  GET  /search?q=         CWE-89  A03 Injection
    SQL injection, login bypass    POST /login             CWE-89  A03 / A07 Auth failures
    Reflected XSS                  GET  /search?q=         CWE-79  A03 Injection
    Stored XSS                     POST /comment           CWE-79  A03 Injection
    Path traversal (simulated)     GET  /download?file=    CWE-22  A01 Broken access control
    OS command injection (sim.)    GET  /tools/ping?host=  CWE-78  A03 Injection
    + clear-text passwords, verbose SQL errors, no rate limiting, no CSRF tokens.

What keeps the lab harmless:
  * it only listens on loopback (``assert_loopback_bind``);
  * the path traversal reads an in-memory VIRTUAL file system (a fake
    /etc/passwd ...): the real disk is never touched;
  * the command injection is SIMULATED by :class:`FakeShell`, a few hundred
    lines of pure Python string processing: no process is ever started;
  * SQL injections hit a throw-away SQLite database rebuilt at every start,
    through a read-only authorizer, with a time budget and size limits so a
    malicious query cannot freeze the event loop or fill the memory.

Each vulnerable handler is annotated with ``VULNERABILITY`` (what is wrong)
and ``FIX`` (how a real application must do it) - read them side by side
with the detections produced by the IDPS.

Architecture: an ``aiohttp`` web application. Handlers run on the event-loop
thread and use one ``sqlite3`` connection created by :func:`create_app`; they
never sleep or block for long, so the shop stays responsive even under the
lab's DoS simulations.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import logging
import math
import posixpath
import re
import secrets
import shlex
import sqlite3
import struct
import time
import zlib
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote_plus, unquote

from aiohttp import web

from aegis.config import load_config, resolve_path
from aegis.core.safety import assert_loopback_bind
from aegis.lab import catalog
from aegis.lab.accounts import LAB_USERS

log = logging.getLogger("aegis.lab.target_app")

APP_NAME = "AEGIS Shop"
APP_VERSION = "1.4.2"

PAGE_SIZE = 24                 # products per listing page
SEARCH_LIMIT = 50              # rows of a normal search (an injection can remove the LIMIT)
COMMENTS_PER_PAGE = 20
MAX_COMMENTS = 500             # only the most recent comments are kept
MAX_ORDERS = 2000
MAX_MESSAGES = 500
MAX_SESSIONS = 10_000
MAX_CARTS = 5_000
MAX_CART_LINES = 50
MAX_ROWS = 10_000              # rows rendered at most for one (possibly injected) query
QUERY_TIME_BUDGET_S = 0.3      # one SQL statement is interrupted after this time
MAX_SQL_VALUE_BYTES = 5_000_000
SESSION_COOKIE = "session"
CART_COOKIE = "cart_id"

# ---------------------------------------------------------------------------
# Virtual file system used by the (simulated) path traversal.
# ---------------------------------------------------------------------------
APP_ROOT = "/srv/shop"
PUBLIC_ROOT = "/srv/shop/public"   # the only folder /download is *meant* to serve

ETC_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
postgres:x:112:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
deploy:x:1000:1000:AEGIS Shop deploy user,,,:/home/deploy:/bin/bash
"""

FAKE_APP_SOURCE = '''"""AEGIS Shop 1.4.2 - excerpt of app.py (FAKE LAB FILE)."""
import sqlite3
from shop.web import app, request, render

db = sqlite3.connect("/srv/shop/data/shop.db")

@app.get("/product")
def product():
    pid = request.args["id"]
    # TODO(security): use a parameterised query!
    row = db.execute("SELECT * FROM products WHERE id = " + pid).fetchone()
    return render("product.html", product=row)

@app.post("/login")
def login():
    u, p = request.form["username"], request.form["password"]
    sql = "SELECT id, username, role FROM users WHERE username = '" + u + "' AND password = '" + p + "'"
    user = db.execute(sql).fetchone()
    ...

@app.get("/tools/ping")
def ping():
    return shell_exec("ping -c 1 " + request.args["host"])   # what could go wrong?
'''

#: Fixed files of the fake server. Generated public files (catalog.txt,
#: price-list.csv) are added per application by :func:`build_virtual_fs`.
VIRTUAL_FS: dict[str, str] = {
    "/etc/passwd": ETC_PASSWD,
    "/etc/hostname": "aegis-shop\n",
    "/etc/hosts": (
        "127.0.0.1\tlocalhost\n"
        "10.0.2.15\taegis-shop aegis-shop.lab\n"
        "10.0.2.20\tdb.aegis-shop.lab\n"
        "10.0.2.25\tmail.aegis-shop.lab\n"
        "::1\tlocalhost ip6-localhost ip6-loopback\n"
    ),
    "/etc/group": (
        "root:x:0:\ndaemon:x:1:\nadm:x:4:syslog\nwww-data:x:33:\nbackup:x:34:\nsudo:x:27:deploy\n"
        "postgres:x:120:\ndeploy:x:1000:\n"
    ),
    "/etc/issue": "Ubuntu 22.04.4 LTS \\n \\l\n\n",
    "/etc/os-release": (
        'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
        'VERSION="22.04.4 LTS (Jammy Jellyfish)"\nID=ubuntu\nID_LIKE=debian\n'
    ),
    "/proc/version": "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc 11.4.0) #101-Ubuntu SMP\n",
    "/proc/self/environ": (
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\0HOSTNAME=aegis-shop\0"
        "HOME=/var/www\0APP_ENV=production\0SECRET_KEY=aegis-lab-FAKE-secret-key-3f9c2e7a\0"
    ),
    "/srv/shop/app.py": FAKE_APP_SOURCE,
    "/srv/shop/config.py": (
        "# AEGIS Shop configuration - FAKE LAB FILE served by the simulated path traversal.\n"
        "# None of these secrets is real: they exist so that a successful attack has a 'loot'.\n"
        "DEBUG = True\n"
        "SECRET_KEY = \"aegis-lab-FAKE-secret-key-3f9c2e7a\"\n"
        "DATABASE_URL = \"sqlite:////srv/shop/data/shop.db\"\n"
        "ADMIN_EMAIL = \"admin@aegis-shop.lab\"\n"
        "SMTP_PASSWORD = \"FAKE-smtp-password-not-real\"\n"
        "PAYMENT_API_KEY = \"FAKE-lab-payment-key-not-real\"\n"
    ),
    "/srv/shop/.env": "APP_ENV=production\nSECRET_KEY=aegis-lab-FAKE-secret-key-3f9c2e7a\nDEBUG=1\n",
    "/srv/shop/requirements.txt": "aiohttp==3.9.1\njinja2==3.1.2\n",
    "/srv/shop/public/terms.txt": (
        "AEGIS Shop - Terms and conditions\n=================================\n"
        "1. Prices include VAT.\n2. Orders are shipped within 24 hours on business days.\n"
        "3. You may return any item within 30 days for a full refund.\n"
        "4. This shop is a fictional training target: no real order is ever delivered.\n"
    ),
    "/srv/shop/public/shipping.txt": (
        "Shipping rates\n==============\nStandard (3-5 days): 4.90 EUR, free from 50 EUR\n"
        "Express (24 h): 9.90 EUR\nPick-up point: 2.90 EUR\n"
    ),
    "/srv/shop/public/manuals/quick-start-guide.txt": (
        "Quick start guide\n=================\n1. Unpack the product.\n2. Charge it for 2 hours.\n"
        "3. Hold the power button for 3 seconds.\n"
    ),
    "/srv/shop/public/manuals/warranty.txt": (
        "Warranty\n========\nAll products have a 2-year warranty. Keep your invoice.\n"
    ),
    "/srv/shop/public/manuals/router-x200.txt": (
        "Router X200 - user manual\n=========================\nDefault address: 192.168.1.1\n"
        "Firmware update: Settings > System > Update firmware.\n"
    ),
}

#: Files that exist but cannot be read by the web server user (www-data).
PROTECTED_FILES = frozenset({
    "/etc/shadow", "/etc/sudoers", "/root/.bash_history", "/root/.ssh/id_rsa", "/srv/shop/data/shop.db",
})


def build_virtual_fs(products: list[catalog.Product]) -> dict[str, str]:
    """Virtual file system of one shop: :data:`VIRTUAL_FS` + files generated from the catalogue."""
    vfs = dict(VIRTUAL_FS)
    lines = ["AEGIS Shop - product catalogue (excerpt)", "=" * 40,
             f"{len(products)} products in {len({p.category for p in products})} categories.", ""]
    by_category: dict[str, list[catalog.Product]] = {}
    for p in products:
        by_category.setdefault(p.category, []).append(p)
    for category in sorted(by_category):
        items = by_category[category]
        lines.append(f"{category} ({len(items)} products)")
        lines.extend(f"  {p.sku}  {p.brand} {p.name} - {p.price:.2f} EUR" for p in items[:8])
        lines.append("")
    vfs[f"{PUBLIC_ROOT}/catalog.txt"] = "\n".join(lines)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["sku", "name", "brand", "category", "price_eur", "in_stock"])
    for p in products[:300]:
        writer.writerow([p.sku, p.name, p.brand, p.category, f"{p.price:.2f}", "yes" if p.stock else "no"])
    vfs[f"{PUBLIC_ROOT}/price-list.csv"] = buf.getvalue()
    return vfs


def _directories(paths: set[str] | dict[str, str] | frozenset[str]) -> set[str]:
    """Every parent directory of the given absolute paths ("/" included)."""
    dirs = {"/"}
    for path in paths:
        parent = posixpath.dirname(path)
        while parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    return dirs


def _normalize(path: str) -> str:
    """posixpath.normpath + a single leading slash (normpath keeps a leading '//')."""
    return "/" + posixpath.normpath(path).lstrip("/")


# ---------------------------------------------------------------------------
# Simulated shell for the command-injection lab. NOTHING IS EXECUTED HERE.
# ---------------------------------------------------------------------------
FAKE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOSTNAME": "aegis-shop",
    "HOME": "/var/www",
    "USER": "www-data",
    "SHELL": "/bin/sh",
    "PWD": APP_ROOT,
    "LANG": "C.UTF-8",
    "APP_ENV": "production",
    "APP_VERSION": APP_VERSION,
    "SECRET_KEY": "aegis-lab-FAKE-secret-key-3f9c2e7a",
}
FAKE_ID = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
FAKE_UNAME = ("Linux aegis-shop 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 "
              "x86_64 x86_64 x86_64 GNU/Linux")
FAKE_DNS = {
    "localhost": "127.0.0.1", "aegis-shop": "10.0.2.15", "aegis-shop.lab": "10.0.2.15",
    "db.aegis-shop.lab": "10.0.2.20", "mail.aegis-shop.lab": "10.0.2.25",
}
_IPV4_RE = re.compile(r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                          r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$")
_VAR_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_FD_DUP_RE = re.compile(r"\s*\d*>&\d+")                          # 2>&1, >&2
_REDIRECT_OUT_RE = re.compile(r"\s*(\d*|&)>>?\s*([^\s<>]+)")      # > file, 2>/dev/null, &>log
_REDIRECT_IN_RE = re.compile(r"\s*<\s*([^\s<>]+)")                # < file
SHELL_METACHARACTERS = (";", "|", "&", "`", "$(", "\n")


def has_shell_metacharacters(text: str) -> bool:
    """True if ``text`` contains a character that a POSIX shell interprets (; | & ` $( newline)."""
    return any(m in text for m in SHELL_METACHARACTERS)


def _split_command_list(line: str) -> list[tuple[str, str]]:
    """Split ``a; b && c | d`` into ``[(';','a'), (';','b'), ('&&','c'), ('|','d')]``.

    The operator stored with each command is the one that *precedes* it. Quotes
    and backslash escapes are respected, ``2>&1``/``&>`` are not separators.
    """
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    op = ";"
    quote: str | None = None
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            buf.append(line[i:i + 2])
            i += 2
            continue
        two = line[i:i + 2]
        if two in ("&&", "||"):
            parts.append((op, "".join(buf)))
            buf, op = [], two
            i += 2
            continue
        if c == "&" and (line[i - 1:i] == ">" or line[i + 1:i + 2] == ">"):
            buf.append(c)              # redirection (2>&1, &>file), not a separator
            i += 1
            continue
        if c in ";\n&|":
            parts.append((op, "".join(buf)))
            buf, op = [], ("|" if c == "|" else ";")
            i += 1
            continue
        buf.append(c)
        i += 1
    parts.append((op, "".join(buf)))
    return parts


class FakeShell:
    """A tiny SIMULATED ``/bin/sh`` used by the vulnerable ping tool. It never executes anything.

    A real vulnerable application would run ``sh -c "ping -c 1 " + host``. Here
    the command line is parsed like a shell would (``;``, ``&&``, ``||``, ``|``,
    ``&``, newlines, ``$(...)`` and backtick substitutions, ``$VAR`` and
    ``${IFS}``, redirections) and each command is looked up in a table of
    Python functions returning canned, believable output (``id``, ``whoami``,
    ``uname -a``, ``cat /etc/passwd`` read from the *virtual* file system...).
    Unknown programs answer ``sh: 1: <cmd>: not found`` like dash does.

    Because it is pure string processing, the attacker gets realistic feedback
    (so the attack simulators and the IDPS see realistic exchanges) while the
    host machine stays completely safe.
    """

    MAX_COMMANDS = 32
    MAX_DEPTH = 3
    MAX_OUTPUT = 64_000

    def __init__(self, vfs: dict[str, str], cwd: str = APP_ROOT) -> None:
        self.vfs = vfs
        self.cwd = cwd
        self.dirs = _directories(set(vfs) | set(PROTECTED_FILES))
        self.env = dict(FAKE_ENV, PWD=cwd, IFS=" ")
        self.commands: dict[str, Callable[[list[str], str | None], tuple[str, int]]] = {
            "ping": self._ping, "id": self._id, "whoami": self._whoami, "uname": self._uname,
            "hostname": self._hostname, "pwd": self._pwd, "cd": self._cd, "ls": self._ls, "cat": self._cat,
            "head": self._head, "tail": self._tail, "grep": self._grep, "echo": self._echo, "env": self._env,
            "printenv": self._env, "ps": self._ps, "ifconfig": self._ifconfig, "ip": self._ip, "date": self._date,
            "uptime": self._uptime, "which": self._which, "sleep": self._sleep, "true": self._true,
            "false": self._false,
        }

    # -- entry point ---------------------------------------------------------
    def run(self, command_line: str, depth: int = 0) -> tuple[str, int]:
        """Simulate ``sh -c command_line``; returns (stdout+stderr, exit status)."""
        line = self._expand(command_line, depth)
        output: list[str] = []
        status = 0
        segments = _split_command_list(line)[: self.MAX_COMMANDS]
        pipe_input: str | None = None
        for idx, (op, text) in enumerate(segments):
            text = text.strip()
            if not text:
                continue
            if (op == "&&" and status != 0) or (op == "||" and status == 0):
                continue
            out, status = self._exec(text, pipe_input if op == "|" else None)
            if idx + 1 < len(segments) and segments[idx + 1][0] == "|":
                pipe_input = out                     # stdout feeds the next command
            else:
                output.append(out)
                pipe_input = None
        return "".join(output)[: self.MAX_OUTPUT], status

    # -- parsing helpers -------------------------------------------------------
    def _expand(self, line: str, depth: int) -> str:
        """Command substitution ``$(...)`` / backticks, then ``$VAR`` expansion."""
        out: list[str] = []
        i, n = 0, len(line)
        while i < n:
            if line.startswith("$(", i):
                level, j = 1, i + 2
                while j < n and level:
                    level += {"(": 1, ")": -1}.get(line[j], 0)
                    j += 1
                inner = line[i + 2: j - 1 if level == 0 else j]
                out.append(self._capture(inner, depth))
                i = j
                continue
            if line[i] == "`":
                j = line.find("`", i + 1)
                inner = line[i + 1:] if j == -1 else line[i + 1:j]
                out.append(self._capture(inner, depth))
                i = n if j == -1 else j + 1
                continue
            out.append(line[i])
            i += 1
        return _VAR_RE.sub(lambda m: self.env.get(m.group(1), ""), "".join(out))

    def _capture(self, inner: str, depth: int) -> str:
        """Output of a substituted command, newlines turned into spaces (shell word splitting)."""
        if depth >= self.MAX_DEPTH:
            return ""
        text, _ = self.run(inner, depth + 1)
        return " ".join(text.split())

    def _exec(self, text: str, stdin: str | None) -> tuple[str, int]:
        redirected = False
        text = _FD_DUP_RE.sub("", text)
        for m in list(_REDIRECT_OUT_RE.finditer(text)):
            if m.group(1) in ("", "1", "&"):
                redirected = True                    # stdout goes to a (fake) file
        text = _REDIRECT_OUT_RE.sub("", text)
        m_in = _REDIRECT_IN_RE.search(text)
        if m_in:
            stdin = self.vfs.get(self._abs(m_in.group(1)), "")
            text = _REDIRECT_IN_RE.sub("", text)
        try:
            argv = shlex.split(text, posix=True)
        except ValueError:                           # unbalanced quotes
            argv = text.split()
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv.pop(0)                              # FOO=bar cmd -> cmd
        if not argv:
            return "", 0
        name = argv[0]
        handler = self.commands.get(posixpath.basename(name))
        if handler is None:
            return f"sh: 1: {name}: not found\n", 127
        out, status = handler(argv[1:], stdin)
        return ("" if redirected else out), status

    def _abs(self, path: str) -> str:
        return _normalize(posixpath.join(self.cwd, path))

    def _read(self, prog: str, path: str) -> tuple[str | None, str]:
        full = self._abs(path)
        if full in PROTECTED_FILES:
            return None, f"{prog}: {path}: Permission denied\n"
        if full in self.vfs:
            return self.vfs[full], ""
        if full in self.dirs:
            return None, f"{prog}: {path}: Is a directory\n"
        return None, f"{prog}: {path}: No such file or directory\n"

    # -- fake programs -----------------------------------------------------------
    def _ping(self, args: list[str], stdin: str | None) -> tuple[str, int]:
        count, host, i = 1, None, 0
        while i < len(args):
            arg = args[i]
            if arg in ("-c", "-i", "-W", "-s", "-t", "-w") and i + 1 < len(args):
                if arg == "-c":
                    try:
                        count = int(args[i + 1])
                    except ValueError:
                        return f"ping: invalid argument: '{args[i + 1]}'\n", 1
                i += 2
                continue
            if not arg.startswith("-"):
                host = arg
            i += 1
        if host is None:
            return "ping: usage error: Destination address required\n", 1
        return fake_ping_output(host, count)

    def _id(self, args, stdin):
        return FAKE_ID + "\n", 0

    def _whoami(self, args, stdin):
        return "www-data\n", 0

    def _uname(self, args, stdin):
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-"))
        if "a" in flags:
            return FAKE_UNAME + "\n", 0
        parts = []
        if "s" in flags or not flags:
            parts.append("Linux")
        if "n" in flags:
            parts.append("aegis-shop")
        if "r" in flags:
            parts.append("5.15.0-91-generic")
        if "m" in flags:
            parts.append("x86_64")
        return " ".join(parts) + "\n", 0

    def _hostname(self, args, stdin):
        return "aegis-shop\n", 0

    def _pwd(self, args, stdin):
        return self.cwd + "\n", 0

    def _cd(self, args, stdin):
        target = self._abs(args[0]) if args else "/var/www"
        if target not in self.dirs and target != "/var/www":
            return f"sh: 1: cd: can't cd to {args[0]}\n", 2
        self.cwd = target
        self.env["PWD"] = target
        return "", 0

    def _ls(self, args, stdin):
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-"))
        paths = [a for a in args if not a.startswith("-")] or ["."]
        out: list[str] = []
        status = 0
        for p in paths:
            full = self._abs(p)
            if full in self.vfs or full in PROTECTED_FILES:
                out.append(self._ls_line(full, p, "l" in flags))
                continue
            if full not in self.dirs:
                out.append(f"ls: cannot access '{p}': No such file or directory\n")
                status = 2
                continue
            names = sorted({posixpath.relpath(x, full).split("/")[0]
                            for x in set(self.vfs) | set(PROTECTED_FILES) | self.dirs
                            if x != full and x.startswith(full.rstrip("/") + "/")})
            if "a" not in flags:
                names = [x for x in names if not x.startswith(".")]
            if len(paths) > 1:
                out.append(f"{p}:\n")
            if "l" in flags:
                out.append(f"total {4 * len(names)}\n")
                out.extend(self._ls_line(posixpath.join(full, x), x, True) for x in names)
            else:
                out.append("\n".join(names) + ("\n" if names else ""))
        return "".join(out), status

    def _ls_line(self, full: str, shown: str, long: bool) -> str:
        if not long:
            return shown + "\n"
        if full in self.dirs:
            return f"drwxr-xr-x 2 root     root     4096 Nov 30 09:12 {shown}\n"
        if full in PROTECTED_FILES:
            return f"-rw-r----- 1 root     root     1337 Nov 30 09:12 {shown}\n"
        size = len(self.vfs.get(full, "").encode("utf-8"))
        return f"-rw-r--r-- 1 www-data www-data {size:>5} Nov 30 09:12 {shown}\n"

    def _cat(self, args, stdin):
        files = [a for a in args if not a.startswith("-") or a == "-"]
        if not files:
            return stdin or "", 0
        out, status = [], 0
        for f in files:
            content, err = self._read("cat", f)
            if content is None:
                out.append(err)
                status = 1
            else:
                out.append(content)
        return "".join(out), status

    def _head_tail(self, prog: str, args: list[str], stdin: str | None) -> tuple[str, int]:
        n, files, i = 10, [], 0
        while i < len(args):
            if args[i] == "-n" and i + 1 < len(args):
                n = int(args[i + 1]) if args[i + 1].lstrip("-").isdigit() else 10
                i += 2
                continue
            if re.fullmatch(r"-\d+", args[i]):
                n = int(args[i][1:])
            else:
                files.append(args[i])
            i += 1
        content: str | None = stdin or ""
        if files:
            content, err = self._read(prog, files[0])
            if content is None:
                return err, 1
        lines = content.splitlines(keepends=True)
        n = max(0, n)
        return "".join(lines[:n] if prog == "head" else (lines[-n:] if n else [])), 0

    def _head(self, args, stdin):
        return self._head_tail("head", args, stdin)

    def _tail(self, args, stdin):
        return self._head_tail("tail", args, stdin)

    def _grep(self, args, stdin):
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-"))
        rest = [a for a in args if not a.startswith("-")]
        if not rest:
            return "Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2
        pattern, files = rest[0], rest[1:]
        content: str | None = stdin or ""
        if files:
            content, err = self._read("grep", files[0])
            if content is None:
                return err, 2
        # plain substring matching: never compile an attacker-supplied regex (ReDoS)
        needle = pattern.lower() if "i" in flags else pattern
        matched = [line for line in content.splitlines(keepends=True)
                   if (needle in (line.lower() if "i" in flags else line)) != ("v" in flags)]
        return "".join(matched), 0 if matched else 1

    def _echo(self, args, stdin):
        if args and args[0] == "-n":
            return " ".join(args[1:]), 0
        return " ".join(a for a in args if a != "-e") + "\n", 0

    def _env(self, args, stdin):
        return "".join(f"{k}={v}\n" for k, v in self.env.items() if k != "IFS"), 0

    def _ps(self, args, stdin):
        if any("a" in a or "e" in a for a in args):
            return ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                    "root           1  0.0  0.1   2616   592 ?        Ss   Nov30   0:00 /bin/sh -c python3 -m shop\n"
                    "www-data       7  0.4  2.3 412340 47520 ?        Sl   Nov30  12:31 python3 -m shop --port 8080\n"
                    "www-data     311  0.0  0.0   2616   600 ?        S    10:02   0:00 sh -c ping -c 1 ...\n"
                    "www-data     313  0.0  0.1   8648  3228 ?        R    10:02   0:00 ps aux\n"), 0
        return ("    PID TTY          TIME CMD\n      7 ?        00:12:31 python3\n"
                "    311 ?        00:00:00 sh\n    313 ?        00:00:00 ps\n"), 0

    def _ifconfig(self, args, stdin):
        return ("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                "        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n"
                "        ether 02:42:0a:00:02:0f  txqueuelen 0  (Ethernet)\n\n"
                "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
                "        inet 127.0.0.1  netmask 255.0.0.0\n"), 0

    def _ip(self, args, stdin):
        return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "2: eth0@if9: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP\n"
                "    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n"), 0

    def _date(self, args, stdin):
        return datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y") + "\n", 0

    def _uptime(self, args, stdin):
        return datetime.now(timezone.utc).strftime(" %H:%M:%S") + " up 12 days,  3:04,  0 users,  load average: 0.08, 0.03, 0.01\n", 0

    def _which(self, args, stdin):
        found = [f"/usr/bin/{a}" for a in args if a in self.commands]
        return "".join(f + "\n" for f in found), 0 if len(found) == len(args) and args else 1

    def _sleep(self, args, stdin):
        return "", 0          # never actually sleeps: handlers must stay fast

    def _true(self, args, stdin):
        return "", 0

    def _false(self, args, stdin):
        return "", 1


def fake_resolve(host: str) -> str | None:
    """Fake DNS: IPv4 literals, a few lab names, other valid names -> documentation addresses."""
    host = host.rstrip(".")
    if _IPV4_RE.match(host):
        return host
    if host.lower() in FAKE_DNS:
        return FAKE_DNS[host.lower()]
    if not _HOSTNAME_RE.match(host) or "." not in host or host.lower().endswith((".invalid", ".local")):
        return None
    h = zlib.crc32(host.lower().encode("utf-8"))
    prefix = ("192.0.2", "198.51.100", "203.0.113")[h % 3]       # RFC 5737 documentation ranges
    return f"{prefix}.{1 + (h >> 8) % 254}"


def fake_ping_output(host: str, count: int = 1) -> tuple[str, int]:
    """Believable ``ping -c N host`` output (no packet is ever sent)."""
    ip = fake_resolve(host)
    if ip is None:
        return f"ping: {host}: Name or service not known\n", 2
    count = max(1, min(count, 10))
    seed = zlib.crc32(host.encode("utf-8"))
    if ip.startswith("127."):
        base, ttl = 0.03 + (seed % 40) / 1000, 64
    elif ip.startswith("10."):
        base, ttl = 0.2 + (seed % 300) / 1000, 64
    else:
        base, ttl = 8 + (seed % 3000) / 100, 57
    rtts = [base * (1 + ((seed >> (i % 24)) % 9) / 40) for i in range(count)]
    who = ip if host == ip else f"{host} ({ip})"
    lines = [f"PING {host} ({ip}) 56(84) bytes of data."]
    lines += [f"64 bytes from {who}: icmp_seq={i + 1} ttl={ttl} time={r:.3f} ms" for i, r in enumerate(rtts)]
    avg = sum(rtts) / count
    mdev = math.sqrt(sum((r - avg) ** 2 for r in rtts) / count)
    lines += ["", f"--- {host} ping statistics ---",
              f"{count} packets transmitted, {count} received, 0% packet loss, time {(count - 1) * 1001}ms",
              f"rtt min/avg/max/mdev = {min(rtts):.3f}/{avg:.3f}/{max(rtts):.3f}/{mdev:.3f} ms"]
    return "\n".join(lines) + "\n", 0


# ---------------------------------------------------------------------------
# Static assets (served from memory)
# ---------------------------------------------------------------------------
STYLE_CSS = """:root { --brand: #1f5c8a; --accent: #f0a202; --bg: #f6f7f9; --text: #1d232a; --muted: #6b7682; }
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }
header { display: flex; flex-wrap: wrap; align-items: center; gap: 1rem; padding: .75rem 1.5rem; background: var(--brand); color: #fff; }
header a { color: #fff; text-decoration: none; }
.brand { display: flex; align-items: center; gap: .5rem; font-weight: 700; font-size: 1.2rem; }
nav { display: flex; flex-wrap: wrap; align-items: center; gap: 1rem; flex: 1; }
form.inline { display: inline; }
.search input { padding: .4rem .6rem; border-radius: 4px; border: 0; min-width: 14rem; }
button, .button { background: var(--accent); border: 0; border-radius: 4px; padding: .45rem .9rem; cursor: pointer; color: var(--text); }
main { max-width: 1100px; margin: 1.5rem auto; padding: 0 1rem; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 1rem; }
.card { background: #fff; border-radius: 8px; padding: 1rem; box-shadow: 0 1px 3px rgba(0, 0, 0, .08); }
.price { font-weight: 700; color: var(--brand); }
.muted { color: var(--muted); }
table { width: 100%; border-collapse: collapse; background: #fff; }
th, td { text-align: left; padding: .45rem .6rem; border-bottom: 1px solid #e3e6ea; }
.pagination a, .pagination span { margin-right: .5rem; }
.notice { background: #fff4d6; border-left: 4px solid var(--accent); padding: .6rem 1rem; }
.error { background: #fde8e8; border-left: 4px solid #c0392b; padding: .6rem 1rem; }
pre { background: #111a22; color: #d8e1e8; padding: 1rem; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; }
form.stack label { display: block; margin-top: .6rem; }
form.stack input, form.stack textarea, form.stack select { width: 100%; max-width: 32rem; padding: .4rem; }
.comment { border-bottom: 1px solid #e3e6ea; padding: .6rem 0; }
footer { text-align: center; color: var(--muted); font-size: .85rem; padding: 2rem 1rem; }
footer a { color: var(--muted); }
.lab-warning { color: #c0392b; }
"""

APP_JS = """// AEGIS Shop - tiny front-end helpers (no framework).
document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll("[data-add-to-cart]").forEach(function (button) {
    button.addEventListener("click", function () {
      fetch("/api/cart", {
        method: "POST",
        headers: {"Content-Type": "application/json", "Accept": "application/json"},
        body: JSON.stringify({product_id: Number(button.dataset.addToCart), qty: 1})
      }).then(function (r) { return r.json(); }).then(function (cart) {
        var counter = document.getElementById("cart-count");
        if (counter) { counter.textContent = cart.count; }
        button.textContent = "Added!";
      });
    });
  });
});
"""

LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <path d="M32 4 L56 12 V30 C56 45 46 55 32 60 C18 55 8 45 8 30 V12 Z" fill="#1f5c8a" stroke="#f0a202" stroke-width="3"/>
  <path d="M22 42 L32 18 L42 42 M26 34 H38" fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def _make_favicon() -> bytes:
    """A 16x16 32-bit .ico built in memory (blue square with a light centre)."""
    size = 16
    pixels = bytearray()
    for y in range(size):                      # BMP rows are stored bottom-up
        for x in range(size):
            inside = 4 <= x <= 11 and 4 <= y <= 11
            b, g, r = (0x02, 0xA2, 0xF0) if inside else (0x8A, 0x5C, 0x1F)
            pixels += bytes((b, g, r, 0xFF))
    and_mask = bytes(4 * size)                 # 1 bit per pixel, rows padded to 4 bytes
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, len(pixels) + len(and_mask), 0, 0, 0, 0)
    image = header + bytes(pixels) + and_mask
    return struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", size, size, 0, 0, 1, 32, len(image), 22) + image


FAVICON_ICO = _make_favicon()

STATIC_FILES: dict[str, tuple[bytes, str]] = {
    "style.css": (STYLE_CSS.encode("utf-8"), "text/css"),
    "app.js": (APP_JS.encode("utf-8"), "application/javascript"),
    "logo.svg": (LOGO_SVG.encode("utf-8"), "image/svg+xml"),
}

ROBOTS_TXT = "User-agent: *\nDisallow: /admin\nDisallow: /backup\n"

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
_SCHEMA = """
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS comments;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS messages;
CREATE TABLE users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,        -- clear text ON PURPOSE (CWE-256): never do this in real life
    role TEXT NOT NULL, email TEXT);
CREATE TABLE products (
    id INTEGER PRIMARY KEY, sku TEXT, name TEXT NOT NULL, brand TEXT, category TEXT,
    price REAL, stock INTEGER, rating REAL, description TEXT);
CREATE INDEX idx_products_category ON products(category);
CREATE TABLE comments (id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT, text TEXT, created_at TEXT);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, name TEXT, email TEXT, address TEXT, city TEXT,
    zip TEXT, country TEXT, shipping TEXT, payment TEXT, notes TEXT, total REAL, items TEXT, created_at TEXT);
CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT, subject TEXT, message TEXT, created_at TEXT);
"""

# Actions a (possibly injected) SELECT may perform: read tables, call functions,
# recursive CTEs and read-only pragma functions. Everything else (INSERT, UPDATE,
# DELETE, DROP, ATTACH...) is denied - "least privilege" at the database level.
_READ_ONLY_ACTIONS = frozenset({
    sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_PRAGMA,
    getattr(sqlite3, "SQLITE_RECURSIVE", 33),
})


def _read_only_authorizer(action: int, arg1: str | None, arg2: str | None, db_name: str | None,
                          source: str | None) -> int:
    return sqlite3.SQLITE_OK if action in _READ_ONLY_ACTIONS else sqlite3.SQLITE_DENY


def default_db_path() -> Path:
    """``lab.db_path`` from the configuration (``data/lab/shop.db`` by default)."""
    return resolve_path(load_config()["lab"]["db_path"])


def build_database(db_path: str | Path, products: list[catalog.Product]) -> sqlite3.Connection:
    """Create a fresh SQLite database (users, products, comments, orders, messages).

    ``db_path`` may be ``":memory:"``. An existing file is deleted first; if it
    is locked by another running instance, its tables are dropped and rebuilt.
    """
    if str(db_path) != ":memory:":
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ("", "-journal", "-wal", "-shm"):
            try:
                Path(f"{path}{suffix}").unlink(missing_ok=True)
            except OSError:
                pass        # still open elsewhere: the DROP TABLE statements below handle it
    # check_same_thread=False: the connection is only used from the event-loop thread,
    # but create_app() may run in another thread than the loop (e.g. in tests).
    conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=MEMORY")   # throw-away lab DB: speed over durability
    conn.execute("PRAGMA synchronous=OFF")
    conn.executescript(_SCHEMA)
    conn.execute("BEGIN")
    conn.executemany("INSERT INTO users (id, username, password, role, email) VALUES (?, ?, ?, ?, ?)",
                     [(i + 1, u.username, u.password, u.role, u.email) for i, u in enumerate(LAB_USERS)])
    conn.executemany(
        "INSERT INTO products (id, sku, name, brand, category, price, stock, rating, description) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [(p.id, p.sku, p.name, p.brand, p.category, p.price, p.stock, p.rating, p.description) for p in products])
    conn.executemany("INSERT INTO comments (author, text, created_at) VALUES (?, ?, ?)", catalog.INITIAL_COMMENTS)
    conn.execute("COMMIT")
    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SQL_VALUE_BYTES)   # randomblob(1e9) -> error, not 1 GB
    return conn


_UNSET: Any = object()


class ShopState:
    """Everything the shop keeps in memory, stored in ``app[SHOP_STATE]``.

    ``requests_by_ip`` counts requests per client IP (used by the tests and
    handy to check that the traffic generators really use many source IPs).
    """

    def __init__(self, db: sqlite3.Connection, db_path: str, seed: int, products: list[catalog.Product]) -> None:
        self.db = db
        self.db_path = db_path
        self.seed = seed
        self.n_products = len(products)
        self.vfs = build_virtual_fs(products)
        self.vfs_dirs = _directories(set(self.vfs) | set(PROTECTED_FILES))
        self.started = time.time()
        self.sessions: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.carts: OrderedDict[str, dict[int, int]] = OrderedDict()
        self.requests_total = 0
        self.requests_by_ip: Counter[str] = Counter()
        self.max_comments = MAX_COMMENTS
        self.query_budget_s = QUERY_TIME_BUDGET_S
        self._query_started = time.perf_counter()
        self.category_counts: dict[str, int] = dict(Counter(p.category for p in products))
        self.categories = sorted(self.category_counts)
        in_stock = sorted((p for p in products if p.stock), key=lambda p: (-p.rating, p.id))
        self.featured_ids = [p.id for p in in_stock[:8]]
        # Called every 2000 SQLite VM instructions: interrupts runaway queries
        # (e.g. an injected infinite recursive CTE) after query_budget_s.
        db.set_progress_handler(self._progress_guard, 2000)

    def _progress_guard(self) -> int:
        return 1 if time.perf_counter() - self._query_started > self.query_budget_s else 0

    def sql(self, statement: str, params: tuple | list = (), *, untrusted: bool = False,
            max_rows: int = MAX_ROWS) -> list[tuple]:
        """Run one SQL statement and return at most ``max_rows`` rows.

        ``untrusted=True`` marks statements built from user input (the
        vulnerable ones): they run under the read-only authorizer. Errors
        (``sqlite3.Error``, ``ValueError``) propagate to the caller.
        """
        self._query_started = time.perf_counter()
        if untrusted:
            self.db.set_authorizer(_read_only_authorizer)
        try:
            cur = self.db.execute(statement, params)
            try:
                return cur.fetchmany(max_rows) if cur.description else []
            finally:
                cur.close()
        finally:
            if untrusted:
                self.db.set_authorizer(None)

    def close(self) -> None:
        self.db.close()


SHOP_STATE = web.AppKey("aegis_shop_state", ShopState)

# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------
_PAGE_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - AEGIS Shop</title>
<link rel="icon" href="/favicon.ico">
<link rel="stylesheet" href="/static/style.css">
<script src="/static/app.js" defer></script>
</head>
<body>
<header>
<a class="brand" href="/"><img src="/static/logo.svg" alt="" width="32" height="32"> AEGIS Shop</a>
<nav>
<a href="/products">Products</a>
<a href="/comments">Reviews</a>
<a href="/cart">Cart (<span id="cart-count">{cart_count}</span>)</a>
<a href="/about">About</a>
<a href="/contact">Contact</a>
{account}
</nav>
<form class="search" action="/search" method="get" role="search">
<input type="search" name="q" placeholder="Search products..." aria-label="Search products">
<button type="submit">Search</button>
</form>
</header>
<main>
{body}
</main>
<footer>
<p>AEGIS Shop {version} &middot; <a href="/download?file=terms.txt">Terms</a> &middot;
<a href="/download?file=shipping.txt">Shipping</a> &middot; <a href="/download?file=catalog.txt">Catalogue</a>
&middot; <a href="/tools/ping">Network status</a></p>
<p class="lab-warning">Training target - deliberately vulnerable - loopback lab only.</p>
</footer>
</body>
</html>
"""


def esc(value: Any) -> str:
    """HTML-escape any value (the correct way to output untrusted data)."""
    return html.escape("" if value is None else str(value), quote=True)


def money(value: Any) -> str:
    """Format a price; non-numeric values (e.g. injected UNION rows) are shown as text."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return f"{value:,.2f} EUR"
    return esc(value)


def _state(request: web.Request) -> ShopState:
    return request.app[SHOP_STATE]


def _current_user(request: web.Request) -> dict[str, Any] | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    st = _state(request)
    user = st.sessions.get(token)
    if user is not None:
        st.sessions.move_to_end(token)
    return user


def _cart_for(request: web.Request, create: bool = False) -> tuple[str | None, dict[int, int], bool]:
    """(cart id, cart {product_id: qty}, newly_created)."""
    st = _state(request)
    cart_id = request.cookies.get(CART_COOKIE)
    if cart_id and cart_id in st.carts:
        st.carts.move_to_end(cart_id)
        return cart_id, st.carts[cart_id], False
    if not create:
        return None, {}, False
    cart_id = secrets.token_hex(12)
    st.carts[cart_id] = {}
    while len(st.carts) > MAX_CARTS:
        st.carts.popitem(last=False)
    return cart_id, st.carts[cart_id], True


def _layout(request: web.Request, title: str, body: str, *, status: int = 200, user: Any = _UNSET,
            headers: dict[str, str] | None = None) -> web.Response:
    if user is _UNSET:
        user = _current_user(request)
    if user:
        account = (f'<a href="/account">My account ({esc(user["username"])})</a>'
                   '<form class="inline" method="post" action="/logout"><button type="submit">Log out</button></form>')
    else:
        account = '<a href="/login">Log in</a>'
    _, cart, _ = _cart_for(request)
    doc = _PAGE_TEMPLATE.format(title=esc(title), body=body, account=account,
                                cart_count=sum(cart.values()), version=APP_VERSION)
    return web.Response(text=doc, status=status, content_type="text/html", headers=headers)


def _message_page(request: web.Request, status: int, title: str, message: str) -> web.Response:
    return _layout(request, title, f"<h1>{esc(title)}</h1><p>{esc(message)}</p>", status=status)


def _sql_error_html(exc: BaseException, statement: str) -> str:
    # VULNERABILITY (CWE-209): the raw database error AND the query are shown to
    # the visitor. Attackers use these messages to tune their injection
    # ("error-based SQL injection"). FIX: log the details server-side, show a
    # generic message.
    return (f'<div class="error"><p><b>Database error:</b> {type(exc).__name__}: {exc}</p>'
            f"<pre>{statement}</pre></div>")


def _redirect(location: str, status: int = 303) -> web.Response:
    return web.Response(status=status, headers={"Location": location})


def _int_query(request: web.Request, name: str, default: int) -> int | None:
    raw = request.query.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return None


async def _read_form(request: web.Request) -> dict[str, str]:
    """Form fields of a POST (urlencoded, multipart or JSON); malformed bodies give ``{}``."""
    try:
        if request.content_type == "application/json":
            data = await request.json()
            return {str(k): "" if v is None else str(v) for k, v in data.items()} if isinstance(data, dict) else {}
        form = await request.post()
    except web.HTTPException:
        raise
    except Exception:         # noqa: BLE001 - garbage in the body: behave like an empty form
        return {}
    out: dict[str, str] = {}
    for key, value in form.items():
        if isinstance(value, str) and key not in out:
            out[key] = value
    return out


def _product_cards(rows: list[tuple]) -> str:
    """rows: (id, name, brand, price, rating, stock)."""
    cards = []
    for pid, name, brand, price, rating, stock in rows:
        availability = "In stock" if stock else "Out of stock"
        cards.append(
            f'<div class="card"><a href="/product?id={pid}"><b>{esc(name)}</b></a>'
            f'<p class="muted">{esc(brand)} &middot; {esc(rating)}/5 &middot; {availability}</p>'
            f'<p class="price">{money(price)}</p>'
            f'<button type="button" data-add-to-cart="{pid}">Add to cart</button></div>')
    return '<div class="grid">' + "".join(cards) + "</div>"


def _pagination(base: str, page_no: int, pages: int) -> str:
    sep = "&amp;" if "?" in base else "?"
    window = sorted({1, pages, *range(max(1, page_no - 2), min(pages, page_no + 2) + 1)})
    links = []
    if page_no > 1:
        links.append(f'<a href="{base}{sep}page={page_no - 1}">&laquo; Previous</a>')
    for p in window:
        links.append(f"<span>{p}</span>" if p == page_no else f'<a href="{base}{sep}page={p}">{p}</a>')
    if page_no < pages:
        links.append(f'<a href="{base}{sep}page={page_no + 1}">Next &raquo;</a>')
    return '<p class="pagination">' + " ".join(links) + "</p>"


def _cart_lines(st: ShopState, cart: dict[int, int]) -> list[dict[str, Any]]:
    if not cart:
        return []
    ids = list(cart)
    marks = ",".join("?" * len(ids))
    rows = st.sql(f"SELECT id, name, brand, price FROM products WHERE id IN ({marks})", ids)
    info = {r[0]: r for r in rows}
    lines = []
    for pid, qty in cart.items():
        if pid in info:
            _, name, brand, price = info[pid]
            lines.append({"product_id": pid, "name": name, "brand": brand, "price": price, "qty": qty,
                          "subtotal": round(price * qty, 2)})
    return lines


def _cart_json(st: ShopState, cart: dict[int, int]) -> dict[str, Any]:
    lines = _cart_lines(st, cart)
    return {"items": lines, "count": sum(line["qty"] for line in lines),
            "total": round(sum(line["subtotal"] for line in lines), 2)}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Handlers - public pages
# ---------------------------------------------------------------------------
async def home(request: web.Request) -> web.Response:
    st = _state(request)
    marks = ",".join("?" * len(st.featured_ids)) or "NULL"
    rows = st.sql(f"SELECT id, name, brand, price, rating, stock FROM products WHERE id IN ({marks})",
                  st.featured_ids)
    rows.sort(key=lambda r: -r[4])
    cats = " ".join(f'<a class="button" href="/products?category={esc(c)}">{esc(c)} ({st.category_counts[c]})</a>'
                    for c in st.categories)
    popular = ", ".join(f'<a href="/search?q={esc(q.replace(" ", "+"))}">{esc(q)}</a>'
                        for q in catalog.POPULAR_SEARCHES)
    body = (f"<h1>Welcome to AEGIS Shop</h1><p>{st.n_products} products, fast delivery, 30-day returns.</p>"
            f"<h2>Categories</h2><p>{cats}</p><h2>Our best-rated products</h2>{_product_cards(rows)}"
            f"<h2>Popular searches</h2><p>{popular}</p>")
    return _layout(request, "Home", body)


_SORTS = {"": "id", "price_asc": "price ASC, id", "price_desc": "price DESC, id", "name": "name, id",
          "rating": "rating DESC, id"}


async def products_page(request: web.Request) -> web.Response:
    st = _state(request)
    page_no = _int_query(request, "page", 1)
    if page_no is None:
        return _message_page(request, 400, "Bad request", "The page number must be an integer.")
    category = request.query.get("category", "")
    sort = request.query.get("sort", "")
    if category and category not in st.category_counts:
        return _message_page(request, 404, "Category not found", "This category does not exist.")
    if sort not in _SORTS:
        sort = ""
    total = st.category_counts[category] if category else st.n_products
    pages = max(1, math.ceil(total / PAGE_SIZE))
    if page_no < 1 or page_no > pages:
        return _message_page(request, 404, "Page not found", f"There are only {pages} pages of products.")
    where, params = ("WHERE category = ?", [category]) if category else ("", [])
    # SAFE: the ORDER BY clause comes from a fixed allow-list, values are bound parameters.
    rows = st.sql(f"SELECT id, name, brand, price, rating, stock FROM products {where} "
                  f"ORDER BY {_SORTS[sort]} LIMIT ? OFFSET ?", params + [PAGE_SIZE, (page_no - 1) * PAGE_SIZE])
    base = "/products" + (f"?category={esc(category)}" if category else "")
    cats = " &middot; ".join(f'<a href="/products?category={esc(c)}">{esc(c)}</a>' for c in st.categories)
    title = f"{category} products" if category else "All products"
    body = (f"<h1>{esc(title)}</h1><p>{cats}</p><p class=\"muted\">{total} products - page {page_no} of {pages}"
            f"</p>{_product_cards(rows)}{_pagination(base, page_no, pages)}")
    return _layout(request, title, body)


async def product_page(request: web.Request) -> web.Response:
    st = _state(request)
    raw_id = request.query.get("id")
    if raw_id is None or raw_id == "":
        return _message_page(request, 400, "Bad request", "Missing product id.")
    # VULNERABILITY (CWE-89, numeric SQL injection): the id is pasted into the
    # SQL text, so "1 OR 1=1", "0 UNION SELECT ..." or "1 AND 1=2" change the
    # query itself. FIX: st.sql("... WHERE id = ?", (int(raw_id),)).
    statement = ("SELECT id, name, brand, category, price, stock, rating, description, sku "
                 "FROM products WHERE id = " + raw_id)
    try:
        rows = st.sql(statement, untrusted=True, max_rows=1)
    except (sqlite3.Error, ValueError) as exc:
        return _layout(request, "Error", "<h1>Product</h1>" + _sql_error_html(exc, statement), status=500)
    if not rows:
        return _message_page(request, 404, "Product not found", "This product does not exist (any more).")
    pid, name, brand, category, price, stock, rating, description, sku = rows[0]
    try:
        related = st.sql("SELECT id, name, brand, price, rating, stock FROM products "
                         "WHERE category = ? AND id != ? ORDER BY id LIMIT 4", (category, pid))
    except (sqlite3.Error, ValueError):
        related = []
    body = (f'<p><a href="/products?category={esc(category)}">{esc(category)}</a></p>'
            f"<h1>{esc(name)}</h1><p class=\"muted\">{esc(brand)} &middot; SKU {esc(sku)} &middot; "
            f"rated {esc(rating)}/5</p><p class=\"price\">{money(price)}</p><p>{esc(description)}</p>"
            f"<p>{'In stock: ' + esc(stock) if stock else 'Out of stock'}</p>"
            f'<button type="button" data-add-to-cart="{esc(pid)}">Add to cart</button>'
            f"<h2>You may also like</h2>{_product_cards(related)}")
    return _layout(request, str(name), body)


async def search_page(request: web.Request) -> web.Response:
    st = _state(request)
    q = request.query.get("q")
    if not q:
        popular = ", ".join(f'<a href="/search?q={esc(p.replace(" ", "+"))}">{esc(p)}</a>'
                            for p in catalog.POPULAR_SEARCHES)
        return _layout(request, "Search", f"<h1>Search</h1><p>Popular searches: {popular}</p>")
    # VULNERABILITY (CWE-89, string SQL injection): q is concatenated inside a
    # quoted LIKE pattern. A quote closes the string: "' UNION SELECT username,
    # password, role FROM users--" appends the users table (3 columns, like this
    # query) and "--" comments out the rest, LIMIT included.
    # FIX: st.sql("... WHERE name LIKE ? OR brand LIKE ? ...", (f"%{q}%", f"%{q}%")).
    statement = ("SELECT id, name, price FROM products WHERE name LIKE '%" + q + "%' OR brand LIKE '%"
                 + q + "%' ORDER BY name LIMIT " + str(SEARCH_LIMIT))
    # VULNERABILITY (CWE-79, reflected XSS): q is echoed WITHOUT escaping, so
    # "<script>...</script>" in the URL runs in the victim's browser.
    # FIX: "Results for " + esc(q)  (and a Content-Security-Policy header).
    header = f"<h1>Search</h1><p>Results for {q}</p>"
    try:
        rows = st.sql(statement, untrusted=True)
    except (sqlite3.Error, ValueError) as exc:
        return _layout(request, "Search", header + _sql_error_html(exc, statement), status=500)
    if not rows:
        return _layout(request, "Search", header + "<p>No products found. Try another search.</p>")
    # Like most shops (Amazon "keywords=", eBay "_nkw="), result links carry the
    # query for analytics - URL-encoded, so this part is safe.
    ref = "&amp;q=" + quote_plus(q)
    lines = "".join(f'<tr><td>{esc(r[0])}</td><td><a href="/product?id={esc(r[0])}{ref}">{esc(r[1])}</a></td>'
                    f"<td>{money(r[2])}</td></tr>" for r in rows)
    table = (f"<p class=\"muted\">{len(rows)} result(s)</p><table><tr><th>#</th><th>Product</th>"
             f"<th>Price</th></tr>{lines}</table>")
    return _layout(request, "Search", header + table)


_LOGIN_FORM = """<h1>Log in</h1>{error}
<form class="stack" method="post" action="/login">
<label>Username <input name="username" autocomplete="username" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<p><button type="submit">Log in</button></p>
</form>
<p class="muted">No account yet? Accounts are created by the shop staff.</p>"""


async def login_form(request: web.Request) -> web.Response:
    return _layout(request, "Log in", _LOGIN_FORM.format(error=""))


async def login_submit(request: web.Request) -> web.Response:
    st = _state(request)
    form = await _read_form(request)
    username = form.get("username", "")
    password = form.get("password", "")
    # VULNERABILITY (CWE-89, authentication bypass): both fields are pasted into
    # the SQL text. "admin' --" turns the query into
    #   ... WHERE username = 'admin' --' AND password = '...'
    # and everything after "--" (the password check!) becomes a comment.
    # FIX: parameterised query + salted password hashes (bcrypt/argon2) +
    # rate limiting / account lockout against brute force.
    statement = ("SELECT id, username, role FROM users WHERE username = '" + username
                 + "' AND password = '" + password + "'")
    try:
        rows = st.sql(statement, untrusted=True, max_rows=1)
    except (sqlite3.Error, ValueError) as exc:
        return _layout(request, "Log in", "<h1>Log in</h1>" + _sql_error_html(exc, statement), status=500)
    if not rows:
        error = '<p class="error">Invalid credentials</p>'
        return _layout(request, "Log in", _LOGIN_FORM.format(error=error), status=401)
    user_id, user_name, role = rows[0]
    email = ""
    try:
        found = st.sql("SELECT email FROM users WHERE id = ?", (user_id,), max_rows=1)
        email = found[0][0] if found else ""
    except (sqlite3.Error, ValueError):
        pass
    token = secrets.token_hex(16)
    user = {"user_id": user_id, "username": str(user_name), "role": str(role), "email": email or "",
            "created": time.time()}
    st.sessions[token] = user
    while len(st.sessions) > MAX_SESSIONS:
        st.sessions.popitem(last=False)
    body = (f"<h1>Welcome, {esc(user_name)}</h1><p>You are now logged in.</p>"
            '<p><a href="/account">Go to my account</a> &middot; <a href="/products">Continue shopping</a></p>')
    response = _layout(request, "Welcome", body, user=user)
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="Lax", path="/")
    return response


async def logout(request: web.Request) -> web.Response:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        _state(request).sessions.pop(token, None)
    response = _redirect("/", 303)
    response.del_cookie(SESSION_COOKIE, path="/")
    return response


async def account_page(request: web.Request) -> web.Response:
    user = _current_user(request)
    if user is None:
        return _redirect("/login", 302)
    st = _state(request)
    orders = st.sql("SELECT id, total, created_at FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 10",
                    (user["user_id"],))
    rows = "".join(f"<tr><td>#{o[0]}</td><td>{money(o[1])}</td><td>{esc(o[2])}</td></tr>" for o in orders)
    orders_html = (f"<table><tr><th>Order</th><th>Total</th><th>Date</th></tr>{rows}</table>"
                   if orders else "<p>No orders yet.</p>")
    admin = '<p><a href="/admin">Administration</a></p>' if user["role"] == "admin" else ""
    body = (f"<h1>My account</h1><p>Username: <b>{esc(user['username'])}</b><br>Email: {esc(user['email'])}"
            f"<br>Role: {esc(user['role'])}</p>{admin}<h2>My orders</h2>{orders_html}")
    return _layout(request, "My account", body, user=user)


async def comments_page(request: web.Request) -> web.Response:
    st = _state(request)
    page_no = _int_query(request, "page", 1)
    if page_no is None or page_no < 1:
        return _message_page(request, 400, "Bad request", "Invalid page number.")
    total = st.sql("SELECT COUNT(*) FROM comments")[0][0]
    pages = max(1, math.ceil(total / COMMENTS_PER_PAGE))
    if page_no > pages:
        return _message_page(request, 404, "Page not found", "No comments on this page.")
    rows = st.sql("SELECT id, author, text, created_at FROM comments ORDER BY id DESC LIMIT ? OFFSET ?",
                  (COMMENTS_PER_PAGE, (page_no - 1) * COMMENTS_PER_PAGE))
    # VULNERABILITY (CWE-79, stored XSS): author and text were saved as typed
    # and are rendered WITHOUT escaping: a "<script>" posted once runs in the
    # browser of every later visitor. FIX: esc(author), esc(text) (or a strict
    # HTML sanitiser if some markup must be allowed) + Content-Security-Policy.
    items = "".join(f'<div class="comment" id="c{cid}"><p><b>{author}</b> '
                    f'<span class="muted">{esc(created)}</span></p><p>{text}</p></div>'
                    for cid, author, text, created in rows)
    form = ('<h2>Leave a review</h2><form class="stack" method="post" action="/comment">'
            '<label>Name <input name="author" maxlength="80"></label>'
            '<label>Review <textarea name="text" rows="4" required></textarea></label>'
            '<p><button type="submit">Post</button></p></form>')
    body = (f"<h1>Customer reviews</h1><p class=\"muted\">{total} reviews</p>{items}"
            f"{_pagination('/comments', page_no, pages) if pages > 1 else ''}{form}")
    return _layout(request, "Reviews", body)


async def comment_submit(request: web.Request) -> web.Response:
    st = _state(request)
    form = await _read_form(request)
    author = (form.get("author") or "Anonymous").strip()[:80] or "Anonymous"
    text = (form.get("text") or "").strip()[:4000]
    if not text:
        return _message_page(request, 400, "Empty review", "Please write something before posting.")
    # SAFE SQL (bound parameters): a review such as "don't buy the 'XL' one" is
    # stored correctly. The vulnerability of this feature is the OUTPUT (stored XSS).
    st.sql("INSERT INTO comments (author, text, created_at) VALUES (?, ?, ?)", (author, text, _now()))
    st.sql("DELETE FROM comments WHERE id <= (SELECT MAX(id) FROM comments) - ?", (st.max_comments,))
    return _redirect("/comments", 303)        # Post/Redirect/Get


async def download(request: web.Request) -> web.Response:
    st = _state(request)
    name = request.query.get("file")
    if not name:
        return _message_page(request, 400, "Bad request", "Missing 'file' parameter.")
    # VULNERABILITY (CWE-22, path traversal), reproduced on a VIRTUAL file system:
    # 1. the name is URL-decoded a second time (double-decoding bug: %252e%252e%252f -> ../);
    # 2. it is cut at a NUL byte like a C string ("../../etc/passwd%00.pdf");
    # 3. it is joined to the public folder and normalised WITHOUT checking that
    #    the result is still inside it, so "../../../../etc/passwd" escapes it.
    # FIX: reject names containing "/", "\\" or "..", or check
    #      os.path.commonpath([root, real_path]) == root after resolving.
    name = unquote(name).split("\x00", 1)[0]
    path = _normalize(posixpath.join(PUBLIC_ROOT, name))
    if path in PROTECTED_FILES:
        return web.Response(status=403, text=f"PermissionError: [Errno 13] Permission denied: '{path}'\n")
    content = st.vfs.get(path)
    if content is None:
        if path in st.vfs_dirs:
            return web.Response(status=500, text=f"IsADirectoryError: [Errno 21] Is a directory: '{path}'\n")
        return web.Response(status=404, text=f"FileNotFoundError: [Errno 2] No such file or directory: '{path}'\n")
    content_type = "text/csv" if path.endswith(".csv") else "text/plain"
    filename = posixpath.basename(path)
    return web.Response(text=content, content_type=content_type,
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})


async def ping_tool(request: web.Request) -> web.Response:
    st = _state(request)
    host = request.query.get("host")
    form = ('<form method="get" action="/tools/ping"><label>Host or IP address '
            f'<input name="host" value="{esc(host or "")}" placeholder="127.0.0.1"></label> '
            '<button type="submit">Ping</button></form>')
    if host is None:
        return _layout(request, "Network status", f"<h1>Network diagnostics</h1>{form}")
    # VULNERABILITY (CWE-78, OS command injection), SIMULATED: a real vulnerable
    # app would run  sh -c "ping -c 1 " + host  so "127.0.0.1; id" also runs id.
    # Here FakeShell only *imitates* the shell: no process is ever created.
    # FIX: validate host with a strict regex/ipaddress, and call the program
    # without a shell: subprocess.run(["ping", "-c", "1", host], shell=False).
    command = "ping -c 1 " + host
    output, _status = FakeShell(st.vfs).run(command)
    body = (f"<h1>Network diagnostics</h1>{form}<pre>$ {esc(command)}\n{esc(output)}</pre>")
    return _layout(request, "Network status", body)


async def about_page(request: web.Request) -> web.Response:
    files = "".join(f'<li><a href="/download?file={esc(f)}">{esc(f)}</a></li>' for f in catalog.DOWNLOADABLE_FILES)
    body = ("<h1>About AEGIS Shop</h1><p>AEGIS Shop is a fictional online store used as a training target for "
            "the AEGIS intrusion detection and prevention lab. It is <b>deliberately vulnerable</b>.</p>"
            f"<h2>Downloads</h2><ul>{files}</ul>")
    return _layout(request, "About", body)


_CONTACT_FORM = """<h1>Contact us</h1>
<form class="stack" method="post" action="/contact">
<label>Name <input name="name" required></label>
<label>Email <input name="email" type="email" required></label>
<label>Subject <input name="subject"></label>
<label>Message <textarea name="message" rows="5" required></textarea></label>
<p><button type="submit">Send</button></p>
</form>"""


async def contact_form(request: web.Request) -> web.Response:
    return _layout(request, "Contact", _CONTACT_FORM)


async def contact_submit(request: web.Request) -> web.Response:
    st = _state(request)
    form = await _read_form(request)
    message = (form.get("message") or "").strip()[:4000]
    if not message:
        return _message_page(request, 400, "Empty message", "Please write a message.")
    name = (form.get("name") or "").strip()[:120]
    st.sql("INSERT INTO messages (name, email, subject, message, created_at) VALUES (?, ?, ?, ?, ?)",
           (name, (form.get("email") or "")[:200], (form.get("subject") or "")[:200], message, _now()))
    st.sql("DELETE FROM messages WHERE id <= (SELECT MAX(id) FROM messages) - ?", (MAX_MESSAGES,))
    return _layout(request, "Contact", f"<h1>Thank you{', ' + esc(name) if name else ''}!</h1>"
                                       "<p>We will answer within 48 hours.</p>")


async def cart_page(request: web.Request) -> web.Response:
    st = _state(request)
    _, cart, _ = _cart_for(request)
    data = _cart_json(st, cart)
    if not data["items"]:
        return _layout(request, "Cart", '<h1>Your cart</h1><p>Your cart is empty. '
                                        '<a href="/products">Browse products</a></p>')
    rows = "".join(f'<tr><td><a href="/product?id={i["product_id"]}">{esc(i["name"])}</a></td><td>{i["qty"]}</td>'
                   f"<td>{money(i['subtotal'])}</td></tr>" for i in data["items"])
    checkout = ('<h2>Checkout</h2><form class="stack" method="post" action="/checkout">'
                '<label>Full name <input name="name" required></label>'
                '<label>Email <input name="email" type="email" required></label>'
                '<label>Address <input name="address" required></label>'
                '<label>City <input name="city" required></label><label>ZIP <input name="zip"></label>'
                '<label>Country <input name="country" value="TN"></label>'
                '<label>Shipping <select name="shipping"><option value="standard">Standard</option>'
                '<option value="express">Express</option><option value="pickup">Pick-up point</option></select></label>'
                '<label>Payment <select name="payment"><option value="cod">Cash on delivery</option>'
                '<option value="transfer">Bank transfer</option></select></label>'
                '<label>Notes <textarea name="notes" rows="2"></textarea></label>'
                '<p><button type="submit">Place order</button></p></form>')
    body = (f"<h1>Your cart</h1><table><tr><th>Product</th><th>Qty</th><th>Subtotal</th></tr>{rows}</table>"
            f"<p class=\"price\">Total: {money(data['total'])}</p>{checkout}")
    return _layout(request, "Cart", body)


async def checkout(request: web.Request) -> web.Response:
    st = _state(request)
    form = await _read_form(request)
    cart_id, cart, _ = _cart_for(request)
    data = _cart_json(st, cart)
    if not data["items"]:
        return _layout(request, "Checkout", '<h1>Checkout</h1><p class="notice">Your cart is empty.</p>')
    user = _current_user(request)
    fields = {k: (form.get(k) or "")[:300] for k in ("name", "email", "address", "city", "zip", "country",
                                                       "shipping", "payment", "notes")}
    st.sql("INSERT INTO orders (user_id, name, email, address, city, zip, country, shipping, payment, notes, total, "
           "items, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
           (user["user_id"] if user else None, fields["name"], fields["email"], fields["address"], fields["city"],
            fields["zip"], fields["country"], fields["shipping"], fields["payment"], fields["notes"], data["total"],
            json.dumps(data["items"], ensure_ascii=False), _now()))
    order_id = st.sql("SELECT last_insert_rowid()")[0][0]
    st.sql("DELETE FROM orders WHERE id <= (SELECT MAX(id) FROM orders) - ?", (MAX_ORDERS,))
    cart.clear()
    body = (f"<h1>Thank you{', ' + esc(fields['name']) if fields['name'] else ''}!</h1>"
            f"<p>Order <b>#{order_id}</b> is confirmed. Total: {money(data['total'])}.</p>"
            '<p><a href="/products">Continue shopping</a></p>')
    return _layout(request, "Order confirmed", body)


async def admin_page(request: web.Request) -> web.Response:
    user = _current_user(request)
    if user is None or user.get("role") != "admin":
        return _message_page(request, 403, "Forbidden", "Administrators only.")
    st = _state(request)
    users = st.sql("SELECT username, role, email FROM users ORDER BY id")
    orders = st.sql("SELECT id, name, total, created_at FROM orders ORDER BY id DESC LIMIT 10")
    n_comments = st.sql("SELECT COUNT(*) FROM comments")[0][0]
    user_rows = "".join(f"<tr><td>{esc(u)}</td><td>{esc(r)}</td><td>{esc(e)}</td></tr>" for u, r, e in users)
    order_rows = "".join(f"<tr><td>#{o[0]}</td><td>{esc(o[1])}</td><td>{money(o[2])}</td><td>{esc(o[3])}</td></tr>"
                         for o in orders)
    body = (f"<h1>Administration</h1><p>{st.n_products} products &middot; {len(users)} users &middot; "
            f"{n_comments} reviews &middot; {len(st.sessions)} active sessions</p>"
            f"<h2>Latest orders</h2><table>{order_rows}</table>"
            f"<h2>Users</h2><table><tr><th>Username</th><th>Role</th><th>Email</th></tr>{user_rows}</table>")
    return _layout(request, "Administration", body, user=user)


async def backup_page(request: web.Request) -> web.Response:
    return _message_page(request, 403, "Forbidden", "Directory listing denied.")


async def robots_txt(request: web.Request) -> web.Response:
    return web.Response(text=ROBOTS_TXT, content_type="text/plain")


async def health(request: web.Request) -> web.Response:
    return web.Response(text="ok", content_type="text/plain")


def _static_response(request: web.Request, body: bytes, content_type: str) -> web.Response:
    etag = '"' + hashlib.sha1(body).hexdigest()[:16] + '"'
    headers = {"ETag": etag, "Cache-Control": "public, max-age=3600"}
    if request.headers.get("If-None-Match") == etag:
        return web.Response(status=304, headers=headers)
    return web.Response(body=body, content_type=content_type, headers=headers)


async def static_file(request: web.Request) -> web.Response:
    item = STATIC_FILES.get(request.match_info["name"])
    if item is None:
        raise web.HTTPNotFound()
    return _static_response(request, *item)


async def favicon(request: web.Request) -> web.Response:
    return _static_response(request, FAVICON_ICO, "image/x-icon")


# ---------------------------------------------------------------------------
# Handlers - JSON API
# ---------------------------------------------------------------------------
def _json_error(status: int, message: str) -> web.Response:
    return web.json_response({"error": message}, status=status)


def _product_json(row: tuple) -> dict[str, Any]:
    pid, sku, name, brand, category, price, stock, rating = row
    return {"id": pid, "sku": sku, "name": name, "brand": brand, "category": category, "price": price,
            "stock": stock, "rating": rating}


_API_COLUMNS = "id, sku, name, brand, category, price, stock, rating"


async def api_products(request: web.Request) -> web.Response:
    st = _state(request)
    page_no = _int_query(request, "page", 1)
    limit = _int_query(request, "limit", 20)
    if page_no is None or limit is None or page_no < 1:
        return _json_error(400, "page and limit must be positive integers")
    limit = max(1, min(limit, 100))
    pages = max(1, math.ceil(st.n_products / limit))
    rows = st.sql(f"SELECT {_API_COLUMNS} FROM products ORDER BY id LIMIT ? OFFSET ?",
                  (limit, (page_no - 1) * limit))
    return web.json_response({"page": page_no, "limit": limit, "pages": pages, "total": st.n_products,
                              "items": [_product_json(r) for r in rows]})


async def api_product(request: web.Request) -> web.Response:
    st = _state(request)
    try:
        pid = int(request.match_info["id"])
    except ValueError:
        return _json_error(400, "product id must be an integer")
    rows = st.sql(f"SELECT {_API_COLUMNS} FROM products WHERE id = ?", (pid,), max_rows=1)
    if not rows:
        return _json_error(404, "product not found")
    return web.json_response(_product_json(rows[0]))


def _with_cart_cookie(response: web.Response, cart_id: str | None, created: bool) -> web.Response:
    if created and cart_id:
        response.set_cookie(CART_COOKIE, cart_id, httponly=True, samesite="Lax", path="/")
    return response


async def api_cart_get(request: web.Request) -> web.Response:
    st = _state(request)
    cart_id, cart, created = _cart_for(request, create=True)
    return _with_cart_cookie(web.json_response(_cart_json(st, cart)), cart_id, created)


async def api_cart_post(request: web.Request) -> web.Response:
    st = _state(request)
    try:
        data = await request.json()
    except ValueError:
        return _json_error(400, "invalid JSON body")
    if not isinstance(data, dict):
        return _json_error(400, "expected a JSON object {product_id, qty}")
    pid, qty = data.get("product_id"), data.get("qty", 1)
    if isinstance(pid, bool) or isinstance(qty, bool) or not isinstance(pid, int) or not isinstance(qty, int):
        return _json_error(400, "product_id and qty must be integers")
    if not -99 <= qty <= 99:
        return _json_error(400, "qty must be between -99 and 99")
    if not st.sql("SELECT 1 FROM products WHERE id = ?", (pid,), max_rows=1):
        return _json_error(404, "product not found")
    cart_id, cart, created = _cart_for(request, create=True)
    if pid not in cart and len(cart) >= MAX_CART_LINES:
        return _json_error(400, "too many different products in the cart")
    new_qty = min(99, cart.get(pid, 0) + qty)
    if new_qty > 0:
        cart[pid] = new_qty
    else:
        cart.pop(pid, None)
    return _with_cart_cookie(web.json_response(_cart_json(st, cart)), cart_id, created)


async def api_status(request: web.Request) -> web.Response:
    st = _state(request)
    return web.json_response({
        "status": "ok", "service": "aegis-shop", "version": APP_VERSION,
        "uptime_s": round(time.time() - st.started, 1), "products": st.n_products,
        "users": len(LAB_USERS), "sessions": len(st.sessions), "time": datetime.now(timezone.utc).isoformat(),
    })


# ---------------------------------------------------------------------------
# Middleware, application factory, runners
# ---------------------------------------------------------------------------
@web.middleware
async def _shop_middleware(request: web.Request, handler: Callable) -> web.StreamResponse:
    """Count requests per source IP, render a friendly 404 page and turn crashes into 500 pages.

    Note: the shop ignores every ``X-Lab-*`` header (lab ground truth for the IDPS dataset).
    """
    st = request.app[SHOP_STATE]
    st.requests_total += 1
    st.requests_by_ip[request.remote or "?"] += 1
    try:
        response = await handler(request)
    except web.HTTPNotFound:
        response = _layout(request, "Not found", "<h1>Page not found</h1><p>The page "
                           f"<code>{esc(request.path)}</code> does not exist.</p>"
                           '<p><a href="/">Back to the shop</a></p>', status=404)
    except web.HTTPException:
        raise
    except Exception:                                 # noqa: BLE001 - never crash the lab server
        log.exception("unhandled error on %s %s", request.method, request.path)
        response = _layout(request, "Server error", "<h1>500 - Internal server error</h1>", status=500)
    response.headers.setdefault("X-Powered-By", f"AegisShop/{APP_VERSION} (Python)")
    return response


def create_app(db_path: str | Path | None = None, *, seed: int = 0,
               n_products: int = catalog.N_PRODUCTS) -> web.Application:
    """Build the AEGIS Shop application with a FRESH, deterministic SQLite database.

    Args:
        db_path: database file (rebuilt from scratch), ``":memory:"``, or ``None``
            for ``lab.db_path`` of the configuration (``data/lab/shop.db``).
        seed: catalogue seed - same seed, same products.
        n_products: catalogue size (3000 by default).
    """
    path = default_db_path() if db_path is None else db_path
    products = catalog.generate_products(seed, n_products)
    db = build_database(path, products)
    state = ShopState(db, str(path), seed, products)

    app = web.Application(middlewares=[_shop_middleware])
    app[SHOP_STATE] = state
    r = app.router
    r.add_get("/", home)
    r.add_get("/products", products_page)
    r.add_get("/product", product_page)
    r.add_get("/search", search_page)
    r.add_get("/login", login_form)
    r.add_post("/login", login_submit)
    r.add_post("/logout", logout)
    r.add_get("/account", account_page)
    r.add_get("/comments", comments_page)
    r.add_post("/comment", comment_submit)
    r.add_get("/download", download)
    r.add_get("/tools/ping", ping_tool)
    r.add_get("/about", about_page)
    r.add_get("/contact", contact_form)
    r.add_post("/contact", contact_submit)
    r.add_get("/cart", cart_page)
    r.add_post("/checkout", checkout)
    r.add_get("/admin", admin_page)
    r.add_get("/admin/", admin_page)
    r.add_get("/backup", backup_page)
    r.add_get("/backup/", backup_page)
    r.add_get("/robots.txt", robots_txt)
    r.add_get("/health", health)
    r.add_get("/favicon.ico", favicon)
    r.add_get("/static/{name}", static_file)
    r.add_get("/api/products", api_products)
    r.add_get("/api/products/{id}", api_product)
    r.add_get("/api/cart", api_cart_get)
    r.add_post("/api/cart", api_cart_post)
    r.add_get("/api/status", api_status)

    async def _close_db(_app: web.Application) -> None:
        state.close()

    app.on_cleanup.append(_close_db)
    return app


async def start_app(host: str = "127.0.0.1", port: int = 8080, db_path: str | Path | None = None, *,
                    seed: int = 0, app: web.Application | None = None) -> web.AppRunner:
    """Start the shop in the running event loop and return its runner (``port=0`` = free port).

    ``app`` lets a caller start a pre-built application (e.g. with an extra test middleware).
    Stop it with :func:`stop_app`.
    """
    assert_loopback_bind(host)
    app = app if app is not None else create_app(db_path, seed=seed)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    try:
        await web.TCPSite(runner, host, port).start()
    except BaseException:
        await runner.cleanup()
        raise
    return runner


async def stop_app(runner: web.AppRunner) -> None:
    """Stop a shop started with :func:`start_app` (closes sockets and the database)."""
    await runner.cleanup()


def runner_url(runner: web.AppRunner) -> str:
    """Base URL (``http://127.0.0.1:<port>``) of a started runner - handy with ``port=0``."""
    host, port = runner.addresses[0][:2]
    return f"http://{host}:{port}"


_BANNER = """
==========================================================================
 AEGIS Shop {version} - DELIBERATELY VULNERABLE TRAINING TARGET
 Listening on http://{host}:{port}  (loopback only - never expose it)
 Database: {db}  ({products} products, seed {seed})
 Attack it through the IDPS gateway (default http://127.0.0.1:8000).
==========================================================================
"""


def run(host: str = "127.0.0.1", port: int = 8080, db_path: str | Path | None = None, *, seed: int = 0,
        access_log: bool = False) -> None:
    """Run the shop until Ctrl+C (blocking; used by the command line)."""
    assert_loopback_bind(host)
    app = create_app(db_path, seed=seed)
    st = app[SHOP_STATE]
    print(_BANNER.format(version=APP_VERSION, host=host, port=port, db=st.db_path, products=st.n_products,
                         seed=seed), flush=True)
    web.run_app(app, host=host, port=port, print=print,
                access_log=logging.getLogger("aiohttp.access") if access_log else None)


def main(argv: list[str] | None = None) -> int:
    """``python -m aegis.lab.target_app [--host H] [--port P] [--db PATH] [--seed N] [--access-log]``."""
    lab = load_config()["lab"]
    parser = argparse.ArgumentParser(description="AEGIS Shop - deliberately vulnerable lab web shop (loopback only)")
    parser.add_argument("--host", default=lab["host"])
    parser.add_argument("--port", type=int, default=lab["port"])
    parser.add_argument("--db", default=None, help="SQLite file rebuilt at start (default: lab.db_path)")
    parser.add_argument("--seed", type=int, default=0, help="catalogue seed")
    parser.add_argument("--access-log", action="store_true", help="print one line per request")
    args = parser.parse_args(argv)
    if args.access_log:
        logging.basicConfig(level=logging.INFO, format="%(message)s")
    run(args.host, args.port, args.db, seed=args.seed, access_log=args.access_log)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
