"""User accounts of the lab web shop (shared by the app, benign users and attackers).

Passwords are stored in clear text in the lab database ON PURPOSE (it is a
vulnerable training target). A few accounts use passwords that appear early in
the public "10k most common passwords" list, so that the brute-force and
credential-stuffing simulations can actually succeed when the IPS is off:

    admin / cowboy   -> position 100 of SecLists' 10k-most-common.txt
    alice / taylor   -> position 80
    support / killer -> position 40

All the other accounts have strong passwords.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LabUser:
    username: str
    password: str
    role: str = "customer"
    email: str = ""


_WEAK = [
    LabUser("admin", "cowboy", "admin", "admin@aegis-shop.lab"),
    LabUser("alice", "taylor", "customer", "alice@aegis-shop.lab"),
    LabUser("support", "killer", "staff", "support@aegis-shop.lab"),
]

_NAMES = [
    "bob", "charlie", "david", "emma", "frank", "grace", "henry", "isabelle", "jack", "karim",
    "lina", "mohamed", "nour", "omar", "paul", "quentin", "rania", "sami", "sara", "thomas",
    "yasmine", "youssef", "zied", "amira", "bilel", "chaima", "dorra", "elyes", "farah", "ghassen",
    "hiba", "ines", "jawher", "khalil", "leila", "marwen", "nadia", "oussama", "rim", "salma",
    "tarek", "wassim", "zeineb", "john.doe", "jane.smith", "manager", "sales", "finance",
    "marketing", "webmaster", "dev", "ops",
]

# Deterministic "strong" passwords: not in any common wordlist.
_ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _strong_password(seed: int) -> str:
    x = (seed * 2654435761 + 97) & 0xFFFFFFFF
    chars = []
    for _ in range(12):
        x = (1103515245 * x + 12345) & 0x7FFFFFFF
        chars.append(_ALPHABET[x % len(_ALPHABET)])
    return "".join(chars[:4]) + "-" + "".join(chars[4:8]) + "!" + "".join(chars[8:])


LAB_USERS: list[LabUser] = _WEAK + [
    LabUser(name, _strong_password(i + 1), "staff" if name in ("manager", "dev", "ops", "webmaster") else "customer",
            f"{name}@aegis-shop.lab")
    for i, name in enumerate(_NAMES)
]

USERS_BY_NAME = {u.username: u for u in LAB_USERS}
WEAK_USERS = list(_WEAK)
