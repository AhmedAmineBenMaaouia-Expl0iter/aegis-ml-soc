"""AEGIS - an AI-assisted mini-SOC built around a Machine-Learning IDPS.

IDPS = Intrusion Detection and Prevention System:
  * IDS part: watch traffic, detect attacks, raise alerts, log events.
  * IPS part: react - drop requests, block / rate-limit / isolate sources.

Everything in this project runs locally on loopback addresses (127.0.0.0/8).
It is an educational lab: the "vulnerable" target application and the attack
simulators must never be exposed to a real network.
"""

__version__ = "1.0.0"
