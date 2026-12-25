"""Configuration loading.

The configuration lives in ``config/aegis.yaml``. Every key has a default
below, so the YAML file only needs to contain what you want to change.
Paths in the configuration are relative to the project root.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "aegis.yaml"

DEFAULTS: dict[str, Any] = {
    # The deliberately vulnerable web application we protect (the "server").
    "lab": {
        "host": "127.0.0.1",
        "port": 8080,
        "db_path": "data/lab/shop.db",
    },
    # The IDPS gateway: an inline reverse proxy placed in front of the lab app.
    "idps": {
        "mode": "ips",                       # "ids" = alert only, "ips" = alert + block
        "host": "127.0.0.1",
        "port": 8000,
        "upstream": "http://127.0.0.1:8080",
        "max_body_bytes": 65536,
        "upstream_timeout_s": 15,
        "recent_buffer": 5000,               # recent requests kept in memory for the SOC
        "capture": {                         # dataset capture (used to build the dataset)
            "enabled": False,
            "path": "data/raw/capture.jsonl",
            "network_path": "data/raw/capture_network.jsonl",
            "max_body_chars": 2048,
        },
        "honeyports": {                      # decoy TCP ports: any connection = scan
            "enabled": True,
            "host": "127.0.0.1",
            "ports": [2121, 2222, 2323, 4444, 5901, 6380, 9201, 27018],
        },
    },
    # SOC dashboard + REST API + AI assistant.
    "soc": {
        "host": "127.0.0.1",
        "port": 8800,
    },
    "detection": {
        # models/<plane>/best_model.joblib, anomaly_model.joblib, model_card.json  (plane = http | network)
        "models_dir": "models",
        "ml_enabled": True,
        "anomaly_enabled": True,
        "ml_threshold": None,                # None -> threshold stored in the model artifact
        "anomaly_threshold": None,           # None -> threshold stored in the anomaly artifact
        "signatures_enabled": True,
        "signatures_path": "config/signatures.yaml",
        "explain_top_k": 5,
    },
    # Network plane: live flow sensor (scapy + Npcap loopback capture).
    "network": {
        "flow_sensor": False,                # also enabled with `aegis idps --flows`
        "iface": None,                       # None -> Npcap loopback adapter
        "bpf": None,                         # None -> sensor default (lab traffic only)
        "capture_path": None,                # JSONL of observed flows (to build aegis_lab_flows)
        # flows opened by these hosts are our own infrastructure (gateway -> app, SOC): never judged
        "ignore_initiators": ["127.0.0.1"],
        # REAL traffic of this PC (Wi-Fi / Ethernet adapter), analysed by the network models
        "real_traffic": False,               # also enabled with `aegis idps --real`
        "real_iface": None,                  # None -> adapter with the default route (e.g. "Wi-Fi")
        "real_capture_path": None,           # JSONL of real flows (metadata only)
    },
    "prevention": {
        "block_ttl_s": 900,
        "max_block_ttl_s": 86400,
        "escalation_factor": 2.0,
        "offense_window_s": 300,
        "rate_limit": {"rate": 5.0, "burst": 10, "ttl_s": 300},
        "account_lock_s": 300,
        "whitelist": [],
        "firewall": {"enforcer": "inline", "dry_run": True},   # inline | windows | iptables
        # Playbook = what the IPS does for each attack type.
        #   drop_request : answer 403 instead of forwarding this request
        #   block_ip     : ban the source IP (only once it reached `block_after` offenses)
        #   rate_limit   : put the source IP behind a token bucket
        #   lock_account : temporarily lock the targeted user account
        "playbooks": {
            "sqli":                {"actions": ["drop_request", "block_ip"], "block_after": 2},
            "xss":                 {"actions": ["drop_request", "block_ip"], "block_after": 3},
            "brute_force":         {"actions": ["drop_request", "block_ip", "lock_account"], "block_after": 1},
            "credential_stuffing": {"actions": ["drop_request", "block_ip"], "block_after": 1},
            "dos":                 {"actions": ["rate_limit", "block_ip"], "block_after": 3},
            "recon":               {"actions": ["drop_request", "block_ip"], "block_after": 5, "block_ttl_s": 600},
            "port_scan":           {"actions": ["block_ip"], "block_after": 1},
            "path_traversal":      {"actions": ["drop_request", "block_ip"], "block_after": 2},
            "cmd_injection":       {"actions": ["drop_request", "block_ip"], "block_after": 1},
            "anomaly":             {"actions": ["drop_request", "block_ip"], "block_after": 5},
            # network-plane classes (flows are seen after the fact: no per-request drop)
            "ddos":                {"actions": ["rate_limit", "block_ip"], "block_after": 3},
            "web_attack":          {"actions": ["block_ip"], "block_after": 3},
            "botnet":              {"actions": ["block_ip"], "block_after": 1},
            "infiltration":        {"actions": ["block_ip"], "block_after": 1},
        },
    },
    "alerts": {
        "aggregation_window_s": 60,          # same (source IP, attack type) -> one alert
    },
    "store": {
        "db_path": "data/aegis.db",
        "alerts_jsonl": "logs/alerts.jsonl",
        "actions_jsonl": "logs/actions.jsonl",
    },
    # AI analyst assistant of the SOC - 100 % local (no cloud AI, no data leaves the PC):
    # a language-understanding model trained on this PC (models/assistant/nlu.joblib,
    # `python -m aegis.soc.assistant.nlu train`) + an expert system over the SOC database.
    "assistant": {
        "provider": "local",
        "language": None,                    # None -> detected from each question (en / fr)
    },
}


def deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge ``override`` into a copy of ``base``."""
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def load_config(path: str | os.PathLike | None = None, overrides: dict | None = None) -> dict:
    """Load the configuration: defaults <- YAML file <- explicit overrides."""
    cfg = copy.deepcopy(DEFAULTS)
    cfg_path = Path(path) if path else Path(os.environ.get("AEGIS_CONFIG", DEFAULT_CONFIG_PATH))
    if cfg_path.exists():
        data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        cfg = deep_merge(cfg, data)
    if overrides:
        cfg = deep_merge(cfg, overrides)
    return cfg


def resolve_path(path: str | os.PathLike) -> Path:
    """Resolve a (possibly relative) configuration path against the project root."""
    p = Path(path)
    return p if p.is_absolute() else PROJECT_ROOT / p
