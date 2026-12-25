"""Command-line options and helper scripts added for the demonstration and the report."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_cli_options() -> None:
    from aegis.cli import build_parser

    args = build_parser().parse_args(["demo", "--flows", "--real", "--screenshots", "--lang", "fr"])
    assert args.flows and args.real and args.screenshots and args.lang == "fr"
    plain = build_parser().parse_args(["demo"])
    assert not plain.real and not plain.screenshots and plain.lang is None
    with pytest.raises(SystemExit):
        build_parser().parse_args(["demo", "--lang", "de"])


def test_screenshot_extra_steps() -> None:
    shots = _load_script("screenshots")
    name, url, steps = shots.parse_extra("flows=#/traffic|scroll=#real-flows|wait=2", "http://127.0.0.1:8800")
    assert name == "flows" and url == "http://127.0.0.1:8800/#/traffic"
    assert steps == [("scroll", "#real-flows"), ("wait", "2")]
    name, url, steps = shots.parse_extra("a=#/alerts/7", "http://h")
    assert (name, url, steps) == ("a", "http://h/#/alerts/7", [])
    with pytest.raises(ValueError):
        shots.parse_extra("x=#/overview|type=hello", "http://h")       # only scroll / click / wait


def test_ml_cli_params_from_option() -> None:
    from aegis.ml.__main__ import build_parser

    args = build_parser().parse_args(["study", "--dataset", "d", "--params-from", "reports/ml/d"])
    assert args.params_from == "reports/ml/d"
    assert build_parser().parse_args(["study", "--dataset", "d"]).params_from is None
