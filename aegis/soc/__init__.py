"""AEGIS SOC: the analyst's console of the IDPS.

* :mod:`aegis.soc.server`    - aiohttp application: REST API, live event stream (Server-Sent
  Events) and the single-page dashboard served from ``aegis/soc/static/``.
* :mod:`aegis.soc.assistant` - the AI analyst assistant (written separately). The dashboard
  works without it: its endpoints then answer HTTP 503.

The SOC runs in the same process and asyncio loop as the IDPS gateway (see
:mod:`aegis.idps.service`) and reads the shared :class:`aegis.idps.runtime.AegisRuntime`.

Nothing is imported eagerly here on purpose: importing ``aegis.soc.assistant`` must not
drag the web server in (and vice versa), which also avoids circular imports.
"""
from __future__ import annotations

from typing import Any

__all__ = ["create_soc_app"]


def __getattr__(name: str) -> Any:
    """Lazy access to :func:`aegis.soc.server.create_soc_app` (``from aegis.soc import create_soc_app``)."""
    if name == "create_soc_app":
        from aegis.soc.server import create_soc_app
        return create_soc_app
    raise AttributeError(f"module 'aegis.soc' has no attribute {name!r}")
