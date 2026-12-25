"""AI analyst assistant of the AEGIS SOC - 100 % local.

Every AI component of AEGIS is trained and runs on this PC (project requirement): the
assistant never calls a cloud AI service, and no SOC data ever leaves the machine.

* Understanding the analyst: a language-understanding model TRAINED LOCALLY
  (:mod:`aegis.soc.assistant.nlu`: intent classifier + language detector, English/French).
* Answering: :class:`OfflineAssistant`, an expert system that builds every answer from the
  SOC database through read-only tools (:mod:`aegis.soc.assistant.tools`) - it cannot invent
  an alert, an IP or a number.

The assistant NEVER acts by itself: containment is only *proposed* (``reply.proposals``) and
the analyst approves it in the dashboard, which then calls the normal REST endpoints. This
"human in the loop" design is also the defence against prompt injection hidden in attack
payloads that the assistant reads.

Usage (SOC server)::

    from aegis.soc.assistant import create_assistant
    runtime.assistant = create_assistant(runtime, runtime.config)
    reply = await runtime.assistant.chat("what should I do?", lang="en")
    reply.to_dict()   # {"text", "provider", "model", "tool_calls", "proposals", "language", ...}
"""
from __future__ import annotations

import logging
from typing import Any

from aegis.soc.assistant.base import AssistantReply, BaseAssistant, assistant_config, detect_language
from aegis.soc.assistant.offline import OfflineAssistant
from aegis.soc.assistant.tools import PROPOSAL_ACTIONS, ProposalBook, ProposalError, SocTools, ToolError

__all__ = [
    "AssistantReply", "BaseAssistant", "OfflineAssistant", "PROPOSAL_ACTIONS", "ProposalBook", "ProposalError",
    "SocTools", "ToolError", "create_assistant", "detect_language",
]

log = logging.getLogger("aegis.soc.assistant")


def create_assistant(runtime: Any, config: dict | None = None) -> BaseAssistant:
    """Build the (local) assistant. ``assistant.provider`` is kept for compatibility but every value
    gives the local assistant: AEGIS uses no cloud AI."""
    cfg = assistant_config(config, runtime)
    provider = str(cfg.get("provider") or "local").strip().lower()
    if provider not in ("local", "offline", "auto"):
        log.warning("assistant provider %r ignored: AEGIS only uses locally trained AI", provider)
    assistant = OfflineAssistant(runtime, cfg)
    log.info("AI assistant: local (%s)", assistant.model)
    return assistant
