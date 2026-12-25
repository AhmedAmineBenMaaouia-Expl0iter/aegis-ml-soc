"""Event handling: persistent store (SQLite + JSONL), alert aggregation and live event bus."""
from aegis.events.alerts import AlertManager  # noqa: F401
from aegis.events.bus import EventBus  # noqa: F401
from aegis.events.store import EventStore  # noqa: F401
