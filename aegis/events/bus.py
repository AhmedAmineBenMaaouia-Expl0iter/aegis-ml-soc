"""In-process publish/subscribe bus used to push live events to the SOC dashboard.

The dashboard opens a Server-Sent Events (SSE) stream; each open stream is one
subscriber queue. Publishing never blocks: if a slow browser does not read its
queue, the oldest events are dropped for that browser only.
"""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any


class EventBus:
    def __init__(self, max_queue: int = 1000) -> None:
        self._subscribers: set[asyncio.Queue] = set()
        self._max_queue = max_queue
        self.published = 0

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=self._max_queue)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    @property
    def subscribers(self) -> int:
        return len(self._subscribers)

    def publish(self, event_type: str, payload: Any) -> None:
        message = {"type": event_type, "ts": time.time(), "data": payload}
        self.published += 1
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()          # drop the oldest event for this slow subscriber
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(message)
            except asyncio.QueueFull:
                pass

    @staticmethod
    def to_sse(message: dict) -> bytes:
        """Encode a message in the text/event-stream format."""
        data = json.dumps(message, default=str)
        return f"event: {message['type']}\ndata: {data}\n\n".encode("utf-8")
