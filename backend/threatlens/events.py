"""Live events for the dashboard: alert and site changes, pushed to open Server-Sent Event streams.

In memory, so correct for one instance (the free deployment). Several instances would need Postgres
LISTEN/NOTIFY to share events; not built.

Ingest runs in the threadpool, streams on the event loop: `publish` hands each event to its subscriber's
loop with `call_soon_threadsafe`. Each subscriber has a bounded queue; one that falls that far behind is
dropped (its browser reconnects and reloads the list), so a slow client can't make the server buffer forever.
"""
from __future__ import annotations

import asyncio
import json
import threading
from typing import AsyncIterator, Awaitable, Callable

QUEUE_MAX = 500
MAX_PER_USER = 5
MAX_TOTAL = 200


class TooManyStreams(Exception):
    pass


class Subscription:
    def __init__(self, bus: "EventBus", site_ids: set[str] | None, user_id: str):
        self.bus, self.site_ids, self.user_id = bus, site_ids, user_id
        self.loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=QUEUE_MAX)
        self.closed = False

    def wants(self, site_id: str) -> bool:
        return self.site_ids is None or site_id in self.site_ids

    def _offer(self, item: tuple[str, dict]) -> None:  # on the subscriber's loop
        if self.closed:
            return
        try:
            self.queue.put_nowait(item)
        except asyncio.QueueFull:
            self.closed = True
            self.unsubscribe()

    async def get(self, timeout: float) -> tuple[str, dict] | None:
        """The next event, or None after `timeout` seconds (or once closed)."""
        if self.closed:
            return None
        try:
            return await asyncio.wait_for(self.queue.get(), timeout)
        except asyncio.TimeoutError:
            return None

    def unsubscribe(self) -> None:
        self.bus._remove(self)


class EventBus:
    def __init__(self):
        self._subs: list[Subscription] = []
        self._lock = threading.Lock()

    def subscribe(self, site_ids: set[str] | None, user_id: str) -> Subscription:
        """Called on the event loop. `site_ids` None means every site, including ones created later."""
        with self._lock:
            if len(self._subs) >= MAX_TOTAL or sum(s.user_id == user_id for s in self._subs) >= MAX_PER_USER:
                raise TooManyStreams()
            sub = Subscription(self, set(site_ids) if site_ids is not None else None, user_id)
            self._subs.append(sub)
            return sub

    def _remove(self, sub: Subscription) -> None:
        with self._lock:
            if sub in self._subs:
                self._subs.remove(sub)

    def count(self) -> int:
        with self._lock:
            return len(self._subs)

    def publish(self, site_id: str, event: str, data: dict) -> None:
        """From any thread."""
        with self._lock:
            targets = [s for s in self._subs if s.wants(site_id)]
        for sub in targets:
            try:
                sub.loop.call_soon_threadsafe(sub._offer, (event, data))
            except RuntimeError:  # its loop is gone
                sub.unsubscribe()

    def close(self) -> None:
        with self._lock:
            subs, self._subs = self._subs, []
        for sub in subs:
            sub.closed = True


async def event_stream(sub: Subscription, session_valid: Callable[[], Awaitable[bool]],
                       is_disconnected: Callable[[], Awaitable[bool]], ping_s: float = 15) -> AsyncIterator[str]:
    """SSE text for one subscriber. Ends when the client goes, the session ends (checked at each ping) or
    the subscriber is dropped for falling behind."""
    try:
        yield "retry: 5000\n: connected\n\n"
        while not sub.closed:
            if await is_disconnected():
                break
            item = await sub.get(ping_s)
            if sub.closed:
                break
            if item is None:
                if not await session_valid():
                    break
                yield ": ping\n\n"
                continue
            event, data = item
            yield f"event: {event}\ndata: {json.dumps(data)}\n\n"
    finally:
        sub.unsubscribe()
