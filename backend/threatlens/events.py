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
import time
from typing import AsyncIterator, Awaitable, Callable

QUEUE_MAX = 500
MAX_PER_USER = 5
MAX_TOTAL = 200
MAX_DEMO_TOTAL = 50   # of MAX_TOTAL, the most the public demo login's visitors can hold together


class TooManyStreams(Exception):
    pass


class Subscription:
    def __init__(self, bus: "EventBus", site_ids: set[str] | None, user_id: str):
        self.bus, self.site_ids, self.user_id = bus, site_ids, user_id  # user_id: the key the limits count by
        self.loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=QUEUE_MAX)
        self.closed = False
        self._woken = asyncio.Event()  # set when closed, so a waiting stream ends at once

    def wants(self, site_id: str) -> bool:
        return self.site_ids is None or site_id in self.site_ids

    def _offer(self, item: tuple[str, dict]) -> None:  # on the subscriber's loop
        if self.closed:
            return
        try:
            self.queue.put_nowait(item)
        except asyncio.QueueFull:
            self._close()
            self.unsubscribe()

    def _close(self) -> None:  # on the subscriber's loop
        self.closed = True
        while not self.queue.empty():  # don't hold 500 events for a client that is gone
            self.queue.get_nowait()
        self._woken.set()

    async def get(self, timeout: float) -> tuple[str, dict] | None:
        """The next event, or None after `timeout` seconds (or once closed)."""
        if self.closed:
            return None
        getter = asyncio.ensure_future(self.queue.get())
        woken = asyncio.ensure_future(self._woken.wait())
        done, _ = await asyncio.wait({getter, woken}, timeout=max(0.0, timeout), return_when=asyncio.FIRST_COMPLETED)
        woken.cancel()
        if getter in done and not self.closed:
            return getter.result()
        getter.cancel()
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
            # The public demo login is anyone on the internet: its visitors share a smaller pool, so they can
            # never take the live feed from customers.
            if user_id.startswith("demo-ip:") and \
                    sum(s.user_id.startswith("demo-ip:") for s in self._subs) >= MAX_DEMO_TOTAL:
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
            try:
                sub.loop.call_soon_threadsafe(sub._close)
            except RuntimeError:
                pass


async def event_stream(sub: Subscription, session_valid: Callable[[], Awaitable[bool]],
                       is_disconnected: Callable[[], Awaitable[bool]], ping_s: float = 15) -> AsyncIterator[str]:
    """SSE text for one subscriber. Ends when the client goes, the session ends (checked at each ping) or
    the subscriber is dropped for falling behind."""
    try:
        yield "retry: 5000\n: connected\n\n"
        next_check = time.monotonic() + ping_s
        while not sub.closed:
            if await is_disconnected():
                break
            # The session is re-checked on a clock, not only when idle: a busy site must not keep a
            # signed-out or disabled user's stream alive.
            if time.monotonic() >= next_check:
                if not await session_valid():
                    break
                next_check = time.monotonic() + ping_s
                yield ": ping\n\n"
            item = await sub.get(next_check - time.monotonic())
            if sub.closed:
                break
            if item is not None:
                event, data = item
                yield f"event: {event}\ndata: {json.dumps(data)}\n\n"
    finally:
        sub.unsubscribe()
