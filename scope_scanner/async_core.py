"""Async primitives for ScopeScan.

The module provides the small set of concurrency primitives required by the
asynchronous execution layer:

* :class:`AsyncRateLimiter` - per-host concurrency caps combined with a
  monotonic token bucket that enforces an aggregate request rate.
* :func:`bounded_gather` - runs awaitables with bounded concurrency and an
  optional monotonic deadline, cancelling outstanding work on timeout.
* :class:`BackpressureQueue` - an asyncio-style queue that blocks producers
  while it is full, exposes non-blocking fullness detection and supports
  explicit close semantics.

All primitives are safe to use from several tasks of a single event loop and
are designed so that no task or coroutine is leaked when an operation is
aborted.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from types import CoroutineType
from typing import Any, Generic, TypeVar

T = TypeVar("T")

__all__ = [
    "AsyncRateLimiter",
    "BackpressureQueue",
    "QueueClosed",
    "bounded_gather",
]


class AsyncRateLimiter:
    """Per-host concurrency control backed by a monotonic token bucket.

    Every distinct host receives its own :class:`asyncio.Semaphore`, so a
    slow host cannot consume the concurrency budget of another host.  A
    single token bucket, driven by :func:`time.monotonic`, enforces the
    aggregate request rate.  Because the bucket never reads the wall clock,
    clock adjustments cannot release or block tokens unexpectedly.

    The limiter can be used either as an explicit acquire/release pair or as
    an async context manager::

        limiter = AsyncRateLimiter(rate=20, concurrency=2)

        async with limiter.limit("example.com"):
            await probe()

    ``acquire`` waits for a host slot *and* for a rate token; the host slot
    is held while the token is awaited so that the number of operations
    waiting for rate approval stays bounded per host.
    """

    def __init__(
        self,
        rate: float,
        concurrency: int = 1,
        burst: float | None = None,
        *,
        max_concurrency: int | None = None,
    ) -> None:
        """Create a limiter.

        Args:
            rate: Sustained operations per second.  Must be finite and > 0.
            concurrency: Maximum simultaneous operations per host.
            burst: Token bucket capacity.  Defaults to a single token, which
                means operations are paced exactly at ``rate``.
            max_concurrency: Alias for ``concurrency``; providing both with
                different values is an error.
        """

        rate_value = self._positive_number(rate, "rate")
        if max_concurrency is not None:
            if concurrency not in (1, max_concurrency):
                raise ValueError("concurrency and max_concurrency specify different limits")
            concurrency = max_concurrency
        if isinstance(concurrency, bool) or not isinstance(concurrency, int):
            raise TypeError("concurrency must be an integer")
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        capacity = 1.0 if burst is None else self._positive_number(burst, "burst")
        if capacity < 1:
            raise ValueError("burst must allow at least one token")

        self._rate = rate_value
        self._capacity = capacity
        self._concurrency = concurrency
        self._tokens = capacity
        self._updated = time.monotonic()
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    @staticmethod
    def _positive_number(value: float, name: str) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError(f"{name} must be a number")
        number = float(value)
        if not math.isfinite(number) or number <= 0:
            raise ValueError(f"{name} must be a finite positive number")
        return number

    @property
    def rate(self) -> float:
        """Sustained operations per second."""

        return self._rate

    @property
    def burst(self) -> float:
        """Token bucket capacity."""

        return self._capacity

    @property
    def concurrency(self) -> int:
        """Maximum simultaneous operations per host."""

        return self._concurrency

    @staticmethod
    def _normalize(host: str) -> str:
        return host.strip().lower() if isinstance(host, str) else str(host).strip().lower()

    def _semaphore(self, host: str) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        if self._loop is not loop:
            # Semaphores bind to the event loop that first uses them.  A
            # limiter reused across loops (for example between tests) starts
            # with a clean set of semaphores instead of failing with a
            # cross-loop error.
            self._semaphores.clear()
            self._loop = loop
        semaphore = self._semaphores.get(host)
        if semaphore is None:
            semaphore = asyncio.Semaphore(self._concurrency)
            self._semaphores[host] = semaphore
        return semaphore

    async def acquire(self, host: str) -> None:
        """Wait until ``host`` may start another operation.

        The caller owns the acquired slot and must release it with
        :meth:`release` (or use :meth:`limit` instead).
        """

        key = self._normalize(host)
        semaphore = self._semaphore(key)
        await semaphore.acquire()
        try:
            await self._wait_for_token()
        except BaseException:
            semaphore.release()
            raise

    def release(self, host: str) -> None:
        """Release a slot previously acquired for ``host``."""

        semaphore = self._semaphores.get(self._normalize(host))
        if semaphore is not None:
            semaphore.release()

    async def _wait_for_token(self) -> None:
        while True:
            now = time.monotonic()
            elapsed = max(0.0, now - self._updated)
            self._updated = now
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return
            # No await happened between reading and updating the bucket, so
            # the update is atomic with respect to other tasks.
            await asyncio.sleep((1.0 - self._tokens) / self._rate)

    @asynccontextmanager
    async def limit(self, host: str) -> AsyncIterator[None]:
        """Hold a host slot for the duration of the context."""

        await self.acquire(host)
        try:
            yield
        finally:
            self.release(host)

    def slot(self, host: str) -> AbstractAsyncContextManager[None]:
        """Return an async context manager that holds a slot for ``host``."""

        return self.limit(host)


async def bounded_gather(
    *awaitables: Awaitable[T],
    limit: int,
    deadline: float | None = None,
    timeout: float | None = None,
) -> list[T]:
    """Await ``awaitables`` with at most ``limit`` of them running at once.

    Args:
        awaitables: Awaitables to execute.  Results are returned in the order
            the awaitables were supplied.
        limit: Maximum number of awaitables running concurrently.  Must be
            at least ``1``.
        deadline: Absolute :func:`time.monotonic` timestamp after which the
            gather is abandoned.  ``None`` disables the deadline.
        timeout: Relative alternative to ``deadline`` expressed in seconds.
            Supplying both ``deadline`` and ``timeout`` is an error.

    Raises:
        asyncio.TimeoutError: The deadline expired.  Every started task is
            cancelled and awaited before the exception is raised, so no task
            survives the call.
        Exception: The first exception raised by an awaitable is re-raised
            after the remaining tasks have been cancelled and awaited.
    """

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise TypeError("limit must be an integer")
    if limit < 1:
        raise ValueError("limit must be at least 1")
    if deadline is not None and timeout is not None:
        raise ValueError("pass either deadline or timeout, not both")
    if timeout is not None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise TypeError("timeout must be a number")
        timeout_value = float(timeout)
        if not math.isfinite(timeout_value) or timeout_value <= 0:
            raise ValueError("timeout must be a finite positive number")
        deadline = time.monotonic() + timeout_value

    if not awaitables:
        return []

    if deadline is not None and deadline <= time.monotonic():
        # The deadline expired before the first task could start; the module
        # code must not run at all.
        external = _discard_unstarted(awaitables)
        if external:
            await asyncio.gather(*external, return_exceptions=True)
        raise TimeoutError("bounded_gather deadline exceeded")

    semaphore = asyncio.Semaphore(limit)
    tasks: list[asyncio.Task[T]] = []

    async def _run(awaitable: Awaitable[T]) -> T:
        async with semaphore:
            return await awaitable

    for index, awaitable in enumerate(awaitables):
        tasks.append(asyncio.create_task(_run(awaitable), name=f"scope-scan-bounded-gather-{index}"))

    wait_timeout: float | None = None
    if deadline is not None:
        wait_timeout = max(0.0, deadline - time.monotonic())

    try:
        await asyncio.wait(tasks, timeout=wait_timeout, return_when=asyncio.FIRST_EXCEPTION)
    except asyncio.CancelledError:
        await _abort(tasks, awaitables)
        raise

    for task in tasks:
        if not task.done() or task.cancelled():
            continue
        error = task.exception()
        if error is not None:
            await _abort(tasks, awaitables)
            raise error

    if any(task.cancelled() for task in tasks):
        await _abort(tasks, awaitables)
        raise asyncio.CancelledError("a bounded_gather awaitable was cancelled")

    unfinished = [task for task in tasks if not task.done()]
    if unfinished:
        await _abort(tasks, awaitables)
        raise TimeoutError("bounded_gather deadline exceeded")

    return [task.result() for task in tasks]


def _discard_unstarted(awaitables: tuple[Awaitable[T], ...]) -> list[asyncio.Future[Any]]:
    """Close coroutines that never ran and cancel externally owned futures."""

    external: list[asyncio.Future[Any]] = []
    for awaitable in awaitables:
        if isinstance(awaitable, CoroutineType):
            frame = awaitable.cr_frame
            if frame is not None and awaitable.cr_await is None:
                # A live coroutine with no current await has never started.
                # Unlike f_lasti, this is stable across supported Python versions.
                awaitable.close()
        elif isinstance(awaitable, asyncio.Future):
            if not awaitable.done():
                awaitable.cancel()
            external.append(awaitable)
    return external


async def _abort(tasks: list[asyncio.Task[T]], awaitables: tuple[Awaitable[T], ...]) -> None:
    """Cancel every task and awaitable that is still in flight."""

    external = _discard_unstarted(awaitables)
    for task in tasks:
        if not task.done():
            task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    if external:
        await asyncio.gather(*external, return_exceptions=True)


class QueueClosed(RuntimeError):
    """Raised when a closed :class:`BackpressureQueue` is used."""


class _CallableBool(int):
    """Boolean-like value that can also be called.

    It allows both ``queue.full`` and ``queue.full()`` to be used, which
    keeps the queue ergonomic for callers used to :class:`asyncio.Queue`.
    """

    __slots__ = ()

    def __call__(self) -> bool:
        return bool(self)

    def __repr__(self) -> str:
        return repr(bool(self))

    def __str__(self) -> str:
        return str(bool(self))


class _CallableInt(int):
    """Integer-like value that can also be called."""

    __slots__ = ()

    def __call__(self) -> int:
        return int(self)


class BackpressureQueue(Generic[T]):
    """A bounded queue that blocks producers while it is full.

    The queue mirrors :class:`asyncio.Queue` but adds explicit close
    semantics and non-blocking fullness detection:

    * ``put`` waits until the queue has room, ``get`` waits until an item is
      available.
    * ``full``/``empty``/``qsize`` report the current state without waiting.
    * ``close`` wakes blocked producers and consumers; queued items can still
      be drained, afterwards further use raises :class:`QueueClosed`.
    """

    def __init__(self, maxsize: int) -> None:
        if isinstance(maxsize, bool) or not isinstance(maxsize, int):
            raise TypeError("maxsize must be an integer")
        if maxsize < 1:
            raise ValueError("maxsize must be at least 1")
        self._maxsize = maxsize
        self._items: deque[T] = deque()
        self._getters: deque[asyncio.Future[None]] = deque()
        self._putters: deque[asyncio.Future[None]] = deque()
        self._joiners: list[asyncio.Future[None]] = []
        self._unfinished_tasks = 0
        self._closed = False

    def __len__(self) -> int:
        return len(self._items)

    @property
    def maxsize(self) -> int:
        """Maximum number of queued items."""

        return self._maxsize

    @property
    def closed(self) -> bool:
        """Whether :meth:`close` has been called."""

        return self._closed

    @property
    def is_closed(self) -> bool:
        """Alias of :attr:`closed`."""

        return self._closed

    @property
    def full(self) -> _CallableBool:
        """Whether the queue currently holds ``maxsize`` items."""

        return _CallableBool(len(self._items) >= self._maxsize)

    @property
    def empty(self) -> _CallableBool:
        """Whether the queue currently holds no items."""

        return _CallableBool(not self._items)

    @property
    def qsize(self) -> _CallableInt:
        """Number of queued items."""

        return _CallableInt(len(self._items))

    @property
    def size(self) -> int:
        """Alias of :attr:`qsize`."""

        return len(self._items)

    @staticmethod
    def _wakeup_next(waiters: deque[asyncio.Future[None]]) -> None:
        while waiters:
            waiter = waiters.popleft()
            if not waiter.done():
                waiter.set_result(None)
                return

    def _put_nowait(self, item: T) -> None:
        self._items.append(item)
        self._unfinished_tasks += 1
        self._wakeup_next(self._getters)

    def _get_nowait(self) -> T:
        item = self._items.popleft()
        self._wakeup_next(self._putters)
        return item

    def put_nowait(self, item: T) -> None:
        """Queue ``item`` without waiting.

        Raises:
            asyncio.QueueFull: The queue already holds ``maxsize`` items.
            QueueClosed: The queue is closed.
        """

        if self._closed:
            raise QueueClosed("queue is closed")
        if len(self._items) >= self._maxsize:
            raise asyncio.QueueFull
        self._put_nowait(item)

    def get_nowait(self) -> T:
        """Remove and return an item without waiting.

        Raises:
            asyncio.QueueEmpty: The queue holds no items.
            QueueClosed: The queue is closed and empty.
        """

        if not self._items:
            if self._closed:
                raise QueueClosed("queue is closed and empty")
            raise asyncio.QueueEmpty
        return self._get_nowait()

    async def put(self, item: T) -> None:
        """Queue ``item``, waiting while the queue is full.

        Raises:
            QueueClosed: The queue was closed while waiting or before the
                item could be queued.
        """

        if self._closed:
            raise QueueClosed("queue is closed")
        while len(self._items) >= self._maxsize:
            waiter = asyncio.get_running_loop().create_future()
            self._putters.append(waiter)
            try:
                await waiter
            except BaseException:
                waiter.cancel()
                try:
                    self._putters.remove(waiter)
                except ValueError:
                    pass
                if len(self._items) < self._maxsize and not waiter.cancelled():
                    self._wakeup_next(self._putters)
                raise
            if self._closed:
                raise QueueClosed("queue is closed")
        self._put_nowait(item)

    async def get(self) -> T:
        """Remove and return an item, waiting until one is available.

        Items that were queued before :meth:`close` are still returned; once
        the queue is empty a closed queue raises :class:`QueueClosed`.
        """

        while not self._items:
            if self._closed:
                raise QueueClosed("queue is closed and empty")
            getter = asyncio.get_running_loop().create_future()
            self._getters.append(getter)
            try:
                await getter
            except BaseException:
                getter.cancel()
                try:
                    self._getters.remove(getter)
                except ValueError:
                    pass
                if self._items and not getter.cancelled():
                    self._wakeup_next(self._getters)
                raise
        return self._get_nowait()

    def task_done(self) -> None:
        """Mark one queued item as processed."""

        if self._unfinished_tasks <= 0:
            raise ValueError("task_done() called too many times")
        self._unfinished_tasks -= 1
        if self._unfinished_tasks == 0:
            for joiner in self._joiners:
                if not joiner.done():
                    joiner.set_result(None)
            self._joiners.clear()

    async def join(self) -> None:
        """Wait until every queued item has been marked as processed."""

        if self._unfinished_tasks == 0:
            return
        waiter = asyncio.get_running_loop().create_future()
        self._joiners.append(waiter)
        await waiter

    def close(self) -> None:
        """Close the queue and wake every blocked producer and consumer."""

        if self._closed:
            return
        self._closed = True
        error = QueueClosed("queue is closed")
        for getter in self._getters:
            if not getter.done():
                getter.set_exception(error)
        self._getters.clear()
        for putter in self._putters:
            if not putter.done():
                putter.set_exception(error)
        self._putters.clear()

    def __aiter__(self) -> BackpressureQueue[T]:
        return self

    async def __anext__(self) -> T:
        try:
            return await self.get()
        except QueueClosed as exc:
            raise StopAsyncIteration from exc
