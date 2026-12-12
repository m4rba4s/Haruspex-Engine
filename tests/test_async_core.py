from __future__ import annotations

import asyncio
import gc
import time
import unittest
import warnings

from scope_scanner.async_core import (
    AsyncRateLimiter,
    BackpressureQueue,
    QueueClosed,
    bounded_gather,
)


class AsyncRateLimiterTests(unittest.IsolatedAsyncioTestCase):
    async def test_per_host_concurrency_cap_is_enforced(self) -> None:
        limiter = AsyncRateLimiter(rate=1000, burst=1000, concurrency=2)
        active = 0
        peak = 0

        async def worker() -> None:
            nonlocal active, peak
            async with limiter.limit("example.com"):
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0.01)
                active -= 1

        await asyncio.gather(*(worker() for _ in range(8)))
        self.assertEqual(peak, 2)
        self.assertEqual(active, 0)

    async def test_hosts_have_independent_concurrency_budgets(self) -> None:
        limiter = AsyncRateLimiter(rate=1000, burst=1000, concurrency=1)
        in_flight = 0
        overlapped = False

        async def worker(host: str) -> None:
            nonlocal in_flight, overlapped
            async with limiter.limit(host):
                in_flight += 1
                if in_flight > 1:
                    overlapped = True
                await asyncio.sleep(0.01)
                in_flight -= 1

        await asyncio.gather(worker("a.example"), worker("b.example"))
        self.assertTrue(overlapped)

    async def test_host_names_are_normalised(self) -> None:
        limiter = AsyncRateLimiter(rate=1000, burst=1000, concurrency=1)
        peak = 0
        active = 0

        async def worker(host: str) -> None:
            nonlocal peak, active
            async with limiter.limit(host):
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0.01)
                active -= 1

        await asyncio.gather(worker("Example.COM"), worker(" example.com "))
        self.assertEqual(peak, 1)

    async def test_token_bucket_paces_requests_after_the_burst(self) -> None:
        limiter = AsyncRateLimiter(rate=20.0, burst=1, concurrency=4)
        started = time.monotonic()
        await limiter.acquire("example.com")
        limiter.release("example.com")
        await limiter.acquire("example.com")
        limiter.release("example.com")
        elapsed = time.monotonic() - started
        self.assertGreaterEqual(elapsed, 0.03)

    async def test_burst_allows_immediate_operations(self) -> None:
        limiter = AsyncRateLimiter(rate=1.0, burst=3, concurrency=4)
        started = time.monotonic()
        for _ in range(3):
            await limiter.acquire("example.com")
            limiter.release("example.com")
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.2)

    async def test_context_manager_releases_the_slot_when_cancelled(self) -> None:
        limiter = AsyncRateLimiter(rate=1000, burst=1000, concurrency=1)

        async def run() -> None:
            async with limiter.limit("example.com"):
                await asyncio.sleep(10)

        task = asyncio.create_task(run())
        await asyncio.sleep(0)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        # The cancelled operation must not keep the host slot.
        await asyncio.wait_for(limiter.acquire("example.com"), timeout=1.0)
        limiter.release("example.com")

    async def test_cancelled_acquire_releases_the_host_slot(self) -> None:
        limiter = AsyncRateLimiter(rate=5.0, burst=1, concurrency=1)
        # Consume the only token so that the next acquisition has to wait.
        await limiter.acquire("example.com")
        limiter.release("example.com")

        blocked = asyncio.create_task(limiter.acquire("example.com"))
        await asyncio.sleep(0)
        self.assertFalse(blocked.done())
        blocked.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await blocked

        # The cancelled acquisition released the host slot, so the next
        # acquisition only waits for a fresh token instead of blocking on the
        # semaphore forever.
        started = time.monotonic()
        await asyncio.wait_for(limiter.acquire("example.com"), timeout=2.0)
        limiter.release("example.com")
        self.assertGreaterEqual(time.monotonic() - started, 0.1)

    async def test_invalid_parameters_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            AsyncRateLimiter(rate=0)
        with self.assertRaises(ValueError):
            AsyncRateLimiter(rate=-1)
        with self.assertRaises(ValueError):
            AsyncRateLimiter(rate=1, concurrency=0)
        with self.assertRaises(ValueError):
            AsyncRateLimiter(rate=1, burst=0)
        with self.assertRaises(TypeError):
            AsyncRateLimiter(rate=1, concurrency=True)


class BoundedGatherTests(unittest.IsolatedAsyncioTestCase):
    async def test_results_are_returned_in_input_order(self) -> None:
        async def produce(value: int, delay: float) -> int:
            await asyncio.sleep(delay)
            return value

        results = await bounded_gather(produce(1, 0.03), produce(2, 0.0), produce(3, 0.01), limit=2)
        self.assertEqual(results, [1, 2, 3])

    async def test_concurrency_limit_is_enforced(self) -> None:
        active = 0
        peak = 0

        async def worker() -> int:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            return 1

        results = await bounded_gather(*(worker() for _ in range(10)), limit=3)
        self.assertEqual(len(results), 10)
        self.assertLessEqual(peak, 3)
        self.assertEqual(peak, 3)

    async def test_empty_gather_returns_empty_list(self) -> None:
        self.assertEqual(await bounded_gather(limit=2), [])

    async def test_invalid_limits_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            await bounded_gather(limit=0)
        with self.assertRaises(TypeError):
            await bounded_gather(limit="2")

    async def test_timeout_cancels_running_and_pending_tasks(self) -> None:
        cancelled: list[str] = []

        async def slow(name: str) -> str:
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled.append(name)
                raise
            return name

        with self.assertRaises(asyncio.TimeoutError):
            await bounded_gather(slow("first"), slow("second"), limit=1, deadline=time.monotonic() + 0.05)

        self.assertEqual(cancelled, ["first"])

    async def test_relative_timeout_is_supported(self) -> None:
        async def slow() -> None:
            await asyncio.sleep(10)

        with self.assertRaises(asyncio.TimeoutError):
            await bounded_gather(slow(), limit=1, timeout=0.05)

    async def test_expired_deadline_never_starts_the_awaitables(self) -> None:
        started: list[str] = []

        async def work() -> str:
            started.append("work")
            return "work"

        with self.assertRaises(asyncio.TimeoutError):
            await bounded_gather(work(), limit=1, deadline=time.monotonic() - 1)
        self.assertEqual(started, [])

    async def test_expired_deadline_does_not_warn_after_gc(self) -> None:
        async def work() -> None:
            return None

        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter("always", RuntimeWarning)
            try:
                await bounded_gather(work(), limit=1, deadline=time.monotonic() - 1)
            except TimeoutError:
                pass
            gc.collect()
        runtime_warnings = [item for item in captured if issubclass(item.category, RuntimeWarning)]
        self.assertEqual(runtime_warnings, [])

    async def test_errors_propagate_and_siblings_are_cancelled(self) -> None:
        cancelled: list[str] = []

        async def failing() -> str:
            await asyncio.sleep(0.01)
            raise RuntimeError("boom")

        async def sibling() -> str:
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled.append("sibling")
                raise
            return "sibling"

        with self.assertRaises(RuntimeError):
            await bounded_gather(failing(), sibling(), limit=2)
        self.assertEqual(cancelled, ["sibling"])

    async def test_no_tasks_leak_after_timeout(self) -> None:
        before = asyncio.all_tasks()

        async def slow() -> str:
            await asyncio.sleep(10)
            return "done"

        with self.assertRaises(asyncio.TimeoutError):
            await bounded_gather(slow(), slow(), limit=1, deadline=time.monotonic() + 0.05)

        await asyncio.sleep(0)
        after = asyncio.all_tasks()
        self.assertEqual(after - before, set())

    async def test_timeout_closes_coroutines_that_never_started(self) -> None:
        async def never_started() -> None:
            await asyncio.sleep(0)

        first = asyncio.sleep(10)
        second = never_started()
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter("always")
            try:
                await bounded_gather(first, second, limit=1, deadline=time.monotonic() + 0.05)
            except TimeoutError:
                pass
            else:  # pragma: no cover - the gather must time out
                self.fail("bounded_gather did not raise TimeoutError")
            del first
            del second
            gc.collect()
        runtime_warnings = [item for item in captured if issubclass(item.category, RuntimeWarning)]
        self.assertEqual(runtime_warnings, [])


class BackpressureQueueTests(unittest.IsolatedAsyncioTestCase):
    async def test_put_blocks_until_space_is_available(self) -> None:
        queue = BackpressureQueue[int](2)
        await queue.put(1)
        await queue.put(2)
        self.assertTrue(queue.full)
        self.assertEqual(queue.qsize(), 2)

        putter = asyncio.create_task(queue.put(3))
        await asyncio.sleep(0)
        self.assertFalse(putter.done())

        self.assertEqual(await queue.get(), 1)
        await asyncio.wait_for(putter, timeout=1.0)
        self.assertEqual(queue.qsize(), 2)
        self.assertEqual(await queue.get(), 2)
        self.assertEqual(await queue.get(), 3)

    async def test_fullness_is_detected_without_blocking(self) -> None:
        queue = BackpressureQueue[int](2)
        self.assertFalse(queue.full)
        self.assertTrue(queue.empty)
        queue.put_nowait(1)
        self.assertFalse(queue.full)
        queue.put_nowait(2)
        self.assertTrue(queue.full)
        self.assertFalse(queue.empty)
        with self.assertRaises(asyncio.QueueFull):
            queue.put_nowait(3)
        self.assertEqual(queue.get_nowait(), 1)
        self.assertEqual(queue.get_nowait(), 2)
        with self.assertRaises(asyncio.QueueEmpty):
            queue.get_nowait()

    async def test_close_drains_items_and_rejects_further_use(self) -> None:
        queue = BackpressureQueue[int](2)
        await queue.put(7)
        queue.close()
        self.assertTrue(queue.closed)
        self.assertTrue(queue.is_closed)
        self.assertEqual(await queue.get(), 7)
        with self.assertRaises(QueueClosed):
            await queue.get()
        with self.assertRaises(QueueClosed):
            await queue.put(8)
        with self.assertRaises(QueueClosed):
            queue.put_nowait(8)

    async def test_close_wakes_blocked_consumer(self) -> None:
        queue = BackpressureQueue[int](1)
        getter = asyncio.create_task(queue.get())
        await asyncio.sleep(0)
        self.assertFalse(getter.done())
        queue.close()
        with self.assertRaises(QueueClosed):
            await getter

    async def test_close_wakes_blocked_producer(self) -> None:
        queue = BackpressureQueue[int](1)
        await queue.put(1)
        putter = asyncio.create_task(queue.put(2))
        await asyncio.sleep(0)
        self.assertFalse(putter.done())
        queue.close()
        with self.assertRaises(QueueClosed):
            await putter

    async def test_join_waits_for_processed_items(self) -> None:
        queue = BackpressureQueue[int](2)
        await queue.put(1)
        joiner = asyncio.create_task(queue.join())
        await asyncio.sleep(0)
        self.assertFalse(joiner.done())
        self.assertEqual(await queue.get(), 1)
        queue.task_done()
        await asyncio.wait_for(joiner, timeout=1.0)

    async def test_queue_operations_do_not_leak_tasks(self) -> None:
        before = asyncio.all_tasks()
        queue = BackpressureQueue[int](1)
        getter = asyncio.create_task(queue.get())
        await asyncio.sleep(0)
        self.assertFalse(getter.done())
        queue.close()
        with self.assertRaises(QueueClosed):
            await getter
        await asyncio.sleep(0)
        after = asyncio.all_tasks()
        self.assertEqual(after - before, set())

    async def test_invalid_maxsize_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            BackpressureQueue[int](0)
        with self.assertRaises(TypeError):
            BackpressureQueue[int](True)


if __name__ == "__main__":
    unittest.main()
