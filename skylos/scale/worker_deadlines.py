"""Run bounded file work in reusable worker processes."""

import logging
import multiprocessing
import os
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import TIMEOUT_MAX, current_thread, main_thread
from time import monotonic

from skylos.scale.safe_spawn import no_cwd_imports_in_children

logger = logging.getLogger("Skylos")
DEFAULT_FILE_TIMEOUT = 30.0
_DEFAULT_WORKER_IDLE_TIMEOUT = 300.0
# Missing temporary directories, process or descriptor limits, absent
# semaphores and the Windows worker cap all surface as one of these.
_POOL_START_ERRORS = (ImportError, OSError, RuntimeError, ValueError)
# Pool stop reason: no worker process could start.
_UNAVAILABLE = "unavailable"


class WorkerCrash:
    """A worker could not return analysis for this file."""

    __slots__ = ("file",)

    def __init__(self, file):
        self.file = file

    def __repr__(self):
        return f"WorkerCrash({self.file!r})"


class WorkerTimeout(WorkerCrash):
    """A file deadline or the pool idle deadline expired."""

    __slots__ = ("timeout_seconds",)

    def __init__(self, file, timeout_seconds=None):
        super().__init__(file)
        self.timeout_seconds = timeout_seconds


def _timeout_value(value, default):
    setting = os.environ.get("SKYLOS_FILE_TIMEOUT") if value is None else value
    if setting is None or (isinstance(setting, str) and not setting.strip()):
        return default
    try:
        seconds = float(setting)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("file timeout must be a finite, non-negative number") from exc
    if not 0 <= seconds <= TIMEOUT_MAX:
        raise ValueError(
            "file timeout must be a finite, non-negative number within the platform limit"
        )
    return seconds


def resolve_file_timeout(value=None):
    """Resolve an explicit CLI timeout or its environment/default value."""
    return _timeout_value(value, DEFAULT_FILE_TIMEOUT)


def optional_file_timeout(value=None):
    """Resolve an embedded scan timeout, disabled unless requested."""
    return _timeout_value(value, 0.0)


def worker_idle_timeout():
    """Read the pool completion deadline. Zero allows an unlimited wait."""
    try:
        seconds = float(
            os.environ.get("SKYLOS_WORKER_IDLE_TIMEOUT", _DEFAULT_WORKER_IDLE_TIMEOUT)
        )
    except ValueError:
        return _DEFAULT_WORKER_IDLE_TIMEOUT
    if not 0 <= seconds <= TIMEOUT_MAX:
        return _DEFAULT_WORKER_IDLE_TIMEOUT
    return seconds or None


def abort_pool(executor, *, kill=False):
    processes = list((getattr(executor, "_processes", None) or {}).values())
    manager = getattr(executor, "_executor_manager_thread", None)
    results = getattr(executor, "_result_queue", None)
    try:
        executor.shutdown(wait=False, cancel_futures=True)
    except Exception:
        logger.debug("process pool shutdown failed", exc_info=True)
    for process in processes:
        try:
            if kill:
                process.kill()
            else:
                process.terminate()
        except Exception:
            logger.debug("could not stop a scan worker", exc_info=True)
    join_deadline = monotonic() + 2
    for process in processes:
        try:
            process.join(timeout=max(0, join_deadline - monotonic()))
        except Exception:
            logger.debug("could not join a scan worker", exc_info=True)
    _close_result_writer(results)
    if manager is not None:
        manager.join(timeout=2)
        if manager.is_alive():
            return
    _release_stopped_pool(processes, results)


def _close_result_writer(results):
    # A worker killed mid-result leaves the manager thread reading the rest of
    # the message. This process holds a write end too, so that read never sees
    # end of file and interpreter exit waits on the thread forever. Once the
    # workers are gone, closing this end ends the read.
    writer = getattr(results, "_writer", None)
    try:
        if writer is not None:
            writer.close()
    except Exception:
        logger.debug("could not close the scan result writer", exc_info=True)


def _release_stopped_pool(processes, results):
    # A waiting shutdown closes these; an aborted one leaves them to garbage
    # collection, which an embedding caller may have disabled.
    try:
        if results is not None:
            results.close()
    except Exception:
        logger.debug("could not close the scan result queue", exc_info=True)
    for process in processes:
        try:
            if process.exitcode is not None:
                process.close()
        except Exception:
            logger.debug("could not release a scan worker", exc_info=True)


_start_events = None
_worker = None


def _init_worker(start_events, worker, initializer, initargs):
    global _start_events, _worker
    _start_events = start_events
    _worker = worker
    if initializer is not None:
        initializer(*initargs)


def _run_job(number, job):
    # A pipe needs no temporary directory, unlike a shared-memory array.
    # Finishing the callback here still leaves serialization and result
    # transport in the deadline.
    _start_events.put((number, monotonic()))
    return _worker(job)


@dataclass(frozen=True)
class _Task:
    number: int
    path: object
    job: object


class _TaskQueue:
    def __init__(self, tasks):
        self._tasks = iter(tasks)
        self._retry = deque()

    def take(self):
        return self._retry.popleft() if self._retry else next(self._tasks, None)

    def requeue(self, tasks):
        self._retry.extendleft(reversed(tasks))


@dataclass(frozen=True)
class _PoolOptions:
    worker: object
    deadline: float
    idle: float | None
    initializer: object
    initargs: tuple
    progress: object
    activity: object


def _report_finish(done, future):
    done.put((future, monotonic()))


class _FilePool:
    def __init__(self, options, workers, tasks, results):
        self.options = options
        self.tasks = tasks
        self.results = results
        self.active = {}
        self.slots = deque(range(workers))
        self.done = SimpleQueue()
        self.failed = []
        self.reason = None
        self.last_completion = monotonic()
        self.workers = workers
        self.start_events = None
        self.started = {}
        self.executor = None

    def _start(self):
        context = (
            multiprocessing.get_context("spawn")
            if current_thread() is not main_thread()
            else multiprocessing.get_context()
        )
        self.start_events = context.SimpleQueue()
        self.executor = ProcessPoolExecutor(
            max_workers=self.workers,
            mp_context=context,
            initializer=_init_worker,
            initargs=(
                self.start_events,
                self.options.worker,
                self.options.initializer,
                self.options.initargs,
            ),
        )

    def run(self):
        finished = False
        try:
            try:
                self._start()
            except _POOL_START_ERRORS:
                self._unavailable()
                return [], self.failed, self.reason
            if self.options.activity is not None:
                self.options.activity(self._active_paths)
            self._fill()
            while self.active and self.reason is None:
                self._step()
            unfinished = [task for _, task in self.active.values()]
            finished = self.reason is None
            return unfinished, self.failed, self.reason
        finally:
            self.active.clear()
            try:
                self._stop(finished)
            finally:
                if self.options.activity is not None:
                    self.options.activity(None)

    def _stop(self, finished):
        try:
            if finished:
                self.executor.shutdown(wait=True)
            elif self.executor is not None:
                abort_pool(self.executor, kill=True)
        finally:
            if self.start_events is not None:
                # Release the pipe now rather than when this pool is collected.
                self.start_events.close()

    def _unavailable(self):
        logger.warning(
            "Scan worker processes could not start; analysing files in this "
            "process without the per-file deadline",
            exc_info=logger.isEnabledFor(logging.DEBUG),
        )
        self.reason = _UNAVAILABLE

    def _active_paths(self):
        return tuple(
            Path(task.path)
            for _, task in tuple(self.active.values())
            if task.number in self.started
        )

    def _receive_starts(self):
        while not self.start_events.empty():
            number, began = self.start_events.get()
            self.started[number] = began

    def _fill(self):
        while self.slots:
            task = self.tasks.take()
            if task is None:
                return
            slot = self.slots.popleft()
            try:
                future = self.executor.submit(_run_job, task.number, task.job)
            except BrokenProcessPool:
                self.reason = "broken"
                self.failed.append(task)
                return
            except _POOL_START_ERRORS:
                # A worker failed to start on submission, so this pool can
                # never return the file's result.
                self.tasks.requeue([task])
                self._unavailable()
                return
            self.active[future] = (slot, task)
            # Abandoned futures outlive the pool; their callbacks must not
            # keep its pipe and semaphores alive.
            future.add_done_callback(partial(_report_finish, self.done))

    def _step(self):
        while True:
            try:
                event = self.done.get_nowait()
            except Empty:
                break
            self._complete(*event)
        if self.reason is not None:
            return
        self._fill()
        if self.reason is not None or not self.active:
            return
        wait = self._time_remaining()
        if self.reason is not None:
            return
        try:
            event = self.done.get(timeout=wait)
        except Empty:
            return
        self._complete(*event)

    def _complete(self, future, finished):
        entry = self.active.pop(future, None)
        if entry is None:
            return
        slot, task = entry
        self.slots.append(slot)
        self.last_completion = max(self.last_completion, finished)
        try:
            value = future.result()
        except BrokenProcessPool:
            self.reason = "broken"
            self.failed.append(task)
        except Exception:
            logger.debug("File analysis worker failed for %s", task.path, exc_info=True)
            self.failed.append(task)
        else:
            self._receive_starts()
            began = self.started.get(task.number)
            if began and finished - began >= self.options.deadline:
                value = WorkerTimeout(str(task.path), self.options.deadline)
            self._record(task, value)

    def _record(self, task, value):
        self.results[task.number] = (task.path, value)
        if self.options.progress is not None:
            self.options.progress(task.path)

    def _time_remaining(self):
        self._receive_starts()
        now = monotonic()
        remaining = self._check_file_deadlines(now)
        if self.options.idle is not None:
            idle_remaining = self.options.idle - (now - self.last_completion)
            if idle_remaining <= 0 and self.reason is None:
                self.reason = "idle"
            remaining = min(remaining, max(0.0, idle_remaining))
        return remaining

    def _check_file_deadlines(self, now):
        remaining = max(self.options.deadline, 0.05)
        for future, (_, task) in tuple(self.active.items()):
            started = self.started.get(task.number)
            if not started:
                remaining = min(remaining, 0.05)
            elif future.done():
                remaining = 0.0
            else:
                elapsed = now - started
                if elapsed >= self.options.deadline:
                    self.reason = "file"
                    del self.active[future]
                    self._record(
                        task, WorkerTimeout(str(task.path), self.options.deadline)
                    )
                else:
                    remaining = min(remaining, self.options.deadline - elapsed)
        return remaining


def _retry_file(task, options, results):
    queue = _TaskQueue((task,))
    _, _, reason = _FilePool(options, 1, queue, results).run()
    if task.number not in results:
        marker = WorkerTimeout if reason == "idle" else WorkerCrash
        results[task.number] = (task.path, marker(str(task.path)))
        if options.progress is not None:
            options.progress(task.path)


def _run_in_process(queue, options, results):
    """Finish queued files here, as an unguarded scan would."""
    while (task := queue.take()) is not None:
        try:
            value = options.worker(task.job)
        except Exception:
            logger.debug("File analysis failed for %s", task.path, exc_info=True)
            value = WorkerCrash(str(task.path))
        results[task.number] = (task.path, value)
        if options.progress is not None:
            options.progress(task.path)


def _run_in_pools(tasks, options, workers):
    results = {}
    queue = _TaskQueue(tasks)
    with no_cwd_imports_in_children():
        while (first := queue.take()) is not None:
            queue.requeue([first])
            unfinished, failed, reason = _FilePool(
                options, workers, queue, results
            ).run()
            if reason in ("file", _UNAVAILABLE):
                queue.requeue(unfinished)
            else:
                failed.extend(unfinished)
            for task in failed:
                _retry_file(task, options, results)
            if reason == _UNAVAILABLE:
                _run_in_process(queue, options, results)
    return [results[number] for number in range(len(results))]


def run_guarded_file_jobs(
    jobs,
    worker,
    *,
    file_timeout,
    workers=1,
    initializer=None,
    initargs=(),
    progress=None,
    activity=None,
):
    """Apply a module-level worker to ordered ``(path, job)`` inputs."""
    file_timeout = optional_file_timeout(file_timeout)
    if not file_timeout:
        results = []
        for path, job in jobs:
            results.append((path, worker(job)))
            if progress is not None:
                progress(path)
        return results
    options = _PoolOptions(
        worker,
        file_timeout,
        worker_idle_timeout(),
        initializer,
        initargs,
        progress,
        activity,
    )
    tasks = (_Task(number, path, job) for number, (path, job) in enumerate(jobs))
    if os.name == "nt":
        workers = min(workers, 61)
    return _run_in_pools(tasks, options, max(1, workers))
