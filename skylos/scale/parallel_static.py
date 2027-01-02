from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
import logging
import os
from pathlib import Path
from queue import Empty, SimpleQueue
import signal
import time
from threading import TIMEOUT_MAX

from skylos.analysis.ast_cache import (
    in_python_ast_cache_session,
    python_ast_cache_session,
)
from skylos.analysis.progress import active_file, forward_activity
from skylos.analysis.worker_cache import SecurityUnitCache, security_units
from skylos.scale.file_analysis_cache import (
    CacheKeyRequest,
    compute_file_cache_keys,
    open_file_analysis_cache,
)
from skylos.scale.safe_spawn import no_cwd_imports_in_children


logger = logging.getLogger("Skylos")


WORKER_CRASH_MESSAGE = "parser crashed on this file; skipped"
WORKER_TIMEOUT_MESSAGE = "static analysis worker made no progress before its deadline"
_DEFAULT_WORKER_IDLE_TIMEOUT = 300.0
DEFAULT_FILE_TIMEOUT_SECONDS = 120.0
_REAL_PROCESS_POOL_EXECUTOR = ProcessPoolExecutor


def _resolve_file_timeout(file_timeout):
    value = file_timeout if file_timeout is not None else os.getenv("SKYLOS_FILE_TIMEOUT")
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return DEFAULT_FILE_TIMEOUT_SECONDS
    return seconds if 0 <= seconds <= TIMEOUT_MAX else DEFAULT_FILE_TIMEOUT_SECONDS


class WorkerCrash:
    """Parent-side marker for a file whose analysis killed a worker process."""

    __slots__ = ("file",)

    def __init__(self, file):
        self.file = file

    def __repr__(self):
        return f"WorkerCrash({self.file!r})"


class WorkerTimeout(WorkerCrash):
    """An isolated worker exceeded the pool's completion deadline."""


class _WorkersUnavailable(Exception):
    """The system refused the processes or locks a worker pool needs."""

    def __init__(self, cause, *, may_have_run=False):
        super().__init__(str(cause))
        self.may_have_run = may_have_run


_REFUSALS = (ImportError, NotImplementedError, OSError)


class _PoolTimeout(Exception):
    def __init__(self, files):
        self.files = files
        super().__init__(WORKER_TIMEOUT_MESSAGE)


def _worker_idle_timeout():
    """Read the completion deadline in seconds. Zero allows an unlimited wait."""
    try:
        seconds = float(
            os.environ.get("SKYLOS_WORKER_IDLE_TIMEOUT", _DEFAULT_WORKER_IDLE_TIMEOUT)
        )
    except ValueError:
        return _DEFAULT_WORKER_IDLE_TIMEOUT
    if not 0 <= seconds <= TIMEOUT_MAX:
        return _DEFAULT_WORKER_IDLE_TIMEOUT
    return seconds or None


def _completed_futures(fut_to_file):
    done = SimpleQueue()
    pending = set(fut_to_file)
    for future in pending:
        future.add_done_callback(done.put)
    timeout = _worker_idle_timeout()
    while pending:
        try:
            future = done.get(timeout=timeout)
        except Empty as exc:
            raise _PoolTimeout([fut_to_file[f] for f in pending]) from exc
        pending.remove(future)
        yield future


def _mark_worker_failure(results, file, timed_out, progress):
    reason = WORKER_TIMEOUT_MESSAGE if timed_out else WORKER_CRASH_MESSAGE
    logger.error("Static analysis stopped on %s: %s", file, reason)
    failure = WorkerTimeout if timed_out else WorkerCrash
    results[str(file)] = failure(str(file))
    progress(file)


def _active_paths(flags, files):
    # One byte per submission, set only by its worker. Search the copy in C,
    # so a redraw loops over active files rather than every queued file.
    if flags is None:
        return ()
    snapshot = bytes(flags)
    paths = []
    index = snapshot.find(b"\x01")
    while index >= 0:
        paths.append(Path(files[index]))
        index = snapshot.find(b"\x01", index + 1)
    return tuple(paths)


_worker_ast_session = None


def _enter_worker_ast_session(enabled: bool) -> None:
    global _worker_ast_session
    if not enabled or in_python_ast_cache_session():
        return
    import atexit

    session = python_ast_cache_session()
    session.__enter__()
    _worker_ast_session = session
    atexit.register(_exit_worker_ast_session)


def _exit_worker_ast_session() -> None:
    global _worker_ast_session
    if _worker_ast_session is None:
        return
    session, _worker_ast_session = _worker_ast_session, None
    session.__exit__(None, None, None)


def _init_worker_with_ast_cache() -> None:
    _ignore_sigint()
    _enter_worker_ast_session(True)


def _init_observed_worker(flags, worker_fn):
    global _worker_activity_flags, _observed_worker_fn
    _ignore_sigint()
    _worker_activity_flags = flags
    _observed_worker_fn = worker_fn


def _init_observed_worker_with_ast_cache(flags, worker_fn):
    _init_observed_worker(flags, worker_fn)
    _enter_worker_ast_session(True)


def _run_observed_worker(*args, _activity_index, **kwargs):
    _worker_activity_flags[_activity_index] = 1
    try:
        return _observed_worker_fn(*args, **kwargs)
    finally:
        _worker_activity_flags[_activity_index] = 0


def _run_pool(files, modmap, changed_files, jobs, worker_fn, proc_kwargs, progress, *, file_timeout=None):
    """Run files in a fresh process pool.

    Returns (results, broken, timed_out): results maps str(path) -> proc_file output for
    every file that finished (or whose ordinary Python exception was retried
    in the parent); broken lists files whose futures failed because the pool
    stopped, in submission order. Those must not be re-run in the parent.
    """
    with no_cwd_imports_in_children():
        results = {}
        broken = []
        timed_out = False
        remaining = files
        while remaining:
            try:
                batch, failed, timeout, remaining = _run_pool_in_safe_env(
                    remaining, modmap, changed_files, jobs, worker_fn, proc_kwargs,
                    progress, file_timeout=_resolve_file_timeout(file_timeout),
                )
            except _WorkersUnavailable as exc:
                if results or broken:
                    exc.may_have_run = True
                raise
            results.update(batch)
            broken.extend(failed)
            timed_out |= timeout
        return results, broken, timed_out


def _pool_activity_options(files, worker_fn, activity_hook, file_timeout):
    use_cache = in_python_ast_cache_session()
    initializer = _init_worker_with_ast_cache if use_cache else _ignore_sigint
    if activity_hook is not None or (file_timeout and ProcessPoolExecutor is _REAL_PROCESS_POOL_EXECUTOR):
        try:
            from multiprocessing import RawArray

            flags = RawArray("B", len(files))
        except (ImportError, MemoryError, OSError, RuntimeError, ValueError):
            logger.debug("Worker activity unavailable", exc_info=True)
        else:
            observed_init = (
                _init_observed_worker_with_ast_cache if use_cache else _init_observed_worker
            )
            options = {"initializer": observed_init, "initargs": (flags, worker_fn)}
            return flags, _run_observed_worker, options
    return None, worker_fn, {"initializer": initializer}


def _create_pool(jobs, options):
    try:
        return ProcessPoolExecutor(max_workers=jobs, **options)
    except _REFUSALS as exc:
        raise _WorkersUnavailable(exc) from exc


def _run_pool_in_safe_env(
    files, modmap, changed_files, jobs, worker_fn, proc_kwargs, progress, *, file_timeout
):
    untouched = []
    results = {}
    broken = []
    activity_hook = getattr(progress, "parallel_activity", None)
    flags, worker_fn, pool_options = _pool_activity_options(
        files, worker_fn, activity_hook, file_timeout
    )
    ex = _create_pool(jobs, pool_options)
    stopped = False
    timed_out = False
    try:
        if flags is not None and activity_hook is not None:
            activity_hook(lambda: _active_paths(flags, files))
        _drain_pool(
            ex,
            files,
            modmap,
            changed_files,
            worker_fn,
            proc_kwargs,
            progress,
            results,
            broken,
            flags,
            jobs=jobs, file_timeout=file_timeout, untouched=untouched,
        )
    except _PoolTimeout as exc:
        stopped = timed_out = True
        broken.extend(exc.files)
        _abort_pool(ex, kill=True)
    except (KeyboardInterrupt, _WorkersUnavailable):
        # Ctrl-C: drop queued files and stop the workers now. Leaving the
        # executor's context would wait for every queued file first.
        stopped = True
        _abort_pool(ex)
        raise
    finally:
        try:
            if flags is not None and activity_hook is not None:
                # A native crash bypasses the worker's finally. Retire this
                # snapshot before retrying any of its files in another pool.
                flags = None
                activity_hook(None)
        finally:
            if not stopped:
                ex.shutdown(wait=True)

    order = {id(f): i for i, f in enumerate(files)}
    broken.sort(key=lambda f: order.get(id(f), 0))
    return results, broken, timed_out, untouched


def _reduce_ast_token(token):
    # ast.parse shares operators and contexts across modules. A parent set by
    # an earlier pass would pull that whole module into every later result.
    state = vars(token).copy()
    state.pop("parent", None)
    return type(token), (), state


def _register_worker_ast_tokens():
    import ast
    from multiprocessing.reduction import ForkingPickler

    tokens = (ast.expr_context, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)
    for cls in vars(ast).values():
        if isinstance(cls, type) and issubclass(cls, tokens):
            ForkingPickler.register(cls, _reduce_ast_token)


def _ignore_sigint():
    """Workers leave Ctrl-C to the parent, which stops them without tracebacks."""
    _register_worker_ast_tokens()
    # A fork can inherit an enclosing serial scan's cache. Holding a separate
    # project index in every pool worker exceeds the large-scan memory budget.
    security_units.set(None)
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (OSError, ValueError):
        pass


def _abort_pool(ex, *, kill=False):
    processes = list((getattr(ex, "_processes", None) or {}).values())
    try:
        ex.shutdown(wait=False, cancel_futures=True)
    except Exception:
        logger.debug("process pool shutdown failed", exc_info=True)
    for process in processes:
        try:
            if kill:
                process.kill()
            else:
                process.terminate()
        except Exception:
            logger.debug("could not stop a static worker", exc_info=True)
    for process in processes:
        try:
            process.join(timeout=2)
        except Exception:
            logger.debug("could not join a static worker", exc_info=True)
    for process in processes:
        try:
            if hasattr(process, "is_alive") and process.is_alive():
                process.kill()
                process.join(timeout=1)
        except Exception:
            logger.debug("could not kill a hung static worker", exc_info=True)


def _csharp_route_facts(files, project_root, enable_danger):
    if not enable_danger or project_root is None:
        return {}
    csharp_files = [f for f in files if str(f).endswith(".cs")]
    if not csharp_files:
        return {}
    from skylos.visitors.languages.csharp.request_flow import follow_requests
    from skylos.visitors.languages.csharp.route_project import build_route_handler_index

    root = Path(project_root).absolute()
    return follow_requests(
        csharp_files, root, build_route_handler_index(csharp_files, root)
    )


def _file_security_options(file, credential_sources, csharp_routes):
    options = {}
    if credential_sources is not None:
        options["credential_source_locations"] = credential_sources.get(
            str(Path(file).absolute()), ()
        )
    if csharp_routes and str(file) in csharp_routes:
        options["csharp_route_facts"] = csharp_routes[str(file)]
    return options


def _submission_options(file, index, proc_kwargs, activity_flags):
    options = _file_security_options(
        file,
        proc_kwargs.get("credential_source_locations"),
        proc_kwargs.get("csharp_routes"),
    )
    if activity_flags is not None:
        options["_activity_index"] = index
    if not proc_kwargs.get("enable_dead_code", True):
        options["enable_dead_code"] = False
    if not proc_kwargs.get("include_source_lines", True):
        options["include_source_lines"] = False
    return options


def _wait_for_worker(done, pending, indexes, flags, active, timeout):
    idle = _worker_idle_timeout()
    if not timeout or flags is None:
        if timeout:
            idle = timeout if idle is None else min(idle, timeout)
        try:
            return done.get(timeout=idle)
        except Empty as exc:
            raise _PoolTimeout(list(pending.values())) from exc
    started = time.monotonic()
    poll = min(1.0, max(0.05, timeout / 4))
    while True:
        now = time.monotonic()
        wait_for = poll
        if idle is not None:
            wait_for = min(wait_for, idle - (now - started))
            if wait_for <= 0:
                raise _PoolTimeout(list(pending.values()))
        # A busy completion queue may never be empty while one file is stuck.
        for future, index in indexes.items():
            if not flags[index]:
                active.pop(index, None)
                continue
            remaining = timeout - (now - active.setdefault(index, now))
            if remaining > 0:
                wait_for = min(wait_for, remaining)
            elif not future.done():
                raise _PoolTimeout(list(pending.values()))
        try:
            return done.get(timeout=wait_for)
        except Empty:
            continue


def _drain_pool(
    ex, files, modmap, changed_files, worker_fn, proc_kwargs, progress, results, broken,
    activity_flags, *, jobs, file_timeout, untouched,
):
    pending = {}
    indexes = {}
    done = SimpleQueue()
    active = {}
    limit = max(32, jobs * 4)
    real_pool = ProcessPoolExecutor is _REAL_PROCESS_POOL_EXECUTOR

    def submit(index, f):
        full_scan = changed_files is None or str(f) in changed_files
        try:
            fut = ex.submit(
                worker_fn,
                f,
                modmap[f],
                proc_kwargs["extra_visitors"],
                full_scan,
                proc_kwargs["collect_clone_fragments"],
                proc_kwargs["clone_cfg"],
                proc_kwargs["collect_architecture_metrics"],
                proc_kwargs["enable_quality_rules"],
                proc_kwargs["enable_danger_rules"],
                proc_kwargs["config_file"],
                proc_kwargs["project_root"],
                **_submission_options(f, index, proc_kwargs, activity_flags),
            )
        except BrokenProcessPool:
            broken.append(f)
            return False
        except _REFUSALS as exc:
            # A failed submit can already have placed the file on the worker queue.
            raise _WorkersUnavailable(exc, may_have_run=index > 0) from exc
        pending[fut] = f
        if real_pool:
            indexes[fut] = index
            fut.add_done_callback(done.put)
        return True

    def collect(fut):
        f = pending.pop(fut)
        if real_pool:
            active.pop(indexes.pop(fut), None)
        file_str = str(f)
        try:
            file_str, out = fut.result()
        except BrokenProcessPool:
            broken.append(f)
            return False
        except Exception:
            logger.warning(
                "Parallel static worker failed for %s; retrying in parent process",
                file_str,
                exc_info=True,
            )
            with active_file(progress, f):
                out = _retry_in_parent(f, modmap, changed_files, proc_kwargs)
        results[file_str] = out
        progress(f)
        return True

    next_index = 0
    try:
        while next_index < len(files) or pending:
            while next_index < len(files) and len(pending) < limit:
                index = next_index
                next_index += 1
                if not submit(index, files[index]):
                    break
            if not broken:
                if real_pool:
                    future = _wait_for_worker(
                        done, pending, indexes, activity_flags, active, file_timeout
                    )
                    collect(future)
                else:
                    for future in _completed_futures(pending):
                        collect(future)
            if broken:
                broken.extend(pending.values())
                break
    except _PoolTimeout as exc:
        # Completed siblings can still be waiting in the queue when a file expires.
        for future in tuple(indexes):
            if future.done():
                collect(future)
        exc.files = list(pending.values())
        raise
    finally:
        untouched.extend(files[next_index:])


def _retry_in_parent(f, modmap, changed_files, proc_kwargs):
    try:
        from skylos.analyzer import proc_file

        full_scan = changed_files is None or str(f) in changed_files
        kwargs = dict(proc_kwargs)
        kwargs.update(
            _file_security_options(
                f,
                kwargs.pop("credential_source_locations", None),
                kwargs.pop("csharp_routes", None),
            )
        )
        return proc_file(f, modmap[f], full_scan=full_scan, **kwargs)
    except Exception:
        logger.error("Parent-process static retry failed for %s", str(f), exc_info=True)
        return None


def _worker(
    file_path,
    mod,
    extra_visitors,
    full_scan=True,
    collect_clone_fragments=False,
    clone_cfg=None,
    collect_architecture_metrics=False,
    enable_quality_rules=True,
    enable_danger_rules=True,
    config_file=None,
    project_root=None,
    credential_source_locations=(),
    csharp_route_facts=None,
    enable_dead_code=True,
    *,
    include_source_lines=True,
):
    import multiprocessing
    import sys

    from skylos.analysis.implicit_refs import pattern_tracker

    if multiprocessing.parent_process() is not None:
        # The parent merges the tracker returned with each file (see
        # ImplicitRefTracker.merge); reset so it holds only this file's refs.
        pattern_tracker.reset_for_worker_file()
    if multiprocessing.parent_process() is not None and "skylos.analyzer" not in sys.modules:
        from functools import partial
        from skylos.analysis.file_worker import process_file
        from skylos.visitors.base import Visitor
        from skylos.visitors.framework_aware import FrameworkAwareVisitor
        from skylos.visitors.test_aware import TestAwareVisitor

        proc_file = partial(
            process_file,
            visitor_class=Visitor,
            test_aware_visitor_class=TestAwareVisitor,
            framework_aware_visitor_class=FrameworkAwareVisitor,
        )
    else:
        from skylos.analyzer import proc_file

    out = proc_file(
        file_path,
        mod,
        extra_visitors=extra_visitors,
        full_scan=full_scan,
        collect_clone_fragments=collect_clone_fragments,
        clone_cfg=clone_cfg,
        collect_architecture_metrics=collect_architecture_metrics,
        enable_quality_rules=enable_quality_rules,
        enable_danger_rules=enable_danger_rules,
        enable_dead_code=enable_dead_code,
        include_source_lines=include_source_lines,
        config_file=config_file,
        project_root=project_root,
        credential_source_locations=credential_source_locations,
        csharp_route_facts=csharp_route_facts,
    )
    return str(file_path), out


def run_proc_file_parallel(
    files,
    modmap,
    extra_visitors=None,
    jobs=0,
    progress_callback=None,
    custom_rules_data=None,
    changed_files=None,
    collect_clone_fragments=False,
    clone_cfg=None,
    collect_architecture_metrics=False,
    enable_quality_rules=True,
    enable_danger_rules=True,
    config_file=None,
    project_root=None,
    _worker_fn=None,
    credential_source_locations=None,
    enable_dead_code=True,
    *,
    include_source_lines=True,
    file_timeout=None,
):
    if os.getenv("PYTEST_CURRENT_TEST") and _worker_fn is None:
        jobs = 1

    if jobs <= 0:
        jobs = max(1, (os.cpu_count() or 4) - 1)
    if len(files) <= 1:
        jobs = 1

    options = {
        "extra_visitors": extra_visitors,
        "changed_files": changed_files,
        "collect_clone_fragments": collect_clone_fragments,
        "clone_cfg": clone_cfg,
        "collect_architecture_metrics": collect_architecture_metrics,
        "enable_quality_rules": enable_quality_rules,
        "enable_danger_rules": enable_danger_rules,
        "config_file": config_file,
        "project_root": project_root,
        "credential_source_locations": credential_source_locations,
        "enable_dead_code": enable_dead_code,
        "include_source_lines": include_source_lines,
    }
    if jobs > 1 and any(str(f).endswith(".go") for f in files):
        return _run_mixed_files_with_serial_go(
            files, modmap, jobs=jobs, progress_callback=progress_callback,
            custom_rules_data=custom_rules_data, _worker_fn=_worker_fn,
            file_timeout=file_timeout, **options,
        )

    routes = _csharp_route_facts(files, project_root, enable_danger_rules)
    options["csharp_routes"] = routes
    cache = None
    if enable_dead_code:
        cache = open_file_analysis_cache(
            project_root=project_root, files=files, extra_visitors=extra_visitors,
            custom_rules_data=custom_rules_data, worker_fn=_worker_fn,
        )

    def scan(batch, callback):
        if jobs <= 1:
            return _run_in_one_process(batch, modmap, callback, options)
        return _run_parallel_batch(
            batch, modmap, callback, min(len(batch), jobs), _worker_fn, options,
            file_timeout,
        )

    if cache is None:
        return scan(files, progress_callback)
    try:
        request = CacheKeyRequest(
            changed_files=changed_files,
            collect_clone_fragments=collect_clone_fragments,
            clone_cfg=clone_cfg,
            collect_architecture_metrics=collect_architecture_metrics,
            enable_quality_rules=enable_quality_rules,
            enable_danger_rules=enable_danger_rules,
            config_file=config_file,
            project_root=project_root,
            credential_source_locations=credential_source_locations,
            csharp_routes=routes,
            include_source_lines=include_source_lines,
        )
        keys = compute_file_cache_keys(files, modmap, request)
        hits = cache.get_many(list(keys.values()))
        results = {}
        missing = []
        for file in files:
            path = str(file)
            key = keys.get(path)
            if key is not None and key in hits:
                results[path] = hits[key]
                if progress_callback:
                    progress_callback(len(results), len(files), file)
            else:
                missing.append(file)
        if missing:
            completed = len(results)

            def miss_progress(index, _total, file):
                if progress_callback:
                    progress_callback(completed + index, len(files), file)

            forward_activity(progress_callback, miss_progress)
            options["isolate_pattern_tracker"] = True
            outputs = scan(missing, miss_progress)
            entries = []
            for file, out in zip(missing, outputs):
                path = str(file)
                results[path] = out
                if path in keys:
                    entries.append((keys[path], path, out))
            cache.put_many(entries)
        return [results.get(str(file)) for file in files]
    finally:
        cache.close()


def _run_parallel_batch(files, modmap, progress_callback, jobs, _worker_fn, options, file_timeout):
    proc_kwargs = dict(options)
    changed_files = proc_kwargs.pop("changed_files")
    proc_kwargs.pop("isolate_pattern_tracker", None)
    worker_fn = _worker_fn or _worker
    total = len(files)
    done = 0

    def _progress(f):
        nonlocal done
        done += 1
        if progress_callback:
            progress_callback(done, total, f)

    forward_activity(progress_callback, _progress)

    def _retry_pool(retried, workers):
        try:
            return _run_pool(
                retried, modmap, changed_files, workers, worker_fn, proc_kwargs, _progress, file_timeout=file_timeout
            )
        except _WorkersUnavailable:
            return {}, list(retried), False

    try:
        results, suspects, _timed_out = _run_pool(
            files, modmap, changed_files, jobs, worker_fn, proc_kwargs, _progress, file_timeout=file_timeout
        )
    except _WorkersUnavailable as exc:
        if not exc.may_have_run:
            logger.warning(
                "Worker processes could not start (%s); scanning in one process", exc
            )
            return _run_in_one_process(files, modmap, progress_callback, options)
        logger.warning(
            "Only some worker processes could start (%s); scanning with one", exc
        )
        results, suspects, _timed_out = _retry_pool(files, 1)

    # A stopped pool leaves unfinished work with ambiguous ownership. Retry
    # in fresh pools, then isolate any remaining files in single-worker pools.
    while suspects:
        chunk, suspects = suspects[:jobs], suspects[jobs:]
        chunk_results, broken, chunk_timed_out = _retry_pool(chunk, jobs)
        results.update(chunk_results)
        if chunk_timed_out and len(chunk) == 1:
            _mark_worker_failure(results, chunk[0], True, _progress)
            continue
        for f in broken:
            solo_results, solo_broken, solo_timed_out = _retry_pool([f], 1)
            results.update(solo_results)
            if solo_broken:
                _mark_worker_failure(results, f, solo_timed_out, _progress)

    ordered = []
    for f in files:
        ordered.append(results.get(str(f)))

    return ordered


def _run_in_one_process(files, modmap, progress_callback, options):
    token = security_units.set(SecurityUnitCache())
    try:
        return _run_proc_files_serial(
            files, modmap, progress_callback=progress_callback, **options
        )
    finally:
        security_units.reset(token)


def _run_mixed_files_with_serial_go(
    files,
    modmap,
    extra_visitors=None,
    jobs=0,
    progress_callback=None,
    custom_rules_data=None,
    changed_files=None,
    collect_clone_fragments=False,
    clone_cfg=None,
    collect_architecture_metrics=False,
    enable_quality_rules=True,
    enable_danger_rules=True,
    config_file=None,
    project_root=None,
    _worker_fn=None,
    credential_source_locations=None,
    enable_dead_code=True,
    *,
    include_source_lines=True,
    file_timeout=None,
):
    go_files = []
    other_files = []
    for f in files:
        if str(f).endswith(".go"):
            go_files.append(f)
        else:
            other_files.append(f)

    completed = 0
    total = len(files)

    def child_progress(_done, _total, file_path):
        nonlocal completed
        completed += 1
        if progress_callback:
            progress_callback(completed, total or 1, file_path)

    forward_activity(progress_callback, child_progress)
    results = {}
    if other_files:
        other_outs = run_proc_file_parallel(
            other_files,
            modmap,
            extra_visitors=extra_visitors,
            jobs=jobs,
            progress_callback=child_progress,
            custom_rules_data=custom_rules_data,
            changed_files=changed_files,
            collect_clone_fragments=collect_clone_fragments,
            clone_cfg=clone_cfg,
            collect_architecture_metrics=collect_architecture_metrics,
            enable_quality_rules=enable_quality_rules,
            enable_danger_rules=enable_danger_rules,
            config_file=config_file,
            project_root=project_root,
            _worker_fn=_worker_fn,
            file_timeout=file_timeout,
            credential_source_locations=credential_source_locations,
            enable_dead_code=enable_dead_code,
            include_source_lines=include_source_lines,
        )
        for f, out in zip(other_files, other_outs):
            results[str(f)] = out

    if go_files:
        go_outs = _run_proc_files_serial(
            go_files,
            modmap,
            extra_visitors=extra_visitors,
            progress_callback=child_progress,
            changed_files=changed_files,
            collect_clone_fragments=collect_clone_fragments,
            clone_cfg=clone_cfg,
            collect_architecture_metrics=collect_architecture_metrics,
            enable_quality_rules=enable_quality_rules,
            enable_danger_rules=enable_danger_rules,
            config_file=config_file,
            project_root=project_root,
            credential_source_locations=credential_source_locations,
            enable_dead_code=enable_dead_code,
            include_source_lines=include_source_lines,
        )
        for f, out in zip(go_files, go_outs):
            results[str(f)] = out

    return [results.get(str(f)) for f in files]


def _run_proc_files_serial(
    files,
    modmap,
    extra_visitors=None,
    progress_callback=None,
    changed_files=None,
    collect_clone_fragments=False,
    clone_cfg=None,
    collect_architecture_metrics=False,
    enable_quality_rules=True,
    enable_danger_rules=True,
    config_file=None,
    project_root=None,
    credential_source_locations=None,
    enable_dead_code=True,
    *,
    include_source_lines=True,
    isolate_pattern_tracker=False,
    csharp_routes=None,
):
    outs = []
    if csharp_routes is None:
        csharp_routes = _csharp_route_facts(files, project_root, enable_danger_rules)
    total = len(files)
    admitted_go_files = tuple(
        str(Path(file).absolute()) for file in files if str(file).endswith(".go")
    )
    for i, f in enumerate(files, 1):
        from skylos.analyzer import proc_file

        full_scan = changed_files is None or str(f) in changed_files
        file_options = _file_security_options(
            f, credential_source_locations, csharp_routes
        )
        if str(f).endswith(".go") and project_root is not None:
            file_options["go_scan_scope"] = (
                str(Path(project_root).absolute()),
                admitted_go_files,
            )
        if isolate_pattern_tracker:
            from skylos.analysis.implicit_refs import ImplicitRefTracker, pattern_tracker

            saved_state = dict(pattern_tracker.__dict__)
            pattern_tracker.reset_for_worker_file()
        try:
            with active_file(progress_callback, f):
                out = proc_file(
                    f,
                    modmap[f],
                    extra_visitors=extra_visitors,
                    full_scan=full_scan,
                    collect_clone_fragments=collect_clone_fragments,
                    clone_cfg=clone_cfg,
                    collect_architecture_metrics=collect_architecture_metrics,
                    enable_quality_rules=enable_quality_rules,
                    enable_danger_rules=enable_danger_rules,
                    enable_dead_code=enable_dead_code,
                    include_source_lines=include_source_lines,
                    config_file=config_file,
                    project_root=project_root,
                    **file_options,
                )
            if isolate_pattern_tracker:
                per_file = ImplicitRefTracker()
                per_file.__dict__.update(pattern_tracker.__dict__)
        finally:
            if isolate_pattern_tracker:
                pattern_tracker.__dict__.clear()
                pattern_tracker.__dict__.update(saved_state)
        if isolate_pattern_tracker:
            pattern_tracker.merge(per_file)
            if isinstance(out, tuple) and len(out) > 9 and out[9] is pattern_tracker:
                out = (*out[:9], per_file, *out[10:])
        outs.append(out)
        if progress_callback:
            progress_callback(i, total, f)

    return outs
