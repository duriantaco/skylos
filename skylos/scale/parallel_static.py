import inspect
import io
import logging
import os
import pickle
import signal
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from queue import Empty, SimpleQueue

from skylos.analysis.ast_cache import (
    in_python_ast_cache_session,
    python_ast_cache_session,
)
from skylos.analysis.progress import active_file, forward_activity
from skylos.analysis.worker_cache import SecurityUnitCache, security_units
from skylos.scale.safe_spawn import no_cwd_imports_in_children
from skylos.scale.worker_deadlines import (
    WorkerCrash,
    WorkerTimeout,
    optional_file_timeout,
    run_guarded_file_jobs,
)
from skylos.scale.worker_deadlines import (
    abort_pool as _abort_pool,
)
from skylos.scale.worker_deadlines import (
    worker_idle_timeout as _worker_idle_timeout,
)

logger = logging.getLogger("Skylos")


WORKER_CRASH_MESSAGE = "parser crashed on this file; skipped"
WORKER_TIMEOUT_MESSAGE = "static analysis worker made no progress before its deadline"


class _PoolTimeout(Exception):
    def __init__(self, files):
        self.files = files
        super().__init__(WORKER_TIMEOUT_MESSAGE)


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


def _init_guarded_static_worker(use_ast_cache, use_security_cache):
    _ignore_sigint()
    _enter_worker_ast_session(use_ast_cache)
    if use_security_cache:
        security_units.set(SecurityUnitCache())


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


def _run_pool(files, modmap, changed_files, jobs, worker_fn, proc_kwargs, progress):
    """Run files in a fresh process pool.

    Returns (results, broken, timed_out): results maps str(path) -> proc_file output for
    every file that finished (or whose ordinary Python exception was retried
    in the parent); broken lists files whose futures failed because the pool
    stopped, in submission order. Those must not be re-run in the parent.
    """
    with no_cwd_imports_in_children():
        return _run_pool_in_safe_env(
            files, modmap, changed_files, jobs, worker_fn, proc_kwargs, progress
        )


def _pool_activity_options(files, worker_fn, activity_hook):
    use_cache = in_python_ast_cache_session()
    initializer = _init_worker_with_ast_cache if use_cache else _ignore_sigint
    if activity_hook is not None:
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


def _run_pool_in_safe_env(
    files, modmap, changed_files, jobs, worker_fn, proc_kwargs, progress
):
    results = {}
    broken = []
    activity_hook = getattr(progress, "parallel_activity", None)
    flags, worker_fn, pool_options = _pool_activity_options(
        files, worker_fn, activity_hook
    )
    ex = ProcessPoolExecutor(max_workers=jobs, **pool_options)
    stopped = False
    timed_out = False
    try:
        if flags is not None:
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
        )
    except _PoolTimeout as exc:
        stopped = timed_out = True
        broken.extend(exc.files)
        _abort_pool(ex, kill=True)
    except KeyboardInterrupt:
        # Ctrl-C: drop queued files and stop the workers now. Leaving the
        # executor's context would wait for every queued file first.
        stopped = True
        _abort_pool(ex)
        raise
    finally:
        try:
            if flags is not None:
                # A native crash bypasses the worker's finally. Retire this
                # snapshot before retrying any of its files in another pool.
                flags = None
                activity_hook(None)
        finally:
            if not stopped:
                ex.shutdown(wait=True)

    order = {id(f): i for i, f in enumerate(files)}
    broken.sort(key=lambda f: order.get(id(f), 0))
    return results, broken, timed_out


def _ignore_sigint():
    """Workers leave Ctrl-C to the parent, which stops them without tracebacks."""
    # A fork can inherit an enclosing serial scan's cache. Holding a separate
    # project index in every pool worker exceeds the large-scan memory budget.
    security_units.set(None)
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (OSError, ValueError):
        pass


def _csharp_route_facts(files, project_root, enable_danger):
    if not enable_danger or project_root is None:
        return {}
    csharp_files = [f for f in files if str(f).endswith(".cs")]
    if not csharp_files:
        return {}
    from skylos.visitors.languages.csharp.route_project import build_route_handler_index

    return build_route_handler_index(csharp_files, project_root)


def _file_security_options(file, credential_sources, csharp_routes):
    options = {}
    if credential_sources is not None:
        options["credential_source_locations"] = credential_sources.get(
            str(Path(file).absolute()), ()
        )
    if csharp_routes and str(file) in csharp_routes:
        options["csharp_route_facts"] = csharp_routes[str(file)]
    return options


def _worker_call(file, modmap, changed_files, options):
    args = (
        file,
        modmap[file],
        options["extra_visitors"],
        changed_files is None or str(file) in changed_files,
        options["collect_clone_fragments"],
        options["clone_cfg"],
        options["collect_architecture_metrics"],
        options["enable_quality_rules"],
        options["enable_danger_rules"],
        options["config_file"],
        options["project_root"],
    )
    kwargs = _file_security_options(
        file, options.get("credential_source_locations"), options.get("csharp_routes")
    )
    for flag in ("enable_dead_code", "include_source_lines"):
        if not options.get(flag, True):
            kwargs[flag] = False
    if options.get("max_file_bytes") is not None:
        kwargs["max_file_bytes"] = options["max_file_bytes"]
    go_facts = options.get("go_facts") or {}
    if str(file) in go_facts:
        kwargs["go_facts"] = go_facts[str(file)]
    return args, kwargs


def _run_guarded_static_job(request):
    worker, (args, kwargs) = request
    _, result = worker(*args, **kwargs)
    return result


def _drain_pool(
    ex, files, modmap, changed_files, worker_fn, proc_kwargs, progress, results, broken,
    activity_flags=None,
):
    fut_to_file = {}
    for index, f in enumerate(files):
        args, file_options = _worker_call(f, modmap, changed_files, proc_kwargs)
        if activity_flags is not None:
            file_options["_activity_index"] = index
        try:
            fut = ex.submit(worker_fn, *args, **file_options)
        except BrokenProcessPool:
            broken.append(f)
            continue
        fut_to_file[fut] = f

    for fut in _completed_futures(fut_to_file):
        f = fut_to_file[fut]
        file_str = str(f)
        try:
            file_str, out = fut.result()
        except BrokenProcessPool:
            broken.append(f)
            continue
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
        logger.exception("Parent-process static retry failed for %s", f)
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
    max_file_bytes=None,
    go_facts=None,
):
    import multiprocessing

    from skylos.analysis.implicit_refs import pattern_tracker
    from skylos.analyzer import proc_file

    if multiprocessing.parent_process() is not None:
        # The parent merges the tracker returned with each file (see
        # ImplicitRefTracker.merge); reset so it holds only this file's refs.
        pattern_tracker.reset_for_worker_file()
    limits = {} if max_file_bytes is None else {"max_file_bytes": max_file_bytes}
    if go_facts is not None:
        limits["go_facts"] = go_facts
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
        **limits,
    )
    return str(file_path), out


class _MainModuleReference(pickle.PicklingError):
    pass


class _WorkerPayloadPickler(pickle.Pickler):
    def persistent_id(self, obj):
        # A spawned worker cannot import a class or function defined in an
        # interactive or ``python -c`` main module, though pickling succeeds.
        if isinstance(obj, type) or inspect.isroutine(obj):
            if getattr(obj, "__module__", None) == "__main__":
                raise _MainModuleReference(obj)
        return None


def _crosses_processes(extra_visitors):
    try:
        _WorkerPayloadPickler(io.BytesIO()).dump(extra_visitors)
    except (pickle.PicklingError, AttributeError, TypeError):
        return False
    return True


def _process_plan(files, jobs, worker_fn, file_timeout, extra_visitors):
    """The job count and file deadline the extra visitors allow."""
    jobs = _static_job_count(files, jobs, worker_fn)
    if (file_timeout or jobs > 1) and not _crosses_processes(extra_visitors):
        logger.warning(
            "Extra visitors cannot be sent to worker processes; "
            "scanning in this process without worker deadlines"
        )
        return 1, 0
    return jobs, file_timeout


def _go_file_facts(files, project_root, max_file_bytes, progress_callback):
    """Run each Go module engine here, where its failures are reported.

    The per-file Go work then runs under the file deadline like any other
    file, while the engine keeps its own timeout.
    """
    go_files = [file for file in files if str(file).endswith(".go")]
    if not go_files:
        return {}
    from skylos.analysis.source_limits import resolve_max_file_bytes
    from skylos.visitors.languages.go.go import collect_go_file_facts

    scope = None
    if project_root is not None:
        scope = (
            str(Path(project_root).absolute()),
            tuple(str(Path(file).absolute()) for file in go_files),
        )
    limit = resolve_max_file_bytes(max_file_bytes)
    facts = {}
    for file in go_files:
        with active_file(progress_callback, file):
            # Engine and scope failures are recorded here. Every Go file
            # needs facts: a worker without them would rerun the engine
            # unscoped, where its failures are never reported.
            facts[str(file)] = collect_go_file_facts(
                file, go_scan_scope=scope, max_file_bytes=limit
            )
    return facts


def _static_job_count(files, jobs, worker_fn):
    if len(files) <= 1 or (os.getenv("PYTEST_CURRENT_TEST") and worker_fn is None):
        return 1
    return jobs if jobs > 0 else max(1, (os.cpu_count() or 4) - 1)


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
    max_file_bytes=None,
):
    jobs, file_timeout = _process_plan(
        files, jobs, _worker_fn, optional_file_timeout(file_timeout), extra_visitors
    )
    proc_kwargs = {
        "extra_visitors": extra_visitors,
        "collect_clone_fragments": collect_clone_fragments,
        "clone_cfg": clone_cfg,
        "collect_architecture_metrics": collect_architecture_metrics,
        "enable_quality_rules": enable_quality_rules,
        "enable_danger_rules": enable_danger_rules,
        "enable_dead_code": enable_dead_code,
        "include_source_lines": include_source_lines,
        "config_file": config_file,
        "project_root": project_root,
        "credential_source_locations": credential_source_locations,
    }
    if max_file_bytes is not None:
        proc_kwargs["max_file_bytes"] = max_file_bytes
    if jobs <= 1 and not file_timeout:
        token = security_units.set(SecurityUnitCache())
        try:
            return _run_proc_files_serial(
                files,
                modmap,
                progress_callback=progress_callback,
                changed_files=changed_files,
                **proc_kwargs,
            )
        finally:
            security_units.reset(token)

    if not file_timeout and any(str(f).endswith(".go") for f in files):
        return _run_mixed_files_with_serial_go(
            files,
            modmap,
            jobs=jobs,
            progress_callback=progress_callback,
            custom_rules_data=custom_rules_data,
            changed_files=changed_files,
            _worker_fn=_worker_fn,
            file_timeout=file_timeout,
            **proc_kwargs,
        )

    proc_kwargs["csharp_routes"] = _csharp_route_facts(files, project_root, enable_danger_rules)
    worker_fn = _worker_fn or _worker
    total = len(files)
    done = 0

    def _progress(f):
        nonlocal done
        done += 1
        if progress_callback:
            progress_callback(done, total, f)

    forward_activity(progress_callback, _progress)
    if file_timeout:
        proc_kwargs["go_facts"] = _go_file_facts(
            files, project_root, max_file_bytes, progress_callback
        )
        requests = (
            (f, (worker_fn, _worker_call(f, modmap, changed_files, proc_kwargs)))
            for f in files
        )
        guarded = run_guarded_file_jobs(
            requests,
            _run_guarded_static_job,
            file_timeout=file_timeout,
            workers=min(jobs, len(files)),
            initializer=_init_guarded_static_worker,
            initargs=(in_python_ast_cache_session(), jobs == 1),
            progress=_progress,
            activity=getattr(_progress, "parallel_activity", None),
        )
        return [result for _, result in guarded]
    return _run_unguarded_parallel(
        files, modmap, changed_files, jobs, worker_fn, proc_kwargs, _progress
    )


def _run_unguarded_parallel(
    files, modmap, changed_files, jobs, worker_fn, proc_kwargs, progress
):
    results, suspects, _timed_out = _run_pool(
        files, modmap, changed_files, jobs, worker_fn, proc_kwargs, progress
    )

    # A stopped pool leaves unfinished work with ambiguous ownership. Retry
    # in fresh pools, then isolate any remaining files in single-worker pools.
    while suspects:
        chunk, suspects = suspects[:jobs], suspects[jobs:]
        chunk_results, broken, chunk_timed_out = _run_pool(
            chunk, modmap, changed_files, jobs, worker_fn, proc_kwargs, progress
        )
        results.update(chunk_results)
        if chunk_timed_out and len(chunk) == 1:
            _mark_worker_failure(results, chunk[0], True, progress)
            continue
        for f in broken:
            solo_results, solo_broken, solo_timed_out = _run_pool(
                [f], modmap, changed_files, 1, worker_fn, proc_kwargs, progress
            )
            results.update(solo_results)
            if solo_broken:
                _mark_worker_failure(results, f, solo_timed_out, progress)

    ordered = []
    for f in files:
        ordered.append(results.get(str(f)))

    return ordered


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
    max_file_bytes=None,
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
            credential_source_locations=credential_source_locations,
            enable_dead_code=enable_dead_code,
            include_source_lines=include_source_lines,
            file_timeout=file_timeout,
            max_file_bytes=max_file_bytes,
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
            max_file_bytes=max_file_bytes,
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
    max_file_bytes=None,
):
    outs = []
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
        if max_file_bytes is not None:
            file_options["max_file_bytes"] = max_file_bytes
        if str(f).endswith(".go") and project_root is not None:
            file_options["go_scan_scope"] = (
                str(Path(project_root).absolute()),
                admitted_go_files,
            )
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
        outs.append(out)
        if progress_callback:
            progress_callback(i, total, f)

    return outs
