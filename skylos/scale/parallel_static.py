from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, as_completed, wait
from concurrent.futures.process import BrokenProcessPool
import logging
import os
from pathlib import Path
import signal
import time

from skylos.analysis.progress import active_file, forward_activity
from skylos.analysis.worker_cache import SecurityUnitCache, security_units
from skylos.scale.file_analysis_cache import (
    CacheKeyRequest,
    compute_file_cache_keys,
    is_cacheable_result,
    open_file_analysis_cache,
)
from skylos.scale.safe_spawn import no_cwd_imports_in_children


logger = logging.getLogger("Skylos")

_REAL_PROCESS_POOL_EXECUTOR = ProcessPoolExecutor
_REAL_AS_COMPLETED = as_completed

WORKER_CRASH_MESSAGE = "parser crashed on this file; skipped"
WORKER_TIMEOUT_MESSAGE = "static analysis timed out on this file; skipped"
DEFAULT_FILE_TIMEOUT_SECONDS = 120.0


class WorkerCrash:
    """Parent-side marker for a file whose analysis killed a worker process."""

    __slots__ = ("file",)

    def __init__(self, file):
        self.file = file

    def __repr__(self):
        return f"WorkerCrash({self.file!r})"


class WorkerTimeout:
    """Parent-side marker for a file whose analysis exceeded the per-file timeout."""

    __slots__ = ("file", "timeout_seconds")

    def __init__(self, file, timeout_seconds: float):
        self.file = file
        self.timeout_seconds = timeout_seconds

    def __repr__(self):
        return f"WorkerTimeout({self.file!r}, {self.timeout_seconds!r})"


def _resolve_file_timeout(file_timeout: float | None) -> float:
    if file_timeout is not None:
        return max(0.0, float(file_timeout))
    raw = os.getenv("SKYLOS_FILE_TIMEOUT")
    if raw is not None and raw.strip() != "":
        try:
            return max(0.0, float(raw))
        except ValueError:
            pass
    return DEFAULT_FILE_TIMEOUT_SECONDS


def _active_indices(flags) -> list[int]:
    if flags is None:
        return []
    snapshot = bytes(flags)
    indices = []
    index = snapshot.find(b"\x01")
    while index >= 0:
        indices.append(index)
        index = snapshot.find(b"\x01", index + 1)
    return indices


def _active_paths(flags, files):
    # One byte per submission, set only by its worker. Search the copy in C,
    # so a redraw loops over active files rather than every queued file.
    if flags is None:
        return ()
    return tuple(Path(files[index]) for index in _active_indices(flags))


def _init_observed_worker(flags, worker_fn):
    global _worker_activity_flags, _observed_worker_fn
    _ignore_sigint()
    _worker_activity_flags = flags
    _observed_worker_fn = worker_fn


def _run_observed_worker(*args, _activity_index, **kwargs):
    _worker_activity_flags[_activity_index] = 1
    try:
        return _observed_worker_fn(*args, **kwargs)
    finally:
        _worker_activity_flags[_activity_index] = 0


def _run_pool(
    files,
    modmap,
    changed_files,
    jobs,
    worker_fn,
    proc_kwargs,
    progress,
    *,
    file_timeout: float = 0.0,
):
    """Run files in a fresh process pool.

    Returns ``(results, broken, untouched)``:
    - ``results`` maps ``str(path) -> proc_file output`` for every file that
      finished (or timed out, or whose ordinary Python exception was retried
      in the parent).
    - ``broken`` lists files that were actually in-flight when the pool died,
      in submission order. Those must not be re-run in the parent.
    - ``untouched`` lists files never submitted to the dead pool, which can
      continue in a normal full-sized pool without per-chunk respawn storms.
    """
    with no_cwd_imports_in_children():
        return _run_pool_in_safe_env(
            files,
            modmap,
            changed_files,
            jobs,
            worker_fn,
            proc_kwargs,
            progress,
            file_timeout=file_timeout,
        )


def _run_pool_in_safe_env(
    files,
    modmap,
    changed_files,
    jobs,
    worker_fn,
    proc_kwargs,
    progress,
    *,
    file_timeout: float = 0.0,
):
    results = {}
    broken = []
    untouched = []
    activity_hook = getattr(progress, "parallel_activity", None)
    use_real_pool = (
        ProcessPoolExecutor is _REAL_PROCESS_POOL_EXECUTOR
        and as_completed is _REAL_AS_COMPLETED
    )
    need_activity_flags = activity_hook is not None or (
        use_real_pool and file_timeout > 0.0
    )
    flags = None
    pool_options = {"initializer": _ignore_sigint}
    if need_activity_flags:
        try:
            from multiprocessing import RawArray

            flags = RawArray("B", len(files))
        except (ImportError, MemoryError, OSError, RuntimeError, ValueError):
            logger.debug("Worker activity unavailable", exc_info=True)
        else:
            pool_options.update(
                initializer=_init_observed_worker, initargs=(flags, worker_fn)
            )
            worker_fn = _run_observed_worker
    ex = ProcessPoolExecutor(max_workers=jobs, **pool_options)
    interrupted = False
    aborted = False
    try:
        if flags is not None and activity_hook is not None:
            activity_hook(lambda: _active_paths(flags, files))
        if use_real_pool:
            aborted = _drain_pool_windowed(
                ex,
                files,
                modmap,
                changed_files,
                jobs,
                worker_fn,
                proc_kwargs,
                progress,
                results,
                broken,
                untouched,
                flags,
                file_timeout=file_timeout,
            )
        else:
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
    except KeyboardInterrupt:
        # Ctrl-C: drop queued files and stop the workers now. Leaving the
        # executor's context would wait for every queued file first.
        interrupted = True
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
            if not interrupted and not aborted:
                ex.shutdown(wait=True)

    order = {id(f): i for i, f in enumerate(files)}
    broken.sort(key=lambda f: order.get(id(f), 0))
    untouched.sort(key=lambda f: order.get(id(f), 0))
    return results, broken, untouched


def _ignore_sigint():
    """Workers leave Ctrl-C to the parent, which stops them without tracebacks."""
    # A fork can inherit an enclosing serial scan's cache. Holding a separate
    # project index in every pool worker exceeds the large-scan memory budget.
    security_units.set(None)
    from skylos.config import enable_pool_config_memo

    enable_pool_config_memo()
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (OSError, ValueError):
        pass


def _abort_pool(ex):
    processes = list((getattr(ex, "_processes", None) or {}).values())
    try:
        ex.shutdown(wait=False, cancel_futures=True)
    except Exception:
        logger.debug("process pool shutdown failed", exc_info=True)
    for process in processes:
        try:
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


def _submit_file(
    ex,
    worker_fn,
    index,
    f,
    modmap,
    changed_files,
    proc_kwargs,
    activity_flags,
):
    full_scan = changed_files is None or str(f) in changed_files
    file_options = _file_security_options(
        f,
        proc_kwargs.get("credential_source_locations"),
        proc_kwargs.get("csharp_routes"),
    )
    if not proc_kwargs.get("include_source_lines", True):
        file_options["include_source_lines"] = False
    if activity_flags is not None:
        file_options["_activity_index"] = index
    return ex.submit(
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
        **file_options,
    )


def _drain_pool(
    ex, files, modmap, changed_files, worker_fn, proc_kwargs, progress, results, broken,
    activity_flags=None,
):
    fut_to_file = {}
    for index, f in enumerate(files):
        try:
            fut = _submit_file(
                ex,
                worker_fn,
                index,
                f,
                modmap,
                changed_files,
                proc_kwargs,
                activity_flags,
            )
        except BrokenProcessPool:
            broken.append(f)
            continue
        fut_to_file[fut] = f

    for fut in as_completed(fut_to_file):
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


def _drain_pool_windowed(
    ex,
    files,
    modmap,
    changed_files,
    jobs,
    worker_fn,
    proc_kwargs,
    progress,
    results,
    broken,
    untouched,
    activity_flags=None,
    *,
    file_timeout: float = 0.0,
) -> bool:
    """Drain ``files`` with a bounded in-flight window and optional per-file timeout.

    Returns ``True`` when the pool was forcefully aborted (timeout), so the
    caller skips a blocking ``shutdown(wait=True)``.
    """
    max_in_flight = max(jobs * 4, 32)
    pending: dict = {}
    next_index = 0
    total = len(files)
    pool_broken = False
    active_since: dict[int, float] = {}
    last_completion = time.monotonic()
    poll_timeout = (
        min(1.0, max(0.05, file_timeout / 4.0)) if file_timeout > 0.0 else None
    )

    def fill_window():
        nonlocal next_index, pool_broken
        while not pool_broken and next_index < total and len(pending) < max_in_flight:
            idx = next_index
            f = files[idx]
            try:
                fut = _submit_file(
                    ex,
                    worker_fn,
                    idx,
                    f,
                    modmap,
                    changed_files,
                    proc_kwargs,
                    activity_flags,
                )
            except BrokenProcessPool:
                pool_broken = True
                untouched.extend(files[next_index:])
                next_index = total
                break
            pending[fut] = (idx, f)
            next_index += 1

    fill_window()

    while pending:
        done_futs, _ = wait(
            pending.keys(),
            timeout=poll_timeout,
            return_when=FIRST_COMPLETED,
        )
        now = time.monotonic()

        if done_futs:
            last_completion = now
            for fut in done_futs:
                idx, f = pending.pop(fut)
                active_since.pop(idx, None)
                file_str = str(f)
                try:
                    file_str, out = fut.result()
                except BrokenProcessPool:
                    pool_broken = True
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

            if pool_broken:
                for fut, (_idx, f) in list(pending.items()):
                    if fut.done():
                        try:
                            file_str, out = fut.result()
                            results[file_str] = out
                            progress(f)
                        except BrokenProcessPool:
                            broken.append(f)
                        except Exception:
                            with active_file(progress, f):
                                results[str(f)] = _retry_in_parent(
                                    f, modmap, changed_files, proc_kwargs
                                )
                            progress(f)
                    else:
                        broken.append(f)
                pending.clear()
                if next_index < total:
                    untouched.extend(files[next_index:])
                    next_index = total
                break

            fill_window()
            continue

        if file_timeout > 0.0:
            timed_out_indices: set[int] = set()
            if activity_flags is not None:
                currently_active = set(_active_indices(activity_flags))
                for idx in list(active_since):
                    if idx not in currently_active:
                        active_since.pop(idx, None)
                for idx in currently_active:
                    started = active_since.setdefault(idx, now)
                    if now - started >= file_timeout:
                        timed_out_indices.add(idx)
            elif now - last_completion >= file_timeout:
                timed_out_indices.update(idx for idx, _ in pending.values())

            if timed_out_indices:
                _abort_pool(ex)
                for _fut, (idx, f) in pending.items():
                    if idx in timed_out_indices:
                        logger.error(
                            "Static analysis worker timed out after %.1fs on %s; file skipped",
                            file_timeout,
                            str(f),
                        )
                        results[str(f)] = WorkerTimeout(str(f), file_timeout)
                        progress(f)
                    else:
                        untouched.append(f)
                pending.clear()
                if next_index < total:
                    untouched.extend(files[next_index:])
                    next_index = total
                return True

    return False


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
    include_source_lines=True,
):
    import multiprocessing
    import sys

    from skylos.analysis.implicit_refs import pattern_tracker

    if multiprocessing.parent_process() is not None:
        # The parent merges the tracker returned with each file (see
        # ImplicitRefTracker.merge); reset so it holds only this file's refs.
        pattern_tracker.reset_for_worker_file()
    if (
        multiprocessing.parent_process() is not None
        and "skylos.analyzer" not in sys.modules
    ):
        from skylos.analysis.file_worker import process_file
        from skylos.visitors.base import Visitor
        from skylos.visitors.framework_aware import FrameworkAwareVisitor
        from skylos.visitors.test_aware import TestAwareVisitor

        out = process_file(
            file_path,
            mod,
            extra_visitors=extra_visitors,
            full_scan=full_scan,
            collect_clone_fragments=collect_clone_fragments,
            clone_cfg=clone_cfg,
            collect_architecture_metrics=collect_architecture_metrics,
            enable_quality_rules=enable_quality_rules,
            enable_danger_rules=enable_danger_rules,
            config_file=config_file,
            project_root=project_root,
            credential_source_locations=credential_source_locations,
            csharp_route_facts=csharp_route_facts,
            visitor_class=Visitor,
            test_aware_visitor_class=TestAwareVisitor,
            framework_aware_visitor_class=FrameworkAwareVisitor,
            include_source_lines=include_source_lines,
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
            config_file=config_file,
            project_root=project_root,
            credential_source_locations=credential_source_locations,
            csharp_route_facts=csharp_route_facts,
            include_source_lines=include_source_lines,
        )
    return str(file_path), out


def _run_serial_with_cache(
    files,
    modmap,
    *,
    extra_visitors,
    progress_callback,
    custom_rules_data,
    changed_files,
    collect_clone_fragments,
    clone_cfg,
    collect_architecture_metrics,
    enable_quality_rules,
    enable_danger_rules,
    config_file,
    project_root,
    worker_fn,
    credential_source_locations,
    include_source_lines,
):
    cache = open_file_analysis_cache(
        project_root=project_root,
        files=files,
        extra_visitors=extra_visitors,
        custom_rules_data=custom_rules_data,
        worker_fn=worker_fn,
    )
    if cache is None:
        token = security_units.set(SecurityUnitCache())
        try:
            return _run_proc_files_serial(
                files,
                modmap,
                extra_visitors=extra_visitors,
                progress_callback=progress_callback,
                changed_files=changed_files,
                collect_clone_fragments=collect_clone_fragments,
                clone_cfg=clone_cfg,
                collect_architecture_metrics=collect_architecture_metrics,
                enable_quality_rules=enable_quality_rules,
                enable_danger_rules=enable_danger_rules,
                config_file=config_file,
                project_root=project_root,
                credential_source_locations=credential_source_locations,
                include_source_lines=include_source_lines,
            )
        finally:
            security_units.reset(token)

    try:
        csharp_routes = _csharp_route_facts(files, project_root, enable_danger_rules)
        cache_keys = compute_file_cache_keys(
            files,
            modmap,
            CacheKeyRequest(
                changed_files=changed_files,
                collect_clone_fragments=collect_clone_fragments,
                clone_cfg=clone_cfg,
                collect_architecture_metrics=collect_architecture_metrics,
                enable_quality_rules=enable_quality_rules,
                enable_danger_rules=enable_danger_rules,
                config_file=config_file,
                project_root=project_root,
                credential_source_locations=credential_source_locations,
                csharp_routes=csharp_routes,
                include_source_lines=include_source_lines,
            ),
        )
        cached_by_key = cache.get_many(list(cache_keys.values()))
        results = {}
        remaining = []
        total = len(files)
        done = 0
        for f in files:
            path_str = str(f)
            key = cache_keys.get(path_str)
            if key is not None and key in cached_by_key:
                results[path_str] = cached_by_key[key]
                done += 1
                if progress_callback:
                    progress_callback(done, total, f)
            else:
                remaining.append(f)

        if remaining:
            def _miss_progress(_idx, _sub_total, file_path):
                nonlocal done
                done += 1
                if progress_callback:
                    progress_callback(done, total, file_path)

            forward_activity(progress_callback, _miss_progress)
            token = security_units.set(SecurityUnitCache())
            try:
                miss_outs = _run_proc_files_serial(
                    remaining,
                    modmap,
                    extra_visitors=extra_visitors,
                    progress_callback=_miss_progress,
                    changed_files=changed_files,
                    collect_clone_fragments=collect_clone_fragments,
                    clone_cfg=clone_cfg,
                    collect_architecture_metrics=collect_architecture_metrics,
                    enable_quality_rules=enable_quality_rules,
                    enable_danger_rules=enable_danger_rules,
                    config_file=config_file,
                    project_root=project_root,
                    credential_source_locations=credential_source_locations,
                    include_source_lines=include_source_lines,
                    isolate_pattern_tracker=True,
                )
            finally:
                security_units.reset(token)

            to_store = []
            for f, out in zip(remaining, miss_outs):
                path_str = str(f)
                results[path_str] = out
                key = cache_keys.get(path_str)
                if key is not None and is_cacheable_result(out):
                    to_store.append((key, path_str, out))
            if to_store:
                cache.put_many(to_store)

        return [results.get(str(f)) for f in files]
    finally:
        cache.close()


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
    include_source_lines=True,
    file_timeout=None,
):
    if os.getenv("PYTEST_CURRENT_TEST") and _worker_fn is None:
        jobs = 1

    if jobs <= 0:
        jobs = max(1, (os.cpu_count() or 4) - 1)
    if len(files) <= 1:
        jobs = 1

    if jobs <= 1:
        return _run_serial_with_cache(
            files,
            modmap,
            extra_visitors=extra_visitors,
            progress_callback=progress_callback,
            custom_rules_data=custom_rules_data,
            changed_files=changed_files,
            collect_clone_fragments=collect_clone_fragments,
            clone_cfg=clone_cfg,
            collect_architecture_metrics=collect_architecture_metrics,
            enable_quality_rules=enable_quality_rules,
            enable_danger_rules=enable_danger_rules,
            config_file=config_file,
            project_root=project_root,
            worker_fn=_worker_fn,
            credential_source_locations=credential_source_locations,
            include_source_lines=include_source_lines,
        )

    if any(str(f).endswith(".go") for f in files):
        return _run_mixed_files_with_serial_go(
            files,
            modmap,
            extra_visitors=extra_visitors,
            jobs=jobs,
            progress_callback=progress_callback,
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
            include_source_lines=include_source_lines,
            file_timeout=file_timeout,
        )

    csharp_routes = _csharp_route_facts(files, project_root, enable_danger_rules)
    proc_kwargs = {
        "extra_visitors": extra_visitors,
        "collect_clone_fragments": collect_clone_fragments,
        "clone_cfg": clone_cfg,
        "collect_architecture_metrics": collect_architecture_metrics,
        "enable_quality_rules": enable_quality_rules,
        "enable_danger_rules": enable_danger_rules,
        "config_file": config_file,
        "project_root": project_root,
        "credential_source_locations": credential_source_locations,
        "csharp_routes": csharp_routes,
        "include_source_lines": include_source_lines,
    }
    worker_fn = _worker_fn or _worker
    effective_timeout = _resolve_file_timeout(file_timeout)
    total = len(files)
    done = 0

    def _progress(f):
        nonlocal done
        done += 1
        if progress_callback:
            progress_callback(done, total, f)

    forward_activity(progress_callback, _progress)
    results = {}
    remaining = list(files)

    cache = open_file_analysis_cache(
        project_root=project_root,
        files=files,
        extra_visitors=extra_visitors,
        custom_rules_data=custom_rules_data,
        worker_fn=_worker_fn,
    )
    cache_keys = {}
    missed_paths = set()
    try:
        if cache is not None:
            cache_keys = compute_file_cache_keys(
                files,
                modmap,
                CacheKeyRequest(
                    changed_files=changed_files,
                    collect_clone_fragments=collect_clone_fragments,
                    clone_cfg=clone_cfg,
                    collect_architecture_metrics=collect_architecture_metrics,
                    enable_quality_rules=enable_quality_rules,
                    enable_danger_rules=enable_danger_rules,
                    config_file=config_file,
                    project_root=project_root,
                    credential_source_locations=credential_source_locations,
                    csharp_routes=csharp_routes,
                    include_source_lines=include_source_lines,
                ),
            )
            cached_by_key = cache.get_many(list(cache_keys.values()))
            if cached_by_key:
                misses = []
                for f in remaining:
                    path_str = str(f)
                    key = cache_keys.get(path_str)
                    if key is not None and key in cached_by_key:
                        results[path_str] = cached_by_key[key]
                        _progress(f)
                    else:
                        misses.append(f)
                        missed_paths.add(path_str)
                remaining = misses
            else:
                missed_paths = {str(f) for f in remaining}

        # Run remaining files in full pools; isolate only the bounded set of
        # in-flight suspects from any pool that died natively so one crashing
        # file in a 50k-file repo never causes O(N/jobs) tiny pool respawns.
        while remaining:
            pool_jobs = min(jobs, len(remaining)) if cache is not None else jobs
            batch_results, suspects, untouched = _run_pool(
                remaining,
                modmap,
                changed_files,
                pool_jobs,
                worker_fn,
                proc_kwargs,
                _progress,
                file_timeout=effective_timeout,
            )
            results.update(batch_results)

            while suspects:
                chunk, suspects = suspects[:jobs], suspects[jobs:]
                chunk_results, broken, chunk_untouched = _run_pool(
                    chunk,
                    modmap,
                    changed_files,
                    min(jobs, len(chunk)),
                    worker_fn,
                    proc_kwargs,
                    _progress,
                    file_timeout=effective_timeout,
                )
                results.update(chunk_results)
                if chunk_untouched:
                    suspects = list(chunk_untouched) + suspects
                for f in broken:
                    solo_results, solo_broken, _ = _run_pool(
                        [f],
                        modmap,
                        changed_files,
                        1,
                        worker_fn,
                        proc_kwargs,
                        _progress,
                        file_timeout=effective_timeout,
                    )
                    results.update(solo_results)
                    if solo_broken:
                        logger.error(
                            "Static analysis worker crashed on %s; file skipped", str(f)
                        )
                        results[str(f)] = WorkerCrash(str(f))
                        _progress(f)

            remaining = untouched

        if cache is not None and missed_paths:
            to_store = []
            for path_str in missed_paths:
                key = cache_keys.get(path_str)
                out = results.get(path_str)
                if key is not None and is_cacheable_result(out):
                    to_store.append((key, path_str, out))
            if to_store:
                cache.put_many(to_store)
    finally:
        if cache is not None:
            cache.close()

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
            credential_source_locations=credential_source_locations,
            include_source_lines=include_source_lines,
            file_timeout=file_timeout,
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
    include_source_lines=True,
    isolate_pattern_tracker=False,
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
        if not include_source_lines:
            file_options["include_source_lines"] = False
        if str(f).endswith(".go") and project_root is not None:
            file_options["go_scan_scope"] = (
                str(Path(project_root).absolute()),
                admitted_go_files,
            )
        if isolate_pattern_tracker:
            from skylos.analysis.implicit_refs import (
                ImplicitRefTracker,
                pattern_tracker as global_tracker,
            )

            saved_state = dict(global_tracker.__dict__)
            global_tracker.reset_for_worker_file()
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
                        config_file=config_file,
                        project_root=project_root,
                        **file_options,
                    )
                per_file_tracker = ImplicitRefTracker()
                per_file_tracker.__dict__.update(global_tracker.__dict__)
            finally:
                global_tracker.__dict__.clear()
                global_tracker.__dict__.update(saved_state)
            global_tracker.merge(per_file_tracker)
            if isinstance(out, tuple) and len(out) > 9 and out[9] is global_tracker:
                out = (*out[:9], per_file_tracker, *out[10:])
        else:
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
                    config_file=config_file,
                    project_root=project_root,
                    **file_options,
                )
        outs.append(out)
        if progress_callback:
            progress_callback(i, total, f)

    return outs
