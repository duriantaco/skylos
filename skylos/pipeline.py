from __future__ import annotations

import json
import logging
import pathlib
from pathlib import Path
from concurrent.futures import as_completed

from rich.markup import escape

from skylos.config import load_config
from skylos.core.file_discovery import discover_source_files
from skylos.llm.repo_activation import build_repo_activation_index
from skylos.llm.security_verifier import (
    SecurityVerifier,
    annotate_security_finding,
)

logger = logging.getLogger(__name__)

_PHASE_2B_MAX_FILES = 12
_PHASE_2B_ENTRYPOINT_BASENAMES = {
    "app.py",
    "api.py",
    "cli.py",
    "main.py",
    "manage.py",
    "server.py",
    "settings.py",
}
_PHASE_2B_SENSITIVE_TOKENS = (
    "admin",
    "auth",
    "billing",
    "crypto",
    "database",
    "db",
    "login",
    "oauth",
    "password",
    "payment",
    "query",
    "secret",
    "session",
    "sql",
    "token",
    "upload",
)


_SUGGEST_PROMPT = """You are a code reviewer. Given the source code and a list of findings (security, quality, dead code), provide the problematic code snippet and the fixed code snippet for each finding.

SOURCE CODE ({file}):
```python
{source}
```

FINDINGS:
{findings_text}

For each finding, respond with a JSON array. Each element:
{{
  "line": <int>,
  "rule_id": "<str>",
  "explanation": "<1-2 sentences: why this is a problem in this specific context>",
  "vulnerable_code": "<the problematic line(s) with 2 lines before and 2 lines after for context>",
  "fixed_code": "<the corrected version of the same snippet, same 2 lines before and after>"
}}

RULES:
- vulnerable_code: copy the EXACT problematic line(s) from the source, plus 2 lines before and 2 lines after for context. Do NOT include the entire function or file.
- fixed_code: show the same snippet with ONLY the problematic line(s) changed. The 2 context lines before/after stay the same.
- For dead code / unused imports: the fix is to remove the unused line(s).
- For quality issues: show the improved version.
- Keep the same variable/function names.
Output ONLY the JSON array, no markdown."""


def _enrich_with_llm_suggestions(
    findings: list[dict],
    source_cache: dict[str, str],
    model: str,
    api_key: str,
    *,
    provider: str | None = None,
    base_url: str | None = None,
) -> None:
    from skylos.adapters.litellm_adapter import LiteLLMAdapter

    adapter = LiteLLMAdapter(
        model=model,
        api_key=api_key,
        api_base=base_url,
        provider=provider,
        max_tokens=4000,
    )

    by_file: dict[str, list[dict]] = {}
    for f in findings:
        fp = f.get("file", "")
        by_file.setdefault(fp, []).append(f)

    for filepath, file_findings in by_file.items():
        source = source_cache.get(_norm(filepath), "")
        if not source:
            try:
                source = pathlib.Path(filepath).read_text(
                    encoding="utf-8", errors="ignore"
                )
            except OSError as exc:
                logger.debug(
                    "Skipping unreadable source for suggestions %s: %s", filepath, exc
                )
                continue

        findings_text = "\n".join(
            f"- Line {f.get('line')}: [{f.get('rule_id', '')}] {f.get('message', '')}"
            for f in file_findings
        )

        prompt = _SUGGEST_PROMPT.format(
            file=pathlib.Path(filepath).name,
            source=source,
            findings_text=findings_text,
        )

        try:
            raw = adapter.complete(
                "You are a code reviewer. Return only valid JSON.",
                prompt,
            )
            raw = (raw or "").strip()
            if raw.startswith("```"):
                raw = raw.split("\n", 1)[1]
                raw = raw.rsplit("```", 1)[0]

            suggestions = json.loads(raw)
            logger.debug(
                "LLM returned %d suggestions for %s", len(suggestions), filepath
            )

            for s in suggestions:
                matched = False
                for f in file_findings:
                    if f.get("fixed_code"):
                        continue
                    s_rule = s.get("rule_id", "")
                    f_rule = f.get("rule_id", "")
                    same_line = f.get("line") == s.get("line")
                    same_rule = f_rule and s_rule and f_rule == s_rule
                    if same_line and (same_rule or not f_rule or not s_rule):
                        if s.get("explanation"):
                            f["explanation"] = s["explanation"]
                        if s.get("vulnerable_code"):
                            f["vulnerable_code"] = s["vulnerable_code"]
                        if s.get("fixed_code"):
                            f["fixed_code"] = s["fixed_code"]
                        matched = True
                        break
                if not matched:
                    logger.debug(
                        "No match for suggestion line=%s rule=%s (findings: %s)",
                        s.get("line"),
                        s.get("rule_id"),
                        [(f.get("line"), f.get("rule_id")) for f in file_findings],
                    )
        except Exception as e:
            logger.warning(f"LLM suggestion failed for {filepath}: {e}")


def _norm(p) -> str:
    try:
        return str(Path(p).resolve())
    except Exception:
        return str(p)


def _empty_result() -> dict:
    return {
        "definitions": {},
        "unused_functions": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_parameters": [],
        "unused_classes": [],
        "unused_files": [],
        "danger": [],
        "reliability": [],
        "ai_defects": [],
        "quality": [],
        "secrets": [],
    }


def _infer_root(path) -> Path:
    cur = Path(path).resolve()
    if cur.is_file():
        cur = cur.parent
    for _ in range(20):
        if (cur / ".git").exists() or (cur / "pyproject.toml").exists():
            return cur
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return Path.cwd().resolve()


def _resolve_pipeline_file(
    file_path,
    project_root: Path,
    *,
    require_python: bool = False,
) -> Path | None:
    candidate = Path(file_path)
    if not candidate.is_absolute():
        candidate = Path(project_root) / candidate
    if candidate.is_symlink():
        return None
    if require_python and candidate.suffix.lower() != ".py":
        return None
    try:
        root = Path(project_root).resolve(strict=True)
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    if not resolved.is_file():
        return None
    return resolved


def _resolve_pipeline_files(
    file_paths,
    project_root: Path,
    *,
    require_python: bool = False,
) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for file_path in file_paths or []:
        resolved = _resolve_pipeline_file(
            file_path,
            project_root,
            require_python=require_python,
        )
        if resolved is None or resolved in seen:
            continue
        seen.add(resolved)
        files.append(resolved)
    return files


def _is_high_signal_python_file(file_path: Path) -> bool:
    normalized = str(file_path).lower().replace("\\", "/")
    basename = file_path.name.lower()
    if basename in _PHASE_2B_ENTRYPOINT_BASENAMES:
        return True
    return any(token in normalized for token in _PHASE_2B_SENSITIVE_TOKENS)


def _select_phase_2b_files(
    python_files,
    static_findings,
    *,
    changed_files=None,
    force_include_files=False,
    max_files=_PHASE_2B_MAX_FILES,
    review_index=None,
):
    py_files = [Path(f) for f in python_files if Path(f).suffix.lower() == ".py"]
    if not py_files:
        return []

    if review_index is not None:
        ranked = review_index.rank_files(
            changed_files=changed_files,
            force_include_files=force_include_files,
            max_files=max_files,
        )
        if ranked:
            return ranked

    if force_include_files:
        return py_files[:max_files]

    by_norm = {_norm(f): f for f in py_files}
    scores = {key: 0 for key in by_norm}

    for category, weight in (("security", 100), ("secrets", 100), ("quality", 60)):
        for finding in static_findings.get(category, []) or []:
            file_path = _norm(finding.get("file", ""))
            if file_path in by_norm:
                scores[file_path] += weight

    for key, file_path in by_norm.items():
        if file_path.name.lower() in _PHASE_2B_ENTRYPOINT_BASENAMES:
            scores[key] += 50
        elif _is_high_signal_python_file(file_path):
            scores[key] += 40

    ranked = sorted(
        py_files,
        key=lambda file_path: (-scores.get(_norm(file_path), 0), str(file_path)),
    )
    return [file_path for file_path in ranked if scores.get(_norm(file_path), 0) > 0][
        :max_files
    ]


def run_static_on_files(
    files,
    *,
    project_root=None,
    conf=60,
    enable_secrets=True,
    enable_danger=True,
    enable_quality=True,
    enable_ai_defects=True,
    exclude_folders=None,
    include_review_context=False,
    include_review_proofs=False,
):
    import os

    from skylos.analyzer import analyze as run_analyze

    if not files:
        return _empty_result()

    if project_root is None:
        project_root = _infer_root(files[0])

    project_root_path = pathlib.Path(project_root).resolve()
    safe_files = (
        _resolve_pipeline_files(files, project_root_path)
        if project_root_path.exists()
        else [Path(f) for f in files]
    )
    if not safe_files:
        return _empty_result()
    target_files = {_norm(f) for f in safe_files}

    def _norm_static_item_file(item_file):
        item_path = pathlib.Path(item_file or "")
        if not item_path.is_absolute():
            item_path = project_root_path / item_path
        return _norm(item_path)

    try:
        from skylos.cloud.sync import get_custom_rules
    except ImportError as exc:
        logger.debug("Custom rules sync unavailable: %s", exc)
    else:
        custom_rules_data = get_custom_rules()
        if custom_rules_data:
            os.environ["SKYLOS_CUSTOM_RULES"] = json.dumps(custom_rules_data)

    try:
        from skylos.constants import parse_exclude_folders

        result_json = run_analyze(
            str(project_root),
            conf=conf,
            enable_secrets=enable_secrets,
            enable_danger=enable_danger,
            enable_quality=enable_quality,
            enable_ai_defects=enable_ai_defects,
            exclude_folders=list(
                exclude_folders
                or parse_exclude_folders(
                    config_exclude_folders=load_config(project_root).get("exclude")
                )
            ),
            changed_files=sorted(target_files),
            include_review_proofs=include_review_proofs,
            include_review_context=include_review_context,
        )
        full_result = json.loads(result_json)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        logger.debug("Static analysis failed for changed files: %s", exc)
        return _empty_result()

    filtered = {
        "definitions": full_result.get("definitions", {}),
    }

    finding_keys = [
        "unused_functions",
        "unused_imports",
        "unused_variables",
        "unused_parameters",
        "unused_classes",
        "unused_files",
        "danger",
        "reliability",
        "ai_defects",
        "quality",
        "secrets",
    ]
    for key in finding_keys:
        filtered[key] = []
        for item in full_result.get(key, []) or []:
            item_file = item.get("file", "")
            if _norm_static_item_file(item_file) in target_files:
                filtered[key].append(item)

    if "analysis_summary" in full_result:
        filtered["analysis_summary"] = full_result["analysis_summary"]

    return filtered


def run_pipeline(
    path,
    model,
    api_key,
    agent_args,
    console,
    *,
    changed_files=None,
    exclude_folders=None,
    stats_out=None,
    provider=None,
    base_url=None,
    project_root=None,
    project_config=None,
):
    """
    Run agent scan pipeline across static and LLM phases.

    Calls: skylos/analyzer.py analyze; skylos/pipeline.py run_static_on_files;
        skylos/llm/analyzer.py SkylosLLM.analyze_files;
        skylos/llm/repo_activation.py build_repo_activation_index.

    Called from: skylos/cli.py main; skylos/cli.py run_pipeline.
    """
    import sys
    import time
    from concurrent.futures import ThreadPoolExecutor
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from skylos.analyzer import analyze as run_analyze
    from skylos.llm.analyzer import SkylosLLM, AnalyzerConfig
    from skylos.llm.schemas import Confidence

    path = pathlib.Path(path)
    if not path.exists():
        console.print(f"[bad]Path not found: {escape(str(path))}[/bad]")
        sys.exit(1)
    if path.is_symlink():
        console.print(
            f"[warn]Skipping symlinked pipeline path: {escape(str(path))}[/warn]"
        )
        return []
    root = path.resolve() if path.is_dir() else path.parent.resolve()
    try:
        review_project_root = (
            pathlib.Path(project_root).expanduser().resolve(strict=True)
            if project_root is not None
            else root
        )
        if review_project_root.is_file():
            review_project_root = review_project_root.parent
        root.relative_to(review_project_root)
    except (OSError, RuntimeError, ValueError):
        review_project_root = root
    resolved_provider = provider or getattr(agent_args, "provider", None)
    resolved_base_url = base_url or getattr(agent_args, "base_url", None)
    from skylos.core.review_decisions import review_scan_requirements

    review_context_needed, review_proofs_needed = review_scan_requirements(
        review_project_root
    )
    include_review_context = (
        bool(getattr(agent_args, "upload", False)) or review_context_needed
    )
    include_review_proofs = (
        bool(getattr(agent_args, "upload", False)) or review_proofs_needed
    )
    safe_changed_files = (
        _resolve_pipeline_files(changed_files, root) if changed_files else None
    )

    all_findings = []
    defs_map = {}
    source_cache = {}

    static_findings = {
        "dead_code": [],
        "security": [],
        "reliability": [],
        "ai_defects": [],
        "quality": [],
        "secrets": [],
    }
    phase_stats = {
        "phase_1_seconds": 0.0,
        "phase_2a_seconds": 0.0,
        "phase_2b_seconds": 0.0,
        "phase_3_seconds": 0.0,
    }
    analysis_review_context = None
    llm_review_context = None
    hybrid_llm_context_hashes: dict[str, str] = {}
    pipeline_start = time.time()

    if not getattr(agent_args, "llm_only", False):
        console.print("[brand]Phase 1:[/brand] Running project scan...")

        try:
            phase_1_start = time.time()
            with Progress(
                SpinnerColumn(style="brand"),
                TextColumn("[brand]Skylos[/brand] {task.description}"),
                transient=True,
                console=console,
            ) as progress:
                task = progress.add_task("static analysis...", total=None)

                if safe_changed_files is not None:
                    static_result = run_static_on_files(
                        [str(file_path) for file_path in safe_changed_files],
                        project_root=root,
                        conf=10,
                        enable_secrets=True,
                        enable_danger=True,
                        enable_quality=True,
                        enable_ai_defects=True,
                        exclude_folders=exclude_folders,
                        include_review_context=include_review_context,
                        include_review_proofs=include_review_proofs,
                    )
                else:
                    from skylos.constants import parse_exclude_folders

                    result_json = run_analyze(
                        str(path),
                        conf=10,
                        enable_secrets=True,
                        enable_danger=True,
                        enable_quality=True,
                        enable_ai_defects=True,
                        include_review_context=include_review_context,
                        include_review_proofs=include_review_proofs,
                        exclude_folders=list(
                            exclude_folders
                            or parse_exclude_folders(
                                config_exclude_folders=load_config(path).get("exclude")
                            )
                        ),
                        progress_callback=lambda cur, tot, f: progress.update(
                            task, description=f"[{cur}/{tot}] {f.name}"
                        ),
                    )
                    static_result = json.loads(result_json)
            static_summary = static_result.get("analysis_summary")
            if isinstance(static_summary, dict) and isinstance(
                static_summary.get("review_context"), dict
            ):
                analysis_review_context = dict(static_summary["review_context"])
            phase_stats["phase_1_seconds"] = round(time.time() - phase_1_start, 1)

            defs_map = static_result.get("definitions", {}) or {}

            for item in static_result.get("danger", []) or []:
                item["_source"] = "static"
                item["_category"] = "security"
                static_findings["security"].append(item)

            for item in static_result.get("reliability", []) or []:
                item["_source"] = "static"
                item["_category"] = "reliability"
                static_findings["reliability"].append(item)

            for item in static_result.get("ai_defects", []) or []:
                item["_source"] = "static"
                item["_category"] = "ai_defects"
                static_findings["ai_defects"].append(item)

            for item in static_result.get("quality", []) or []:
                item["_source"] = "static"
                item["_category"] = "quality"
                static_findings["quality"].append(item)

            for item in static_result.get("secrets", []) or []:
                item["_source"] = "static"
                item["_category"] = "secret"
                static_findings["secrets"].append(item)

            for key in [
                "unused_functions",
                "unused_imports",
                "unused_variables",
                "unused_classes",
                "unused_parameters",
                "unused_files",
            ]:
                for item in static_result.get(key, []) or []:
                    item["_source"] = "static"
                    item["_category"] = "dead_code"
                    fallback_message = (
                        "Unused file"
                        if key == "unused_files"
                        else f"Unused {key.replace('unused_', '')}: {item.get('name')}"
                    )
                    item["message"] = item.get("message") or fallback_message
                    static_findings["dead_code"].append(item)

            total_static = sum(len(v) for v in static_findings.values())
            console.print(
                f"[good]✓ Static:[/good] {len(defs_map)} definitions, "
                f"{total_static} findings "
                f"({len(static_findings['dead_code'])} dead code, "
                f"{len(static_findings['security'])} security, "
                f"{len(static_findings['ai_defects'])} AI defects, "
                f"{len(static_findings['quality'])} quality)"
            )

        except Exception as e:
            console.print(f"[warn]Static analysis failed: {e}[/warn]")

    if path.is_file():
        safe_path = _resolve_pipeline_file(path, root)
        files = [safe_path] if safe_path and safe_path.suffix.lower() == ".py" else []
        llm_exclude_folders = list(exclude_folders or [])
    else:
        _exc = (
            set(exclude_folders)
            if exclude_folders
            else {"__pycache__", ".git", "venv", ".venv"}
        )
        llm_exclude_folders = sorted(_exc)
        files = _resolve_pipeline_files(
            discover_source_files(path, [".py"], exclude_folders=_exc),
            root,
            require_python=True,
        )

    if safe_changed_files is not None:
        files = [f for f in safe_changed_files if f.suffix.lower() == ".py"]

    dead_code_findings = static_findings.get("dead_code", [])
    review_index = build_repo_activation_index(
        files,
        project_root=root,
        static_findings=static_findings,
    )
    phase_2b_files = _select_phase_2b_files(
        files,
        static_findings,
        changed_files=safe_changed_files,
        force_include_files=path.is_file() or getattr(agent_args, "llm_only", False),
        review_index=review_index,
    )
    phase_2b_repo_context = review_index.context_map_for(phase_2b_files)
    force_full_file_paths = (
        set()
        if safe_changed_files is not None
        else review_index.force_full_file_paths_for(phase_2b_files)
    )
    llm_prompt_templates = getattr(agent_args, "prompt_templates", None)
    llm_prompt_template_root = getattr(agent_args, "prompt_template_root", None)
    llm_min_confidence = getattr(agent_args, "min_confidence", "low")
    llm_smart_filter = not path.is_file()
    llm_full_file_review = path.is_file()
    llm_agent_route = "full"
    llm_temperature = 0.0
    llm_max_tokens = 4_096
    llm_strict_validation = False
    llm_stream = True
    llm_max_chunk_tokens = 1_000
    llm_batch_functions = True
    llm_batch_size = 10
    llm_complexity_threshold = 5
    llm_parallel = True
    llm_is_rate_limited = any(
        (model or "").strip().lower().startswith(prefix)
        for prefix in ("groq/", "gemini/", "ollama/", "mistral/")
    )
    llm_max_workers = 2 if llm_is_rate_limited else 4

    from skylos.llm.prompts import analysis_prompt_revision

    llm_prompt_revision = analysis_prompt_revision(
        "review",
        templates=llm_prompt_templates,
        template_root=llm_prompt_template_root,
    )
    llm_only_mode = bool(getattr(agent_args, "llm_only", False))
    if include_review_context and not getattr(agent_args, "static_only", False):
        from skylos.core.review_context import (
            LLM_REVIEW_CONTEXT_SCHEMA,
            build_llm_review_context,
            review_context_hash_for_category,
        )

        try:
            effective_config = (
                project_config
                if isinstance(project_config, dict)
                else load_config(path)
            )
        except (MemoryError, OSError, RuntimeError, TypeError, ValueError):
            effective_config = None
        try:
            resolved_path = path.resolve(strict=True)
            complete_target = (
                path.is_dir()
                and safe_changed_files is None
                and resolved_path == review_project_root
            )
        except (OSError, RuntimeError):
            complete_target = False
        if effective_config is None:
            llm_review_context = {
                "schema": LLM_REVIEW_CONTEXT_SCHEMA,
                "complete": False,
            }
        else:
            llm_review_context = build_llm_review_context(
                review_project_root,
                path,
                mode="agent_llm_only" if llm_only_mode else "agent_hybrid_llm",
                config=effective_config,
                exclude_folders=llm_exclude_folders,
                requested_changed_files=(
                    changed_files if changed_files is not None else None
                ),
                effective_files=phase_2b_files,
                repo_context_map=phase_2b_repo_context,
                force_full_file_paths=force_full_file_paths,
                definitions=defs_map,
                scan_kind="file" if path.is_file() else "directory",
                complete_target=complete_target,
                model=model,
                provider=resolved_provider,
                base_url=resolved_base_url,
                min_confidence=llm_min_confidence,
                prompt_revision=llm_prompt_revision,
                enable_security=True,
                enable_quality=True,
                temperature=llm_temperature,
                max_tokens=llm_max_tokens,
                strict_validation=llm_strict_validation,
                stream=llm_stream,
                smart_filter=llm_smart_filter,
                full_file_review=llm_full_file_review,
                parallel=llm_parallel,
                max_workers=llm_max_workers,
                max_chunk_tokens=llm_max_chunk_tokens,
                batch_functions=llm_batch_functions,
                batch_size=llm_batch_size,
                complexity_threshold=llm_complexity_threshold,
                agent_route=llm_agent_route,
            )
        if llm_only_mode:
            analysis_review_context = llm_review_context
        else:
            for category in ("AI_DEFECT", "QUALITY", "RELIABILITY", "SECURITY"):
                context_hash = review_context_hash_for_category(
                    llm_review_context,
                    category,
                )
                if context_hash is not None:
                    hybrid_llm_context_hashes[category] = context_hash

    low_conf = [f for f in dead_code_findings if f.get("confidence", 100) < 20]
    if low_conf:
        logger.info(f"DEBUG: Found {len(low_conf)} findings with conf < 20:")
        for f in low_conf[:5]:
            logger.info(f"  {f.get('name')} conf={f.get('confidence')}")

    skip_2a = not dead_code_findings or getattr(agent_args, "skip_verification", False)
    skip_2b = getattr(agent_args, "static_only", False)
    _2a_state = {"failed": False}

    if dead_code_findings and getattr(agent_args, "skip_verification", False):
        console.print(
            "[dim]Skipping dead-code verification for fast review. Use --verify-dead-code to enable it.[/dim]"
        )

    dead_code_agent = None
    if not skip_2a:
        verifier_label = (
            "Jev judging, with LLM fallback for"
            if getattr(agent_args, "jev_judge", False)
            else "LLM verifying"
        )
        console.print(
            f"[brand]Phase 2a:[/brand] {verifier_label} "
            f"{len(dead_code_findings)} dead-code findings..."
        )
        try:
            from skylos.llm.agents import create_dead_code_agent

            dead_code_agent = create_dead_code_agent(
                model=model,
                api_key=api_key,
                provider=resolved_provider,
                base_url=resolved_base_url,
            )

            if getattr(agent_args, "jev_precheck", False) or getattr(
                agent_args, "jev_judge", False
            ):
                # A preflight completion would call the broad LLM even when
                # Jev agrees with every static candidate. The verifier will
                # make its own request if any candidate needs escalation.
                console.print("[dim]LLM connection check deferred until needed.[/dim]")
            else:
                console.print("[brand]Testing LLM API connection...[/brand]")
                api_ok, api_message = dead_code_agent.healthcheck()

                if not api_ok:
                    console.print(
                        f"[bad]✗ LLM API test failed:[/bad] {escape(str(api_message))}"
                    )
                    console.print("[bad]Cannot run LLM verification. Skipping...[/bad]")
                    console.print(
                        "[dim]Tip: Run 'skylos key' to configure your API key[/dim]"
                    )
                    skip_2a = True
                    _2a_state["failed"] = True
                    dead_code_agent = None
                else:
                    console.print(f"[good]✓[/good] {escape(str(api_message))}")
        except Exception as e:
            console.print(
                f"[warn]LLM verification setup failed: {escape(str(e))}[/warn]"
            )
            skip_2a = True
            _2a_state["failed"] = True

    def _do_phase_2a():
        phase_2a_start = time.time()
        results = []
        try:
            result = dead_code_agent.verify_candidates(
                findings=dead_code_findings,
                defs_map=defs_map,
                project_root=path if path.is_dir() else path.parent,
                quiet=True,
                verification_mode=getattr(
                    agent_args,
                    "verification_mode",
                    "judge_all",
                ),
                jev_precheck=bool(getattr(agent_args, "jev_precheck", False)),
                jev_judge=bool(getattr(agent_args, "jev_judge", False)),
            )
            verified = result.get("verified_findings", dead_code_findings)
            new_dead = result.get("new_dead_code", [])

            tp = sum(1 for f in verified if f.get("_llm_verdict") == "TRUE_POSITIVE")
            fp = sum(1 for f in verified if f.get("_llm_verdict") == "FALSE_POSITIVE")
            unc = sum(1 for f in verified if f.get("_llm_verdict") == "UNCERTAIN")
            det = sum(1 for f in verified if f.get("_deterministically_suppressed"))

            console.print(
                f"[good]✓ Verified:[/good] {tp} confirmed dead, "
                f"{fp + det} suppressed as alive, {unc} suppressed as uncertain"
            )
            if getattr(agent_args, "jev_judge", False):
                verify_stats = result.get("stats", {})
                console.print(
                    "[dim]Jev judged: "
                    f"{verify_stats.get('jev_agreed', 0)} unused, "
                    f"{verify_stats.get('jev_judged_retained', 0)} used; "
                    f"{verify_stats.get('jev_uncertain', 0)} uncertain, "
                    f"{verify_stats.get('jev_unavailable', 0)} unavailable "
                    "sent to LLM fallback.[/dim]"
                )
            if new_dead:
                console.print(
                    f"[good]✓ Survivors challenged:[/good] {len(new_dead)} "
                    f"new dead code found"
                )

            for f in verified:
                verdict = f.get("_llm_verdict", "UNCERTAIN")
                if f.get("_jev_judged_retained") is True:
                    # A confident Jev "used" answer is a final suppression
                    # in judge mode. It is not LLM proof or a fix candidate.
                    f["_source"] = "static+jev"
                    f["_confidence"] = "low"
                    f["_suppressed"] = True
                elif verdict == "TRUE_POSITIVE":
                    f["_source"] = "static+llm"
                    f["_confidence"] = "high"
                    f["_suppressed"] = False
                    f["model"] = model
                    f["provider"] = resolved_provider
                    results.append(f)
                elif f.get("_jev_agreed") is True and not f.get("_llm_verdict"):
                    # Preserve the candidate without making a Jev-only
                    # judgment eligible for an LLM-confirmed fix.
                    f["_source"] = (
                        "static+jev"
                        if getattr(agent_args, "jev_judge", False)
                        else "static"
                    )
                    f["_confidence"] = "medium"
                    f["_suppressed"] = False
                    results.append(f)
                elif verdict == "UNCERTAIN":
                    f["_source"] = "static"
                    f["_confidence"] = "medium"
                    f["_suppressed"] = True
                    f["_llm_uncertain"] = True
                elif verdict == "FALSE_POSITIVE":
                    f["_source"] = "static"
                    f["_confidence"] = "low"
                    f["_suppressed"] = True
                    f["_llm_challenged"] = True

            for f in new_dead:
                f["_confidence"] = "high"
                f["_suppressed"] = False
                f["model"] = model
                f["provider"] = resolved_provider
                results.append(f)

        except Exception as e:
            console.print(f"[warn]LLM verification failed: {e}[/warn]")
            console.print(
                f"[dim]Suppressing {len(dead_code_findings)} dead-code findings "
                f"because verification was unavailable.[/dim]"
            )
            _2a_state["failed"] = True
        phase_stats["phase_2a_seconds"] = round(time.time() - phase_2a_start, 1)
        return results

    def _do_phase_2b():
        phase_2b_start = time.time()
        results = []
        console.print("[brand]Phase 2b:[/brand] LLM security & quality analysis...")
        if not phase_2b_files:
            console.print(
                "[dim]Skipping LLM audit: no high-signal Python files selected[/dim]"
            )
            phase_stats["phase_2b_seconds"] = round(time.time() - phase_2b_start, 1)
            return results

        if len(phase_2b_files) < len(files):
            console.print(
                f"[dim]Scoped LLM audit to {len(phase_2b_files)}/{len(files)} Python files[/dim]"
            )

        min_conf_map = {
            "high": Confidence.HIGH,
            "medium": Confidence.MEDIUM,
            "low": Confidence.LOW,
        }
        config = AnalyzerConfig(
            model=model,
            api_key=api_key,
            provider=resolved_provider,
            base_url=resolved_base_url,
            temperature=llm_temperature,
            max_tokens=llm_max_tokens,
            enable_security=True,
            enable_quality=True,
            strict_validation=llm_strict_validation,
            quiet=getattr(agent_args, "quiet", False),
            stream=llm_stream,
            min_confidence=min_conf_map.get(llm_min_confidence, Confidence.LOW),
            parallel=llm_parallel,
            max_workers=llm_max_workers,
            max_chunk_tokens=llm_max_chunk_tokens,
            smart_filter=llm_smart_filter,
            complexity_threshold=llm_complexity_threshold,
            batch_functions=llm_batch_functions,
            batch_size=llm_batch_size,
            full_file_review=llm_full_file_review,
            repo_context_map=phase_2b_repo_context,
            force_full_file_paths=force_full_file_paths,
            prompt_templates=llm_prompt_templates,
            prompt_template_root=llm_prompt_template_root,
            agent_route=llm_agent_route,
        )
        analyzer = SkylosLLM(config)

        try:
            llm_result = analyzer.analyze_files(phase_2b_files, defs_map=defs_map)

            for finding in llm_result.findings:
                issue_type = (
                    finding.issue_type.value
                    if hasattr(finding.issue_type, "value")
                    else str(finding.issue_type)
                )
                security_details = getattr(finding, "security_details", None)
                if not isinstance(security_details, dict):
                    security_details = None

                llm_finding = {
                    "file": finding.location.file,
                    "line": finding.location.line,
                    "message": finding.message,
                    "rule_id": finding.rule_id,
                    "symbol": getattr(finding, "symbol", None),
                    "severity": (
                        finding.severity.value
                        if hasattr(finding.severity, "value")
                        else str(finding.severity)
                    ),
                    "confidence": (
                        finding.confidence.value
                        if hasattr(finding.confidence, "value")
                        else str(finding.confidence)
                    ),
                    "explanation": finding.explanation,
                    "suggestion": finding.suggestion,
                    "security_details": security_details,
                    "_source": "llm",
                    "_category": issue_type,
                    "_confidence": "medium",
                    "_needs_review": True,
                    "_ci_blocking": False,
                    "model": model,
                    "provider": resolved_provider,
                    "prompt_revision": llm_prompt_revision,
                }
                if llm_prompt_revision is None:
                    llm_finding["_review_identity_incomplete"] = True
                if not llm_only_mode:
                    identity_category = (
                        "SECURITY" if issue_type == "security" else "QUALITY"
                    )
                    llm_context_hash = hybrid_llm_context_hashes.get(identity_category)
                    if llm_context_hash is None:
                        llm_finding["_review_identity_incomplete"] = True
                    else:
                        llm_finding["_llm_analysis_context_hash"] = llm_context_hash
                if issue_type == "security":
                    annotate_security_finding(llm_finding)
                results.append(llm_finding)

            console.print(
                f"[good]✓ LLM:[/good] {len(results)} additional findings "
                f"(all marked needs_review)"
            )

        except Exception as e:
            console.print(f"[warn]LLM analysis failed: {e}[/warn]")
        phase_stats["phase_2b_seconds"] = round(time.time() - phase_2b_start, 1)
        return results

    for category in [
        "security",
        "reliability",
        "ai_defects",
        "quality",
        "secrets",
    ]:
        for f in static_findings.get(category, []):
            f["_confidence"] = "medium"
            all_findings.append(f)

    phase_2a_findings = []
    phase_2b_findings = []

    if not skip_2a and not skip_2b:
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = {
                executor.submit(_do_phase_2a): "phase_2a",
                executor.submit(_do_phase_2b): "phase_2b",
            }
            completed = set()

            for future in as_completed(futures):
                phase_name = futures[future]
                if phase_name == "phase_2a":
                    phase_2a_findings = future.result()
                else:
                    phase_2b_findings = future.result()

                completed.add(phase_name)
                remaining = {"phase_2a", "phase_2b"} - completed
                if remaining == {"phase_2a"}:
                    console.print(
                        "[dim]LLM audit finished. Waiting for dead-code verification...[/dim]"
                    )
                elif remaining == {"phase_2b"}:
                    console.print(
                        "[dim]Dead-code verification finished. Waiting for security & quality analysis...[/dim]"
                    )
    elif not skip_2a:
        phase_2a_findings = _do_phase_2a()
    elif not skip_2b:
        phase_2b_findings = _do_phase_2b()

    norm_cache: dict[str, str] = {}

    def _cached_norm(raw_path) -> str:
        key = str(raw_path or "")
        cached = norm_cache.get(key)
        if cached is None:
            cached = _norm(key)
            norm_cache[key] = cached
        return cached

    by_file: dict[str, list[dict]] = {}
    by_symbol: dict[tuple[str, str, str], dict] = {}

    def _index_finding(finding: dict) -> None:
        norm_file = _cached_norm(finding.get("file", ""))
        by_file.setdefault(norm_file, []).append(finding)
        full_name = finding.get("full_name", "")
        finding_type = finding.get("type", "")
        if full_name and finding_type:
            by_symbol.setdefault((norm_file, full_name, finding_type), finding)

    for existing in all_findings:
        _index_finding(existing)

    def _find_indexed_duplicate(new_finding: dict, line_tolerance: int = 3):
        norm_file = _cached_norm(new_finding.get("file", ""))
        new_full_name = new_finding.get("full_name", "")
        new_type = new_finding.get("type", "")
        if new_full_name and new_type:
            match = by_symbol.get((norm_file, new_full_name, new_type))
            if match is not None:
                return match
        candidates = by_file.get(norm_file)
        if not candidates:
            return None
        new_line = new_finding.get("line", 0)
        new_msg = new_finding.get("message", "")[:40].lower()
        new_rule = new_finding.get("rule_id", "")
        for existing in candidates:
            if abs(existing.get("line", 0) - new_line) > line_tolerance:
                continue
            if new_rule and new_rule == existing.get("rule_id", ""):
                return existing
            if new_msg and new_msg in existing.get("message", "").lower():
                return existing
        return None

    if phase_2a_findings:
        for f in phase_2a_findings:
            if _find_indexed_duplicate(f) is None:
                all_findings.append(f)
                _index_finding(f)
    elif skip_2a and dead_code_findings and not _2a_state["failed"]:
        for f in dead_code_findings:
            f["_confidence"] = "medium"
            all_findings.append(f)
            _index_finding(f)

    llm_only_count = 0
    llm_security_only = []
    for llm_f in phase_2b_findings:
        dup = _find_indexed_duplicate(llm_f)
        if dup is not None:
            if llm_f.get("suggestion") and not dup.get("suggestion"):
                dup["suggestion"] = llm_f["suggestion"]
            if llm_f.get("explanation") and not dup.get("explanation"):
                dup["explanation"] = llm_f["explanation"]
            if llm_f.get("security_details"):
                dup["_llm_security_details"] = llm_f["security_details"]
                if not dup.get("security_details"):
                    dup["security_details"] = llm_f["security_details"]
        else:
            all_findings.append(llm_f)
            _index_finding(llm_f)
            llm_only_count += 1
            if llm_f.get("_source") == "llm" and llm_f.get("_category") == "security":
                llm_security_only.append(llm_f)

    if llm_security_only:
        console.print(
            "[brand]Phase 2c:[/brand] Re-reviewing unmatched LLM-only security findings..."
        )
        verifier = SecurityVerifier(
            model=model,
            api_key=api_key,
            provider=getattr(agent_args, "provider", None),
            base_url=getattr(agent_args, "base_url", None),
        )
        try:
            review = verifier.review_findings(llm_security_only)
        except Exception as exc:
            console.print(
                f"[warn]Security re-review unavailable: {exc}. Keeping findings as hypothesis.[/warn]"
            )
        else:
            refuted_ids = {id(finding) for finding in review["refuted_findings"]}
            if refuted_ids:
                all_findings = [
                    finding
                    for finding in all_findings
                    if id(finding) not in refuted_ids
                ]
            console.print(
                f"[good]✓ Security re-review:[/good] "
                f"{review['supported']} supported, "
                f"{review['refuted']} refuted, "
                f"{review['undecided']} left as hypothesis"
            )

    enrich_findings = [f for f in all_findings if not f.get("fixed_code")]
    if (
        enrich_findings
        and not getattr(agent_args, "static_only", False)
        and getattr(agent_args, "with_fixes", False)
    ):
        console.print(
            f"[brand]Phase 3:[/brand] LLM generating fix suggestions for "
            f"{len(enrich_findings)} findings..."
        )
        try:
            phase_3_start = time.time()
            _enrich_with_llm_suggestions(
                enrich_findings,
                source_cache,
                model,
                api_key,
                provider=resolved_provider,
                base_url=resolved_base_url,
            )
            enriched = sum(1 for f in enrich_findings if f.get("fixed_code"))
            phase_stats["phase_3_seconds"] = round(time.time() - phase_3_start, 1)
            console.print(
                f"[good]✓ Suggestions:[/good] {enriched}/{len(enrich_findings)} "
                f"findings enriched with fix advice"
            )
        except Exception as e:
            console.print(f"[warn]LLM suggestion generation failed: {e}[/warn]")

    def sort_key(f):
        conf_order = 0 if f.get("_confidence") == "high" else 1
        return (conf_order, f.get("file", ""), f.get("line", 0))

    all_findings.sort(key=sort_key)

    if stats_out is not None:
        stats_out.update(phase_stats)
        if analysis_review_context is not None:
            stats_out["review_context"] = analysis_review_context
        stats_out.update(
            {
                "elapsed_seconds": round(time.time() - pipeline_start, 1),
                "dead_code_candidates": len(dead_code_findings),
                "llm_audit_files": len(phase_2b_files),
                "llm_audit_selected_files": len(phase_2b_files),
                "llm_audit_total_python_files": len(files),
                "llm_audit_skipped_files": max(0, len(files) - len(phase_2b_files)),
                "changed_files_count": len(safe_changed_files or []),
                "with_fixes": bool(getattr(agent_args, "with_fixes", False)),
                "verification_mode": getattr(
                    agent_args, "verification_mode", "production"
                ),
                "jev_precheck": bool(getattr(agent_args, "jev_precheck", False)),
                "jev_judge": bool(getattr(agent_args, "jev_judge", False)),
            }
        )

    return all_findings


def _find_duplicate(new_finding, existing_findings, line_tolerance=3):
    new_file = _norm(new_finding.get("file", ""))
    new_line = new_finding.get("line", 0)
    new_msg = new_finding.get("message", "")[:40].lower()
    new_rule = new_finding.get("rule_id", "")

    new_full_name = new_finding.get("full_name", "")
    new_type = new_finding.get("type", "")
    if new_full_name and new_type:
        for existing in existing_findings:
            if (
                existing.get("full_name", "") == new_full_name
                and existing.get("type", "") == new_type
                and _norm(existing.get("file", "")) == new_file
            ):
                return existing

    for existing in existing_findings:
        if _norm(existing.get("file", "")) != new_file:
            continue
        if abs(existing.get("line", 0) - new_line) > line_tolerance:
            continue
        if new_rule and new_rule == existing.get("rule_id", ""):
            return existing
        if new_msg and new_msg in existing.get("message", "").lower():
            return existing

    return None


def _is_duplicate(new_finding, existing_findings, line_tolerance=3):
    return _find_duplicate(new_finding, existing_findings, line_tolerance) is not None
