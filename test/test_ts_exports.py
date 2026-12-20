"""Tests for TypeScript export graph, re-export handling, and Next.js conventions."""

from __future__ import annotations

from pathlib import Path

import pytest

from skylos.visitors.base import Definition
from skylos.visitors.languages.typescript import scan_typescript_file
from skylos.visitors.languages.typescript.analysis import (
    _NEXTJS_CONVENTION_EXPORTS,
    _discover_vitest_config_entries,
    _is_nextjs_convention_file,
    build_ts_import_graph,
    demote_unconsumed_ts_exports,
    find_dead_ts_files,
    find_unused_ts_exports,
    mark_package_api_ts_exports_consumed,
)
from skylos.visitors.languages.typescript.computed_imports import expand_computed_imports
from skylos.visitors.languages.typescript.workspace import (
    discover_workspace_inventory,
)


def _make_def(name, typ, filename, line=1, exported=False):
    d = Definition(name, typ, filename, line)
    d.is_exported = exported
    return d


def _scan_raw_imports(*paths: Path) -> dict[str, list[dict]]:
    return {str(path): scan_typescript_file(str(path))[12] for path in paths}


def _scan_defs(*paths: Path) -> dict[str, Definition]:
    definitions = {}
    for path in paths:
        for index, definition in enumerate(scan_typescript_file(str(path))[0]):
            definitions[f"{path}:{index}:{definition.name}"] = definition
    return definitions


# ---------- Export demotion exceptions ----------


class TestExportDemotion:
    def test_declaration_file_exports_are_not_demoted(self, tmp_path):
        types_file = tmp_path / "types.d.ts"
        ambient = _make_def("Window", "class", str(types_file), exported=True)

        demoted = demote_unconsumed_ts_exports(
            {f"{types_file}:Window": ambient},
            {},
        )

        assert demoted == []
        assert ambient.is_exported is True

    def test_ambient_declaration_exports_are_not_demoted(self, tmp_path):
        host_file = tmp_path / "host.ts"
        ambient = _make_def("Window", "class", str(host_file), exported=True)
        ambient.framework_signals.append("ambient declaration")

        demoted = demote_unconsumed_ts_exports({f"{host_file}:Window": ambient}, {})

        assert demoted == []
        assert ambient.is_exported is True


# ---------- Aliased import consumption ----------


class TestAliasedImports:
    def test_aliased_import_consumes_original_name(self, tmp_path):
        """import { foo as bar } from './mod' should mark 'foo' as consumed."""
        mod_file = tmp_path / "mod.ts"
        mod_file.write_text("export function foo() {}")
        app_file = tmp_path / "app.ts"
        app_file.write_text("import { foo as bar } from './mod';")

        defs = {
            f"{mod_file}:foo": _make_def(
                "foo", "function", str(mod_file), exported=True
            ),
        }

        ts_raw_imports = {
            str(app_file): [{"source": "./mod", "names": ["foo as bar"], "line": 1}]
        }

        consumed, _, _ = build_ts_import_graph(ts_raw_imports, defs)
        assert "foo" in consumed[str(mod_file)]

    def test_plain_import_still_works(self, tmp_path):
        """import { foo } from './mod' should still mark 'foo' as consumed."""
        mod_file = tmp_path / "mod.ts"
        mod_file.write_text("export function foo() {}")
        app_file = tmp_path / "app.ts"
        app_file.write_text("import { foo } from './mod';")

        defs = {
            f"{mod_file}:foo": _make_def(
                "foo", "function", str(mod_file), exported=True
            ),
        }

        ts_raw_imports = {
            str(app_file): [{"source": "./mod", "names": ["foo"], "line": 1}]
        }

        consumed, _, _ = build_ts_import_graph(ts_raw_imports, defs)
        assert "foo" in consumed[str(mod_file)]

    def test_multiple_aliased_imports(self, tmp_path):
        """Multiple aliased imports from same module."""
        mod_file = tmp_path / "mod.ts"
        mod_file.write_text("export function foo() {} export function bar() {}")
        app_file = tmp_path / "app.ts"
        app_file.write_text("import { foo as f, bar as b } from './mod';")

        defs = {
            f"{mod_file}:foo": _make_def(
                "foo", "function", str(mod_file), exported=True
            ),
            f"{mod_file}:bar": _make_def(
                "bar", "function", str(mod_file), exported=True
            ),
        }

        ts_raw_imports = {
            str(app_file): [
                {"source": "./mod", "names": ["foo as f", "bar as b"], "line": 1}
            ]
        }

        consumed, _, _ = build_ts_import_graph(ts_raw_imports, defs)
        assert "foo" in consumed[str(mod_file)]
        assert "bar" in consumed[str(mod_file)]


# ---------- Default re-export tracking ----------


class TestDefaultReexport:
    def test_export_default_as_name(self, tmp_path):
        """export { default as MyComponent } from './comp' should mark 'default' consumed."""
        comp_file = tmp_path / "comp.ts"
        comp_file.write_text("export default function MyComponent() {}")
        index_file = tmp_path / "index.ts"
        index_file.write_text("export { default as MyComponent } from './comp';")
        consumer_file = tmp_path / "consumer.ts"
        consumer_file.write_text("import { MyComponent } from './index';")

        defs = {
            f"{comp_file}:default": _make_def(
                "default", "function", str(comp_file), exported=True
            ),
        }

        ts_raw_imports = {
            str(index_file): [
                {"source": "./comp", "names": ["default as MyComponent"], "line": 1}
            ],
            str(consumer_file): [
                {"source": "./index", "names": ["MyComponent"], "line": 1}
            ],
        }

        consumed, _, _ = build_ts_import_graph(ts_raw_imports, defs)
        # MyComponent is consumed from index, and the alias resolver should
        # propagate to mark 'default' consumed in comp
        assert "default" in consumed[str(comp_file)]

    def test_export_named_as_alias(self, tmp_path):
        """export { foo as publicFoo } from './mod' should propagate."""
        mod_file = tmp_path / "mod.ts"
        mod_file.write_text("export function foo() {}")
        barrel_file = tmp_path / "barrel.ts"
        barrel_file.write_text("export { foo as publicFoo } from './mod';")
        consumer_file = tmp_path / "consumer.ts"
        consumer_file.write_text("import { publicFoo } from './barrel';")

        defs = {
            f"{mod_file}:foo": _make_def(
                "foo", "function", str(mod_file), exported=True
            ),
        }

        ts_raw_imports = {
            str(barrel_file): [
                {"source": "./mod", "names": ["foo as publicFoo"], "line": 1}
            ],
            str(consumer_file): [
                {"source": "./barrel", "names": ["publicFoo"], "line": 1}
            ],
        }

        consumed, _, _ = build_ts_import_graph(ts_raw_imports, defs)
        assert "foo" in consumed[str(mod_file)]


# ---------- Next.js convention export exclusion ----------


class TestNextjsConventionExports:
    def test_is_nextjs_convention_file_app_dir(self):
        assert _is_nextjs_convention_file("/project/app/dashboard/page.tsx")
        assert _is_nextjs_convention_file("/project/app/api/route.ts")

    def test_is_nextjs_convention_file_pages_dir(self):
        assert _is_nextjs_convention_file("/project/pages/index.tsx")
        assert _is_nextjs_convention_file("/project/pages/api/users.ts")

    def test_is_nextjs_convention_file_accepts_path_objects(self):
        assert _is_nextjs_convention_file(Path("/project/app/dashboard/page.tsx"))
        assert _is_nextjs_convention_file(Path("/project/pages/api/users.ts"))

    def test_is_not_nextjs_convention_file(self):
        assert not _is_nextjs_convention_file("/project/src/utils/helpers.ts")
        assert not _is_nextjs_convention_file("/project/lib/db.ts")

    def test_convention_exports_not_flagged(self):
        """Valid Next.js convention exports should not be flagged."""
        demoted = []
        for fname, export_name in (
            ("/project/app/dashboard/page.tsx", "default"),
            ("/project/app/api/users/route.ts", "GET"),
            ("/project/app/api/users/route.ts", "POST"),
            ("/project/app/api/users/route.ts", "maxDuration"),
        ):
            d = _make_def(export_name, "function", fname, exported=True)
            d.references = 1  # has internal refs
            d.is_exported = False  # demoted
            demoted.append(d)

        findings = find_unused_ts_exports(demoted, {})
        flagged_names = {f["name"] for f in findings}
        for export_name in ("default", "GET", "POST", "maxDuration"):
            assert export_name not in flagged_names

    def test_non_convention_export_still_flagged(self):
        """A non-convention export in app/ should still be flagged."""
        fname = "/project/app/utils/helpers.ts"

        d = _make_def("myHelper", "function", fname, exported=True)
        d.references = 1
        d.is_exported = False

        findings = find_unused_ts_exports([d], {})
        assert len(findings) == 1
        assert findings[0]["name"] == "myHelper"

    def test_convention_export_outside_app_dir_flagged(self):
        """Convention export names outside app/pages dirs should still be flagged."""
        fname = "/project/src/lib/utils.ts"

        d = _make_def("GET", "function", fname, exported=True)
        d.references = 1
        d.is_exported = False

        findings = find_unused_ts_exports([d], {})
        assert len(findings) == 1
        assert findings[0]["name"] == "GET"

    def test_middleware_config_not_flagged(self):
        fname = "/project/middleware.ts"

        d = _make_def("config", "variable", fname, exported=True)
        d.references = 1
        d.is_exported = False

        findings = find_unused_ts_exports([d], {})
        assert findings == []

    def test_proxy_config_not_flagged(self, tmp_path):
        next_dir = tmp_path / "next_app"
        next_dir.mkdir()
        (next_dir / "package.json").write_text(
            '{"dependencies": {"next": "16.0.0"}}', encoding="utf-8"
        )
        fname = str(next_dir / "proxy.ts")

        d = _make_def("config", "variable", fname, exported=True)
        d.references = 1
        d.is_exported = False

        findings = find_unused_ts_exports([d], {})
        assert findings == []

        plain_dir = tmp_path / "plain_app"
        plain_dir.mkdir()
        (plain_dir / "package.json").write_text(
            '{"dependencies": {"react": "19.0.0"}}', encoding="utf-8"
        )
        plain_d = _make_def(
            "config", "variable", str(plain_dir / "proxy.ts"), exported=True
        )
        plain_d.references = 1
        plain_d.is_exported = False

        plain_findings = find_unused_ts_exports([plain_d], {})
        assert len(plain_findings) == 1
        assert plain_findings[0]["name"] == "config"

    def test_instrumentation_register_not_flagged(self):
        fname = "/project/instrumentation.ts"

        d = _make_def("register", "function", fname, exported=True)
        d.references = 1
        d.is_exported = False

        findings = find_unused_ts_exports([d], {})
        assert findings == []

    def test_viewport_export_not_flagged(self):
        fname = "/project/app/blog/layout.tsx"

        d = _make_def("viewport", "variable", fname, exported=True)
        d.references = 1
        d.is_exported = False

        findings = find_unused_ts_exports([d], {})
        assert findings == []

    def test_non_convention_config_still_flagged(self):
        fname = "/project/app/lib/config.ts"

        d = _make_def("config", "variable", fname, exported=True)
        d.references = 1
        d.is_exported = False

        findings = find_unused_ts_exports([d], {})
        assert len(findings) == 1
        assert findings[0]["name"] == "config"

    def test_all_convention_exports_covered(self):
        """Verify key Next.js convention exports are in the set."""
        expected = {
            "default",
            "generateMetadata",
            "metadata",
            "generateStaticParams",
            "generateViewport",
            "viewport",
            "GET",
            "POST",
            "PUT",
            "DELETE",
            "PATCH",
            "HEAD",
            "OPTIONS",
            "middleware",
            "proxy",
            "config",
            "register",
            "onRequestError",
            "loading",
            "error",
            "layout",
            "page",
            "maxDuration",
            "experimental_ppr",
        }
        assert expected.issubset(_NEXTJS_CONVENTION_EXPORTS)


# ---------- Next.js project file conventions ----------

_NEXT_PROJECT_ENTRY_FILES = (
    "app/robots.ts",
    "app/sitemap.ts",
    "app/manifest.ts",
    "app/icon.tsx",
    "app/apple-icon.tsx",
    "app/opengraph-image.tsx",
    "app/[page]/opengraph-image.tsx",
    "app/(marketing)/twitter-image.tsx",
    "app/page.jsx",
    "app/layout.js",
    "app/blog/template.jsx",
    "app/api/hello/route.js",
    "middleware.js",
    "src/instrumentation.js",
    "mdx-components.tsx",
    "next.config.cjs",
    "postcss.config.mjs",
    "tailwind.config.mjs",
)


def _write_files(root: Path, relatives) -> list[Path]:
    paths = []
    for relative in relatives:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("export {};\n", encoding="utf-8")  # skylos: ignore[SKY-D324] pytest tmp_path fixture
        paths.append(path)
    return paths


class TestNextjsProjectConventions:
    def test_nextjs_convention_files_are_not_dead(self, tmp_path):
        (tmp_path / "package.json").write_text(
            '{"dependencies": {"next": "15.0.0"}}', encoding="utf-8"
        )
        files = _write_files(tmp_path, _NEXT_PROJECT_ENTRY_FILES)

        assert find_dead_ts_files(files, [], {}, {}) == []

    def test_helper_imported_only_by_metadata_route_is_live(self, tmp_path):
        # vercel/commerce: components/opengraph-image.tsx is imported only by
        # the app/**/opengraph-image.tsx metadata routes.
        (tmp_path / "package.json").write_text(
            '{"dependencies": {"next": "15.0.0"}}', encoding="utf-8"
        )
        route, helper, orphan = _write_files(
            tmp_path,
            (
                "app/opengraph-image.tsx",
                "components/opengraph-image.tsx",
                "components/orphan.tsx",
            ),
        )
        dead_files = find_dead_ts_files(
            [route, helper, orphan], [], {str(helper): {str(route)}}, {}
        )

        assert [Path(finding["file"]).name for finding in dead_files] == ["orphan.tsx"]

    def test_same_files_outside_nextjs_project_stay_reportable(self, tmp_path):
        (tmp_path / "package.json").write_text(
            '{"dependencies": {"react": "19.0.0"}}', encoding="utf-8"
        )
        files = _write_files(
            tmp_path,
            (
                "app/robots.ts",
                "app/opengraph-image.tsx",
                "app/page.jsx",
                "middleware.js",
                "lib/sitemap.ts",
            ),
        )

        dead = {
            Path(finding["file"]).relative_to(tmp_path.resolve()).as_posix()
            for finding in find_dead_ts_files(files, [], {}, {})
        }
        assert dead == {
            "app/robots.ts",
            "app/opengraph-image.tsx",
            "app/page.jsx",
            "middleware.js",
            "lib/sitemap.ts",
        }

    def test_metadata_route_files_outside_app_dir_stay_reportable(self, tmp_path):
        (tmp_path / "package.json").write_text(
            '{"dependencies": {"next": "15.0.0"}}', encoding="utf-8"
        )
        # Next.js does not route files below a private `_folder`.
        files = _write_files(
            tmp_path,
            (
                "lib/robots.ts",
                "components/icon.tsx",
                "app/_lib/robots.ts",
                "app/(shop)/_components/page.jsx",
            ),
        )

        assert len(find_dead_ts_files(files, [], {}, {})) == 4

    @staticmethod
    def _demoted_metadata_exports(tmp_path):
        image_file = str(tmp_path / "app" / "opengraph-image.tsx")
        sitemap_file = str(tmp_path / "app" / "sitemap.ts")
        demoted = []
        for fname, export_name in (
            (image_file, "alt"),
            (image_file, "size"),
            (image_file, "contentType"),
            (image_file, "generateImageMetadata"),
            (sitemap_file, "generateSitemaps"),
            (sitemap_file, "dynamic"),
        ):
            d = _make_def(export_name, "function", fname, exported=True)
            d.references = 1
            d.is_exported = False
            demoted.append(d)
        return demoted

    def test_metadata_route_exports_are_not_unnecessary_exports(self, tmp_path):
        (tmp_path / "package.json").write_text(
            '{"dependencies": {"next": "15.0.0"}}', encoding="utf-8"
        )

        findings = find_unused_ts_exports(self._demoted_metadata_exports(tmp_path), {})
        assert findings == []

    def test_metadata_export_names_outside_nextjs_are_unnecessary_exports(
        self, tmp_path
    ):
        findings = find_unused_ts_exports(self._demoted_metadata_exports(tmp_path), {})
        assert {f["name"] for f in findings} == {
            "alt",
            "size",
            "contentType",
            "generateImageMetadata",
            "generateSitemaps",
            "dynamic",
        }


# ---------- Wildcard re-export passthrough ----------


class TestWildcardPassthrough:
    def test_wildcard_reexport_propagates(self, tmp_path):
        """export * from './mod' should propagate consumed names."""
        mod_file = tmp_path / "mod.ts"
        mod_file.write_text("export function helper() {}")
        index_file = tmp_path / "index.ts"
        index_file.write_text("export * from './mod';")
        consumer_file = tmp_path / "consumer.ts"
        consumer_file.write_text("import { helper } from './index';")

        defs = {
            f"{mod_file}:helper": _make_def(
                "helper", "function", str(mod_file), exported=True
            ),
        }

        ts_raw_imports = {
            str(index_file): [{"source": "./mod", "names": ["*"], "line": 1}],
            str(consumer_file): [{"source": "./index", "names": ["helper"], "line": 1}],
        }

        consumed, _, _ = build_ts_import_graph(ts_raw_imports, defs)
        assert "helper" in consumed[str(mod_file)]


class TestPackageApiConsumption:
    def test_package_entrypoint_star_reexport_consumes_public_binding(self, tmp_path):
        src_dir = tmp_path / "src"
        engine_dir = src_dir / "engine"
        engine_dir.mkdir(parents=True)
        entry_file = src_dir / "index.ts"
        engine_file = engine_dir / "index.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"reexport-repro","main":"dist/src/index.js"}',
            encoding="utf-8",
        )
        entry_file.write_text('export * from "./engine";\n', encoding="utf-8")
        engine_file.write_text(
            "export const processReview = () => true;\n",
            encoding="utf-8",
        )

        definitions = _scan_defs(entry_file, engine_file)
        consumed_exports = {}

        marked = mark_package_api_ts_exports_consumed(
            definitions,
            consumed_exports,
            [entry_file, engine_file],
            project_root=str(tmp_path),
        )

        assert marked == {(str(engine_file), "processReview")}
        assert consumed_exports == {str(engine_file): {"processReview"}}
        assert demote_unconsumed_ts_exports(definitions, consumed_exports) == []

    def test_star_reexport_does_not_consume_default_or_ambiguous_names(
        self, tmp_path
    ):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        entry_file = src_dir / "index.ts"
        first_file = src_dir / "first.ts"
        second_file = src_dir / "second.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"precision-repro","main":"src/index.ts"}',
            encoding="utf-8",
        )
        entry_file.write_text(
            'export * from "./first";\nexport * from "./second";\n',
            encoding="utf-8",
        )
        first_file.write_text(
            "export default function hiddenDefault() { return false; }\n"
            'export function Collision() { return "first"; }\n'
            "export function FirstOnly() { return true; }\n",
            encoding="utf-8",
        )
        second_file.write_text(
            'export function Collision() { return "second"; }\n',
            encoding="utf-8",
        )

        definitions = _scan_defs(entry_file, first_file, second_file)
        consumed_exports = {}

        marked = mark_package_api_ts_exports_consumed(
            definitions,
            consumed_exports,
            [entry_file, first_file, second_file],
            project_root=str(tmp_path),
        )

        assert (str(first_file), "FirstOnly") in marked
        assert all(name != "hiddenDefault" for _file, name in marked)
        assert all(name != "Collision" for _file, name in marked)

        demoted = demote_unconsumed_ts_exports(definitions, consumed_exports)
        demoted_names = {definition.simple_name for definition in demoted}
        assert "FirstOnly" not in demoted_names
        assert {"hiddenDefault", "Collision"} <= demoted_names

    def test_internal_barrel_does_not_become_public_api(self, tmp_path):
        src_dir = tmp_path / "src"
        internal_dir = src_dir / "internal"
        internal_dir.mkdir(parents=True)
        entry_file = src_dir / "index.ts"
        barrel_file = internal_dir / "index.ts"
        feature_file = internal_dir / "feature.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"internal-repro","main":"src/index.ts"}',
            encoding="utf-8",
        )
        entry_file.write_text(
            "export const publicRoot = true;\n", encoding="utf-8"
        )
        barrel_file.write_text('export * from "./feature";\n', encoding="utf-8")
        feature_file.write_text(
            "export const staleFeature = true;\n", encoding="utf-8"
        )

        definitions = _scan_defs(entry_file, barrel_file, feature_file)
        consumed_exports = {}

        marked = mark_package_api_ts_exports_consumed(
            definitions,
            consumed_exports,
            [entry_file, barrel_file, feature_file],
            project_root=str(tmp_path),
        )

        assert (str(entry_file), "publicRoot") in marked
        assert (str(feature_file), "staleFeature") not in marked

        demoted = demote_unconsumed_ts_exports(definitions, consumed_exports)
        assert {definition.simple_name for definition in demoted} == {
            "staleFeature"
        }

    def test_bin_entrypoint_does_not_make_module_exports_public(self, tmp_path):
        cli_file = tmp_path / "src" / "cli.ts"
        cli_file.parent.mkdir(parents=True)
        (tmp_path / "package.json").write_text(
            '{"name":"cli-repro","bin":"src/cli.ts"}',
            encoding="utf-8",
        )
        cli_file.write_text(
            "export function unusedCliHelper() { return true; }\n",
            encoding="utf-8",
        )

        definitions = _scan_defs(cli_file)
        consumed_exports = {}

        marked = mark_package_api_ts_exports_consumed(
            definitions,
            consumed_exports,
            [cli_file],
            project_root=str(tmp_path),
        )

        assert marked == set()
        demoted = demote_unconsumed_ts_exports(definitions, consumed_exports)
        assert [definition.simple_name for definition in demoted] == [
            "unusedCliHelper"
        ]

    def test_namespace_reexport_consumes_its_typescript_surface(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        entry_file = src_dir / "index.ts"
        engine_file = src_dir / "engine.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"namespace-repro","main":"src/index.ts"}',
            encoding="utf-8",
        )
        entry_file.write_text(
            'export * as engine from "./engine";\n', encoding="utf-8"
        )
        engine_file.write_text(
            "export const helper = () => true;\n"
            "export default function defaultHelper() { return true; }\n",
            encoding="utf-8",
        )

        definitions = _scan_defs(entry_file, engine_file)
        consumed_exports = {}

        marked = mark_package_api_ts_exports_consumed(
            definitions,
            consumed_exports,
            [entry_file, engine_file],
            project_root=str(tmp_path),
        )

        assert (str(engine_file), "helper") in marked
        assert (str(engine_file), "defaultHelper") in marked
        assert demote_unconsumed_ts_exports(definitions, consumed_exports) == []

    def test_javascript_entrypoint_exports_follow_package_api_contract(
        self, tmp_path
    ):
        entry_file = tmp_path / "src" / "index.js"
        entry_file.parent.mkdir(parents=True)
        (tmp_path / "package.json").write_text(
            '{"name":"javascript-repro","main":"src/index.js"}',
            encoding="utf-8",
        )
        entry_file.write_text(
            "export function orphanHandler() { return false; }\n",
            encoding="utf-8",
        )

        definitions = _scan_defs(entry_file)
        consumed_exports = {}

        marked = mark_package_api_ts_exports_consumed(
            definitions,
            consumed_exports,
            [entry_file],
            project_root=str(tmp_path),
        )

        assert marked == {(str(entry_file), "orphanHandler")}
        assert consumed_exports == {str(entry_file): {"orphanHandler"}}
        assert demote_unconsumed_ts_exports(definitions, consumed_exports) == []

    def test_public_class_consumes_qualified_methods(self, tmp_path):
        entry_file = tmp_path / "src" / "index.ts"
        entry_file.parent.mkdir(parents=True)
        (tmp_path / "package.json").write_text(
            '{"name":"class-repro","main":"src/index.ts"}',
            encoding="utf-8",
        )
        entry_file.write_text(
            "export class PublicEngine { run() { return true; } }\n",
            encoding="utf-8",
        )

        definitions = _scan_defs(entry_file)
        consumed_exports = {}

        marked = mark_package_api_ts_exports_consumed(
            definitions,
            consumed_exports,
            [entry_file],
            project_root=str(tmp_path),
        )

        assert marked == {
            (str(entry_file), "PublicEngine"),
            (str(entry_file), "PublicEngine.run"),
        }
        assert demote_unconsumed_ts_exports(definitions, consumed_exports) == []

    def test_string_browser_entrypoint_is_public_api(self, tmp_path):
        entry_file = tmp_path / "src" / "browser.ts"
        entry_file.parent.mkdir(parents=True)
        (tmp_path / "package.json").write_text(
            '{"name":"browser-repro","browser":"src/browser.ts"}',
            encoding="utf-8",
        )
        entry_file.write_text(
            "export const browserApi = () => true;\n",
            encoding="utf-8",
        )

        definitions = _scan_defs(entry_file)
        consumed_exports = {}

        marked = mark_package_api_ts_exports_consumed(
            definitions,
            consumed_exports,
            [entry_file],
            project_root=str(tmp_path),
        )

        assert marked == {(str(entry_file), "browserApi")}
        assert demote_unconsumed_ts_exports(definitions, consumed_exports) == []


class TestNamespaceImportConsumption:
    def test_namespace_import_conservatively_consumes_source_exports(self, tmp_path):
        api_file = tmp_path / "pluginApi.ts"
        host_file = tmp_path / "PluginSlotProvider.tsx"

        api_file.write_text(
            """
export function defineSlot() {}
export function usePluginToast() {}
""",
            encoding="utf-8",
        )
        host_file.write_text(
            """
import * as pluginApi from "./pluginApi";

(window as unknown as Record<string, unknown>).__TABULARIS_API__ = pluginApi;
""",
            encoding="utf-8",
        )

        defs = {
            f"{api_file}:defineSlot": _make_def(
                "defineSlot", "function", str(api_file), exported=True
            ),
            f"{api_file}:usePluginToast": _make_def(
                "usePluginToast", "function", str(api_file), exported=True
            ),
        }

        raw_imports = _scan_raw_imports(host_file)
        consumed, _, _ = build_ts_import_graph(raw_imports, defs)

        assert {"defineSlot", "usePluginToast"} <= consumed[str(api_file)]
        assert defs[f"{api_file}:defineSlot"].references >= 1
        assert defs[f"{api_file}:usePluginToast"].references >= 1


def _globbed_files(importer, scanned, **options):
    """The scanned files that the glob imports of ``importer`` load."""
    imports = {str(importer): scan_typescript_file(str(importer), **options)[12]}
    expand_computed_imports(imports, scanned, lambda name, importer: None)
    return [edge["resolved_file"] for edge in imports[str(importer)]]


class TestTypeScriptDeadFiles:
    def test_main_tsx_is_treated_as_entrypoint(self, tmp_path):
        main_file = tmp_path / "src" / "main.tsx"
        app_file = tmp_path / "src" / "App.tsx"
        component_file = tmp_path / "src" / "components" / "UserMenu.tsx"

        component_file.parent.mkdir(parents=True)
        main_file.parent.mkdir(parents=True, exist_ok=True)

        for path in (main_file, app_file, component_file):
            path.write_text("", encoding="utf-8")

        files = [main_file, app_file, component_file]
        importers_of = {
            str(app_file): {str(main_file)},
            str(component_file): {str(app_file)},
        }

        dead_files = find_dead_ts_files(files, [], importers_of, {})
        assert dead_files == []

    def test_main_mjs_is_treated_as_entrypoint(self, tmp_path):
        main_file = tmp_path / "src" / "main.mjs"
        helper_file = tmp_path / "src" / "helper.mjs"

        helper_file.parent.mkdir(parents=True, exist_ok=True)
        main_file.write_text("import './helper.mjs';\n", encoding="utf-8")
        helper_file.write_text("export const helper = true;\n", encoding="utf-8")

        _, wildcard_edges, importers_of = build_ts_import_graph(
            _scan_raw_imports(main_file, helper_file),
            {},
        )
        dead_files = find_dead_ts_files(
            [main_file, helper_file],
            [],
            importers_of,
            wildcard_edges,
        )

        assert dead_files == []

    def test_nextjs_special_files_are_treated_as_entrypoints(self, tmp_path):
        template_file = tmp_path / "app" / "template.tsx"
        global_not_found_file = tmp_path / "app" / "global-not-found.tsx"
        instrumentation_file = tmp_path / "instrumentation.ts"
        instrumentation_client_file = tmp_path / "instrumentation-client.ts"
        proxy_file = tmp_path / "proxy.ts"
        pages_index = tmp_path / "pages" / "index.tsx"
        pages_api = tmp_path / "pages" / "api" / "users.ts"

        for path in (
            template_file,
            global_not_found_file,
            instrumentation_file,
            instrumentation_client_file,
            proxy_file,
            pages_index,
            pages_api,
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")

        files = [
            template_file,
            global_not_found_file,
            instrumentation_file,
            instrumentation_client_file,
            proxy_file,
            pages_index,
            pages_api,
        ]

        dead_files = find_dead_ts_files(files, [], {}, {})
        assert dead_files == []

    def test_package_json_entrypoint_keeps_workspace_files_live(self, tmp_path):
        public_api = tmp_path / "packages" / "ui" / "src" / "public-api.ts"
        helper_file = tmp_path / "packages" / "ui" / "src" / "helpers.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","workspaces":["packages/*"]}', encoding="utf-8"
        )
        (tmp_path / "packages" / "ui").mkdir(parents=True, exist_ok=True)
        (tmp_path / "packages" / "ui" / "package.json").write_text(
            '{"name":"@repo/ui","exports":"./src/public-api.ts"}', encoding="utf-8"
        )
        public_api.parent.mkdir(parents=True, exist_ok=True)
        public_api.write_text("export * from './helpers';\n", encoding="utf-8")
        helper_file.write_text("export const helper = () => 1;\n", encoding="utf-8")

        inventory = discover_workspace_inventory(tmp_path)
        dead_files = find_dead_ts_files(
            [public_api, helper_file],
            [],
            {str(helper_file): {str(public_api)}},
            {str(public_api): {str(helper_file)}},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert dead_files == []

    def test_package_json_entrypoint_keeps_single_package_live_without_inventory(
        self, tmp_path
    ):
        app_file = tmp_path / "src" / "app.js"

        (tmp_path / "package.json").write_text(
            '{"name":"app","type":"module","main":"src/app.js"}',
            encoding="utf-8",
        )
        app_file.parent.mkdir(parents=True, exist_ok=True)
        app_file.write_text("export const app = true;\n", encoding="utf-8")

        dead_files = find_dead_ts_files(
            [app_file],
            [],
            {},
            {},
            project_root=str(app_file.parent),
            workspace_inventory=None,
        )

        assert dead_files == []

    def test_package_json_out_entrypoint_keeps_source_file_live(self, tmp_path):
        extension_file = tmp_path / "src" / "extension.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"vscode-ext","main":"./out/extension.js"}',
            encoding="utf-8",
        )
        extension_file.parent.mkdir(parents=True, exist_ok=True)
        extension_file.write_text(
            "export function activate() { return true; }\n", encoding="utf-8"
        )

        dead_files = find_dead_ts_files(
            [extension_file],
            [],
            {},
            {},
            project_root=str(extension_file.parent),
            workspace_inventory=None,
        )

        assert dead_files == []

    def test_package_json_subpath_export_keeps_exported_file_live(self, tmp_path):
        helper_file = tmp_path / "packages" / "ui" / "src" / "helpers.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","workspaces":["packages/*"]}', encoding="utf-8"
        )
        (tmp_path / "packages" / "ui").mkdir(parents=True, exist_ok=True)
        (tmp_path / "packages" / "ui" / "package.json").write_text(
            '{"name":"@repo/ui","exports":{"./helpers":"./src/helpers.ts"}}',
            encoding="utf-8",
        )
        helper_file.parent.mkdir(parents=True, exist_ok=True)
        helper_file.write_text("export const helper = () => 1;\n", encoding="utf-8")

        inventory = discover_workspace_inventory(tmp_path)
        dead_files = find_dead_ts_files(
            [helper_file],
            [],
            {},
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert dead_files == []

    def test_package_json_script_entrypoint_keeps_cli_graph_live(self, tmp_path):
        cli_file = tmp_path / "src" / "cli.ts"
        helper_file = tmp_path / "src" / "helpers.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","scripts":{"dev":"tsx src/cli.ts"}}',
            encoding="utf-8",
        )
        cli_file.parent.mkdir(parents=True, exist_ok=True)
        cli_file.write_text("import './helpers';\n", encoding="utf-8")
        helper_file.write_text("export const helper = () => 1;\n", encoding="utf-8")

        inventory = discover_workspace_inventory(tmp_path)
        dead_files = find_dead_ts_files(
            [cli_file, helper_file],
            [],
            {str(helper_file): {str(cli_file)}},
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert dead_files == []

    def test_vite_config_lib_entries_keep_nonstandard_entries_live(self, tmp_path):
        lib_entry = tmp_path / "src" / "library-entry.ts"
        worker_entry = tmp_path / "src" / "worker-entry.ts"
        helper_file = tmp_path / "src" / "helpers.ts"
        vite_config = tmp_path / "vite.config.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root"}',
            encoding="utf-8",
        )
        lib_entry.parent.mkdir(parents=True, exist_ok=True)
        vite_config.write_text(
            """
import { defineConfig } from "vite";

export default defineConfig({
  build: {
    lib: {
      entry: {
        library: "src/library-entry.ts",
        worker: "src/worker-entry.ts",
      },
    },
  },
});
""",
            encoding="utf-8",
        )
        lib_entry.write_text("import './helpers';\n", encoding="utf-8")
        worker_entry.write_text("export const worker = true;\n", encoding="utf-8")
        helper_file.write_text("export const helper = () => 1;\n", encoding="utf-8")

        inventory = discover_workspace_inventory(tmp_path)
        dead_files = find_dead_ts_files(
            [vite_config, lib_entry, worker_entry, helper_file],
            [],
            {str(helper_file): {str(lib_entry)}},
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert dead_files == []

    def test_tsup_config_is_config_entry_and_keeps_entries_live(self, tmp_path):
        tsup_config = tmp_path / "packages" / "create-plugin" / "tsup.config.ts"
        cli_file = tmp_path / "packages" / "create-plugin" / "src" / "cli.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","workspaces":["packages/*"]}',
            encoding="utf-8",
        )
        tsup_config.parent.mkdir(parents=True, exist_ok=True)
        cli_file.parent.mkdir(parents=True, exist_ok=True)
        (tsup_config.parent / "package.json").write_text(
            '{"name":"@repo/create-plugin","scripts":{"build":"tsup"}}',
            encoding="utf-8",
        )
        tsup_config.write_text(
            """
import { defineConfig } from "tsup";

export default defineConfig({
  entry: { cli: "src/cli.ts" },
});
""",
            encoding="utf-8",
        )
        cli_file.write_text("export function main() {}\n", encoding="utf-8")

        inventory = discover_workspace_inventory(tmp_path)
        dead_files = find_dead_ts_files(
            [tsup_config, cli_file],
            [],
            {},
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert dead_files == []

    def test_vitest_custom_config_include_keeps_matching_file_live(self, tmp_path):
        vitest_config = tmp_path / "tooling" / "vitest.workspace.ts"
        check_file = tmp_path / "checks" / "login.ts"
        helper_file = tmp_path / "src" / "support.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","scripts":{"test":"vitest --config tooling/vitest.workspace.ts"}}',
            encoding="utf-8",
        )
        vitest_config.parent.mkdir(parents=True, exist_ok=True)
        check_file.parent.mkdir(parents=True, exist_ok=True)
        helper_file.parent.mkdir(parents=True, exist_ok=True)

        vitest_config.write_text(
            """
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["checks/**/*.ts"],
  },
});
""",
            encoding="utf-8",
        )
        check_file.write_text("import '../src/support';\n", encoding="utf-8")
        helper_file.write_text("export const support = true;\n", encoding="utf-8")

        inventory = discover_workspace_inventory(tmp_path)
        dead_files = find_dead_ts_files(
            [vitest_config, check_file, helper_file],
            [],
            {str(helper_file): {str(check_file)}},
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert dead_files == []

    def test_playwright_custom_config_testdir_keeps_matching_file_live(self, tmp_path):
        playwright_config = tmp_path / "tooling" / "playwright.e2e.ts"
        test_file = tmp_path / "browser" / "login.ts"
        helper_file = tmp_path / "src" / "driver.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","scripts":{"e2e":"playwright test --config tooling/playwright.e2e.ts"}}',
            encoding="utf-8",
        )
        playwright_config.parent.mkdir(parents=True, exist_ok=True)
        test_file.parent.mkdir(parents=True, exist_ok=True)
        helper_file.parent.mkdir(parents=True, exist_ok=True)

        playwright_config.write_text(
            """
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "../browser",
  testMatch: "**/*.ts",
});
""",
            encoding="utf-8",
        )
        test_file.write_text("import '../src/driver';\n", encoding="utf-8")
        helper_file.write_text("export const driver = true;\n", encoding="utf-8")

        inventory = discover_workspace_inventory(tmp_path)
        dead_files = find_dead_ts_files(
            [playwright_config, test_file, helper_file],
            [],
            {str(helper_file): {str(test_file)}},
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert dead_files == []

    def test_dynamic_import_keeps_module_graph_live(self, tmp_path):
        app_file = tmp_path / "src" / "main.ts"
        feature_file = tmp_path / "src" / "feature.ts"
        helper_file = tmp_path / "src" / "helper.ts"

        helper_file.parent.mkdir(parents=True, exist_ok=True)
        app_file.write_text(
            "async function load() { await import('./feature'); }\n", encoding="utf-8"
        )
        feature_file.write_text(
            "import './helper';\nexport const feature = true;\n", encoding="utf-8"
        )
        helper_file.write_text("export const helper = true;\n", encoding="utf-8")

        _, wildcard_edges, importers_of = build_ts_import_graph(
            _scan_raw_imports(app_file, feature_file, helper_file),
            {},
        )
        dead_files = find_dead_ts_files(
            [app_file, feature_file, helper_file],
            [],
            importers_of,
            wildcard_edges,
        )

        assert dead_files == []

    def test_require_resolve_keeps_module_live(self, tmp_path):
        app_file = tmp_path / "src" / "main.ts"
        feature_file = tmp_path / "src" / "feature.ts"

        feature_file.parent.mkdir(parents=True, exist_ok=True)
        app_file.write_text(
            "const target = require.resolve('./feature');\n", encoding="utf-8"
        )
        feature_file.write_text("export const feature = true;\n", encoding="utf-8")

        _, wildcard_edges, importers_of = build_ts_import_graph(
            _scan_raw_imports(app_file, feature_file),
            {},
        )
        dead_files = find_dead_ts_files(
            [app_file, feature_file],
            [],
            importers_of,
            wildcard_edges,
        )

        assert dead_files == []

    def test_import_meta_resolve_keeps_module_live(self, tmp_path):
        app_file = tmp_path / "src" / "main.ts"
        feature_file = tmp_path / "src" / "feature.ts"

        feature_file.parent.mkdir(parents=True, exist_ok=True)
        app_file.write_text(
            "const target = import.meta.resolve('./feature');\n", encoding="utf-8"
        )
        feature_file.write_text("export const feature = true;\n", encoding="utf-8")

        _, wildcard_edges, importers_of = build_ts_import_graph(
            _scan_raw_imports(app_file, feature_file),
            {},
        )
        dead_files = find_dead_ts_files(
            [app_file, feature_file],
            [],
            importers_of,
            wildcard_edges,
        )

        assert dead_files == []

    def test_import_meta_glob_keeps_matched_routes_live(self, tmp_path):
        app_file = tmp_path / "src" / "main.ts"
        route_file = tmp_path / "src" / "routes" / "index.ts"
        helper_file = tmp_path / "src" / "routes" / "helper.ts"

        route_file.parent.mkdir(parents=True, exist_ok=True)
        app_file.write_text(
            "const routes = import.meta.glob('./routes/**/*.ts');\n", encoding="utf-8"
        )
        route_file.write_text(
            "import './helper';\nexport const route = true;\n", encoding="utf-8"
        )
        helper_file.write_text("export const helper = true;\n", encoding="utf-8")

        _, wildcard_edges, importers_of = build_ts_import_graph(
            _scan_raw_imports(app_file, route_file, helper_file),
            {},
        )
        dead_files = find_dead_ts_files(
            [app_file, route_file, helper_file],
            [],
            importers_of,
            wildcard_edges,
        )

        assert dead_files == []

    @pytest.mark.parametrize(
        "patterns",
        [
            "'./routes/*.ts', '!./routes/ignored.ts'",
            "'!./routes/ignored.ts', './routes/*.ts'",
            "'./routes/*.ts', '!./routes/ignored*.ts'",
        ],
    )
    def test_import_meta_glob_subtracts_negative_patterns(self, tmp_path, patterns):
        entry = tmp_path / "main.ts"
        chosen = tmp_path / "routes" / "chosen.ts"
        ignored = tmp_path / "routes" / "ignored.ts"
        chosen.parent.mkdir()
        entry.write_text(
            f"const routes = import.meta.glob([{patterns}], {{ eager: true }});",
            encoding="utf-8",
        )
        chosen.write_text("export const chosen = true;", encoding="utf-8")
        ignored.write_text("export const ignored = true;", encoding="utf-8")

        raw_imports = scan_typescript_file(str(entry))[12]
        assert [edge["source"] for edge in raw_imports] == ["./routes/chosen.ts"]

    @pytest.mark.parametrize(
        "patterns, options",
        [
            ("'./routes/*.ts', '!./routes/ignored.ts', otherPatterns", ""),
            ("'./routes/*.ts', '!./routes/ignored.ts'", ", { base: './other' }"),
            ("'./routes/*.ts', '!./routes/[i]gnored.ts'", ""),
        ],
    )
    def test_import_meta_glob_keeps_matches_if_exclusion_is_uncertain(
        self, tmp_path, patterns, options
    ):
        entry = tmp_path / "main.ts"
        ignored = tmp_path / "routes" / "ignored.ts"
        ignored.parent.mkdir()
        entry.write_text(
            f"const routes = import.meta.glob([{patterns}]{options});",
            encoding="utf-8",
        )
        ignored.write_text("export const route = true;", encoding="utf-8")

        raw_imports = scan_typescript_file(str(entry))[12]
        assert [edge["source"] for edge in raw_imports] == ["./routes/ignored.ts"]

    def test_import_meta_glob_exclusion_only_removes_the_matching_symlink_spelling(
        self, tmp_path
    ):
        entry = tmp_path / "main.ts"
        target = tmp_path / "routes" / "target.ts"
        alias = tmp_path / "routes" / "alias.ts"
        target.parent.mkdir()
        target.write_text("export const route = true;", encoding="utf-8")
        try:
            alias.symlink_to(target)
        except OSError:
            pytest.skip("symlink creation unavailable")
        entry.write_text(
            "const routes = import.meta.glob(['./routes/*.ts', '!./routes/alias.ts']);",
            encoding="utf-8",
        )

        raw_imports = scan_typescript_file(str(entry))[12]
        assert [edge["source"] for edge in raw_imports] == ["./routes/target.ts"]

    def test_import_meta_glob_uses_the_literal_vite_project_root(self, tmp_path):
        app = tmp_path / "web"
        entry = app / "src" / "main.ts"
        chosen = app / "routes" / "chosen.ts"
        ignored = app / "routes" / "ignored.ts"
        outside = tmp_path / "routes" / "other.ts"
        for file in (entry, chosen, outside):
            file.parent.mkdir(parents=True)
        (tmp_path / "package.json").write_text(
            '{"scripts":{"dev":"vite web"}}', encoding="utf-8"
        )
        (app / "index.html").write_text(
            '<script type="module" src="/src/main.ts"></script>', encoding="utf-8"
        )
        entry.write_text(
            "import.meta.glob(['/src/*.ts', '/routes/*.ts', '!/routes/ignored.ts']);",
            encoding="utf-8",
        )
        for file in (chosen, ignored, outside):
            file.write_text("export const route = true;", encoding="utf-8")

        raw_imports = scan_typescript_file(str(entry), project_root=tmp_path)[12]
        assert [edge["source"] for edge in raw_imports] == ["../routes/chosen.ts"]

    @pytest.mark.parametrize("command", ["serve", "vite build", "vite web"])
    def test_import_meta_glob_declines_unproven_vite_roots(self, tmp_path, command):
        app = tmp_path / "build"
        entry = app / "src" / "main.ts"
        route = app / "routes" / "route.ts"
        entry.parent.mkdir(parents=True)
        route.parent.mkdir(parents=True)
        (tmp_path / "package.json").write_text(
            f'{{"scripts":{{"dev":"{command}"}}}}', encoding="utf-8"
        )
        (app / "index.html").write_text(
            '<script type="module" src="/src/main.ts"></script>', encoding="utf-8"
        )
        entry.write_text("import.meta.glob('/routes/*.ts');", encoding="utf-8")
        route.write_text("export const route = true;", encoding="utf-8")

        assert _globbed_files(entry, [entry, route], project_root=tmp_path) == []

    def test_import_meta_glob_ignores_absolute_outside_file_root(self, tmp_path):
        app_file = tmp_path / "src" / "main.ts"
        outside_file = tmp_path / "outside" / "leak.ts"

        app_file.parent.mkdir(parents=True, exist_ok=True)
        outside_file.parent.mkdir(parents=True, exist_ok=True)
        outside_file.write_text("export const leak = true;\n", encoding="utf-8")
        app_file.write_text(
            f"const routes = import.meta.glob('{outside_file.parent}/**/*.ts');\n",
            encoding="utf-8",
        )

        assert _globbed_files(app_file, [app_file, outside_file]) == []

    def test_import_meta_glob_ignores_parent_traversal(self, tmp_path):
        app_file = tmp_path / "src" / "main.ts"
        outside_file = tmp_path / "outside" / "leak.ts"

        app_file.parent.mkdir(parents=True, exist_ok=True)
        outside_file.parent.mkdir(parents=True, exist_ok=True)
        outside_file.write_text("export const leak = true;\n", encoding="utf-8")
        app_file.write_text(
            "const routes = import.meta.glob('../outside/**/*.ts');\n",
            encoding="utf-8",
        )

        assert _globbed_files(app_file, [app_file]) == []

    def test_vitest_config_root_cannot_escape_project_root(self, tmp_path):
        project_root = tmp_path / "project"
        outside_file = tmp_path / "outside" / "checks" / "login.ts"
        vitest_config = project_root / "vitest.config.ts"

        project_root.mkdir(parents=True, exist_ok=True)
        outside_file.parent.mkdir(parents=True, exist_ok=True)
        outside_file.write_text("export const leak = true;\n", encoding="utf-8")
        vitest_config.write_text(
            f"""
import {{ defineConfig }} from "vitest/config";

export default defineConfig({{
  root: "{outside_file.parent.parent}",
  test: {{
    include: ["**/*.ts"],
  }},
}});
""",
            encoding="utf-8",
        )

        entries = _discover_vitest_config_entries(
            str(vitest_config),
            {str(outside_file.resolve())},
            str(project_root),
        )

        assert entries == set()


class TestTypeScriptUnusedExports:
    def test_package_json_entrypoint_export_is_not_flagged(self, tmp_path):
        public_api = tmp_path / "packages" / "ui" / "src" / "public-api.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","workspaces":["packages/*"]}', encoding="utf-8"
        )
        (tmp_path / "packages" / "ui").mkdir(parents=True, exist_ok=True)
        (tmp_path / "packages" / "ui" / "package.json").write_text(
            '{"name":"@repo/ui","exports":"./src/public-api.ts"}', encoding="utf-8"
        )
        public_api.parent.mkdir(parents=True, exist_ok=True)
        public_api.write_text(
            "export function makeLabel(value: string) { return value.trim(); }\n",
            encoding="utf-8",
        )

        inventory = discover_workspace_inventory(tmp_path)
        defn = _make_def("makeLabel", "function", str(public_api), exported=True)
        defn.references = 1
        defn.is_exported = False

        findings = find_unused_ts_exports(
            [defn],
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert findings == []

    def test_package_json_out_entrypoint_export_is_not_flagged(self, tmp_path):
        extension_file = tmp_path / "src" / "extension.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"vscode-ext","main":"./out/extension.js"}',
            encoding="utf-8",
        )
        extension_file.parent.mkdir(parents=True, exist_ok=True)
        extension_file.write_text(
            "export function activate() { return true; }\n", encoding="utf-8"
        )

        defn = _make_def("activate", "function", str(extension_file), exported=True)
        defn.references = 1
        defn.is_exported = False

        findings = find_unused_ts_exports(
            [defn],
            {},
            project_root=str(extension_file.parent),
            workspace_inventory=None,
        )

        assert findings == []

    def test_package_json_script_entry_export_is_not_flagged(self, tmp_path):
        cli_file = tmp_path / "src" / "cli.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","scripts":{"dev":"tsx src/cli.ts"}}',
            encoding="utf-8",
        )
        cli_file.parent.mkdir(parents=True, exist_ok=True)
        cli_file.write_text(
            "export function run() { return true; }\n", encoding="utf-8"
        )

        inventory = discover_workspace_inventory(tmp_path)
        defn = _make_def("run", "function", str(cli_file), exported=True)
        defn.references = 1
        defn.is_exported = False

        findings = find_unused_ts_exports(
            [defn],
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert findings == []

    def test_default_cli_mts_export_is_not_flagged(self, tmp_path):
        cli_file = tmp_path / "src" / "cli.mts"

        cli_file.parent.mkdir(parents=True, exist_ok=True)
        cli_file.write_text(
            "export function runCli() { return true; }\n", encoding="utf-8"
        )

        defn = _make_def("runCli", "function", str(cli_file), exported=True)
        defn.references = 1
        defn.is_exported = False

        findings = find_unused_ts_exports(
            [defn],
            {},
            files=[str(cli_file)],
        )

        assert findings == []

    def test_vite_config_entry_export_is_not_flagged(self, tmp_path):
        vite_config = tmp_path / "vite.config.ts"
        entry_file = tmp_path / "src" / "library-entry.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root"}',
            encoding="utf-8",
        )
        entry_file.parent.mkdir(parents=True, exist_ok=True)
        vite_config.write_text(
            """
import { defineConfig } from "vite";

export default defineConfig({
  build: {
    lib: {
      entry: "src/library-entry.ts",
    },
  },
});
""",
            encoding="utf-8",
        )
        entry_file.write_text(
            "export function buildLibrary() { return true; }\n",
            encoding="utf-8",
        )

        inventory = discover_workspace_inventory(tmp_path)
        defn = _make_def("buildLibrary", "function", str(entry_file), exported=True)
        defn.references = 1
        defn.is_exported = False

        findings = find_unused_ts_exports(
            [defn],
            {},
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert findings == []

    def test_vitest_root_export_is_still_flagged_as_dev_only(self, tmp_path):
        vitest_config = tmp_path / "tooling" / "vitest.workspace.ts"
        check_file = tmp_path / "checks" / "login.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","scripts":{"test":"vitest --config tooling/vitest.workspace.ts"}}',
            encoding="utf-8",
        )
        vitest_config.parent.mkdir(parents=True, exist_ok=True)
        check_file.parent.mkdir(parents=True, exist_ok=True)
        vitest_config.write_text(
            """
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["checks/**/*.ts"],
  },
});
""",
            encoding="utf-8",
        )
        check_file.write_text(
            "export function runCheck() { return true; }\n", encoding="utf-8"
        )

        inventory = discover_workspace_inventory(tmp_path)
        defn = _make_def("runCheck", "function", str(check_file), exported=True)
        defn.references = 1
        defn.is_exported = False

        findings = find_unused_ts_exports(
            [defn],
            {},
            files=[str(vitest_config), str(check_file)],
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert len(findings) == 1
        assert findings[0]["name"] == "runCheck"

    def test_playwright_root_export_is_still_flagged_as_dev_only(self, tmp_path):
        playwright_config = tmp_path / "tooling" / "playwright.e2e.ts"
        test_file = tmp_path / "browser" / "login.ts"

        (tmp_path / "package.json").write_text(
            '{"name":"@repo/root","scripts":{"e2e":"playwright test --config tooling/playwright.e2e.ts"}}',
            encoding="utf-8",
        )
        playwright_config.parent.mkdir(parents=True, exist_ok=True)
        test_file.parent.mkdir(parents=True, exist_ok=True)
        playwright_config.write_text(
            """
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "../browser",
});
""",
            encoding="utf-8",
        )
        test_file.write_text(
            "export function runBrowserTest() { return true; }\n",
            encoding="utf-8",
        )

        inventory = discover_workspace_inventory(tmp_path)
        defn = _make_def("runBrowserTest", "function", str(test_file), exported=True)
        defn.references = 1
        defn.is_exported = False

        findings = find_unused_ts_exports(
            [defn],
            {},
            files=[str(playwright_config), str(test_file)],
            project_root=str(tmp_path),
            workspace_inventory=inventory,
        )

        assert len(findings) == 1
        assert findings[0]["name"] == "runBrowserTest"

    def test_dynamic_import_consumes_all_exports_for_unused_export_detection(
        self, tmp_path
    ):
        app_file = tmp_path / "src" / "main.ts"
        feature_file = tmp_path / "src" / "feature.ts"

        feature_file.parent.mkdir(parents=True, exist_ok=True)
        app_file.write_text(
            "async function load() { await import('./feature'); }\n", encoding="utf-8"
        )
        feature_file.write_text(
            "export function renderFeature() { return true; }\n", encoding="utf-8"
        )

        defn = _make_def("renderFeature", "function", str(feature_file), exported=True)
        defs = {f"{feature_file}:renderFeature": defn}

        consumed, _, _ = build_ts_import_graph(
            _scan_raw_imports(app_file, feature_file),
            defs,
        )

        assert "renderFeature" in consumed[str(feature_file)]
