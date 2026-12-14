from dataclasses import dataclass, replace
from textwrap import dedent
from types import SimpleNamespace

from skylos.visitors.languages.rust import (
    _bincode,
    _unsafe_request,
    project_security,
    scan_rust_file,
    sql,
)
from skylos.visitors.languages.rust._project_security_index import (
    index_project,
    resolve_caller_targets,
)
from skylos.visitors.languages.rust._security_bindings import State, Value, unwrap
from skylos.visitors.languages.rust.danger import _ScopeAttributes, _SecurityFlow
from skylos.visitors.languages.rust.project_model import build_project


def test_safe_request_byte_operations_do_not_report_d200(tmp_path):
    source = tmp_path / "src/lib.rs"
    source.parent.mkdir()
    source.write_text(
        dedent("""
        use axum::Json;

        pub fn validated(Json(bytes): Json<Vec<u8>>) -> Result<String, std::str::Utf8Error> {
            std::str::from_utf8(&bytes)?;
            Ok(unsafe { String::from_utf8_unchecked(bytes) })
        }

        pub fn matched(Json(bytes): Json<Vec<u8>>) -> Option<usize> {
            match core::str::from_utf8(&bytes) {
                Ok(_) => Some(unsafe { core::str::from_utf8_unchecked(&bytes) }.len()),
                Err(_) => None,
            }
        }

        pub fn known_text(Json(text): Json<String>) -> String {
            unsafe { String::from_utf8_unchecked(text.into_bytes()) }
        }

        pub fn numeric_value(Json(bytes): Json<[u8; 4]>) -> u32 {
            unsafe { std::mem::transmute::<[u8; 4], u32>(bytes) }
        }

        pub fn matching_slice(Json(bytes): Json<Vec<u8>>) -> usize {
            unsafe { std::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) }.len()
        }
    """),
        encoding="utf-8",
    )

    findings = scan_rust_file(str(source))[7]
    assert not [finding for finding in findings if finding["rule_id"] == "SKY-D200"]


def test_unproven_request_bytes_remain_reportable():
    assert _unsafe_request.finding(
        "core::str::from_utf8_unchecked",
        None,
        [Value(sources=frozenset({"request: abstract unit input"}))],
        State(),
        SimpleNamespace(argument_nodes=lambda node: [None]),
    )


def test_transmute_requires_a_proven_restricted_destination():
    def primitive(name):
        return SimpleNamespace(type="primitive_type", text=name.encode())

    types = SimpleNamespace(named_children=[primitive("u8"), primitive("bool")])
    state = State()
    assert _unsafe_request._restricted_bit_pattern(types, state)
    state.bind("bool", Value(api="local::Other"))
    assert not _unsafe_request._restricted_bit_pattern(types, state)


@dataclass(frozen=True)
class _Module:
    file: str


def test_helper_rounds_read_only_the_previous_snapshot(monkeypatch):
    def summarize(tree, path, text, siblings):
        effects = {
            entry for helper in siblings.helpers.values() for entry in helper[2][0]
        }
        return SimpleNamespace(http_returns={}, summaries={0: {0: effects}})

    monkeypatch.setattr(project_security, "analyze_security_flow", summarize)
    monkeypatch.setattr(project_security, "is_async_function", lambda node: False)
    ordered = [_Module(name) for name in "abcde"]
    targets = {
        caller: [
            SimpleNamespace(
                file=callee,
                api_path=callee,
                display_name=callee,
                node=SimpleNamespace(start_byte=0),
            )
        ]
        for caller, callee in zip(ordered, "bcdef")
    }
    project = SimpleNamespace(
        files={name: name for name in "abcdef"},
        source_tree=lambda path: None,
        source_bytes=lambda path: b"",
    )
    idx = SimpleNamespace(
        project=project, roots={caller: {} for caller in ordered}, reexport_aliases={}
    )

    types = SimpleNamespace(idx=idx, returned=lambda entry: None)
    results = []
    for sequence in (ordered, ordered[::-1]):
        summaries = {"f": ({}, {0: {0: {("SKY-D211", "abstract effect")}}})}
        callers = {caller: targets[caller] for caller in sequence}
        pending = project_security._one_helper_round(
            idx, callers, summaries, {}, types
        )
        assert {file for file, _, _ in pending} == {"e"}
        assert set(summaries) == {"f"}
        project_security._extend_helper_summaries(
            idx, callers, summaries, types
        )
        results.append(summaries)
    assert results[0] == results[1]
    assert set(results[0]) == {"c", "d", "e", "f"}


def test_inherent_method_index_requires_proven_identity_and_presence(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "method_precision"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text("pub mod worker;\npub mod caller;\n", encoding="utf-8")
    (src / "worker.rs").write_text(
        dedent("""
        pub struct Worker;
        impl Worker {
            #[inline]
            pub fn measure(&self) -> usize { 1 }

            #[cfg(feature = "alternate")]
            pub fn selected(&self) -> usize { 2 }
        }

        pub struct GenericWorker<T>(T);
        impl GenericWorker<u8> {
            pub fn measure(&self) -> usize { usize::from(self.0) }
        }
        impl GenericWorker<String> {
            pub fn measure(&self) -> usize { self.0.len() }
        }
    """),
        encoding="utf-8",
    )
    (src / "caller.rs").write_text(
        dedent("""
        use crate::worker::{GenericWorker, Worker};
        pub fn run(worker: &Worker, generic: &GenericWorker<u8>) -> usize {
            worker.measure() + generic.measure()
        }
    """),
        encoding="utf-8",
    )

    project = build_project(tmp_path, src.glob("*.rs"))
    idx = index_project(project, set(project.files.values()))
    targets = resolve_caller_targets(idx)
    caller_entries = {
        entry.display_name
        for module, entries in targets.items()
        if module.file.name == "caller.rs"
        for entry in entries
    }
    assert caller_entries == {"worker::Worker::measure"}


def test_public_glob_keeps_renamed_exports(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "reporting"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    src = tmp_path / "src"
    src.mkdir()
    sources = {
        "lib.rs": "mod surface; mod data; pub use surface::*;",
        "surface.rs": "pub use crate::data::measure as measure_units;",
        "data.rs": "pub fn measure() -> usize { 42 }",
        "main.rs": "fn main() { assert_eq!(reporting::measure_units(), 42); }",
    }
    for name, source in sources.items():
        (src / name).write_text(source)

    project = build_project(tmp_path, src.glob("*.rs"))
    index = index_project(project, set(project.files.values()))
    targets = resolve_caller_targets(index)
    entry, = [
        entry for caller, entries in targets.items() if caller.file.name == "main.rs"
        for entry in entries
    ]
    crate_prefix = entry.api_path.split("::", 1)[0]
    assert index.reexport_aliases[entry.item] == {
        f"{crate_prefix}::surface::measure_units",
        f"{crate_prefix}::measure_units",
    }


def test_postgres_prepared_query_retains_symbolic_sources():
    abstract_sql = Value(kind=sql.TEXT, sources=frozenset({"param#23#0"}))
    for crate in ("postgres", "tokio_postgres", "deadpool_postgres"):
        client = Value(kind=f"{crate}::Client")
        prepare = sql.postgres_method(client, "prepare", [abstract_sql])
        sync = crate == "postgres"
        assert (prepare.kind == sql.VALUE_FUTURE) is not sync
        statement = unwrap(prepare if sync else prepare.awaited)
        assert statement.sources == abstract_sql.sources
        query = sql.postgres_method(client, "query", [statement, Value()])
        assert query.kind.startswith(sql.EXECUTED if sync else sql.FUTURE)
        assert query.sources == abstract_sql.sources
        fixed = sql.postgres_method(client, "query", [Value(kind="string"), abstract_sql])
        assert fixed.sources == frozenset()


def test_bincode_consumption_limits_apply_to_stream_readers():
    state = State()
    reader = _ScopeAttributes(b"StringVec")
    args = [Value(sources=frozenset({"request: abstract unit input"}))]
    text = SimpleNamespace(type="type_identifier", start_byte=0, end_byte=6)
    collection = SimpleNamespace(type="generic_type", start_byte=6, end_byte=9)
    options = _bincode.constructor("bincode::options", [])
    literal = SimpleNamespace(type="integer_literal")
    bounded = _bincode.options_method(options, "with_limit", [Value()], [literal])
    unbounded = _bincode.options_method(bounded, "with_no_limit", [], [])
    text_types = SimpleNamespace(named_children=[text])
    collection_types = SimpleNamespace(named_children=[collection])

    assert not _bincode.needs_resource_limit(
        "deserialize", None, text_types, args, state=state, reader=reader,
    )
    assert not _bincode.needs_resource_limit(
        "deserialize_from", None, text_types, args, state=state, reader=reader, receiver=bounded,
    )
    assert _bincode.needs_resource_limit(
        "deserialize_from", None, text_types, args, state=state, reader=reader, receiver=unbounded,
    )
    assert _bincode.needs_resource_limit(
        "deserialize", None, collection_types, args, state=state, reader=reader, receiver=bounded,
    )


def test_async_tar_extract_checks_destination_when_polled():
    root = SimpleNamespace(named_children=[])
    flow = _SecurityFlow(root, "src/archive.rs", b"", siblings=object())
    state = State()
    node = SimpleNamespace(start_point=(0, 0))
    request = frozenset({"request: abstract unit input"})
    archive = Value(kind="tokio_tar::Archive", sources=request)
    destination = Value(kind="path", literal="scratch")
    clean = flow.method(node, None, archive, "unpack", [destination], state)
    flow.await_value(node, clean, state)
    assert flow.findings == []

    unproven = replace(destination, literal=None, sources=request)
    pending = flow.method(node, None, archive, "unpack", [unproven], state)
    assert flow.findings == []
    flow.await_value(node, pending, state)
    assert [(row["rule_id"], row["line"]) for row in flow.findings] == [("SKY-D215", 1)]
