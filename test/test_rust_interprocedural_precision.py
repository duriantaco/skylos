from dataclasses import dataclass
from textwrap import dedent
from types import SimpleNamespace

from skylos.visitors.languages.rust import (
    _unsafe_request,
    project_security,
    scan_rust_file,
)
from skylos.visitors.languages.rust._project_security_index import (
    index_project,
    resolve_caller_targets,
)
from skylos.visitors.languages.rust._security_bindings import State, Value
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


def test_second_hop_reads_only_direct_summaries(monkeypatch):
    def summarize(tree, path, text, siblings):
        effects = {
            entry for helper in siblings.helpers.values() for entry in helper[2][0]
        }
        return SimpleNamespace(http_returns={}, summaries={0: {0: effects}})

    monkeypatch.setattr(project_security, "analyze_security_flow", summarize)
    monkeypatch.setattr(project_security, "is_async_function", lambda node: False)
    ordered = [_Module(name) for name in "abc"]
    targets = {
        caller: [
            SimpleNamespace(
                file=callee,
                api_path=callee,
                display_name=callee,
                node=SimpleNamespace(start_byte=0),
            )
        ]
        for caller, callee in zip(ordered, "bcd")
    }
    project = SimpleNamespace(
        files={name: name for name in "abcd"},
        source_tree=lambda path: SimpleNamespace(text=b""),
    )
    idx = SimpleNamespace(project=project, roots={caller: {} for caller in ordered})

    results = []
    for sequence in (ordered, ordered[::-1]):
        summaries = {"d": ({}, {0: {0: {("SKY-D211", "abstract effect")}}})}
        project_security._propagate_second_hop(
            idx, {caller: targets[caller] for caller in sequence}, summaries
        )
        results.append(summaries)
    assert results[0] == results[1]
    assert set(results[0]) == {"c", "d"}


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
