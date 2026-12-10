from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.rules.sca.polyglot_reachability import enrich_polyglot_reachability


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def test_go_vta_unknown_survives_coarse_module_fallback(tmp_path, monkeypatch):
    from skylos.rules.sca import go_vta_reachability

    _write_files(tmp_path, {"go.mod": "module example.com/app\n\ngo 1.22\n"})
    finding = {
        "rule_id": "SKY-SCA-GO-2026-0001",
        "metadata": {
            "ecosystem": "Go",
            "package_name": "example.com/library",
            "affected_symbols": ["Read"],
        },
    }
    monkeypatch.setattr(
        go_vta_reachability,
        "_run_skylos_go_reachability",
        lambda _root, _targets: [{"tier": "unknown", "reason": "Incomplete graph"}],
    )
    enrich_polyglot_reachability([finding], tmp_path)
    assert finding["metadata"]["reachability_verdict"] == "inconclusive"
    assert finding["metadata"]["reachability_reason"] == "Incomplete graph"


def test_go_vta_package_wide_advisory_stays_inconclusive(tmp_path, monkeypatch):
    from skylos.rules.sca import go_vta_reachability
    from skylos.rules.sca.advisory_metadata import _affected_imports

    _write_files(tmp_path, {"go.mod": "module example.com/app\n\ngo 1.22\n"})
    imports = [
        {"path": "example.com/library", "symbols": ["Read"]},
        {"path": "example.com/library/sub"},
    ]
    finding = {
        "metadata": {
            "package_name": "example.com/library",
            "affected_imports": _affected_imports(
                [{"ecosystem_specific": {"imports": imports}}]
            ),
        },
    }

    def evidence(_root, targets):
        assert targets == [
            {"package": "example.com/library", "symbols": ["Read"]},
            {"package": "example.com/library/sub", "symbols": []},
        ]
        return [{"tier": "unreachable"}, {"tier": "unknown"}]

    monkeypatch.setattr(go_vta_reachability, "_run_skylos_go_reachability", evidence)
    assert go_vta_reachability.enrich_go_vta_reachability([finding], tmp_path) == {0}
    assert finding["metadata"]["reachability_verdict"] == "inconclusive"


def test_go_vta_dead_interface_impl_caught_and_live_preserved(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "go.mod": "module example.com/vtae2e\n\ngo 1.22\n",
            "main.go": """package main

type Worker interface {
	Work() int
}

type liveWorker struct{}
func (*liveWorker) Work() int { return 1 }

type deadWorker struct{}
func (*deadWorker) Work() int { return 2 }

func makeWorker() Worker { return &liveWorker{} }

func main() {
	d := &deadWorker{}
	_ = d
	w := makeWorker()
	_ = w.Work()
}
""",
        },
    )
    report = json.loads(analyze(str(tmp_path), enable_danger=False, enable_quality=False))
    dead_names = {item["name"] for item in report.get("unused_functions", [])}
    assert "deadWorker.Work" in dead_names
    assert "liveWorker.Work" not in dead_names


def test_go_vta_taint_interface_and_safe_sibling(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "go.mod": "module example.com/vtataint\n\ngo 1.22\n",
            "main.go": """package main

import (
	"net/http"
)

type Fetcher interface {
	Fetch(url string)
}

type safeFetcher struct{}
func (*safeFetcher) Fetch(url string) {
	_, _ = http.Get("https://api.example.com/static")
}

type deadUnsafeFetcher struct{}
func (*deadUnsafeFetcher) Fetch(url string) {
	_, _ = http.Get(url)
}

func handler(w http.ResponseWriter, r *http.Request) {
	var f Fetcher = &safeFetcher{}
	f.Fetch(r.URL.Query().Get("u"))
}
""",
        },
    )
    report = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    ssrf = [d for d in report.get("danger", []) if d.get("rule_id") == "SKY-D216"]
    assert not ssrf, f"VTA should not taint dead unsafe sibling: {ssrf}"


def test_go_vta_taint_interface_reaches_unsafe_impl(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "go.mod": "module example.com/vtataint2\n\ngo 1.22\n",
            "main.go": """package main

import (
	"net/http"
)

type Fetcher interface {
	Fetch(url string)
}

type liveUnsafeFetcher struct{}
func (*liveUnsafeFetcher) Fetch(url string) {
	_, _ = http.Get(url)
}

func makeFetcher() Fetcher { return &liveUnsafeFetcher{} }

func handler(w http.ResponseWriter, r *http.Request) {
	f := makeFetcher()
	f.Fetch(r.URL.Query().Get("u"))
}
""",
        },
    )
    report = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    ssrf = [d for d in report.get("danger", []) if d.get("rule_id") == "SKY-D216"]
    assert ssrf, f"VTA should propagate request taint through interface dispatch to liveUnsafeFetcher: {report.get('danger')}"


def test_go_vta_sca_symbol_reachability_upgrades_polyglot(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "go.mod": """module example.com/scaapp

go 1.22

require example.com/vulnpkg v0.1.0

replace example.com/vulnpkg => ./deps/vulnpkg
""",
            "deps/vulnpkg/go.mod": "module example.com/vulnpkg\n\ngo 1.22\n",
            "deps/vulnpkg/pkg.go": """package vulnpkg

func BadFunc(x string) string { return x }
func SafeFunc(x string) string { return x }
""",
            "main.go": """package main

import "example.com/vulnpkg"

func deadCaller() string {
	return vulnpkg.BadFunc("dead")
}

func main() {
	_ = vulnpkg.SafeFunc("live")
}
""",
        },
    )
    findings = [
        {
            "rule_id": "SKY-SCA-GO-2026-0001",
            "metadata": {
                "ecosystem": "Go",
                "package_name": "example.com/vulnpkg",
                "affected_symbols": ["BadFunc"],
            },
        },
        {
            "rule_id": "SKY-SCA-GO-2026-0002",
            "metadata": {
                "ecosystem": "Go",
                "package_name": "example.com/vulnpkg",
                "affected_symbols": ["SafeFunc"],
            },
        },
    ]
    enrich_polyglot_reachability(findings, tmp_path)
    assert findings[0]["metadata"]["reachability_tier"] == "unreachable"
    assert findings[0]["metadata"]["reachability_verdict"] == "unreachable_static"
    assert findings[1]["metadata"]["reachability_tier"] == "used"
    assert findings[1]["metadata"]["reachability_verdict"] == "reachable"


def test_go_vta_embedded_iface_and_handlerfunc_sca(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "go.mod": """module example.com/embapp

go 1.22

require example.com/vulnpkg v0.1.0

replace example.com/vulnpkg => ./deps/vulnpkg
""",
            "deps/vulnpkg/go.mod": "module example.com/vulnpkg\n\ngo 1.22\n",
            "deps/vulnpkg/pkg.go": """package vulnpkg

func Parse(s string) string { return s }
""",
            "main.go": """package main

import (
	"net/http"

	"example.com/vulnpkg"
)

type Runner interface {
	Run(x string)
}

type liveImpl struct{}
func (*liveImpl) Run(x string) {
	_, _ = http.Get(x)
}

type deadImpl struct{}
func (*deadImpl) Run(x string) {
	_, _ = http.Get(x)
}

type Wrapper struct {
	Runner
}

func webHandler(w http.ResponseWriter, r *http.Request) {
	_ = vulnpkg.Parse(r.URL.Query().Get("x"))
	wrap := Wrapper{Runner: &liveImpl{}}
	wrap.Run(r.URL.Query().Get("u"))
}

func main() {
	_ = &deadImpl{}
	http.Handle("/", http.HandlerFunc(webHandler))
}
""",
        },
    )
    rep = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    dead_names = {item["name"] for item in rep.get("unused_functions", [])}
    assert "deadImpl.Run" in dead_names
    assert "liveImpl.Run" not in dead_names
    ssrf = [d for d in rep.get("danger", []) if d.get("rule_id") == "SKY-D216"]
    assert ssrf, f"embedded interface dispatch must reach liveImpl.Run SSRF: {rep.get('danger')}"

    sca_findings = [
        {
            "rule_id": "SKY-SCA-GO-2026-0009",
            "metadata": {
                "ecosystem": "Go",
                "package_name": "example.com/vulnpkg",
                "affected_symbols": ["Parse"],
            },
        }
    ]
    enrich_polyglot_reachability(sca_findings, tmp_path)
    assert sca_findings[0]["metadata"]["reachability_tier"] == "used"
    assert sca_findings[0]["metadata"]["reachability_verdict"] == "reachable"


def test_go_vta_escaped_stdlib_handler_dead_sibling_and_chained_sca(tmp_path: Path):
    vta_dir = tmp_path / "vta_handler"
    _write_files(
        vta_dir,
        {
            "go.mod": "module example.com/vtahandler\n\ngo 1.22\n",
            "main.go": """package main

import "net/http"

type safeHandler struct{}

func (*safeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = http.Get("https://api.example.com/ok")
}

type deadUnsafeHandler struct{}

func (*deadUnsafeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = http.Get(r.URL.Query().Get("u"))
}

func main() {
	http.Handle("/api", &safeHandler{})
}
""",
        },
    )
    rep = json.loads(analyze(str(vta_dir), enable_danger=True, enable_quality=False))
    ssrf = [d for d in rep.get("danger", []) if d.get("rule_id") == "SKY-D216"]
    assert not ssrf, f"deadUnsafeHandler.ServeHTTP must be suppressed when only safeHandler escapes: {ssrf}"

    sca_dir = tmp_path / "sca_chain"
    _write_files(
        sca_dir,
        {
            "go.mod": "module example.com/scachain\n\ngo 1.22\n\nrequire github.com/example/remotevuln v1.0.0\n",
            "main.go": """package main

import "github.com/example/remotevuln"

type Service struct {
	cli *remotevuln.Client
}

func (s *Service) Run() {
	_ = s.cli.BadFieldMethod()
	_ = remotevuln.New().WithTimeout(5).BadChained()
}

func main() {
	(&Service{}).Run()
}
""",
        },
    )
    findings = [
        {
            "rule_id": "SKY-SCA-GO-2026-0010",
            "metadata": {
                "ecosystem": "Go",
                "package_name": "github.com/example/remotevuln",
                "affected_symbols": ["Client.BadFieldMethod"],
            },
        },
        {
            "rule_id": "SKY-SCA-GO-2026-0011",
            "metadata": {
                "ecosystem": "Go",
                "package_name": "github.com/example/remotevuln",
                "affected_symbols": ["Client.BadChained"],
            },
        },
    ]
    enrich_polyglot_reachability(findings, sca_dir)
    assert findings[0]["metadata"]["reachability_tier"] == "used"
    assert findings[1]["metadata"]["reachability_tier"] == "used"
