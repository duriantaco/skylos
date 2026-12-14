"""Request text that a C# controller hands to a method in another file.

Each case is an action body, the members of the service and more files.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skylos.scale.parallel_static import _csharp_route_facts
from skylos.visitors.languages.csharp import request_flow
from skylos.visitors.languages.csharp.danger import scan_danger

PROJECT = """<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
"""
CONTROLLER = """using System; using System.IO; using System.Net.Http; using Microsoft.AspNetCore.Mvc; using App.Services;
namespace App.Controllers;
[ApiController] [Route("x")]
public class FilesController : ControllerBase {
  private readonly IFiles _files; private readonly Options _options;
  public FilesController(IFiles files) { _files = files; }
  [HttpGet] public IActionResult Get(string name, int id, IFormFile upload, Model model) { %s return Ok(); }
}
"""
SERVICE = """using System; using System.IO; using System.Net.Http; using System.Diagnostics; using Microsoft.Data.SqlClient;
namespace App.Services;
public interface IFiles { string Read(string path); }
public class Files : IFiles {
  private readonly HttpClient _http = new(); private readonly Db _db; private readonly string _root;
  %s
}
"""


def _findings(root: Path, files: dict[str, str], *only: str) -> list[tuple[str, str]]:
    """(rule, severity) of every finding in ``only``, or outside the controller."""
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    sources = sorted(root.rglob("*.cs"))
    facts = _csharp_route_facts(sources, root, True)
    return [
        (finding["rule_id"], finding["severity"])
        for path in sources
        if (path.name in only if only else path.name != "FilesController.cs")
        for finding in scan_danger(
            str(path),
            path.read_text(encoding="utf-8"),
            route_facts=facts.get(str(path)),
        )
    ]


def _findings_outside_controller(root: Path, case: tuple) -> list[tuple[str, str]]:
    action, members, *more = case
    files = {
        "App.csproj": PROJECT,
        "Controllers/FilesController.cs": CONTROLLER.replace("%s", action),
        "Services/Files.cs": SERVICE.replace("%s", members),
    }
    files.update(more[0] if more else {})
    return _findings(root, files)


REPORTED = {
    "path": (
        "SKY-D215",
        (
            "var r = _files.Read(name);",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "path join": (
        "SKY-D215",
        (
            "var r = _files.Read(name);",
            "public string Read(string path) { var full = Path.Combine(_root, path); return File.ReadAllText(full); }",
        ),
    ),
    "await": (
        "SKY-D215",
        (
            "var r = await _files.ReadAsync(name);",
            "public async Task<string> ReadAsync(string path, CancellationToken ct = default) { return await File.ReadAllTextAsync(path, ct); }",
        ),
    ),
    "command": (
        "SKY-D212",
        (
            "_files.Run(name);",
            """public void Run(string a) { Process.Start("sh", "-c " + a); }""",
        ),
    ),
    "command init": (
        "SKY-D212",
        (
            "_files.Run(name);",
            """public void Run(string a) { var p = new ProcessStartInfo { FileName = "sh", Arguments = $"-c {a}" }; Process.Start(p); }""",
        ),
    ),
    "ssrf": (
        "SKY-D216",
        (
            "_files.Fetch(name);",
            "public Task<string> Fetch(string url) => _http.GetStringAsync(url);",
        ),
    ),
    "sql raw": (
        "SKY-D211",
        (
            "_files.Query(name);",
            "public void Query(string sql) { var c = new SqlCommand(sql, _c); }",
        ),
    ),
    "static helper": (
        "SKY-D215",
        (
            "FileTool.Load(name);",
            "x",
            {
                "Services/FileTool.cs": """using System.IO;
namespace App.Services;
public static class FileTool { public static string Load(string p) => File.ReadAllText(p); }"""
            },
        ),
    ),
    "new object": (
        "SKY-D215",
        (
            "new FileTool().Load(name);",
            "x",
            {
                "Services/FileTool.cs": """using System.IO;
namespace App.Services;
public class FileTool { public string Load(string p) => File.ReadAllText(p); }"""
            },
        ),
    ),
    "constructor": (
        "SKY-D215",
        (
            "var t = new FileTool(name);",
            "x",
            {
                "Services/FileTool.cs": """using System.IO;
namespace App.Services;
public class FileTool { public FileTool(string p) { File.Delete(p); } }"""
            },
        ),
    ),
    "two hops": (
        "SKY-D215",
        (
            "_files.Read(name);",
            "private readonly IStore _store; public string Read(string path) { return _store.Get(path.Trim()); }",
            {
                "Services/Store.cs": """using System.IO;
namespace App.Services;
public interface IStore { string Get(string p); }
public class Store : IStore { public string Get(string p) => File.ReadAllText("/srv/" + p); }"""
            },
        ),
    ),
    "in file hop": (
        "SKY-D215",
        (
            "_files.Read(name);",
            "public string Read(string path) { return Inner(path); } private string Inner(string p) { return File.ReadAllText(p); }",
        ),
    ),
    "upload name": (
        "SKY-D215",
        (
            "_files.Save(upload);",
            "public void Save(IFormFile file) { using var s = new FileStream(Path.Combine(_root, file.FileName), FileMode.Create); }",
        ),
    ),
    "dto member": (
        "SKY-D215",
        (
            "_files.Read(model.Path);",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "request query": (
        "SKY-D215",
        (
            """_files.Read(Request.Query["p"].ToString());""",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "named args": (
        "SKY-D215",
        (
            "_files.Copy(overwrite: true, path: name);",
            "public void Copy(string path, bool overwrite) { File.Delete(path); }",
        ),
    ),
    "base class method": (
        "SKY-D215",
        (
            "_files.Read(name);",
            "x",
            {
                "Services/Files.cs": """namespace App.Services;
public interface IFiles { string Read(string p); }
public class Files : FilesBase, IFiles { }""",
                "Services/FilesBase.cs": """using System.IO;
namespace App.Services;
public abstract class FilesBase { public string Read(string p) { return File.ReadAllText(p); } }""",
            },
        ),
    ),
    "partial": (
        "SKY-D215",
        (
            "_files.Read(name);",
            "x",
            {
                "Services/Files.cs": """namespace App.Services;
public interface IFiles { string Read(string p); }
public partial class Files : IFiles { }""",
                "Services/Files.Read.cs": """using System.IO;
namespace App.Services;
public partial class Files { public string Read(string p) { return File.ReadAllText(p); } }""",
            },
        ),
    ),
    "check only logs": (
        "SKY-D215",
        (
            "var r = _files.Read(name);",
            """public string Read(string path) { if (path.Contains("..")) Log(path); return File.ReadAllText(path); }""",
        ),
    ),
    "minimal api": (
        "SKY-D215",
        (
            "x",
            "public string Read(string path) { return File.ReadAllText(path); }",
            {
                "Program.cs": """using App.Services;
var app = WebApplication.CreateBuilder(args).Build();
app.MapGet("/f", (string name, IFiles files) => files.Read(name));
app.Run();"""
            },
        ),
    ),
    "two implementations": (
        "SKY-D215",
        (
            "var r = _files.Read(name);",
            "public string Read(string path) { return File.ReadAllText(path); }",
            {
                "Services/Other.cs": """namespace App.Services;
public class Other : IFiles { public string Read(string p) => ""; }"""
            },
        ),
    ),
    "overload exact": (
        "SKY-D215",
        (
            "_files.Read(name);",
            """public string Read(string path, bool x = false) { return ""; } public string Read(string path) { return File.ReadAllText(path); }""",
        ),
    ),
    "reassigned in a branch": (
        "SKY-D215",
        (
            """var p = "a.txt"; if (id > 3) { p = name; } _files.Read(p);""",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "safe then overwritten": (
        "SKY-D215",
        (
            """var p = "a.txt"; p = name; _files.Read(p);""",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "allow list on one branch": (
        "SKY-D215",
        (
            """if (id > 3) { if (name != "a") return BadRequest(); } _files.Read(name);""",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "check after the call": (
        "SKY-D215",
        (
            """_files.Read(name); if (name != "a") return BadRequest();""",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "check in a lambda": (
        "SKY-D215",
        (
            """Action f = () => { if (name != "a") throw new Exception(); }; _files.Read(name);""",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "null conditional": (
        "SKY-D215",
        (
            "_files?.Read(name);",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "this": (
        "SKY-D215",
        (
            "this._files.Read(name);",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "configure await": (
        "SKY-D215",
        (
            "await _files.ReadAsync(name).ConfigureAwait(false);",
            "public Task<string> ReadAsync(string path) => File.ReadAllTextAsync(path);",
        ),
    ),
    "local service": (
        "SKY-D215",
        (
            "var tool = new Files(); tool.Read(name);",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "from services": (
        "SKY-D215",
        (
            "x",
            "public string Read(string path) { return File.ReadAllText(path); }",
            {
                "Controllers/B.cs": """using App.Services; using Microsoft.AspNetCore.Mvc;
namespace App.Controllers;
public class BController : ControllerBase { [HttpGet] public string Get([FromServices] IFiles files, string name) => files.Read(name); }"""
            },
        ),
    ),
    "primary constructor": (
        "SKY-D215",
        (
            "x",
            "public string Read(string path) { return File.ReadAllText(path); }",
            {
                "Controllers/B.cs": """using App.Services; using Microsoft.AspNetCore.Mvc;
namespace App.Controllers;
public class BController(IFiles files) : ControllerBase { [HttpGet] public string Get(string name) => files.Read(name); }"""
            },
        ),
    ),
    "page handler": (
        "SKY-D215",
        (
            "x",
            "public string Read(string path) { return File.ReadAllText(path); }",
            {
                "Pages/B.cs": """using App.Services; using Microsoft.AspNetCore.Mvc.RazorPages;
namespace App.Pages;
public class BModel : PageModel { private readonly IFiles _files; public void OnGet(string name) { _files.Read(name); } }"""
            },
        ),
    ),
    "list": (
        "SKY-D215",
        (
            "foreach (var one in names) { _files.Read(one); }",
            "public string Read(string path) { return File.ReadAllText(path); }",
            {
                "Controllers/FilesController.cs": """using System; using System.IO; using System.Net.Http; using Microsoft.AspNetCore.Mvc; using App.Services;
namespace App.Controllers;
[ApiController] [Route("x")]
public class FilesController : ControllerBase {
  private readonly IFiles _files; private readonly Options _options;
  public FilesController(IFiles files) { _files = files; }
  [HttpGet] public IActionResult Get(string name, string[] names, int id, IFormFile upload, Model model) { foreach (var one in names) { _files.Read(one); } return Ok(); }
}
"""
            },
        ),
    ),
    "list parameter": (
        "SKY-D215",
        (
            "x",
            "public void All(IEnumerable<string> paths) { foreach (var p in paths) { File.Delete(p); } }",
            {
                "Controllers/FilesController.cs": """using System; using System.IO; using System.Net.Http; using Microsoft.AspNetCore.Mvc; using App.Services;
namespace App.Controllers;
[ApiController] [Route("x")]
public class FilesController : ControllerBase {
  private readonly IFiles _files; private readonly Options _options;
  public FilesController(IFiles files) { _files = files; }
  [HttpGet] public IActionResult Get(string name, List<string> names, int id, IFormFile upload, Model model) { ((Files)_files).All(names); var f = new Files(); f.All(names); return Ok(); }
}
"""
            },
        ),
    ),
    "callee overwrites on a branch": (
        "SKY-D215",
        (
            "_files.Read(name);",
            """public string Read(string path) { if (path == null) { path = "a"; } return File.ReadAllText(path); }""",
        ),
    ),
    "callee checks another value": (
        "SKY-D215",
        (
            "_files.Read(name);",
            """public string Read(string path) { var other = "a"; if (other != "a") return ""; return File.ReadAllText(path); }""",
        ),
    ),
    "callee prefix only": (
        "SKY-D215",
        (
            "_files.Read(name);",
            """public string Read(string path) { var full = Path.GetFullPath(Path.Combine("/srv/files", path)); if (!full.StartsWith("/srv/files")) throw new Exception(); return File.ReadAllText(full); }""",
        ),
    ),
    "lambda caller": (
        "SKY-D215",
        (
            "Task.Run(() => _files.Read(name));",
            "public string Read(string path) { return File.ReadAllText(path); }",
        ),
    ),
    "same name helper is safe elsewhere": (
        "SKY-D215",
        (
            "_files.Read(name);",
            "public string Read(string path) { return File.ReadAllText(path); }",
            {
                "Services/Other.cs": """namespace App.Services;
public class Other { public string Read(string path) { return ""; } }"""
            },
        ),
    ),
}


@pytest.mark.parametrize("case", REPORTED)
def test_request_text_is_followed_into_another_file(tmp_path: Path, case: str) -> None:
    rule, files = REPORTED[case]

    found = _findings_outside_controller(tmp_path, files)

    assert [name for name, _ in found] == [rule]


QUIET = {
    "constant": (
        """_files.Read("a.txt");""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "int": (
        "_files.Read(id);",
        """public string Read(int path) { return File.ReadAllText("/srv/" + path); }""",
    ),
    "int as text": (
        "_files.Read(id.ToString());",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "guarded in controller": (
        """if (name != "a" && name != "b") return BadRequest(); _files.Read(name);""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "guarded in service": (
        "var r = _files.Read(name);",
        "public string Read(string path) { var full = Path.GetFullPath(Path.Combine(_root, path)); if (!full.StartsWith(_root + Path.DirectorySeparatorChar)) throw new Exception(); return File.ReadAllText(full); }",
    ),
    "basename in controller": (
        "_files.Read(Path.GetFileName(name));",
        "public string Read(string path) { return File.ReadAllText(Path.Combine(_root, Path.GetFileName(path))); }",
    ),
    "contained in controller": (
        """var full = Path.GetFullPath(Path.Combine("/srv/files", name)); if (!full.StartsWith("/srv/files/")) return BadRequest(); _files.Read(full);""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "looked up in service": (
        "var r = _files.Read(name);",
        "public string Read(string path) { var row = _db.Find(path); return File.ReadAllText(row.Path); }",
    ),
    "looked up in controller": (
        "var row = _db.Find(name); _files.Read(row.Path);",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "looked up inline": (
        "_files.Read(_db.PathOf(name));",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "configuration": (
        "_files.Read(_options.Path);",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "environment": (
        """_files.Read(Environment.GetEnvironmentVariable("HOME"));""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "other method": (
        "_files.Other(name);",
        "public string Read(string path) { return File.ReadAllText(path); } public void Other(string x) { }",
    ),
    "other argument": (
        """_files.Read("a", name);""",
        "public string Read(string path, string note) { Log(note); return File.ReadAllText(path); }",
    ),
    "fixed host": (
        "_files.Fetch(name);",
        """public Task<string> Fetch(string id) => _http.GetStringAsync($"https://api.example.com/{id}");""",
    ),
    "ambiguous overloads": (
        "_files.Read(name);",
        """public string Read(Stream path) { return new StreamReader(path).ReadToEnd(); } public string Read(Uri path) { return ""; }""",
    ),
    "type in test project": (
        "FileTool.Load(name);",
        "x",
        {
            "tests/FileTool.cs": """using System.IO;
namespace App.Services;
public static class FileTool { public static string Load(string p) => File.ReadAllText(p); }"""
        },
    ),
    "type not imported": (
        "FileTool.Load(name);",
        "x",
        {
            "Other/FileTool.cs": """using System.IO;
namespace Vendor.Tools;
public static class FileTool { public static string Load(string p) => File.ReadAllText(p); }"""
        },
    ),
    "two types of the name": (
        "FileTool.Load(name);",
        "x",
        {
            "A/FileTool.cs": """using System.IO;
namespace App.Services;
public static class FileTool { public static string Load(string p) => File.ReadAllText(p); }""",
            "B/FileTool.cs": """namespace App;
public static class FileTool { public static string Load(string p) => p; }""",
        },
    ),
    "private caller only": (
        "x",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "extension of upload": (
        "_files.Save(upload);",
        "public void Save(IFormFile file) { using var s = new FileStream(Path.Combine(_root, Guid.NewGuid() + Path.GetExtension(file.FileName)), FileMode.Create); file.CopyTo(s); }",
    ),
    "upload content": (
        "_files.Save(upload);",
        "public void Save(IFormFile file) { using var s = new StreamReader(file.OpenReadStream()); }",
    ),
    "job class": (
        "x",
        "public string Read(string path) { return File.ReadAllText(path); }",
        {
            "Jobs/Job.cs": """using App.Services;
namespace App.Jobs;
public class Job { private readonly IFiles _files; public void Run(string name) { _files.Read(name); } }"""
        },
    ),
    "length": (
        "var r = _files.Read(name);",
        """public string Read(string path) { return File.ReadAllText("/srv/" + path.Length); }""",
    ),
    "whole dto": (
        "_files.Store(model);",
        "public void Store(Model m) { File.Delete(m.Path); }",
    ),
    "overwritten before the call": (
        """name = "a.txt"; _files.Read(name);""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "callee overwrites": (
        "_files.Read(name);",
        """public string Read(string path) { path = "a.txt"; return File.ReadAllText(path); }""",
    ),
    "callee allow list": (
        "_files.Read(name);",
        """public string Read(string path) { if (path != "a" && path != "b") throw new Exception(); return File.ReadAllText(path); }""",
    ),
    "parsed": (
        "_files.Read(int.Parse(name).ToString());",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "in a comment": (
        """// _files.Read(name);
""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "in a string": (
        """var s = "_files.Read(name);";""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "nameof": (
        "_files.Read(nameof(name));",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "compare only": (
        """_files.Read(name == "a" ? "a" : "b");""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "switch": (
        """_files.Read(name switch { "a" => "a.txt", _ => "b.txt" });""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "dictionary": (
        """var map = new Dictionary<string, string> { ["a"] = "a.txt" }; if (!map.TryGetValue(name, out var p)) return NotFound(); _files.Read(p);""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "guid": (
        """_files.Read(Guid.NewGuid() + ".txt");""",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "hashed": (
        "_files.Read(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name))));",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "user identity": (
        "_files.Read(User.Identity.Name);",
        "public string Read(string path) { return File.ReadAllText(path); }",
    ),
    "other parameter of two": (
        """_files.Read2("a.txt", name);""",
        "public string Read2(string path, string note) { note = note.Trim(); return File.ReadAllText(path); }",
    ),
    "logger only": (
        "_files.Log(name);",
        """public void Log(string t) { _log.LogInformation("read {name}", t); File.AppendAllText("/var/log/a.txt", t); }""",
    ),
    "class of another base": (
        "x",
        "x",
        {
            "Services/B.cs": """using System.IO;
namespace App.Services;
public class Player : MonoBehaviour { private Files _f; public void Get(string name) { _f.Read(name); } }""",
            "Services/Files.cs": """using System; using System.IO; using System.Net.Http; using System.Diagnostics; using Microsoft.Data.SqlClient;
namespace App.Services;
public interface IFiles { string Read(string path); }
public class Files : IFiles {
  private readonly HttpClient _http = new(); private readonly Db _db; private readonly string _root;
  public string Read(string path) { return File.ReadAllText(path); }
}
""",
        },
    ),
    "sql parameter": (
        "_files.Query(name);",
        """public void Query(string n) { var c = _db.Database.ExecuteSqlInterpolated($"DELETE FROM t WHERE n = {n}"); }""",
    ),
}


@pytest.mark.parametrize("case", QUIET)
def test_other_values_stay_quiet(tmp_path: Path, case: str) -> None:
    assert _findings_outside_controller(tmp_path, QUIET[case]) == []


MATRIX = json.loads(
    (Path(__file__).parent.parent / "benchmarks/shape_matrix/csharp.json").read_text(
        encoding="utf-8"
    )
)
SINKS = {
    "SKY-D211": "return (string)new SqlCommand(v, _db).ExecuteScalar();",
    "SKY-D212": 'return Process.Start("sh", "-c " + v).Id.ToString();',
    "SKY-D215": "return File.ReadAllText(v);",
    "SKY-D216": "return _http.GetStringAsync(v).Result;",
}
TOOL = """using System; using System.Diagnostics; using System.IO; using System.Net.Http;
using Microsoft.Data.SqlClient;
namespace App.Services;
public interface ITool { string Use(string v); }
public class Tool : ITool
{
    private readonly HttpClient _http = new(); private readonly SqlConnection _db = new();
    public string Use(string v) { %s }
}
"""
# Whether a bare file name is safe depends on how the other method joins it.
ONE_FILE_SHAPES = {"file_name_alone"}


def _matrix_cells() -> list[tuple[str, str]]:
    only_paths = set(MATRIX["uses"]["run_sql"]["not_for"])
    return [
        (rule, shape)
        for rule in SINKS
        for shape in MATRIX["shapes"]
        if shape not in ONE_FILE_SHAPES
        and (rule == "SKY-D215" or shape not in only_paths)
    ]


@pytest.mark.parametrize(("rule", "shape"), _matrix_cells())
def test_every_matrix_shape_answers_the_same_across_files(
    tmp_path: Path, rule: str, shape: str
) -> None:
    lines = MATRIX["shapes"][shape]["code"]
    call = "return Ok(_tool.Use(x));"
    if any("@" in line for line in lines):
        body = [line.replace("@", call) for line in lines]
    else:
        body = [*lines, call]
    controller = (
        MATRIX["program"]
        .replace("{cell}", "Cell")
        .replace("{body}", "\n".join(body))
        .replace("private bool _on;", "private bool _on; private readonly ITool _tool;")
    )
    files = {
        "App.csproj": PROJECT,
        "View.cs": "using App.Services;\n" + controller,
        "Tool.cs": TOOL.replace("%s", SINKS[rule]),
    }

    found = _findings(tmp_path, files, "Tool.cs")

    expected = [rule] if MATRIX["shapes"][shape]["report"] else []
    assert [name for name, _ in found] == expected


def test_a_file_that_cannot_be_followed_does_not_stop_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def fail(context, handed, *, only=None):
        raise RecursionError

    monkeypatch.setattr(request_flow, "request_reach", fail)
    _, files = REPORTED["path"]

    assert _findings_outside_controller(tmp_path, files) == []
    assert "FilesController.cs" in caplog.text


def test_large_generated_files_are_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, files = REPORTED["path"]
    monkeypatch.setattr(request_flow, "_MAX_FOLLOWED", 100)

    assert _findings_outside_controller(tmp_path, files) == []


@pytest.mark.parametrize(
    "declaration",
    [
        "class FilesController : Controller",
        "class FilesController : ControllerBase",
        "class FilesController : Microsoft.AspNetCore.Mvc.Controller",
        "class FilesController : ShopController",
        "class FilesController",
        "class Files(Store store) : Controller",
    ],
)
def test_controllers_without_attributes_are_followed(
    tmp_path: Path, declaration: str
) -> None:
    files = {
        "FilesController.cs": (
            f"using App.Data;\nnamespace App.Web;\npublic {declaration} "
            "{ public object Get(string name) => new Store().Read(name); }"
        ),
        "Store.cs": (
            "using System.IO;\nusing Shop.Controller;\nnamespace App.Data;\n"
            "public class Store "
            "{ public string Read(string path) => File.ReadAllText(path); }"
        ),
    }

    assert _findings(tmp_path, files) == [("SKY-D215", "HIGH")]
