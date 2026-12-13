"""Request text that was checked before a controller hands it to another file.

A check whose code cannot be judged may make the value safe, so nothing is
reported in the other file. A test that proves little, or that does not hold
where the value is used, changes nothing. Every case is an action body; the
second part, if any, stands in the controller class.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from skylos.scale.parallel_static import _csharp_route_facts
from skylos.visitors.languages.csharp.danger import scan_danger

CONTROLLER = """using System; using System.IO; using System.Linq; using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc; using App.Services;
namespace App.Controllers;
[ApiController] [Route("x")]
public partial class FilesController : ControllerBase {
  private readonly Files _files = new(); private readonly IRules _rules; private bool _strict;
  %MEMBERS%
  [HttpPost] public async Task<IActionResult> Get([FromQuery] string name, [FromQuery] string other, [FromBody] Model dto) { %BODY% return Ok(); }
}
public class Model { public string Name { get; set; } public string Other { get; set; } }
"""
SERVICE = """using System.IO;
namespace App.Services;
public class Files { public string Read(string path) { %BODY% return File.ReadAllText(path); } }
"""
GENERATED = '[GeneratedRegex(@"%s")] private static partial Regex Plain();'
FIELD = 'private static readonly Regex _plain = new(@"%s", RegexOptions.Compiled);'

CHECKED = {
    "returns": "if (!IsInside(name)) return BadRequest(); _files.Read(name);",
    "awaits": "if (!await _rules.IsInsideAsync(name)) return BadRequest(); _files.Read(name);",
    "configured": "if (!await _rules.IsInsideAsync(name).ConfigureAwait(false)) { return BadRequest(); } _files.Read(name);",
    "waited_for": "if (!_rules.IsInsideAsync(name).GetAwaiter().GetResult()) return BadRequest(); _files.Read(name);",
    "more_arguments": "if (!_rules.IsInside(Root(), name)) return BadRequest(); _files.Read(name);",
    "named_argument": "if (!_rules.IsInside(value: name)) return BadRequest(); _files.Read(name);",
    "refused": "if (_rules.IsBlocked(name)) throw new ArgumentException(); _files.Read(name);",
    "or": "if (string.IsNullOrEmpty(name) || !IsInside(name)) return BadRequest(); _files.Read(name);",
    "inside": "if (IsInside(name)) { _files.Read(name); }",
    "inside_and": "if (_strict && IsInside(name)) { _files.Read(name); }",
    "ternary": 'var r = IsInside(name) ? _files.Read(name) : "";',
    "compared": "if (_rules.Score(name) > 3) return BadRequest(); _files.Read(name);",
    "result_object": "if (!_rules.Validate(name).IsValid) return BadRequest(); _files.Read(name);",
    "property": "if (!IsInside(dto.Name)) return BadRequest(); _files.Read(dto.Name);",
    "whole_object": "if (!_rules.IsFine(dto)) return BadRequest(); _files.Read(dto.Name);",
    "joined_later": "if (!IsInside(name)) return BadRequest(); var full = Path.Combine(_root, name); _files.Read(full);",
    "joined_before": "var full = Path.Combine(_root, name); if (!IsInside(full)) return BadRequest(); _files.Read(full);",
    "extension": "if (!name.IsPlainName()) return BadRequest(); _files.Read(name);",
    "letters": "if (!name.All(char.IsLetterOrDigit)) return BadRequest(); _files.Read(name);",
    "bad_characters": "if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return BadRequest(); _files.Read(name);",
    "throws": "_rules.EnsureInside(name); _files.Read(name);",
    "throws_async": "await _rules.ValidateAsync(name); _files.Read(name);",
    "throws_in_try": "try { await _rules.ValidateAsync(name); } catch (Exception) { return BadRequest(); } _files.Read(name);",
    "answer_kept": "var ok = _rules.IsInside(name); if (!ok) return BadRequest(); _files.Read(name);",
    "error_kept": "var error = await _rules.ValidateAsync(name); if (error != null) { return error; } _files.Read(name);",
    "pattern": 'if (!Regex.IsMatch(name, "^[a-z0-9_-]+$")) return BadRequest(); _files.Read(name);',
    "pattern_with_dots": r'if (!Regex.IsMatch(name, @"^\w+\.(?:csv|pdf)$")) return BadRequest(); _files.Read(name);',
    "pattern_elsewhere": "if (!Regex.IsMatch(name, Patterns.Slug)) return BadRequest(); _files.Read(name);",
    "pattern_generated": (
        "if (!Plain().IsMatch(name)) return BadRequest(); _files.Read(name);",
        GENERATED % r"^\d{8}-[0-9a-f]{4}\z",
    ),
    "pattern_field": (
        "if (!_plain.IsMatch(name)) return BadRequest(); _files.Read(name);",
        FIELD % "^[a-z]+$",
    ),
    "cleaned_by_extension": "_files.Read(name.ToSafeFileName());",
    "cleaned_in_steps": "_files.Read(dto.Name.LastSegment().ToSafeFileName());",
    "cleaned_then_joined": "var clean = name.ToSafeFileName(); _files.Read(Path.Combine(_root, clean));",
    "same_name_cleaned": "name = name.ToSafeFileName(); _files.Read(name);",
    "same_name_cleaned_by_helper": "name = await _rules.CleanAsync(name); _files.Read(name);",
}
UNCHECKED = {
    "no_check": "_files.Read(name);",
    "other_value": "if (!IsInside(other)) return BadRequest(); _files.Read(name);",
    "other_property": "if (!IsInside(dto.Other)) return BadRequest(); _files.Read(dto.Name);",
    "other_object": "if (!IsInside(dto.Name)) return BadRequest(); _files.Read(name);",
    "only_logged": "if (!IsInside(name)) { Log(name); } _files.Read(name);",
    "not_in_else": "if (IsInside(name)) { Log(name); } _files.Read(name);",
    "used_before": "_files.Read(name); if (!IsInside(name)) return BadRequest();",
    "one_branch": "if (_strict) { if (!IsInside(name)) return BadRequest(); } _files.Read(name);",
    "only_when_strict": "if (_strict && !IsInside(name)) return BadRequest(); _files.Read(name);",
    "either": "if (_strict || IsInside(name)) { _files.Read(name); }",
    "changed_after": "if (!IsInside(name)) return BadRequest(); name = other; _files.Read(name);",
    "added_after": "if (!IsInside(name)) return BadRequest(); _files.Read(name + other);",
    "out_after": 'if (!IsInside(name)) return BadRequest(); Request.Query.TryGetValue("v", out name); _files.Read(name);',
    "exists": "if (!System.IO.File.Exists(name)) return NotFound(); _files.Read(name);",
    "project_exists": "if (!_rules.FileExists(name)) return NotFound(); _files.Read(name);",
    "not_empty": "if (string.IsNullOrWhiteSpace(name)) return BadRequest(); _files.Read(name);",
    "throw_if_null": "ArgumentException.ThrowIfNullOrEmpty(name); _files.Read(name);",
    "lookup": "if (!_rules.TryGet(name, out var found)) return NotFound(); _files.Read(name);",
    "prefix": 'if (!name.StartsWith("/srv")) return BadRequest(); _files.Read(name);',
    "extension_only": 'if (!name.EndsWith(".pdf")) return BadRequest(); _files.Read(name);',
    "rooted": "if (Path.IsPathRooted(name)) return BadRequest(); _files.Read(name);",
    "has_any": "if (!dto.Names.Any()) return BadRequest(); _files.Read(dto.Name);",
    "logged": "_rules.Log(name); _files.Read(name);",
    "folder_made": "_rules.EnsureDirectory(name); _files.Read(name);",
    "throws_in_branch": "if (_strict) { _rules.EnsureInside(name); } _files.Read(name);",
    "thrown_and_ignored": "try { _rules.EnsureInside(name); } catch (Exception) { Log(name); } _files.Read(name);",
    "answer_ignored": "var ok = _rules.IsInside(name); _files.Read(name);",
    "answer_logged": "var ok = _rules.IsInside(name); if (!ok) { Log(name); } _files.Read(name);",
    "other_answer": "var ok = _rules.IsInside(name); if (_strict) return BadRequest(); _files.Read(name);",
    "model_state": "if (!ModelState.IsValid) return BadRequest(); _files.Read(name);",
    "pattern_open": 'if (!Regex.IsMatch(name, "[a-z]+")) return BadRequest(); _files.Read(name);',
    "pattern_open_end": 'if (!Regex.IsMatch(name, "^[a-z]+")) return BadRequest(); _files.Read(name);',
    "pattern_anything": 'if (!Regex.IsMatch(name, "^.+$")) return BadRequest(); _files.Read(name);',
    "pattern_choice": 'if (!Regex.IsMatch(name, "^a|b$")) return BadRequest(); _files.Read(name);',
    "pattern_not_in": 'if (!Regex.IsMatch(name, "^[^ ]+$")) return BadRequest(); _files.Read(name);',
    "pattern_path": r'if (!Regex.IsMatch(name, @"^[\w./-]+$")) return BadRequest(); _files.Read(name);',
    "pattern_generated": (
        "if (!Plain().IsMatch(name)) return BadRequest(); _files.Read(name);",
        GENERATED % r"^.*\.csv$",
    ),
    "pattern_field": (
        "if (!_plain.IsMatch(name)) return BadRequest(); _files.Read(name);",
        FIELD % "[a-z]+",
    ),
    "cleaned_in_branch": "if (_strict) { name = name.ToSafeFileName(); } _files.Read(name);",
    "cleaned_if": "if (_strict) name = name.ToSafeFileName(); _files.Read(name);",
    "cleaned_and_joined": "name = name.ToSafeFileName() + other; _files.Read(name);",
    "cleaned_then_replaced": "name = name.ToSafeFileName(); name = other; _files.Read(name);",
    "only_trimmed": "name = name.Trim(); _files.Read(name);",
    "other_cleaned": "other = other.ToSafeFileName(); _files.Read(name);",
    "trimmed": "_files.Read(name.Trim());",
    "from_list": "_files.Read(name.Split(',').First());",
    "form_value": '_files.Read(Request.Form.GetValues("v"));',
}


def _rules(root: Path, case: str | tuple[str, str], service: str = "") -> set[str]:
    body, members = (case, "") if isinstance(case, str) else case
    sources = {
        "FilesController.cs": CONTROLLER.replace("%BODY%", body).replace(
            "%MEMBERS%", members
        ),
        "Files.cs": SERVICE.replace("%BODY%", service),
    }
    for name, text in sources.items():
        (root / name).write_text(text, encoding="utf-8")
    paths = [root / name for name in sources]
    facts = _csharp_route_facts(paths, root, True)
    service_file = str(root / "Files.cs")
    found = scan_danger(
        service_file, sources["Files.cs"], route_facts=facts.get(service_file)
    )
    return {item["rule_id"] for item in found}


@pytest.mark.parametrize("case", CHECKED.values(), ids=CHECKED)
def test_checked_text_is_not_reported_in_another_file(tmp_path: Path, case) -> None:
    assert _rules(tmp_path, case) == set()


@pytest.mark.parametrize("case", UNCHECKED.values(), ids=UNCHECKED)
def test_unchecked_text_is_reported_in_another_file(tmp_path: Path, case) -> None:
    assert _rules(tmp_path, case) == {"SKY-D215"}


@pytest.mark.parametrize(
    ("service", "expected"),
    [
        ("if (!IsInside(path)) return null;", set()),
        ("_rules.EnsureInside(path);", set()),
        ("path = path.ToSafeFileName();", set()),
        ("if (!File.Exists(path)) return null;", {"SKY-D215"}),
        ("if (!IsInside(path)) Log(path);", {"SKY-D215"}),
    ],
)
def test_the_receiving_method_can_check_too(
    tmp_path: Path, service: str, expected: set[str]
) -> None:
    assert _rules(tmp_path, "_files.Read(name);", service) == expected
