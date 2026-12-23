"""skylos done: deleted Go tests whose subject the change removed."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.done.base import ChangedFile, open_comparison
from skylos.done.checks import CheckContext, check_test_tampering
from skylos.done.config import DoneConfig
from skylos.done.go_feature_removal import GoFeatureRemoval
from skylos.done.go_inventory import collect_go_tests

_CART = """\
package shop

const MaxItems = 50

var Default = New()

type Item struct {
    Name  string
    Price int
}

type Cart struct {
    Items []Item
    Note  string
}

func New() *Cart { return &Cart{} }

func Round(price float64) int { return int(price + 0.5) }

func (c *Cart) Add(name string, price int) {
    c.Items = append(c.Items, Item{Name: name, Price: price})
}

func (c *Cart) Total() int {
    sum := 0
    for _, item := range c.Items {
        sum += item.Price
    }
    return sum
}

func (i Item) Label() string { return i.Name + "!" }
"""
_ADD = _CART[_CART.index("func (c *Cart) Add") : _CART.index("func (c *Cart) Total")]
_TOTAL = _CART[_CART.index("func (c *Cart) Total") : _CART.index("func (i Item)")]
_LABEL = _CART[_CART.index("func (i Item)") :]
_ROUND = "func Round(price float64) int { return int(price + 0.5) }\n"
_CHECK_ROUND = 'if Round(1.5) != 2 { t.Fatal("round") }'
_CHECK_LIMIT = 'if MaxItems != 50 { t.Fatal("limit") }'
_CHECK_TOTAL = 'if c.Total() != 0 { t.Fatal("total") }'
_ROWS = """\
for _, row := range []struct {
    in   Item
    want string
}{
    {Item{Name: "tea"}, "tea!"},
} {
    if row.in.Label() != row.want { t.Fatal("label") }
}
"""
_MODULE = {"go.mod": "module example.com/store/v2\n\ngo 1.22\n"}


def _test_file(body: str, package: str = "shop", imports: str = '"testing"') -> str:
    lines = "\n".join(f"    {line}" for line in body.strip().splitlines())
    return (
        f"package {package}\n\nimport (\n    {imports}\n)\n\n"
        f"func TestSubject(t *testing.T) {{\n{lines}\n}}\n"
    )


def _reason(
    test: str,
    code: dict[str, str],
    head: dict[str, str | None],
    path: str = "shop/cart_test.go",
) -> str | None:
    """Why ``TestSubject`` could go when ``head`` replaces parts of ``code``
    (None: the file is gone)."""
    code = {**_MODULE, **code}
    base = {**code, path: test}
    after = {key: text for key, text in {**code, **head}.items() if text is not None}
    changed = [ChangedFile(path, "deleted", path)] if path not in after else []
    for name in sorted({*base, *after} - {path}):
        if name not in after:
            changed.append(ChangedFile(name, "deleted", name))
        elif name not in base:
            changed.append(ChangedFile(name, "added", None))
        elif base[name] != after[name]:
            changed.append(ChangedFile(name, "modified", name))
    (item,) = [t for t in collect_go_tests(path, test).tests if t.name == "TestSubject"]
    removal = GoFeatureRemoval(changed, base.get, after.get, base, after)
    return removal.reason(item)


def _without(*parts: str) -> dict[str, str]:
    text = _CART
    for part in parts:
        assert part in text
        text = text.replace(part, "")
    return {"shop/cart.go": text}


# ---------------------------------------------------------------------------
# the test uses something its package no longer declares
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "removed, body, subject",
    [
        (_ROUND, _CHECK_ROUND, "Round"),
        ("const MaxItems = 50\n", _CHECK_LIMIT, "MaxItems"),
        (_TOTAL, "c := New()\n" + _CHECK_TOTAL, "Cart.Total"),
        (_TOTAL, "var c Cart\n" + _CHECK_TOTAL, "Cart.Total"),
        (_TOTAL, 'if Default.Total() != 0 { t.Fatal("total") }', "Cart.Total"),
        (
            _TOTAL,
            "for _, c := range []*Cart{New()} { " + _CHECK_TOTAL + " }",
            "Cart.Total",
        ),
        (
            _LABEL,
            (
                'c := New()\nc.Add("tea", 3)\n'
                'if c.Items[0].Label() != "tea!" { t.Fatal("label") }'
            ),
            "Item.Label",
        ),
        (_LABEL, _ROWS, "Item.Label"),
        (
            "    Note  string\n",
            'c := New()\nc.Note = "gift"\n' + _CHECK_TOTAL,
            "Cart.Note",
        ),
        ("    Note  string\n", 'c := Cart{Note: "gift"}\n' + _CHECK_TOTAL, "Cart.Note"),
        (
            "    Note  string\n",
            'for _, c := range []Cart{{Note: "gift"}} { ' + _CHECK_TOTAL + " }",
            "Cart.Note",
        ),
    ],
)
def test_a_name_the_package_no_longer_declares(removed, body, subject):
    reason = _reason(_test_file(body), {"shop/cart.go": _CART}, _without(removed))
    assert reason == f"uses {subject}, which the change removed"


def test_an_external_test_names_the_package_through_go_mod():
    test = _test_file(
        'if shop.Round(1.5) != 2 { t.Fatal("round") }',
        package="shop_test",
        imports='"testing"\n    "example.com/store/v2/shop"',
    )
    code = {"shop/cart.go": _CART}
    for head in (_without(_ROUND), {"shop/cart.go": None}):
        assert _reason(test, code, head) == "uses Round, which the change removed"


def test_a_name_of_another_local_package_is_shown_with_its_package():
    test = _test_file(
        'if money.Cents(2) != 200 { t.Fatal("cents") }',
        imports='"testing"\n    money "example.com/store/v2/internal/currency"',
    )
    currency = "package currency\n\nfunc Cents(v int) int { return v * 100 }\n"
    code = {"shop/cart.go": _CART, "internal/currency/c.go": currency}
    assert _reason(test, code, {"internal/currency/c.go": "package currency\n"}) == (
        "uses currency.Cents, which the change removed"
    )


def test_a_helper_deleted_with_the_test_is_followed_and_a_kept_one_is_not():
    test = _test_file("checkRounding(t, 1.5, 2)")
    helper = (
        'package shop\n\nimport "testing"\n\n'
        "func checkRounding(t *testing.T, in float64, want int) {\n"
        '    if Round(in) != want { t.Fatal("round") }\n}\n'
    )
    code = {"shop/cart.go": _CART, "shop/helper_test.go": helper}
    gone = {**_without(_ROUND), "shop/helper_test.go": None}
    assert _reason(test, code, gone) == "uses Round, which the change removed"
    # The helper was adapted and is still there: the test could have stayed.
    kept = {
        **_without(_ROUND),
        "shop/helper_test.go": helper.replace("Round(in)", "int(in + 0.5)"),
    }
    assert _reason(test, code, kept) is None


def test_only_the_selected_method_of_a_deleted_helper_is_followed():
    helper = (
        "package shop\n\ntype price struct{ amount float64 }\n"
        "func (p price) cents() int { return Round(p.amount) }\n"
    )
    code = {"shop/cart.go": _CART, "shop/helper_test.go": helper}
    head = {**_without(_ROUND), "shop/helper_test.go": None}
    body = "p := price{amount: 1.5}\n"
    field = _test_file(body + 'if p.amount != 1.5 { t.Fatal("amount") }')
    method = _test_file(body + 'if p.cents() != 2 { t.Fatal("cents") }')
    assert _reason(field, code, head) is None
    assert _reason(method, code, head) == "uses Round, which the change removed"


# ---------------------------------------------------------------------------
# close twins: the code is still there, or the test never used it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body, imports",
    [
        (
            (
                "wg := sync.WaitGroup{}\nwg.Add(1)\nwg.Done()\n"
                'if New() == nil { t.Fatal("cart") }'
            ),
            '"sync"\n    "testing"',
        ),
        (
            (
                "Add := func(a, b int) int { return a + b }\n"
                'if Add(1, 2) != 3 { t.Fatal("add") }'
            ),
            '"testing"',
        ),
        (
            'if New() == nil { t.Fatal("c.Add(name, price)") } // c.Add was here',
            '"testing"',
        ),
        ('set := bag{}\nset.Add(1)\nif set.n != 1 { t.Fatal("bag") }', '"testing"'),
    ],
)
def test_the_same_method_name_on_something_else_is_no_use(body, imports):
    helper = (
        "package shop\n\ntype bag struct{ n int }\n\n"
        "func (b *bag) Add(n int) { b.n += n }\n"
    )
    code = {"shop/cart.go": _CART, "shop/bag_test.go": helper}
    test = _test_file(body, imports=imports)
    assert _reason(test, code, _without(_ADD)) is None
    used = _test_file(
        'c := New()\nc.Add("tea", 3)\nif c.Total() != 3 { t.Fatal("total") }'
    )
    assert _reason(used, code, _without(_ADD)) == (
        "uses Cart.Add, which the change removed"
    )


def test_a_local_name_hides_the_removed_one():
    test = _test_file(
        "Round := math.Round\n" + _CHECK_ROUND, imports='"math"\n    "testing"'
    )
    assert _reason(test, {"shop/cart.go": _CART}, _without(_ROUND)) is None


def test_a_map_key_is_a_value_and_a_struct_key_is_a_field():
    head = _without("const MaxItems = 50\n")
    code = {"shop/cart.go": _CART}
    key = _test_file(
        'm := map[int]string{MaxItems: "full"}\nif m[50] != "full" { t.Fatal("limit") }'
    )
    assert _reason(key, code, head) == "uses MaxItems, which the change removed"
    other = _test_file(
        "type limits struct{ MaxItems int }\n"
        'l := limits{MaxItems: 3}\nif l.MaxItems != 3 { t.Fatal("limit") }'
    )
    assert _reason(other, code, head) is None


def test_a_removed_name_of_another_package_does_not_count():
    code = {
        "shop/cart.go": _CART,
        "billing/round.go": "package billing\n\n" + _ROUND,
    }
    test = _test_file(_CHECK_ROUND)
    assert _reason(test, code, {"billing/round.go": "package billing\n"}) is None


@pytest.mark.parametrize(
    "removed, added, body",
    [
        (_ROUND, _ROUND.replace("Round", "Nearest"), _CHECK_ROUND),
        (
            _TOTAL,
            _TOTAL.replace("Total", "Sum"),
            'if New().Total() != 0 { t.Fatal("total") }',
        ),
        (
            "    Note  string\n",
            "    Remark string\n",
            'if New().Note != "" { t.Fatal("note") }',
        ),
        ("const MaxItems = 50\n", "const ItemLimit = 50\n", _CHECK_LIMIT),
    ],
)
def test_renamed_code_is_not_removed(removed, added, body):
    head = {"shop/cart.go": _CART.replace(removed, added)}
    assert _reason(_test_file(body), {"shop/cart.go": _CART}, head) is None


def test_exporting_or_hiding_a_name_is_not_removing_it():
    hidden = (
        "func round(price float64) int {\n"
        "    whole := int(price)\n"
        "    if price-float64(whole) >= 0.5 { whole++ }\n"
        "    return whole\n}\n"
    )
    test = _test_file(_CHECK_ROUND)
    code = {"shop/cart.go": _CART}
    head = {"shop/cart.go": _CART.replace(_ROUND, hidden)}
    assert _reason(test, code, head) is None
    # ``round`` was there before: it does not replace ``Round``.
    code = {"shop/cart.go": _CART + hidden}
    head = {"shop/cart.go": code["shop/cart.go"].replace(_ROUND, "")}
    assert _reason(test, code, head) == "uses Round, which the change removed"


def test_the_members_of_a_renamed_type_are_not_removed():
    # ``Cart`` was an interface of the unexported ``cart`` and takes its place.
    before = (
        "package shop\n\ntype Cart interface {\n    Total() int\n}\n\n"
        "type cart struct{ sum int }\n\nfunc New() *cart { return &cart{} }\n\n"
        "func (c *cart) Total() int { return c.sum }\n"
    )
    after = (
        "package shop\n\ntype Cart struct{ sum, tax int }\n\n"
        "func New() *Cart { return &Cart{} }\n\n"
        "func (c *Cart) Total() int { return c.sum + c.tax }\n"
    )
    test = _test_file("c := New()\n" + _CHECK_TOTAL)
    code = {"shop/cart.go": before}
    assert _reason(test, code, {"shop/cart.go": after}) is None


def test_a_member_an_embedded_type_declares_outlives_the_outer_type():
    base = "type Base struct{ total int }\n\nfunc (b *Base) Total() int { return b.total }\n"
    outer = "type Gift struct {\n    Base\n    Card string\n}\n"
    before = (
        f"package shop\n\n{base}\n{outer}\n" + "func New() *Gift { return &Gift{} }\n"
    )
    after = f"package shop\n\n{base}\n" + "func New() *Base { return &Base{} }\n"
    code = {"shop/cart.go": before}
    head = {"shop/cart.go": after}
    kept = _test_file('g := New()\nif g.Total() != 0 { t.Fatal("total") }')
    assert _reason(kept, code, head) is None
    lost = _test_file('g := New()\nif g.Card != "" { t.Fatal("card") }')
    assert _reason(lost, code, head) == "uses Gift.Card, which the change removed"


def test_code_moved_to_another_package_is_not_removed():
    head = {
        **_without(_ROUND),
        "money/round.go": "package money\n\n// Round rounds half up.\n" + _ROUND,
    }
    test = _test_file(_CHECK_ROUND)
    assert _reason(test, {"shop/cart.go": _CART}, head) is None


def test_a_name_another_build_still_declares_is_not_removed():
    windows = "//go:build windows\n\npackage shop\n\nfunc Beep() int { return 7 }\n"
    unix = "//go:build !windows\n\npackage shop\n\nfunc Beep() int { return 0 }\n"
    code = {"shop/beep_a.go": windows, "shop/beep_b.go": unix}
    test = _test_file('if Beep() < 0 { t.Fatal("beep") }')
    assert _reason(test, code, {"shop/beep_a.go": None}) is None
    both = {"shop/beep_a.go": None, "shop/beep_b.go": None}
    assert _reason(test, code, both) == "uses Beep, which the change removed"


def test_a_method_an_embedded_type_can_provide_is_not_removed():
    code = {
        "shop/log.go": 'package shop\n\nimport "bufio"\n\n'
        "type Log struct {\n    *bufio.Writer\n    Level int\n}\n\n"
        "func (l *Log) Flush() error { return l.Writer.Flush() }\n"
    }
    method = code["shop/log.go"].index("func (l")
    head = {"shop/log.go": code["shop/log.go"][:method]}
    test = _test_file(
        "l := &Log{Writer: bufio.NewWriter(io.Discard)}\n"
        "if err := l.Flush(); err != nil { t.Fatal(err) }",
        imports='"bufio"\n    "io"\n    "testing"',
    )
    assert _reason(test, code, head) is None
    # bufio.Writer has no Level field to promote.
    level = {"shop/log.go": code["shop/log.go"].replace("    Level int\n", "")}
    test = _test_file('l := &Log{}\nif l.Level != 0 { t.Fatal("level") }')
    assert _reason(test, code, level) == "uses Log.Level, which the change removed"


def test_a_file_that_does_not_parse_can_still_declare_the_name():
    code = {"shop/cart.go": _CART, "shop/round.go": "package shop\n"}
    broken = "package shop\n\nfunc Round(price float64) int { return new( }\n"
    test = _test_file(_CHECK_ROUND)
    head = {**_without(_ROUND), "shop/round.go": broken}
    assert _reason(test, code, head) is None
    unrelated = {**_without(_ROUND), "shop/round.go": "package shop\n\nfunc x( {\n"}
    assert _reason(test, code, unrelated) == "uses Round, which the change removed"


def test_a_removed_test_helper_is_not_removed_code():
    helper = "package shop\n\nfunc sample() *Cart { return New() }\n"
    code = {"shop/cart.go": _CART, "shop/sample_test.go": helper}
    head = {
        "shop/sample_test.go": None,
        "shop/cart.go": _CART + "\n// edited\n",
    }
    test = _test_file('if sample() == nil { t.Fatal("sample") }')
    assert _reason(test, code, head) is None


# ---------------------------------------------------------------------------
# test_tampering on a repository
# ---------------------------------------------------------------------------


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, text)


_TESTS = """\
package shop

import "testing"

func TestRound(t *testing.T) {
    if Round(1.5) != 2 {
        t.Fatal("rounding a price goes to the nearest cent")
    }
}

func TestTotal(t *testing.T) {
    if New().Total() != 0 {
        t.Fatal("total")
    }
}
"""


@pytest.fixture
def shop_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "core.autocrlf", "false")
    _write(root, "go.mod", _MODULE["go.mod"])
    _write(root, "shop/cart.go", _CART)
    _write(root, "shop/cart_test.go", _TESTS)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _tampering(root: Path):
    ctx = CheckContext(open_comparison(root, None), DoneConfig())
    return check_test_tampering(ctx)


def test_only_the_deletion_the_change_explains_is_left_out_of_the_review_count(
    shop_repo: Path,
):
    _write(shop_repo, "shop/cart.go", _CART.replace(_ROUND, ""))
    _write(shop_repo, "shop/cart_test.go", "package shop\n")

    result = _tampering(shop_repo)

    assert result.status == "pass"
    assert result.summary == "Review 1 deleted Go test(s) (2 compared)"
    assert result.evidence["deleted"] == 1
    assert [(f.line, f.blocking, f.message) for f in result.findings] == [
        (
            5,
            False,
            (
                "(advice) TestRound was deleted together with the code it tests "
                "(feature removal: uses Round, which the change removed)"
            ),
        ),
        (
            11,
            False,
            (
                "(advice) TestTotal was deleted. Check whether its coverage moved "
                "or the feature was removed."
            ),
        ),
    ]


def test_text_that_only_the_deleted_test_held_does_not_explain_it(shop_repo: Path):
    # "rounding a price goes ..." is gone from the repository with the test.
    _write(shop_repo, "shop/cart_test.go", "package shop\n")
    _write(shop_repo, "shop/cart.go", _CART + "\n// edited\n")

    result = _tampering(shop_repo)

    assert result.evidence["deleted"] == 2
    assert not any("feature removal" in f.message for f in result.findings)


def test_text_the_change_removed_from_the_code_explains_the_deletion(shop_repo: Path):
    refuse = 'func Refuse() string { return "carts above fifty items are refused" }\n'
    test = (
        "func TestRefuse(t *testing.T) {\n"
        '    if Refuse() != "carts above fifty items are refused" {\n'
        '        t.Fatal("refuse")\n    }\n}\n'
    )
    _write(shop_repo, "shop/refuse.go", "package shop\n\n" + refuse)
    _write(shop_repo, "shop/cart_test.go", _TESTS + "\n" + test)
    _git(shop_repo, "add", "-A")
    _git(shop_repo, "commit", "-qm", "refuse")
    kept = 'package shop\n\nfunc Refuse() string {\n    return ""\n}\n'
    _write(shop_repo, "shop/refuse.go", kept)
    _write(shop_repo, "shop/cart_test.go", _TESTS)

    (finding,) = _tampering(shop_repo).findings

    assert "feature removal: checks 'carts above fifty items are refused'" in (
        finding.message
    )


def test_shadowed_receiver_only_uses_the_innermost_binding():
    body = """c := New()
if c.Total() != 0 { t.Fatal("total") }
{
    var c sync.WaitGroup
    c.Add(1)
    c.Done()
}"""
    imports = '"sync"\n    "testing"'
    code = {"shop/cart.go": _CART}
    head = _without(_ADD)
    assert _reason(_test_file(body, imports=imports), code, head) is None
    outside = body + '\nc.Add("tea", 3)\nif c.Total() != 3 { t.Fatal("total") }'
    assert _reason(_test_file(outside, imports=imports), code, head) == (
        "uses Cart.Add, which the change removed"
    )


def test_a_later_local_binding_does_not_hide_an_earlier_package_call():
    test = _test_file(
        'if Round(1.5) != 2 { t.Fatal("round") }\n'
        'Round := 1\nif Round != 1 { t.Fatal("local") }'
    )
    assert _reason(test, {"shop/cart.go": _CART}, _without(_ROUND)) == (
        "uses Round, which the change removed"
    )


def test_a_field_promoted_from_an_imported_struct_still_resolves():
    base = (
        'package shop\n\nimport "net/http"\n\n'
        "type Envelope struct {\n    http.Request\n    Method string\n}\n"
    )
    test = _test_file('var r Envelope\nif r.Method != "" { t.Fatal("method") }')
    head = base.replace("    Method string\n", "")
    assert _reason(test, {"shop/mail.go": base}, {"shop/mail.go": head}) is None


def test_summary_reports_deletions_even_when_all_are_explained(shop_repo: Path):
    _write(shop_repo, "shop/cart.go", _CART.replace(_ROUND, ""))
    kept = (
        _TESTS[: _TESTS.index("func TestRound")]
        + _TESTS[_TESTS.index("func TestTotal") :]
    )
    _write(shop_repo, "shop/cart_test.go", kept)

    result = _tampering(shop_repo)

    assert result.status == "pass"
    assert result.evidence["deleted"] == 0
    assert result.summary == "1 test(s) deleted with removed features (2 compared)"
    assert len(result.findings) == 1
    assert "feature removal: uses Round" in result.findings[0].message
