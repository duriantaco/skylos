"""Framework calls that PHP request data must not reach unchecked."""

from __future__ import annotations

import pytest

from skylos.visitors.languages.php import scan_php_file

_IMPORTS = """\
use Symfony\\Component\\HttpFoundation\\Response;
use Symfony\\Component\\HttpFoundation\\BinaryFileResponse;
use Symfony\\Component\\HttpFoundation\\RedirectResponse;
use Symfony\\Component\\Process\\Process;
use Illuminate\\Support\\Facades\\Redirect;
"""
_LAYOUTS = {
    "page": "<?php\n%s\n%s\n",
    "method": (
        "<?php\nnamespace App;\n%s\nclass C {\n"
        "  function f($request, $d, $row, $client, $twig, $urls) {\n%s\n  }\n}\n"
    ),
}
# (what the code does, rule, whether it is reported, PHP code)
_CASES = [
    (
        "upload raw name",
        "SKY-D215",
        True,
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);",
    ),
    (
        "upload basename",
        "SKY-D215",
        True,
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . basename($_FILES['f']['name']));",
    ),
    (
        "upload var",
        "SKY-D215",
        True,
        "$t='up/'; $t .= basename($_FILES['f']['name']); if (!move_uploaded_file($_FILES['f']['tmp_name'], $t)) { echo 'no'; }",
    ),
    (
        "upload get name",
        "SKY-D215",
        True,
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_POST['name']);",
    ),
    (
        "upload generated",
        "SKY-D215",
        False,
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . uniqid() . '.png');",
    ),
    (
        "upload hash+ext",
        "SKY-D215",
        False,
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . md5($_FILES['f']['name']) . '.' . pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION));",
    ),
    (
        "upload ext list",
        "SKY-D215",
        False,
        "$e=pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION); if (!in_array($e, ['png'], true)) exit; move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);",
    ),
    (
        "upload type check",
        "SKY-D215",
        False,
        "if ($_FILES['f']['type'] != 'image/png') exit; move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);",
    ),
    (
        "upload image check",
        "SKY-D215",
        False,
        "if (!getimagesize($_FILES['f']['tmp_name'])) exit; move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);",
    ),
    (
        "upload to fixed",
        "SKY-D215",
        False,
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/avatar.png');",
    ),
    (
        "upload id",
        "SKY-D215",
        False,
        "$id=(int)$_POST['id']; move_uploaded_file($_FILES['f']['tmp_name'], \"up/$id.png\");",
    ),
    ("copy dest", "SKY-D215", True, "copy('/a', '/b/' . $_GET['v']);"),
    ("copy dest fixed", "SKY-D215", False, "copy('/a', '/b/c');"),
    (
        "rename dest basename",
        "SKY-D215",
        False,
        "rename('/a', '/b/' . basename($_GET['v']));",
    ),
    ("copy tmp", "SKY-D215", False, "copy($_FILES['f']['tmp_name'], '/b/c');"),
    (
        "upload project cleaner",
        "SKY-D215",
        False,
        "$n=str2url($_FILES['f']['name']); move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $n);",
    ),
    (
        "upload pathinfo array",
        "SKY-D215",
        False,
        "$p=pathinfo($_FILES['f']['name']); move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . str2url($p['filename']) . '.png');",
    ),
    (
        "copy dest project function",
        "SKY-D215",
        False,
        "copy('/a', target_for($_GET['v']));",
    ),
    (
        "response download",
        "SKY-D215",
        True,
        "return response()->download(storage_path('app/' . $request->input('v')));",
    ),
    (
        "response file",
        "SKY-D215",
        True,
        "return response()->file('/srv/' . $request->input('v'));",
    ),
    (
        "response download basename",
        "SKY-D215",
        False,
        "return response()->download('/srv/' . basename($request->input('v')));",
    ),
    (
        "response download name only",
        "SKY-D215",
        False,
        "return response()->download('/srv/a.pdf', $request->input('v'));",
    ),
    (
        "response download model",
        "SKY-D215",
        False,
        "$d=Doc::findOrFail($request->input('v')); return response()->download($d->path);",
    ),
    (
        "storage download",
        "SKY-D215",
        False,
        "return Storage::download($request->input('v'));",
    ),
    ("request file", "SKY-D215", False, "$x=$request->file($request->input('v'));"),
    ("other download", "SKY-D215", False, "$client->download($request->input('v'));"),
    (
        "BinaryFileResponse",
        "SKY-D215",
        True,
        "return new BinaryFileResponse('/srv/' . $request->query->get('v'));",
    ),
    (
        "BinaryFileResponse safe",
        "SKY-D215",
        False,
        "return new BinaryFileResponse('/srv/' . basename($request->query->get('v')));",
    ),
    (
        "Response raw",
        "SKY-D228",
        True,
        "return new Response($request->query->get('v'));",
    ),
    (
        "Response html",
        "SKY-D228",
        True,
        "$n=$request->query->get('v'); return new Response('<h1>' . $n . '</h1>');",
    ),
    (
        "Response html var",
        "SKY-D228",
        True,
        "$n=$request->query->get('v'); $h=\"<h1>$n</h1>\"; return new Response($h, 200);",
    ),
    (
        "Response escaped",
        "SKY-D228",
        False,
        "return new Response('<h1>' . htmlspecialchars($request->query->get('v')) . '</h1>');",
    ),
    (
        "Response json",
        "SKY-D228",
        False,
        "return new Response(json_encode(['a' => $request->query->get('v')]), 200, ['Content-Type' => 'application/json']);",
    ),
    (
        "Response header after",
        "SKY-D228",
        False,
        "$r=new Response($request->query->get('v')); $r->headers->set('Content-Type', 'text/plain'); return $r;",
    ),
    (
        "Response rendered",
        "SKY-D228",
        False,
        "return new Response($twig->render('a.html', ['v' => $request->query->get('v')]));",
    ),
    (
        "Response status",
        "SKY-D228",
        False,
        "return new Response('ok', $request->query->get('v'));",
    ),
    (
        "Response int",
        "SKY-D228",
        False,
        "return new Response((int) $request->query->get('v'));",
    ),
    (
        "response() html",
        "SKY-D228",
        True,
        "return response('<h1>' . $request->input('v') . '</h1>');",
    ),
    ("response() array", "SKY-D228", False, "return response($request->all());"),
    (
        "response() plain value",
        "SKY-D228",
        False,
        "return response($request->input('v'));",
    ),
    (
        "response() e()",
        "SKY-D228",
        False,
        "return response('<h1>' . e($request->input('v')) . '</h1>');",
    ),
    (
        "response() with header",
        "SKY-D228",
        False,
        "return response('<a>' . $request->input('v') . '</a>')->header('Content-Type', 'application/xml');",
    ),
    (
        "fromShell",
        "SKY-D212",
        True,
        "$p=Process::fromShellCommandline('ls ' . $request->query->get('v'));",
    ),
    (
        "fromShell interp",
        "SKY-D212",
        True,
        "$v=$request->query->get('v'); $p=Process::fromShellCommandline(\"ls $v\");",
    ),
    (
        "fromShell escaped",
        "SKY-D212",
        False,
        "$p=Process::fromShellCommandline('ls ' . escapeshellarg($request->query->get('v')));",
    ),
    (
        "fromShell env",
        "SKY-D212",
        False,
        "$p=Process::fromShellCommandline('ls \"$DIR\"'); $p->run(null, ['DIR' => $request->query->get('v')]);",
    ),
    ("fromShell fixed", "SKY-D212", False, "$p=Process::fromShellCommandline('ls /');"),
    (
        "new Process list",
        "SKY-D212",
        False,
        "$p=new Process(['ls', $request->query->get('v')]);",
    ),
    (
        "simplexml noent",
        "SKY-D236",
        True,
        "$x=simplexml_load_string(file_get_contents('php://input'), 'SimpleXMLElement', LIBXML_NOENT);",
    ),
    (
        "simplexml noent or",
        "SKY-D236",
        True,
        "$b=file_get_contents('php://input'); $x=simplexml_load_string($b, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_DTDLOAD);",
    ),
    (
        "simplexml default",
        "SKY-D236",
        False,
        "$x=simplexml_load_string(file_get_contents('php://input'));",
    ),
    (
        "simplexml nocdata",
        "SKY-D236",
        False,
        "$x=simplexml_load_string(file_get_contents('php://input'), null, LIBXML_NOCDATA);",
    ),
    (
        "simplexml fixed",
        "SKY-D236",
        False,
        "$x=simplexml_load_string('<a/>', null, LIBXML_NOENT);",
    ),
    (
        "loadXML",
        "SKY-D236",
        True,
        "$d=new DOMDocument(); $d->loadXML(file_get_contents('php://input'), LIBXML_NOENT);",
    ),
    (
        "loadXML nonet",
        "SKY-D236",
        False,
        "$d->loadXML(file_get_contents('php://input'), LIBXML_NONET);",
    ),
    (
        "disabled loader",
        "SKY-D236",
        False,
        "libxml_disable_entity_loader(true); $d->loadXML(file_get_contents('php://input'), LIBXML_NOENT);",
    ),
    ("header", "SKY-D230", True, "header('Location: ' . $_GET['v']);"),
    ("header interp", "SKY-D230", True, "$u=$_GET['v']; header(\"Location: $u\");"),
    ("header lower", "SKY-D230", True, "header('location:' . $_GET['v'], true, 302);"),
    (
        "header default",
        "SKY-D230",
        True,
        "$u=$_GET['v'] ?? '/'; header('Location: ' . $u);",
    ),
    ("header path", "SKY-D230", False, "header('Location: /p?x=' . $_GET['v']);"),
    (
        "header page",
        "SKY-D230",
        False,
        "header('Location: index.php?id=' . $_GET['v']);",
    ),
    (
        "header fixed host",
        "SKY-D230",
        False,
        "header('Location: https://a.com/' . $_GET['v']);",
    ),
    (
        "header open host",
        "SKY-D230",
        True,
        "header('Location: https://' . $_GET['v'] . '/x');",
    ),
    (
        "header subdomain",
        "SKY-D230",
        True,
        "header('Location: https://a.' . $_GET['v']);",
    ),
    ("header self", "SKY-D230", False, "header('Location: ' . $_SERVER['PHP_SELF']);"),
    (
        "header referer",
        "SKY-D230",
        False,
        "header('Location: ' . $_SERVER['HTTP_REFERER']);",
    ),
    (
        "header uri",
        "SKY-D230",
        False,
        "header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']);",
    ),
    ("header cookie", "SKY-D230", False, "header('Location: ' . $_COOKIE['back']);"),
    ("header session", "SKY-D230", False, "header('Location: ' . $_SESSION['back']);"),
    ("header int", "SKY-D230", False, "header('Location: ' . (int) $_GET['v']);"),
    (
        "header list",
        "SKY-D230",
        False,
        "$u=$_GET['v']; if (!in_array($u, ['/a','/b'], true)) $u='/a'; header('Location: ' . $u);",
    ),
    (
        "header host check",
        "SKY-D230",
        False,
        "$u=$_GET['v']; if (parse_url($u, PHP_URL_HOST) !== 'a.com') exit; header('Location: ' . $u);",
    ),
    (
        "header path part",
        "SKY-D230",
        False,
        "header('Location: ' . parse_url($_GET['v'], PHP_URL_PATH));",
    ),
    (
        "header urlencode",
        "SKY-D230",
        False,
        "header('Location: ' . urlencode($_GET['v']));",
    ),
    (
        "header html escaped",
        "SKY-D230",
        True,
        "header('Location: ' . htmlspecialchars($_GET['v']));",
    ),
    ("header other", "SKY-D230", False, "header('X-A: ' . $_GET['v']);"),
    (
        "header map",
        "SKY-D230",
        False,
        "$m=['a'=>'/a']; header('Location: ' . ($m[$_GET['v']] ?? '/'));",
    ),
    (
        "header slash check only",
        "SKY-D230",
        True,
        "$u=$_GET['v']; if (strpos($u,'http')===0) exit; header('Location: ' . $u);",
    ),
    ("refresh", "SKY-D230", True, "header('Refresh: 5; url=' . $_GET['v']);"),
    ("sprintf", "SKY-D230", True, "header(sprintf('Location: %s', $_GET['v']));"),
    ("sprintf d", "SKY-D230", False, "header(sprintf('Location: %d', $_GET['v']));"),
    ("laravel redirect", "SKY-D230", True, "return redirect($request->input('v'));"),
    ("laravel to", "SKY-D230", True, "return redirect()->to($request->input('v'));"),
    (
        "laravel away",
        "SKY-D230",
        True,
        "return redirect()->away($request->input('v'));",
    ),
    (
        "laravel Redirect",
        "SKY-D230",
        True,
        "return Redirect::to($request->input('v'));",
    ),
    (
        "laravel route",
        "SKY-D230",
        False,
        "return redirect()->route('a', $request->input('v'));",
    ),
    (
        "laravel with",
        "SKY-D230",
        False,
        "return redirect('/a')->with('v', $request->input('v'));",
    ),
    (
        "laravel path",
        "SKY-D230",
        False,
        "return redirect('/a/' . $request->input('v'));",
    ),
    ("laravel back", "SKY-D230", False, "return redirect()->back();"),
    (
        "laravel header",
        "SKY-D230",
        False,
        "return redirect($request->header('Referer'));",
    ),
    (
        "laravel fullUrl",
        "SKY-D230",
        False,
        "return redirect($request->fullUrlWithQuery(['a' => 1]));",
    ),
    ("laravel intended", "SKY-D230", False, "return redirect()->intended('/a');"),
    (
        "RedirectResponse",
        "SKY-D230",
        True,
        "return new RedirectResponse($request->query->get('v'));",
    ),
    (
        "RedirectResponse url",
        "SKY-D230",
        False,
        "return new RedirectResponse($urls->generate('a', ['v' => $request->query->get('v')]));",
    ),
    (
        "RedirectResponse uri",
        "SKY-D230",
        False,
        "return new RedirectResponse($request->getUri());",
    ),
    ("wp_redirect", "SKY-D230", True, "wp_redirect($_GET['v']);"),
    ("wp_safe_redirect", "SKY-D230", False, "wp_safe_redirect($_GET['v']);"),
    ("wp_redirect add_query", "SKY-D230", False, "wp_redirect(home_url('/a'));"),
    (
        "parts path",
        "SKY-D230",
        False,
        "$p=parse_url($_GET['v']); header('Location: ' . $p['path']);",
    ),
    (
        "parts host",
        "SKY-D230",
        True,
        "$p=parse_url($_GET['v']); header('Location: http://' . $p['host'] . '/');",
    ),
    (
        "parts other var",
        "SKY-D230",
        True,
        "$p=parse_url($_GET['v']); $p=$_GET; header('Location: ' . $p['path']);",
    ),
    ("extract get", "SKY-D234", True, "extract($_GET);"),
    ("extract request", "SKY-D234", True, "extract($_REQUEST);"),
    ("extract skip", "SKY-D234", False, "extract($_GET, EXTR_SKIP);"),
    ("extract prefix", "SKY-D234", False, "extract($_GET, EXTR_PREFIX_ALL, 'r');"),
    ("extract overwrite", "SKY-D234", True, "extract($_POST, EXTR_OVERWRITE);"),
    ("extract array", "SKY-D234", False, "extract(['a' => $_GET['a']]);"),
    ("extract row", "SKY-D234", False, "extract($row);"),
    (
        "extract filtered",
        "SKY-D234",
        False,
        "extract(array_intersect_key($_GET, ['a' => 1]));",
    ),
    ("extract laravel", "SKY-D234", True, "extract($request->all());"),
    ("extract only", "SKY-D234", False, "extract($request->only('a'));"),
]
# The same calls on classes that only share the name.
_OTHER_IMPORTS = [
    (
        "BinaryFileResponse other class",
        "SKY-D215",
        False,
        "use App\\BinaryFileResponse;",
        "return new BinaryFileResponse('/srv/' . $request->query->get('v'));",
    ),
    (
        "Response psr",
        "SKY-D228",
        False,
        "use GuzzleHttp\\Psr7\\Response;",
        "return new Response($request->query->get('v'));",
    ),
    (
        "facade run",
        "SKY-D212",
        True,
        "use Illuminate\\Support\\Facades\\Process;",
        "Process::run('ls ' . $request->input('v'));",
    ),
    (
        "facade run list",
        "SKY-D212",
        False,
        "use Illuminate\\Support\\Facades\\Process;",
        "Process::run(['ls', $request->input('v')]);",
    ),
    (
        "other Process",
        "SKY-D212",
        False,
        "use App\\Process;",
        "Process::run('ls ' . $request->input('v'));",
    ),
    (
        "new SXE",
        "SKY-D236",
        True,
        "",
        "$d=new SimpleXMLElement($_POST['x'], LIBXML_NOENT);",
    ),
]
_RENDERED_AND_QUERY_BUILDER = [
    ("SKY-D228", False, "echo $twig->render('a.html', ['v' => $_GET['v']]);"),
    ("SKY-D228", False, "$h = $this->render('a', ['v' => $_GET['v']]); echo $h;"),
    ("SKY-D228", False, "echo view('a', ['v' => $_GET['v']]);"),
    (
        "SKY-D228",
        False,
        "echo $this->template->render('a', array('v' => $this->request->getStringParam('v')));",
    ),
    ("SKY-D228", True, "echo $_GET['v'];"),
    ("SKY-D228", True, "echo $x->wrap($_GET['v']);"),
    ("SKY-D228", True, "echo renderName($_GET['v']);"),
    ("SKY-D228", False, "echo $twig->render('a.html', $_GET);"),
    ("SKY-D228", True, "echo $twig->render($_GET['t']) . $_GET['v'];"),
    ("SKY-D228", True, "echo $md->render($_GET['v']);"),
    ("SKY-D211", False, "DB::table('u')->insert($request->all());"),
    (
        "SKY-D211",
        False,
        "DB::table('u')->where('id',1)->update($request->validated());",
    ),
    ("SKY-D211", False, "DB::table('u')->select($request->input('c'))->get();"),
    ("SKY-D211", False, "DB::connection('x')->table('u')->insert($request->all());"),
    (
        "SKY-D211",
        True,
        "DB::connection('x')->select('select * from u where n='.$request->input('n'));",
    ),
    ("SKY-D211", True, "DB::select('select * from u where n='.$request->input('n'));"),
    ("SKY-D211", True, "DB::table('u')->whereRaw('n='.$request->input('n'))->get();"),
    ("SKY-D211", True, "DB::table('u')->select(DB::raw($request->input('c')))->get();"),
    ("SKY-D211", True, "DB::table('u')->orderByRaw($request->input('c'))->get();"),
    ("SKY-D211", False, "DB::query()->from('u')->insert($request->all());"),
    (
        "SKY-D211",
        True,
        "DB::connection('x')->getPdo()->query('select '.$request->input('n'));",
    ),
    ("SKY-D211", False, "User::query()->update($request->all());"),
    (
        "SKY-D211",
        True,
        "DB::connection()->statement('drop table '.$request->input('n'));",
    ),
    ("SKY-D211", True, "$u=User::selectRaw($request->input('c'))->get();"),
    ("SKY-D211", False, "$r->where('name', $request->input('n'));"),
    ("SKY-D211", False, "$r->where($request->input('c'), 1);"),
    ("SKY-D211", True, "$r->where(\"name = '\" . $request->input('n') . \"'\");"),
    ("SKY-D211", False, "$r->where(fn($q) => $q->where('a', $request->input('n')));"),
    ("SKY-D211", False, "$r->where(['name' => $request->input('n')]);"),
    ("SKY-D211", False, "$r->where('name', 'like', '%' . $request->input('n') . '%');"),
]


def _rules(tmp_path, source: str) -> set[str]:
    path = tmp_path / "page.php"
    path.write_text(source, encoding="utf-8")
    return {finding["rule_id"] for finding in scan_php_file(str(path), {})[7]}


@pytest.mark.parametrize("layout", _LAYOUTS)
@pytest.mark.parametrize(
    ("rule", "reported", "code"),
    [case[1:] for case in _CASES],
    ids=[case[0] for case in _CASES],
)
def test_framework_calls(tmp_path, layout, rule, reported, code):
    source = _LAYOUTS[layout] % (_IMPORTS, code)
    assert (rule in _rules(tmp_path, source)) is reported


@pytest.mark.parametrize(
    ("rule", "reported", "imports", "code"),
    [case[1:] for case in _OTHER_IMPORTS],
    ids=[case[0] for case in _OTHER_IMPORTS],
)
def test_the_import_decides_the_class(tmp_path, rule, reported, imports, code):
    source = _LAYOUTS["page"] % (imports, code)
    assert (rule in _rules(tmp_path, source)) is reported


@pytest.mark.parametrize(("rule", "reported", "code"), _RENDERED_AND_QUERY_BUILDER)
def test_templates_and_query_builders(tmp_path, rule, reported, code):
    source = f"<?php\nfunction f($twig, $x, $md, $request, $r) {{\n{code}\n}}\n"
    assert (rule in _rules(tmp_path, source)) is reported
