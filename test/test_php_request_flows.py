"""Request data that PHP code hands to another function, method or file."""

from __future__ import annotations

import pytest

from skylos.rules.danger import request_flows
from skylos.visitors.languages.php import PHP_SOURCE_EXTS
from skylos.visitors.languages.php.request_flows import php_request_flows

# (what the code does, rule, whether it is reported, {file: PHP code})
_CASES = [
    (
        "audit helper sql 0",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\nfunction go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); }\ngo($_GET['q']);\n"
        },
    ),
    (
        "audit method sql 0",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\nclass R { public function go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); } }\n$r = new R();\n$r->go($_GET['q']);\n"
        },
    ),
    (
        "audit file sql 0",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\nrequire 'b.php';\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); }\n",
        },
    ),
    (
        "static file sql 0",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\nuse App\\Svc;\nSvc::go($_GET['q']);\n",
            "b.php": "<?php\nnamespace App;\nclass Svc { public static function go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); } }\n",
        },
    ),
    (
        "this sql 0",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\nclass R { public function a() { $this->go($_GET['q']); } private function go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); } }\n"
        },
    ),
    (
        "injected sql 0",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\nnamespace App;\nclass C { public function __construct(private Repo $repo) {} public function a() { $this->repo->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App;\nclass Repo { public function go(string $v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); } }\n",
        },
    ),
    (
        "audit helper sql 1",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\nfunction go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); }\ngo((int) $_GET['q']);\n"
        },
    ),
    (
        "audit method sql 1",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\nclass R { public function go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); } }\n$r = new R();\n$r->go((int) $_GET['q']);\n"
        },
    ),
    (
        "audit file sql 1",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\nrequire 'b.php';\ngo((int) $_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); }\n",
        },
    ),
    (
        "static file sql 1",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\nuse App\\Svc;\nSvc::go((int) $_GET['q']);\n",
            "b.php": "<?php\nnamespace App;\nclass Svc { public static function go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); } }\n",
        },
    ),
    (
        "this sql 1",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\nclass R { public function a() { $this->go((int) $_GET['q']); } private function go($v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); } }\n"
        },
    ),
    (
        "injected sql 1",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\nnamespace App;\nclass C { public function __construct(private Repo $repo) {} public function a() { $this->repo->go((int) $_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App;\nclass Repo { public function go(string $v) { global $pdo; $pdo->query(\"select * from t where n='$v'\"); } }\n",
        },
    ),
    (
        "audit helper path 0",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nfunction go($v) { global $pdo; readfile(\"/data/\" . $v); }\ngo($_GET['q']);\n"
        },
    ),
    (
        "audit method path 0",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nclass R { public function go($v) { global $pdo; readfile(\"/data/\" . $v); } }\n$r = new R();\n$r->go($_GET['q']);\n"
        },
    ),
    (
        "audit file path 0",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nrequire 'b.php';\ngo($_GET['q']);\n",
            "b.php": '<?php\nfunction go($v) { global $pdo; readfile("/data/" . $v); }\n',
        },
    ),
    (
        "static file path 0",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nuse App\\Svc;\nSvc::go($_GET['q']);\n",
            "b.php": '<?php\nnamespace App;\nclass Svc { public static function go($v) { global $pdo; readfile("/data/" . $v); } }\n',
        },
    ),
    (
        "this path 0",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nclass R { public function a() { $this->go($_GET['q']); } private function go($v) { global $pdo; readfile(\"/data/\" . $v); } }\n"
        },
    ),
    (
        "injected path 0",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App;\nclass C { public function __construct(private Repo $repo) {} public function a() { $this->repo->go($_GET['q']); } }\n",
            "b.php": '<?php\nnamespace App;\nclass Repo { public function go(string $v) { global $pdo; readfile("/data/" . $v); } }\n',
        },
    ),
    (
        "audit helper path 1",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nfunction go($v) { global $pdo; readfile(\"/data/\" . $v); }\ngo((int) $_GET['q']);\n"
        },
    ),
    (
        "audit method path 1",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nclass R { public function go($v) { global $pdo; readfile(\"/data/\" . $v); } }\n$r = new R();\n$r->go((int) $_GET['q']);\n"
        },
    ),
    (
        "audit file path 1",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nrequire 'b.php';\ngo((int) $_GET['q']);\n",
            "b.php": '<?php\nfunction go($v) { global $pdo; readfile("/data/" . $v); }\n',
        },
    ),
    (
        "static file path 1",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nuse App\\Svc;\nSvc::go((int) $_GET['q']);\n",
            "b.php": '<?php\nnamespace App;\nclass Svc { public static function go($v) { global $pdo; readfile("/data/" . $v); } }\n',
        },
    ),
    (
        "this path 1",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nclass R { public function a() { $this->go((int) $_GET['q']); } private function go($v) { global $pdo; readfile(\"/data/\" . $v); } }\n"
        },
    ),
    (
        "injected path 1",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace App;\nclass C { public function __construct(private Repo $repo) {} public function a() { $this->repo->go((int) $_GET['q']); } }\n",
            "b.php": '<?php\nnamespace App;\nclass Repo { public function go(string $v) { global $pdo; readfile("/data/" . $v); } }\n',
        },
    ),
    (
        "audit helper ssrf 0",
        "SKY-D216",
        True,
        {
            "a.php": "<?php\nfunction go($v) { global $pdo; $c = curl_init(\"http://\" . $v); curl_exec($c); }\ngo($_GET['q']);\n"
        },
    ),
    (
        "audit method ssrf 0",
        "SKY-D216",
        True,
        {
            "a.php": "<?php\nclass R { public function go($v) { global $pdo; $c = curl_init(\"http://\" . $v); curl_exec($c); } }\n$r = new R();\n$r->go($_GET['q']);\n"
        },
    ),
    (
        "audit file ssrf 0",
        "SKY-D216",
        True,
        {
            "a.php": "<?php\nrequire 'b.php';\ngo($_GET['q']);\n",
            "b.php": '<?php\nfunction go($v) { global $pdo; $c = curl_init("http://" . $v); curl_exec($c); }\n',
        },
    ),
    (
        "static file ssrf 0",
        "SKY-D216",
        True,
        {
            "a.php": "<?php\nuse App\\Svc;\nSvc::go($_GET['q']);\n",
            "b.php": '<?php\nnamespace App;\nclass Svc { public static function go($v) { global $pdo; $c = curl_init("http://" . $v); curl_exec($c); } }\n',
        },
    ),
    (
        "this ssrf 0",
        "SKY-D216",
        True,
        {
            "a.php": "<?php\nclass R { public function a() { $this->go($_GET['q']); } private function go($v) { global $pdo; $c = curl_init(\"http://\" . $v); curl_exec($c); } }\n"
        },
    ),
    (
        "injected ssrf 0",
        "SKY-D216",
        True,
        {
            "a.php": "<?php\nnamespace App;\nclass C { public function __construct(private Repo $repo) {} public function a() { $this->repo->go($_GET['q']); } }\n",
            "b.php": '<?php\nnamespace App;\nclass Repo { public function go(string $v) { global $pdo; $c = curl_init("http://" . $v); curl_exec($c); } }\n',
        },
    ),
    (
        "audit helper ssrf 1",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\nfunction go($v) { global $pdo; $c = curl_init(\"http://\" . $v); curl_exec($c); }\ngo((int) $_GET['q']);\n"
        },
    ),
    (
        "audit method ssrf 1",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\nclass R { public function go($v) { global $pdo; $c = curl_init(\"http://\" . $v); curl_exec($c); } }\n$r = new R();\n$r->go((int) $_GET['q']);\n"
        },
    ),
    (
        "audit file ssrf 1",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\nrequire 'b.php';\ngo((int) $_GET['q']);\n",
            "b.php": '<?php\nfunction go($v) { global $pdo; $c = curl_init("http://" . $v); curl_exec($c); }\n',
        },
    ),
    (
        "static file ssrf 1",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\nuse App\\Svc;\nSvc::go((int) $_GET['q']);\n",
            "b.php": '<?php\nnamespace App;\nclass Svc { public static function go($v) { global $pdo; $c = curl_init("http://" . $v); curl_exec($c); } }\n',
        },
    ),
    (
        "this ssrf 1",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\nclass R { public function a() { $this->go((int) $_GET['q']); } private function go($v) { global $pdo; $c = curl_init(\"http://\" . $v); curl_exec($c); } }\n"
        },
    ),
    (
        "injected ssrf 1",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\nnamespace App;\nclass C { public function __construct(private Repo $repo) {} public function a() { $this->repo->go((int) $_GET['q']); } }\n",
            "b.php": '<?php\nnamespace App;\nclass Repo { public function go(string $v) { global $pdo; $c = curl_init("http://" . $v); curl_exec($c); } }\n',
        },
    ),
    (
        "audit helper inc 0",
        "SKY-D255",
        True,
        {
            "a.php": "<?php\nfunction go($v) { global $pdo; include '/p/' . $v; }\ngo($_GET['q']);\n"
        },
    ),
    (
        "audit method inc 0",
        "SKY-D255",
        True,
        {
            "a.php": "<?php\nclass R { public function go($v) { global $pdo; include '/p/' . $v; } }\n$r = new R();\n$r->go($_GET['q']);\n"
        },
    ),
    (
        "audit file inc 0",
        "SKY-D255",
        True,
        {
            "a.php": "<?php\nrequire 'b.php';\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { global $pdo; include '/p/' . $v; }\n",
        },
    ),
    (
        "static file inc 0",
        "SKY-D255",
        True,
        {
            "a.php": "<?php\nuse App\\Svc;\nSvc::go($_GET['q']);\n",
            "b.php": "<?php\nnamespace App;\nclass Svc { public static function go($v) { global $pdo; include '/p/' . $v; } }\n",
        },
    ),
    (
        "this inc 0",
        "SKY-D255",
        True,
        {
            "a.php": "<?php\nclass R { public function a() { $this->go($_GET['q']); } private function go($v) { global $pdo; include '/p/' . $v; } }\n"
        },
    ),
    (
        "injected inc 0",
        "SKY-D255",
        True,
        {
            "a.php": "<?php\nnamespace App;\nclass C { public function __construct(private Repo $repo) {} public function a() { $this->repo->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App;\nclass Repo { public function go(string $v) { global $pdo; include '/p/' . $v; } }\n",
        },
    ),
    (
        "audit helper inc 1",
        "SKY-D255",
        False,
        {
            "a.php": "<?php\nfunction go($v) { global $pdo; include '/p/' . $v; }\ngo((int) $_GET['q']);\n"
        },
    ),
    (
        "audit method inc 1",
        "SKY-D255",
        False,
        {
            "a.php": "<?php\nclass R { public function go($v) { global $pdo; include '/p/' . $v; } }\n$r = new R();\n$r->go((int) $_GET['q']);\n"
        },
    ),
    (
        "audit file inc 1",
        "SKY-D255",
        False,
        {
            "a.php": "<?php\nrequire 'b.php';\ngo((int) $_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { global $pdo; include '/p/' . $v; }\n",
        },
    ),
    (
        "static file inc 1",
        "SKY-D255",
        False,
        {
            "a.php": "<?php\nuse App\\Svc;\nSvc::go((int) $_GET['q']);\n",
            "b.php": "<?php\nnamespace App;\nclass Svc { public static function go($v) { global $pdo; include '/p/' . $v; } }\n",
        },
    ),
    (
        "this inc 1",
        "SKY-D255",
        False,
        {
            "a.php": "<?php\nclass R { public function a() { $this->go((int) $_GET['q']); } private function go($v) { global $pdo; include '/p/' . $v; } }\n"
        },
    ),
    (
        "injected inc 1",
        "SKY-D255",
        False,
        {
            "a.php": "<?php\nnamespace App;\nclass C { public function __construct(private Repo $repo) {} public function a() { $this->repo->go((int) $_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App;\nclass Repo { public function go(string $v) { global $pdo; include '/p/' . $v; } }\n",
        },
    ),
    (
        "typed param",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nclass C { function a(Repo $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "nullable param",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nclass C { function a(?Repo $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "untyped param",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nclass C { function a($r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "alias",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo as Rx;\nclass C { function a(Rx $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "group use",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\{Repo, Other};\nclass C { function a(Repo $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "not imported: another class",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace App\\C;\n\nclass C { function a(Repo $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "other class same name",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\Z\\Repo;\nclass C { function a(Repo $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "fq name",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\n\nclass C { function a() { (new \\App\\S\\Repo())->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "typed property",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nclass C { private Repo $r; function a() { $this->r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "ctor assigned property",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nclass C { private $r; function __construct(Repo $r) { $this->r = $r; } function a() { $this->r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "ctor new property",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nclass C { private $r; function __construct() { $this->r = new Repo(); } function a() { $this->r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "property set twice",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nclass C { private $r; function __construct() { $this->r = new Repo(); } function s($x) { $this->r = $x; } function a() { $this->r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "app()",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nclass C { function a() { app(Repo::class)->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "inherited method",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Sub;\nclass C { function a(Sub $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
            "c.php": "<?php\nnamespace App\\S;\nclass Sub extends Repo { }\n",
        },
    ),
    (
        "overridden safe",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Sub;\nclass C { function a(Sub $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
            "c.php": "<?php\nnamespace App\\S;\nclass Sub extends Repo { function go($v) { } }\n",
        },
    ),
    (
        "parent::",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\S;\nclass Sub extends Repo { function go($v) { parent::go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "interface one impl",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\RI;\nclass C { function a(RI $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo implements RI { public function go($v) { readfile('/data/' . $v); } }\n",
            "c.php": "<?php\nnamespace App\\S;\ninterface RI { public function go($v); }\n",
        },
    ),
    (
        "interface two impl",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\RI;\nclass C { function a(RI $r) { $r->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo implements RI { public function go($v) { readfile('/data/' . $v); } }\n",
            "c.php": "<?php\nnamespace App\\S;\ninterface RI { public function go($v); }\n",
            "d.php": "<?php\nnamespace App\\S;\nclass Repo2 implements RI { public function go($v) { } }\n",
        },
    ),
    (
        "trait method",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\T;\nclass C { use T; function a() { $this->go($_GET['q']); } }\n",
            "b.php": "<?php\nnamespace App\\S;\ntrait T { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "two functions same name",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
            "c.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "own namespace function",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace A;\ngo($_GET['q']);\n",
            "b.php": "<?php\nnamespace A;\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "other namespace function",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace A;\ngo($_GET['q']);\n",
            "b.php": "<?php\nnamespace B;\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "use function",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace A;\nuse function B\\go;\ngo($_GET['q']);\n",
            "b.php": "<?php\nnamespace B;\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "constructor",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnew F($_GET['q']);\n",
            "b.php": "<?php\nclass F { function __construct($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "method named like function",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nclass F { function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "var reassigned type",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\n$r = new F(); $r = $x; $r->go($_GET['q']);\n",
            "b.php": "<?php\nclass F { function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "var two branches same type",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nif ($a) { $r = new F(1); } else { $r = new F(2); } $r->go($_GET['q']);\n",
            "b.php": "<?php\nclass F { function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "second param",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo(1, $_GET['q']);\n",
            "b.php": "<?php\nfunction go($a, $v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "other param",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q'], 1);\n",
            "b.php": "<?php\nfunction go($a, $v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "named arg",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo(v: $_GET['q']);\n",
            "b.php": "<?php\nfunction go($a = 1, $v = 2) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "named arg other",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo(a: $_GET['q']);\n",
            "b.php": "<?php\nfunction go($a = 1, $v = 2) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "int param",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go(int $v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "nullable int param",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go(?int $v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "int|string param",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go(int|string $v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "object param",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go(Path $v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "variadic",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo('a', $_GET['q']);\n",
            "b.php": "<?php\nfunction go(...$vs) { foreach ($vs as $v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "by ref",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\n$x=$_GET['q']; go($x);\n",
            "b.php": "<?php\nfunction go(&$v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "array literal other key",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo(['q' => $_GET['q'], 'f' => 'a']);\n",
            "b.php": "<?php\nfunction go($o) { readfile('/d/' . $o['f']); }\n",
        },
    ),
    (
        "array var other key",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\n$o=['q' => $_GET['q'], 'f' => 'a']; go($o);\n",
            "b.php": "<?php\nfunction go($o) { readfile('/d/' . $o['f']); }\n",
        },
    ),
    (
        "array items other key",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\n$o=[]; $o['q']=$_GET['q']; go($o);\n",
            "b.php": "<?php\nfunction go($o) { readfile('/d/' . $o['f']); }\n",
        },
    ),
    (
        "whole $_POST",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_POST);\n",
            "b.php": "<?php\nfunction go($o) { readfile('/d/' . $o['f']); }\n",
        },
    ),
    (
        "foreach of list",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_POST['files']);\n",
            "b.php": "<?php\nfunction go(array $o) { foreach ($o as $v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "object built from request",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo(new U($_GET['q']));\n",
            "b.php": "<?php\nfunction go($o) { readfile('/d/' . $o->name); }\n",
        },
    ),
    (
        "lookup result",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo(find_user($_GET['q']));\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "method lookup result",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($repo->load($_GET['q']));\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "text functions",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo(trim(strtolower($_GET['q'])));\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: in_array callee",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!in_array($v, ['a'], true)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: in_array unknown list",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!in_array($v, $this_list)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: unknown check",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!is_allowed($v)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: method check",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!$v_check->ok($v)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: throw check",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!ctype_alnum($v)) throw new E(); readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: dotdot check",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (strpos($v, '..') !== false) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: regex blacklist",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (preg_match('/[^a-z]/', $v)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: validate stmt",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { validate_path($v); readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: assert static",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { Assert::alnum($v); readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: method stmt",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $x->checkName($v); readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: cleaned",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $v = clean_name($v); readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: basename",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $v = basename($v); readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: int",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $v = (int) $v; readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check: realpath prefix",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $v = realpath('/data/' . $v); if (strpos($v, '/data/') !== 0) { return; } readfile($v); }\n",
        },
    ),
    (
        "check: realpath prefix bare base",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $b = realpath('/data'); $v = realpath($b . $v); if (strpos($v, $b) !== 0) { return; } readfile($v); }\n",
        },
    ),
    (
        "check: overwritten",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $v = 'a'; readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: empty",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (empty($v)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: isset",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!isset($v)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: strlen",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (strlen($v) > 200) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: exists",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!file_exists('/data/' . $v)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: other checked",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $w = $_GET['w']; if (!is_allowed($w)) { return; } readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: log",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { error_log($v); readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: trim",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $v = trim($v); readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: default",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $v = $v ?: 'a'; readfile('/data/' . $v); }\n",
        },
    ),
    (
        "no check: is_string",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!is_string($v)) return; readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check in caller",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\n$x=$_GET['q']; if (!is_allowed($x)) exit; go($x);\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "check in caller static",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\n$x=$_GET['q']; V::validate($x); go($x);\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "scheme check only",
        "SKY-D216",
        True,
        {
            "a.php": "<?php\n$x=$_GET['q']; if (strpos($x,'http') !== 0) exit; go($x);\n",
            "b.php": "<?php\nfunction go($v) { curl_init($v); }\n",
        },
    ),
    (
        "host list unknown",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $h = parse_url($v, PHP_URL_HOST); if (!in_array($h, $this_hosts)) return; curl_init($v); }\n",
        },
    ),
    (
        "host helper",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { if (!is_public_url($v)) return; curl_init($v); }\n",
        },
    ),
    (
        "fixed host in caller",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\ngo('https://a.com/' . $_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { curl_init($v); }\n",
        },
    ),
    (
        "fixed host in callee",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { curl_init('https://a.com/' . $v); }\n",
        },
    ),
    (
        "path only used in url",
        "SKY-D216",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { curl_init($v); }\n",
        },
    ),
    (
        "sql placeholder callee",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $s=$db->prepare('select ?'); $s->execute([$v]); }\n",
        },
    ),
    (
        "sql escaped caller",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\ngo(mysqli_real_escape_string($l,$_GET['q']));\n",
            "b.php": "<?php\nfunction go($v) { $db->query(\"select * from t where n='$v'\"); }\n",
        },
    ),
    (
        "sql escaped caller unquoted",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\ngo(mysqli_real_escape_string($l,$_GET['q']));\n",
            "b.php": '<?php\nfunction go($v) { $db->query("select * from t where n=$v"); }\n',
        },
    ),
    (
        "sql built by caller",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\ngo(\"select * from t where n='\" . $_GET['q'] . \"'\");\n",
            "b.php": "<?php\nfunction go($v) { mysqli_query($l, $v); }\n",
        },
    ),
    (
        "wrapper method already reported",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\nclass Db { function query($s) { return mysqli_query($this->l, $s); } }\n$d = new Db(); $d->query(\"select '\" . $_GET['q'] . \"'\");\n"
        },
    ),
    (
        "own prepare method in callee",
        "SKY-D211",
        False,
        {
            "a.php": "<?php\nclass M { function make($v) { $this->prepare($v); } function prepare($w) { return [$w]; } }\n(new M())->make($_GET['q']);\n",
            "b.php": "<?php\nfunction go($z) {  }\n",
        },
    ),
    (
        "own query wrapper in callee",
        "SKY-D211",
        True,
        {
            "a.php": "<?php\nclass M { function make($v) { $this->query(\"select '$v'\"); } function query($w) { return mysqli_query($this->l, $w); } }\n(new M())->make($_GET['q']);\n",
            "b.php": "<?php\nfunction go($z) {  }\n",
        },
    ),
    (
        "two steps",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\none($_GET['q']);\n",
            "b.php": "<?php\nfunction one($a) { two($a); }\n",
            "c.php": "<?php\nfunction two($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "two steps checked between",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\none($_GET['q']);\n",
            "b.php": "<?php\nfunction one($a) { if (!ok($a)) return; two($a); }\n",
            "c.php": "<?php\nfunction two($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "recursion",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\ngo($_GET['q']);\nfunction go($v) { go($v); readfile('/data/' . $v); }\n"
        },
    ),
    (
        "laravel request",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nuse Illuminate\\Http\\Request;\nclass C { function a(Request $request, Repo $r) { $r->go($request->input('f')); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "laravel integer",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nnamespace App\\C;\nuse App\\S\\Repo;\nuse Illuminate\\Http\\Request;\nclass C { function a(Request $request, Repo $r) { $r->go($request->integer('f')); } }\n",
            "b.php": "<?php\nnamespace App\\S;\nclass Repo { public function go($v) { readfile('/data/' . $v); } }\n",
        },
    ),
    (
        "already dangerous without request",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { readfile($_GET['z']); }\n",
        },
    ),
    (
        "no request",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($x);\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "callee property",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { $this->v = $v; readfile($this->w); }\n",
        },
    ),
    (
        "command line argument",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\n$x=$_SERVER['argv'][1]; go($x);\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "address parameter plus query",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\ngo('https://a.com/d.php', ['rid' => $_GET['r']]);\n",
            "b.php": "<?php\nfunction go($u, $d) { $u .= strpos($u,'?') === false ? '?' : '&'; $u .= http_build_query($d); curl_init($u); readfile($u); }\n",
        },
    ),
    (
        "address base plus request",
        "SKY-D216",
        False,
        {
            "a.php": "<?php\ngo($_GET['q']);\n",
            "b.php": "<?php\nfunction go($v) { curl_init($this->base . $v); }\n",
        },
    ),
    (
        "closure arg use",
        "SKY-D215",
        True,
        {
            "a.php": "<?php\n$x=$_GET['q']; $f=function() use ($x) { go($x); }; $f();\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
    (
        "enum from",
        "SKY-D215",
        False,
        {
            "a.php": "<?php\nuse App\\St;\ngo(St::from($_GET['q'])->value);\n",
            "b.php": "<?php\nfunction go($v) { readfile('/data/' . $v); }\n",
        },
    ),
]


@pytest.mark.parametrize(
    ("rule", "reported", "files"),
    [case[1:] for case in _CASES],
    ids=[case[0] for case in _CASES],
)
def test_request_flow(rule, reported, files):
    rules = {f["rule_id"] for f in php_request_flows(list(files), files.get)}
    assert rules == ({rule} if reported else set())


def test_flow_names_the_request_file_and_the_function():
    files = {
        "page.php": "<?php\ngo($_GET['q']);\n",
        "lib.php": "<?php\n\nfunction go($v) {\n  readfile('/data/' . $v);\n}\n",
    }
    (finding,) = php_request_flows(list(files), files.get)
    assert (finding["file"], finding["line"]) == ("lib.php", 4)
    assert "page.php reaches this line through go()" in finding["message"]


def test_every_php_file_type_is_followed():
    assert set(request_flows._PHP_SUFFIXES) == set(PHP_SOURCE_EXTS)
