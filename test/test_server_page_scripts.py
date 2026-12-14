"""Scripts and functions that pages of server frameworks use."""

import json

import pytest

from skylos.analyzer import analyze

_SCRIPT = "function greet() { return 1; }\nfunction never() { return 2; }\n"


def _scan(tmp_path, files):
    for path, source in files.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), conf=60))
    root = tmp_path.resolve().as_posix() + "/"
    files = {item["file"].replace(root, "") for item in result.get("unused_files", [])}
    return files, {item["name"] for item in result.get("unused_functions", [])}


_PAGES = {
    "html_prefix": ("web/a.html", '<script src="/static/res/app.js"></script>'),
    "php": ("web/a.php", '<script src="<?php echo base_url(\'js/app.js\'); ?>"></script>'),
    "php_quotes": ("web/a.php", '<script src="<?= asset("js/app.js") ?>"></script>'),
    "wordpress": ("web/a.php", "<?php wp_enqueue_script('a', plugins_url('js/app.js', __FILE__)); ?>"),
    "blade": ("web/a.blade.php", "<script src=\"{{ asset('js/app.js') }}\"></script>"),
    "blade_vite": ("web/a.blade.php", "@vite([\n  'css/app.css',\n  'web/js/app.js'\n])"),
    "twig": ("web/a.html.twig", "<script src=\"{{ asset('js/app.js') }}\"></script>"),
    "erb": ("web/a.html.erb", '<%= javascript_include_tag "app", defer: true %>'),
    "jsp": ("web/a.jsp", '<script src="${pageContext.request.contextPath}/js/app.js"></script>'),
    "jsp_url": ("web/a.jsp", "<script src=\"<c:url value='/js/app.js'/>\"></script>"),
    "thymeleaf": ("web/a.html", '<script th:src="@{/assets/app.js(v=${@env.version})}"></script>'),
    "razor": ("web/a.cshtml", '<script src="~/js/app.min.js" asp-append-version="true"></script>'),
    "go": ("web/a.tmpl", '<script src="{{ .Base }}/js/app.js"></script>'),
    "freemarker": ("web/a.ftl", '<script src="${base}/js/app.js"></script>'),
}


@pytest.mark.parametrize("name", _PAGES)
def test_page_loads_a_script_and_calls_one_function(tmp_path, name):
    path, load = _PAGES[name]
    files, functions = _scan(
        tmp_path,
        {
            path: f'{load}\n<button onclick="greet()">a</button>\n',
            "web/js/app.js": _SCRIPT,
            "web/js/other.js": "var a = 1;\n",
        },
    )
    assert files == {"web/js/other.js"}
    assert functions == {"never"}


@pytest.mark.parametrize(
    "source",
    [
        '<script src="https://cdn.example.com/js/app.js"></script>',
        '<!-- <script src="js/app.js"></script> -->',
        "<?php // the script js/app.js is not used ?>",
        "<script>console.log('js/app.js')</script>",
        '<script src="active.js" data-old="js/app.js"></script>',
        '<script src="active.js?path=js/app.js"></script>',
        '<script src="js/app.js.map"></script>',
        '<script-loader src="js/app.js"></script-loader>',
    ],
)
def test_page_that_does_not_load_the_script(tmp_path, source):
    files, _ = _scan(tmp_path, {"web/a.php": source, "web/js/app.js": "var a = 1;\n"})
    assert files == {"web/js/app.js"}


_LAYOUT = '<html><script src="{% static \'app.js\' %}"></script>{% block body %}{% endblock %}</html>'


@pytest.mark.parametrize(
    "body",
    [
        '<a onclick="greet()">a</a>',
        '<a href="javascript:greet()">a</a>',
        "<script>greet();</script>",
        "<script>function setup(greet) { greet(); } greet();</script>",
        "<script>function setup(greet) { window.greet(); } setup(1);</script>",
        "<script>function setup(cb = greet) { cb(); } setup();</script>",
        "<script>function setup() { let greet; } greet();</script>",
        "<script>$(document).ready(function () { greet(); });</script>",
        '<script>document.addEventListener("click", greet);</script>',
        '<script>greet("{{ name }}", {{ rows|tojson }});</script>',
        "<script>{% if name %}window.greet();{% endif %}</script>",
        '<div x-data="greet()"></div>',
    ],
)
def test_child_template_uses_the_script_of_its_layout(tmp_path, body):
    _, functions = _scan(
        tmp_path,
        {
            "templates/base.html": _LAYOUT,
            "templates/child.html": '{% extends "base.html" %}{% block body %}' + body + "{% endblock %}",
            "static/app.js": _SCRIPT,
        },
    )
    assert functions == {"never"}


@pytest.mark.parametrize(
    "body",
    [
        "<p>greet()</p>",
        "<script>// greet()\n</script>",
        "<script>function greet() {} greet();</script>",
        "<script>function setup(greet) { greet(); }</script>",
        "<script>items.map(greet => greet());</script>",
        "<script>function greet() {} window.greet();</script>",
        "<script>items.map(function greet() {});</script>",
        "<script>items.map(window => window.greet());</script>",
        '<script type="application/json">{"a": "greet()"}</script>',
        "<script>page.greet();</script>",
        "{# <script>greet()</script> #}",
    ],
)
def test_text_that_only_looks_like_a_call(tmp_path, body):
    _, functions = _scan(
        tmp_path,
        {
            "templates/base.html": _LAYOUT,
            "templates/child.html": '{% extends "base.html" %}{% block body %}' + body + "{% endblock %}",
            "static/app.js": _SCRIPT,
        },
    )
    assert functions == {"greet", "never"}


def test_function_belongs_to_the_script_that_the_page_loads(tmp_path):
    _scan(
        tmp_path,
        {
            "one/a.php": '<script src="js/a.js"></script><a onclick="greet()">a</a>',
            "one/js/a.js": "function greet() { return 1; }\n",
            "two/b.php": '<script src="js/b.js"></script>',
            "two/js/b.js": "function greet() { return 1; }\nfunction only() { later(); }\n",
        },
    )
    result = json.loads(analyze(str(tmp_path), conf=60))
    unused = {
        (item["name"], item["file"].rsplit("/", 1)[1])
        for item in result["unused_functions"]
    }
    assert unused == {("greet", "b.js"), ("only", "b.js")}


_RAILS = "app/assets/javascripts/"


@pytest.mark.parametrize(
    "files, unused",
    [
        (
            {
                "app/views/a.html.erb": '<%= javascript_include_tag "application" %>',
                f"{_RAILS}application.js": "//= require jquery\n//= require ./one\n"
                "//= require lib/two\n//= require_tree ./tree\n",
                f"{_RAILS}one.js": "var a;\n",
                f"{_RAILS}lib/two.js": "var a;\n",
                f"{_RAILS}tree/x/three.js": "var a;\n",
                f"{_RAILS}four.js": "var a;\n",
            },
            {f"{_RAILS}four.js"},
        ),
        (
            {
                "config/importmap.rb": 'pin "application"\npin "a", to: "lib/b.js"\n# pin "old"\n'
                'pin_all_from "app/javascript/controllers", under: "controllers"\n',
                "app/javascript/application.js": 'import "controllers"\n',
                "app/javascript/lib/b.js": "var a;\n",
                "app/javascript/controllers/a_controller.js": "export default class {}\n",
                "app/javascript/old.js": "var a;\n",
            },
            {"app/javascript/old.js"},
        ),
        (
            {
                "config/initializers/assets.rb": "Rails.application.config.assets.precompile "
                "+= %w( admin.js\n  shop.js )\n",
                f"{_RAILS}admin.js": "var a;\n",
                f"{_RAILS}shop.js": "var a;\n",
                f"{_RAILS}old.js": "var a;\n",
            },
            {f"{_RAILS}old.js"},
        ),
        (
            {
                "app/assets/config/manifest.js": "//= link_directory ../javascripts .js\n",
                f"{_RAILS}admin.js": "var a;\n",
                f"{_RAILS}deep/old.js": "var a;\n",
            },
            {f"{_RAILS}deep/old.js"},
        ),
    ],
    ids=["sprockets", "importmap", "precompile", "manifest"],
)
def test_rails_asset_lists(tmp_path, files, unused):
    assert _scan(tmp_path, files)[0] == unused
