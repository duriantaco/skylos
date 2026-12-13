"""Tell from its build file whether a Java module is an application.

Nothing depends on the classes of an application, so a public method that the
project never calls is unused. A library, or a module that may be one, keeps
its public methods.
"""

from __future__ import annotations

import re
from pathlib import Path
from xml.etree import ElementTree

from skylos.core.safe_cache_io import read_project_text_no_symlink

_MAX_BYTES = 512_000
BUILD_FILES = ("pom.xml", "build.gradle", "build.gradle.kts")
_MAVEN_APPLICATION_PLUGINS = frozenset(
    {"quarkus-maven-plugin", "spring-boot-maven-plugin"}
)
_UNSAFE_XML = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_GRADLE_COMMENT = re.compile(r"/\*.*?\*/|(?<!:)//[^\n]*", re.DOTALL)
_GRADLE_PLUGIN = re.compile(
    r"""(?:\bid\s*\(?\s*|\bplugin\s*[:=]\s*)["']([\w.-]+)["']([^\n]*)"""
)
# ``plugins { application }`` in the Kotlin form of the build file.
_GRADLE_BARE_PLUGIN = re.compile(
    r"(?m)^\s*`?(application|war|java-library|maven-publish)`?\s*$"
)
_GRADLE_APPLICATIONS = frozenset(
    {
        "application",
        "com.android.application",
        "io.quarkus",
        "org.springframework.boot",
        "war",
    }
)
# The module is also published, or its classes are a library for the others.
_GRADLE_LIBRARY = re.compile(
    r"maven-publish|java-library|java-gradle-plugin|android\.library|publishing\s*\{"
    r"|\bbootJar\s*\{[^}]*\benabled\s*=?\s*false"
)


def is_application(root: Path, build_file: Path) -> bool:
    source = read_project_text_no_symlink(
        root, build_file, max_bytes=_MAX_BYTES, encoding="utf-8"
    )
    if source is None:
        return False
    if build_file.name == "pom.xml":
        return _is_maven_application(source)
    return _is_gradle_application(_GRADLE_COMMENT.sub("", source))


def _is_maven_application(source: str) -> bool:
    if _UNSAFE_XML.search(source):
        return False
    try:
        project = ElementTree.fromstring(source)
    except ElementTree.ParseError:
        return False
    if _texts(project, "packaging") == ["war"]:
        return True
    return any(
        name in _MAVEN_APPLICATION_PLUGINS
        for build in _children(project, "build")
        for plugins in _children(build, "plugins")
        for plugin in _children(plugins, "plugin")
        for name in _texts(plugin, "artifactId")
        if not _keeps_plain_jar(plugin)
    )


def _keeps_plain_jar(plugin) -> bool:
    """With ``skip`` or ``classifier`` the module is also an ordinary library."""
    return any(_name(node) in {"classifier", "skip"} for node in plugin.iter())


def _name(element) -> str:
    return element.tag.rpartition("}")[2] if isinstance(element.tag, str) else ""


def _children(element, name: str) -> list:
    return [child for child in element if _name(child) == name]


def _texts(element, name: str) -> list[str]:
    return [(child.text or "").strip() for child in _children(element, name)]


def _is_gradle_application(source: str) -> bool:
    if _GRADLE_LIBRARY.search(source):
        return False
    applied = {
        name
        for name, rest in _GRADLE_PLUGIN.findall(source)
        if not re.search(r"apply\s*\(?\s*false", rest)
    }
    applied.update(_GRADLE_BARE_PLUGIN.findall(source))
    return not applied.isdisjoint(_GRADLE_APPLICATIONS)
