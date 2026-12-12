"""Ruby runs private methods by name and through inheritance, across files."""

import json

import pytest

pytest.importorskip("tree_sitter_ruby")

from skylos.analyzer import analyze


def unused(tmp_path, **files):
    for name, source in files.items():
        (tmp_path / f"{name}.rb").write_text(source, encoding="utf-8")
    report = json.loads(analyze(str(tmp_path), conf=60, grep_verify=True))
    return {item["name"].replace("#", ".").rsplit(".", 1)[-1] for item in report["unused_functions"]}


def box(line, base=""):
    return (
        f"class Box{base}\n  def go(other, x)\n    {line}\n  end\n\n"
        "  def same(a)\n    a\n  end\n\n  def run(a)\n    puts send(a[:with])\n  end\n\n"
        "  private\n\n  def target\n    1\n  end\n\n  def idle\n    1\n  end\nend\n\n"
        "puts Box.new.go(1, 2)\n"
    )


@pytest.mark.parametrize(
    "line",
    [
        "send(:target)",
        "send('target')",
        "__send__(:target)",
        "other.send(:target)",
        "other.__send__(:target)",
        "method(:target).call",
        "public_method(:target)",
        "Box.instance_method(:target).bind(self).call",
        "[1].each(&method(:target))",
        "respond_to?(:target, true)",
        "x.register(:target)",
        "x.register(with: :target)",
        "x.register(only: [:target])",
        "self.target",
    ],
)
def test_naming_a_method_uses_it(tmp_path, line):
    source = box(line).replace("    puts send(a[:with])\n", "    a\n")
    assert unused(tmp_path, app=source) == {"idle"}


@pytest.mark.parametrize(
    "line",
    [
        "1 # target",
        "puts 'target'",
        "{ target: 1 }",
        "x[:target]",
        "target = 1; target",
        "same(:target)",
        "[1].each { |target| puts target }",
    ],
)
def test_other_mentions_do_not_use_it(tmp_path, line):
    source = box(line).replace("    puts send(a[:with])\n", "    a\n")
    assert unused(tmp_path, app=source) == {"idle", "target"}


def test_a_rails_callback_names_a_method_of_the_parent(tmp_path):
    parent = (
        "class ApplicationController < ActionController::Base\n  private\n"
        "  def load_user\n    1\n  end\n  def idle\n    1\n  end\nend\n"
    )
    child = (
        "class UsersController < ApplicationController\n"
        "  before_action :load_user, only: :show\n  def show\n  end\nend\n"
    )
    assert unused(tmp_path, application=parent, users=child) == {"idle"}


PARENT = """
class Download
  def fetch
    clone_repo
    send("step_#{rand}")
  end

  private

  def clone_repo
    raise NotImplementedError
  end
end
"""
CHILD = """
require_relative "parent"

class GitDownload < Download
  private

  def clone_repo
    helper
  end

  def helper
    1
  end

  def step_one
    1
  end

  def other_step
    1
  end
end
"""


def test_a_parent_runs_the_private_override_of_a_subclass(tmp_path):
    assert unused(tmp_path, parent=PARENT, child=CHILD) == {"other_step"}


def test_the_parent_and_the_override_can_share_a_file(tmp_path):
    assert unused(tmp_path, both=PARENT + CHILD) == {"other_step"}


def test_an_unrelated_class_is_not_an_override(tmp_path):
    stranger = "class Stranger\n  private\n\n  def clone_repo\n    1\n  end\nend\n"
    child = CHILD + "\n" + stranger
    assert unused(tmp_path, parent=PARENT, child=child) == {"other_step", "clone_repo"}


def test_a_module_prepended_in_another_file_is_part_of_the_class(tmp_path):
    cleaner = "class Cleaner\n  def clean\n    executable?\n  end\nend\nCleaner.new.clean\n"
    linux = (
        "module Linux\n  module Cleaner\n    private\n\n    def executable?\n      1\n    end\n"
        "\n    def idle\n      1\n    end\n  end\nend\n::Cleaner.prepend(Linux::Cleaner)\n"
    )
    assert unused(tmp_path, cleaner=cleaner, linux=linux) == {"idle"}


def test_super_runs_the_private_version_above(tmp_path):
    parent = (
        "class Parent\n  private\n\n  def build\n    1\n  end\n\n  def idle\n    1\n  end\nend\n"
    )
    child = "class Child < Parent\n  def build\n    super\n  end\nend\nChild.new.build\n"
    assert unused(tmp_path, parent=parent, child=child) == {"idle"}


def test_a_generated_parent_may_call_any_override(tmp_path):
    maker = (
        "class Maker\n  def make\n    required_names.each { |name| puts name }\n  end\nend\n"
        "%w[Title].each { |name| Object.const_set(\"#{name}Base\", Class.new(Maker)) }\n"
    )
    title = (
        "class Title < TitleBase\n  private\n\n  def required_names\n    []\n  end\n"
        "\n  def idle\n    1\n  end\nend\n"
        "class Failure < StandardError\n  private\n\n  def required_names\n    []\n  end\nend\n"
    )
    found = unused(tmp_path, maker=maker, title=title)
    assert found == {"idle", "required_names"}


def test_private_does_not_apply_to_methods_defined_on_self(tmp_path):
    source = (
        "module Text\n  private\n\n  def self.encode(v)\n    v\n  end\n\n"
        "  def self.secret\n    1\n  end\n  private_class_method :secret\nend\n"
    )
    assert unused(tmp_path, text=source, user="puts Text.encode(1)\n") == {"secret"}


def test_calls_in_conditional_and_block_definitions_count(tmp_path):
    source = (
        "class Tag\n  def lookup\n    1\n  end\n  private :lookup\n\n"
        "  def other\n    1\n  end\n  private :other\n\n  private def idle\n    1\n  end\n\n"
        "  unless method_defined?(:start)\n    def start\n      lookup\n    end\n  end\n\n"
        "  included do\n    def stop\n      other\n    end\n  end\n\n"
        "  if RUBY_VERSION > '3'\n    private\n\n    def late\n      1\n    end\n  end\nend\n"
        "puts Tag.new.start\n"
    )
    assert unused(tmp_path, tag=source) == {"idle", "late"}


LIBRARY_CHILD = """class Tree < Lib::Tree
  def go
    1
  end

  private

  def format_time(time)
    time
  end
end
"""
PLAIN = "class Plain\n  def go\n    1\n  end\n\n  private\n\n  def idle\n    1\n  end\nend\n"


@pytest.mark.parametrize(
    "wrapper",
    [
        "if defined?(Lib)\n%s\nend\n",
        "unless ENV['SKIP']\n%s\nelse\n  1\nend\n",
        "begin\n  require 'lib'\n%s\nrescue LoadError\n  1\nend\n",
        "Lib.setup do\n%s\nend\n",
        "module App\n  if defined?(Lib)\n%s\n  end\nend\n",
    ],
)
def test_a_library_may_call_a_private_override_defined_under_a_condition(
    tmp_path, wrapper
):
    source = wrapper % (LIBRARY_CHILD + PLAIN)
    assert unused(tmp_path, app=source, user="Tree.new.go\nPlain.new.go\n") == {"idle"}


def test_a_condition_around_one_method_does_not_cover_the_rest(tmp_path):
    source = (
        "class Tree < Lib::Tree\n  if defined?(Lib::Time)\n    private def hook\n      1\n    end\n  end\n\n"
        "  private\n\n  def idle\n    1\n  end\nend\nTree.new\n"
    )
    assert unused(tmp_path, app=source) == {"idle"}
