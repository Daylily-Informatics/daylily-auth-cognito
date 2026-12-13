"""Declared core, optional operator installation and package entry point."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_activate_uses_editable_operator_and_web_extras():
    source = (ROOT / "activate").read_text()
    assert "[dev,web,cli]" in source
    assert "SETUPTOOLS_SCM_PRETEND_VERSION" not in source
    assert "../cli-core-yo" not in source


def test_installs_are_separate():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["name"] == "daylily-auth-cognito"
    assert project["requires-python"] == ">=3.12"
    assert project["dependencies"] == ["python-jose[cryptography]>=3.5.0"]
    extras = project["optional-dependencies"]
    assert "cli-core-yo==3.0.2" in extras["cli"]
    assert all(dependency in extras["cli"] for dependency in extras["admin"])
    assert project["scripts"]["daycog"] == "daylily_auth_cognito.cli.main:main"
