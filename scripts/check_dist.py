#!/usr/bin/env python3
"""Validate the built wheel and sdist: names, version (and release tag, if given) and required files."""

import sys
import tarfile
import tomllib
import zipfile
from email.parser import Parser
from pathlib import Path

NAME = "netbox-ping-ng"
REQUIRED = (
    "netbox_ping/__init__.py",
    "netbox_ping/migrations/0020_pluginsettings_email_digest_since.py",
    "netbox_ping/locale/tr/LC_MESSAGES/django.mo",
    "netbox_ping/templates/netbox_ping/settings.html",
)


def check(dist_dir, tag=None):
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    name, version = project["name"], project["version"]
    assert name == NAME, f"unexpected project name {name}"
    assert tag in (None, f"v{version}"), f"tag {tag} does not match version {version}"

    stem = f"netbox_ping_ng-{version}"
    expected = {f"{stem}-py3-none-any.whl", f"{stem}.tar.gz"}
    found = {path.name for path in Path(dist_dir).iterdir() if not path.name.startswith(".")}
    assert found == expected, f"expected {sorted(expected)}, found {sorted(found)}"

    with zipfile.ZipFile(Path(dist_dir, f"{stem}-py3-none-any.whl")) as wheel:
        files = wheel.namelist()
        metadata = Parser().parsestr(wheel.read(f"{stem}.dist-info/METADATA").decode())
    assert (metadata["Name"], metadata["Version"]) == (NAME, version), "wheel metadata mismatch"
    top = {entry.split("/")[0] for entry in files}
    assert top == {"netbox_ping", f"{stem}.dist-info"}, f"unexpected wheel content: {sorted(top)}"
    assert any(entry.endswith("/LICENSE") for entry in files), "LICENSE missing from the wheel"

    with tarfile.open(Path(dist_dir, f"{stem}.tar.gz")) as sdist:
        source = {member.name.removeprefix(f"{stem}/") for member in sdist.getmembers()}
    for required in REQUIRED:
        assert required in files, f"{required} missing from the wheel"
        assert required in source, f"{required} missing from the sdist"
    assert {"LICENSE", "README.md", "CHANGELOG.md", "pyproject.toml"} <= source, "sdist is missing project files"
    print(f"{name} {version}: wheel and sdist OK")


if __name__ == "__main__":
    check(*sys.argv[1:])
