#!/usr/bin/env python3
"""Fail unless the release tag, the source version and the built version are the same.

The release workflow builds a wheel and an sdist, and later jobs upload them. This script runs in
the build job, after `python -m build` and before the artifact upload, and checks that these are one
string:

    the release tag, without one leading "v"
    scanner.__version__, read from scanner/__init__.py without importing it
    the Version in the METADATA of the built wheel
    the Version in the PKG-INFO of each built sdist

Standard library only: the build job installs `build` and `twine`, not the scanner's dependencies.

    python scripts/check_release_version.py --tag "$RELEASE_TAG" --dist dist --source scanner/__init__.py

Exit status: 0 when they agree, 1 when they differ, there is no tag, or an input cannot be read.
A tag has to be spelled as the version is: v1.4.0 for 1.4.0, v1.4.0rc1 for 1.4.0rc1.
"""

from __future__ import annotations

import argparse
import ast
import email.parser
import re
import sys
import tarfile
import zipfile
from pathlib import Path


class Problem(Exception):
    """An input cannot be read as the check needs."""


def source_version(path: Path) -> str:
    """The string assigned to `__version__` in `path`, found by parsing the file."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, ValueError) as error:
        raise Problem(f"cannot read {path}: {error}") from error
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets
        ):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                return node.value.value
            raise Problem(f"{path}: __version__ is not a string literal")
    raise Problem(f'{path}: no line of the form __version__ = "..."')


def _version_header(text: str, where: str) -> str:
    version = email.parser.Parser().parsestr(text, headersonly=True)["Version"]
    if not version or not version.strip():
        raise Problem(f"{where}: no Version header")
    return version.strip()


def wheel_version(dist: Path) -> tuple[str, str]:
    """(file name, Version of its METADATA) of the one wheel in `dist`."""
    wheels = sorted(dist.glob("*.whl"))
    if len(wheels) != 1:
        raise Problem(f"expected one wheel in {dist}, found {len(wheels)}")
    wheel = wheels[0]
    try:
        with zipfile.ZipFile(wheel) as archive:
            names = [
                name
                for name in archive.namelist()
                if name.count("/") == 1 and name.endswith(".dist-info/METADATA")
            ]
            if len(names) != 1:
                raise Problem(f"{wheel.name}: expected one .dist-info/METADATA, found {len(names)}")
            text = archive.read(names[0]).decode("utf-8")
    except (OSError, zipfile.BadZipFile, UnicodeDecodeError) as error:
        raise Problem(f"cannot read {wheel.name}: {error}") from error
    return wheel.name, _version_header(text, f"{wheel.name} METADATA")


def sdist_versions(dist: Path) -> list[tuple[str, str]]:
    """(file name, Version of its PKG-INFO) for each sdist in `dist`."""
    found = []
    for sdist in sorted(dist.glob("*.tar.gz")):
        try:
            with tarfile.open(sdist, "r:gz") as archive:
                members = [
                    m for m in archive.getmembers() if re.fullmatch(r"[^/]+/PKG-INFO", m.name)
                ]
                if len(members) != 1:
                    raise Problem(f"{sdist.name}: expected one PKG-INFO, found {len(members)}")
                handle = archive.extractfile(members[0])
                text = handle.read().decode("utf-8") if handle else ""
        except (OSError, tarfile.TarError, UnicodeDecodeError) as error:
            raise Problem(f"cannot read {sdist.name}: {error}") from error
        found.append((sdist.name, _version_header(text, f"{sdist.name} PKG-INFO")))
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--tag", required=True, help="the release tag, for example v1.4.0")
    parser.add_argument(
        "--dist", type=Path, default=Path("dist"), help="the directory of built files"
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=Path("scanner/__init__.py"),
        help="the file that holds __version__",
    )
    args = parser.parse_args(argv)

    tag = args.tag.strip()
    if not tag:
        print(
            "FAIL: no release tag. A release is published from a tag; for a manual run, "
            "start the workflow from the tag."
        )
        return 1
    expected = tag[1:] if tag.startswith("v") else tag

    try:
        values = [
            (f"release tag {tag}", expected),
            (f"source {args.source}", source_version(args.source)),
        ]
        name, version = wheel_version(args.dist)
        values.append((f"wheel {name} METADATA Version", version))
        values.extend((f"sdist {n} PKG-INFO Version", v) for n, v in sdist_versions(args.dist))
    except Problem as problem:
        print(f"FAIL: {problem}")
        return 1

    for label, value in values:
        print(f"{label}: {value}")
    wrong = [label for label, value in values if value != expected]
    if wrong:
        print(
            f"FAIL: the release tag says {expected}, but these say something else: {'; '.join(wrong)}"
        )
        return 1
    print(f"OK: {expected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
