"""
Tests for scripts/check_release_version.py and for where publish.yml runs it (issue #303).

The release workflow builds a wheel and an sdist, and two later jobs upload them. Nothing compared the
release tag with the version that was built. The script fails unless the release tag (without its
leading "v"), `scanner.__version__` and the `Version` in the built wheel's METADATA and the sdist's
PKG-INFO are the same string. It runs in the build job, after `python -m build` and before the
artifact upload, and in no job that holds `id-token: write`.

The script is standard library only: the build job installs `build` and `twine`, not the scanner.

Run: pytest tests/unit/test_check_release_version.py -q
"""

import ast
import importlib.util
import re
import subprocess  # nosec B404  # noqa: S404 - runs the script under test in a child process
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_release_version.py"
WORKFLOW = ROOT / ".github" / "workflows" / "publish.yml"


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("check_release_version", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── A tree and a dist directory to check ──────────────────────────────────────


def make_source(root: Path, version: str = "1.4.0") -> Path:
    path = root / "scanner" / "__init__.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f'"""Docs."""\n\n__version__ = "{version}"\n__author__ = "x"\n', encoding="utf-8"
    )
    return path


def make_wheel(dist: Path, file_version: str = "1.4.0", metadata_version: str = None) -> Path:
    """A wheel whose file name says `file_version` and whose METADATA says `metadata_version`."""
    metadata_version = metadata_version or file_version
    path = dist / f"bawbel_scanner-{file_version}-py3-none-any.whl"
    dist.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            f"bawbel_scanner-{file_version}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: bawbel-scanner\nVersion: {metadata_version}\n\nBody.\n",
        )
        archive.writestr("scanner/__init__.py", "")
    return path


def make_sdist(dist: Path, version: str = "1.4.0") -> Path:
    path = dist / f"bawbel_scanner-{version}.tar.gz"
    dist.mkdir(parents=True, exist_ok=True)
    info = dist / "PKG-INFO.tmp"
    info.write_text(
        f"Metadata-Version: 2.1\nName: bawbel-scanner\nVersion: {version}\n", encoding="utf-8"
    )
    with tarfile.open(path, "w:gz") as archive:
        archive.add(info, arcname=f"bawbel_scanner-{version}/PKG-INFO")
    info.unlink()
    return path


@pytest.fixture
def tree(tmp_path):
    """A source tree at 1.4.0 and a dist directory with a wheel and an sdist at 1.4.0."""
    source = make_source(tmp_path)
    dist = tmp_path / "dist"
    make_wheel(dist)
    make_sdist(dist)
    return tmp_path, source, dist


def run(script, tag, source, dist, capsys):
    code = script.main(["--tag", tag, "--source", str(source), "--dist", str(dist)])
    return code, capsys.readouterr().out


# ── The check ─────────────────────────────────────────────────────────────────


def test_tag_source_wheel_and_sdist_that_agree_pass(script, tree, capsys):
    _, source, dist = tree
    code, out = run(script, "v1.4.0", source, dist, capsys)
    assert code == 0, out
    assert "1.4.0" in out


def test_a_tag_without_the_leading_v_passes(script, tree, capsys):
    _, source, dist = tree
    assert run(script, "1.4.0", source, dist, capsys)[0] == 0


def test_a_tag_for_another_version_fails_and_names_both(script, tree, capsys):
    _, source, dist = tree
    code, out = run(script, "v1.3.0", source, dist, capsys)
    assert code == 1
    assert "v1.3.0" in out and "1.4.0" in out


@pytest.mark.parametrize("tag", ["vv1.4.0", "v1.4.0-rc1", "v1.4", "release-1.4.0", "V1.4.0"])
def test_only_one_leading_v_is_dropped_and_the_rest_must_match_exactly(script, tree, capsys, tag):
    _, source, dist = tree
    assert run(script, tag, source, dist, capsys)[0] == 1


def test_no_tag_fails(script, tree, capsys):
    _, source, dist = tree
    code, out = run(script, "", source, dist, capsys)
    assert code == 1
    assert "no release tag" in out.lower()


def test_a_wheel_whose_metadata_disagrees_fails_even_when_its_file_name_agrees(
    script, tmp_path, capsys
):
    source = make_source(tmp_path, "1.4.0")
    dist = tmp_path / "dist"
    make_wheel(dist, file_version="1.4.0", metadata_version="1.3.0")
    code, out = run(script, "v1.4.0", source, dist, capsys)
    assert code == 1
    assert "1.3.0" in out and "wheel" in out.lower()


def test_an_sdist_that_disagrees_fails(script, tmp_path, capsys):
    source = make_source(tmp_path, "1.4.0")
    dist = tmp_path / "dist"
    make_wheel(dist, "1.4.0")
    make_sdist(dist, "1.3.0")
    code, out = run(script, "v1.4.0", source, dist, capsys)
    assert code == 1
    assert "sdist" in out.lower()


def test_a_source_that_says_another_version_fails(script, tmp_path, capsys):
    source = make_source(tmp_path, "1.3.0")
    dist = tmp_path / "dist"
    make_wheel(dist, "1.4.0")
    code, out = run(script, "v1.4.0", source, dist, capsys)
    assert code == 1
    assert "scanner/__init__.py" in out or "source" in out.lower()


def test_a_dist_directory_without_a_wheel_fails(script, tmp_path, capsys):
    source = make_source(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    code, out = run(script, "v1.4.0", source, dist, capsys)
    assert code == 1
    assert "wheel" in out.lower()


def test_two_wheels_fail_because_the_check_cannot_say_which_is_uploaded(script, tmp_path, capsys):
    source = make_source(tmp_path)
    dist = tmp_path / "dist"
    make_wheel(dist, "1.4.0")
    make_wheel(dist, "1.3.0")
    assert run(script, "v1.4.0", source, dist, capsys)[0] == 1


def test_a_source_without_a_version_literal_fails(script, tmp_path, capsys):
    source = tmp_path / "scanner" / "__init__.py"
    source.parent.mkdir(parents=True)
    source.write_text("__version__ = compute()\n", encoding="utf-8")
    dist = tmp_path / "dist"
    make_wheel(dist, "1.4.0")
    code, out = run(script, "v1.4.0", source, dist, capsys)
    assert code == 1
    assert "__version__" in out


def test_the_repository_source_version_is_read_without_importing_the_package(script):
    """The build job does not install the scanner's dependencies, so the file is parsed, not imported."""
    version = script.source_version(ROOT / "scanner" / "__init__.py")
    assert re.fullmatch(r"\d+\.\d+\.\d+", version), version


def test_it_runs_as_a_script_and_reports_through_its_exit_status(tree):
    tmp_path, source, dist = tree
    base = [
        sys.executable,
        "-I",
        str(SCRIPT),
        "--source",
        str(source),
        "--dist",
        str(dist),
        "--tag",
    ]
    good = subprocess.run(  # nosec B603  # noqa: S603
        base + ["v1.4.0"], capture_output=True, text=True
    )
    bad = subprocess.run(  # nosec B603  # noqa: S603
        base + ["v1.3.0"], capture_output=True, text=True
    )
    assert good.returncode == 0, good.stdout + good.stderr
    assert bad.returncode == 1, bad.stdout + bad.stderr


def test_it_uses_only_the_standard_library():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add((node.module or "").split(".")[0])
    assert imported, "the script imports nothing, which is not what is expected"
    assert imported <= set(sys.stdlib_module_names), sorted(imported - set(sys.stdlib_module_names))


# ── Where publish.yml runs it ─────────────────────────────────────────────────


def jobs(text: str) -> dict:
    """Job id -> the text of the job, for the jobs of a workflow file."""
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([A-Za-z0-9_-]+):[ \t]*$", body)
    return dict(zip(parts[1::2], parts[2::2]))


@pytest.fixture(scope="module")
def workflow():
    return WORKFLOW.read_text(encoding="utf-8")


def test_the_build_job_runs_the_check_after_the_build_and_before_the_upload(workflow):
    build = jobs(workflow)["build"]
    built = build.index("python -m build")
    checked = build.index("scripts/check_release_version.py")
    uploaded = build.index("actions/upload-artifact@")
    assert built < checked < uploaded


def test_no_job_that_holds_id_token_write_runs_the_check(workflow):
    permission = re.compile(r"(?m)^\s*id-token:\s*write\s*$")
    holders = {name: text for name, text in jobs(workflow).items() if permission.search(text)}
    assert len(holders) >= 2, "expected the two publish jobs to hold id-token: write"
    for name, text in holders.items():
        assert "check_release_version" not in text, name


def test_the_tag_reaches_the_script_through_the_environment_and_not_through_the_command_line(
    workflow,
):
    build = jobs(workflow)["build"]
    assert re.search(r"(?m)^\s+RELEASE_TAG: \$\{\{ .*github\.event\.release\.tag_name", build)
    command = [line for line in build.splitlines() if "check_release_version.py" in line]
    assert command, "no line runs the script"
    for line in command:
        assert '--tag "$RELEASE_TAG"' in line and "${{" not in line, line


def test_every_action_in_the_publish_workflow_is_pinned_to_a_commit(workflow):
    uses = re.findall(r"(?m)^\s*-?\s*uses:\s*(\S+)", workflow)
    assert uses
    for reference in uses:
        assert re.search(r"@[0-9a-f]{40}$", reference), reference
