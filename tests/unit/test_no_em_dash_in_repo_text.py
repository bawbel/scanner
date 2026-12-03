"""
Repo text has no em dash (SCAN-72, issue #239).

CONTRIBUTING and the pull request checklist ask for no em dash in any file, and nothing checked it:
two slips in tests were caught by hand, and LANGUAGE.md held 43. This test reads every file that git
lists (tracked, and untracked but not ignored) that is UTF-8 text, except under tests/fixtures/, which
may hold em dashes on purpose.

The repository already held 300 of them in 59 files, so the test does not demand that all of them go. A
file may not hold more em dashes than its entry in LEGACY, the files that had them when this test was
added, and a file that is not listed may hold none. An entry that is higher than the file's real count
fails as well, so the numbers can only go down: when a file is cleaned, lower or remove its entry.

This file holds no literal em dash. It is built from chr(0x2014), as the tests that check generated
reports for one are.

Run: pytest tests/unit/test_no_em_dash_in_repo_text.py -q
"""

import shutil
import subprocess  # nosec B404 - runs git to list the files of the repository
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EM_DASH = chr(0x2014)
# Fixtures may hold an em dash on purpose, for example to test how it is handled.
EXEMPT_PREFIXES = ("tests/fixtures/",)

# Files that held em dashes when the test was added, and how many. Lower a number when a file is
# cleaned, remove the entry at zero. Do not add one: a new em dash is the failure this test is for.
LEGACY = {
    ".bawbelignore": 3,
    ".dockerignore": 2,
    ".env.example": 6,
    ".gitignore": 7,
    ".gitleaks.toml": 1,
    "ARCHITECTURE.md": 2,
    "CHANGELOG.md": 5,
    "CLAUDE.md": 55,
    "MANIFEST.in": 2,
    "PROJECT_CONTEXT.example.md": 8,
    "PROJECT_STRUCTURE.md": 30,
    "bawbel.yml": 1,
    "docs/adr/0001-three-layer-architecture.md": 3,
    "docs/adr/0003-engine-separation.md": 2,
    "docs/adr/0006-no-exceptions.md": 3,
    "docs/agents/prds/prd-02-evidence-confidence-metadata.md": 5,
    "docs/agents/prds/prd-02-tasks.md": 6,
    "docs/api/engines.md": 2,
    "docs/api/utils.md": 2,
    "docs/guides/adding-engine.md": 1,
    "docs/guides/cicd-integration.md": 1,
    "docs/guides/evidence-lifecycle.md": 2,
    "docs/guides/false-positive-reduction.md": 3,
    "docs/guides/manual-testing-creds-chain.md": 1,
    "docs/guides/manual-testing-suppress.md": 4,
    "docs/guides/refactoring-guide.md": 3,
    "docs/guides/suppression.md": 1,
    "docs/guides/writing-rules.md": 6,
    "pyproject.toml": 7,
    "requirements.txt": 5,
    "scanner/cli/__init__.py": 3,
    "scanner/cli/cmd_conform.py": 1,
    "scanner/cli/shared/constants.py": 2,
    "scanner/cli/shared/utils.py": 1,
    "scanner/config/__init__.py": 1,
    "scanner/conformance/__init__.py": 2,
    "scanner/conformance/scorer.py": 1,
    "scanner/core/dedup.py": 2,
    "scanner/core/fp_pipeline.py": 5,
    "scanner/engines/__init__.py": 8,
    "scanner/engines/meta_analyzer.py": 1,
    "scanner/fetcher.py": 5,
    "scanner/models/__init__.py": 1,
    "scanner/models/severity.py": 2,
    "scanner/suppression/bawbelignore.py": 2,
    "scanner/suppression/inline.py": 10,
    "scanner/suppression/justified.py": 2,
    "scripts/README.md": 1,
    "scripts/smithery_scan_results.json": 7,
    "scripts/update_log.py": 4,
    "tests/test_scanner.py": 1,
    "tests/unit/models/test_severity.py": 1,
    "tests/unit/test_acceptance.py": 1,
    "tests/unit/test_evidence_lifecycle.py": 5,
    "tests/unit/test_finding_evidence_metadata.py": 2,
    "tests/unit/test_justified_suppression.py": 2,
    "tests/unit/test_output_contracts.py": 5,
}


def listed_files(root: Path):
    """The repository-relative paths git lists: tracked, and untracked but not ignored."""
    done = subprocess.run(  # nosec B603 B607 - fixed argv, no shell
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=True,
    )
    return sorted(p for p in done.stdout.decode("utf-8").split("\0") if p)


def em_dash_counts(root: Path) -> dict[str, int]:
    """The number of em dashes in each UTF-8 text file git lists, for the files that have any."""
    counts: dict[str, int] = {}
    for name in listed_files(root):
        if name.startswith(EXEMPT_PREFIXES):
            continue
        try:
            text = (root / name).read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # deleted from the working tree, or not text
        n = text.count(EM_DASH)
        if n:
            counts[name] = n
    return counts


def inside_a_git_work_tree(root: Path) -> bool:
    if shutil.which("git") is None:
        return False
    done = subprocess.run(  # nosec B603 B607 - fixed argv, no shell
        ["git", "rev-parse", "--is-inside-work-tree"], cwd=root, capture_output=True, check=False
    )
    return done.returncode == 0 and done.stdout.strip() == b"true"


@pytest.fixture(scope="module")
def repo_counts():
    if not inside_a_git_work_tree(ROOT):
        pytest.skip("not a git work tree, or git is not installed")
    return em_dash_counts(ROOT)


# ── The repository ────────────────────────────────────────────────────────────


def test_no_file_holds_more_em_dashes_than_its_baseline(repo_counts):
    over = {
        name: f"{n} found, {LEGACY.get(name, 0)} allowed"
        for name, n in sorted(repo_counts.items())
        if n > LEGACY.get(name, 0)
    }
    assert not over, f"an em dash was added (use a hyphen, a colon or a comma instead): {over}"


def test_the_baseline_has_no_entry_that_is_higher_than_the_file(repo_counts):
    stale = {
        name: f"{allowed} allowed, {repo_counts.get(name, 0)} found"
        for name, allowed in sorted(LEGACY.items())
        if repo_counts.get(name, 0) < allowed
    }
    assert not stale, f"lower these numbers in LEGACY, or remove the entries: {stale}"


def test_language_md_has_none(repo_counts):
    assert "LANGUAGE.md" not in LEGACY
    assert repo_counts.get("LANGUAGE.md", 0) == 0


# ── The finder, on a throwaway repository ─────────────────────────────────────


@pytest.fixture
def throwaway(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)  # nosec B603 B607
    files = {
        "clean.md": "no dash here\n",
        "doc.md": f"a {EM_DASH} b {EM_DASH} c\n",
        "tests/fixtures/f.md": f"{EM_DASH}\n",
        "notes.txt": f"{EM_DASH}\n",
        "binary.bin": b"\xff\xfe\x00" + EM_DASH.encode("utf-8"),
    }
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return tmp_path


def test_the_finder_counts_the_em_dashes_of_a_text_file(throwaway):
    assert em_dash_counts(throwaway)["doc.md"] == 2


def test_the_finder_flags_a_file_git_does_not_track_yet(throwaway):
    """A new file is checked before it is committed."""
    assert "notes.txt" in em_dash_counts(throwaway)


def test_the_finder_skips_fixtures_clean_files_and_binary_files(throwaway):
    found = em_dash_counts(throwaway)
    assert "tests/fixtures/f.md" not in found
    assert "clean.md" not in found
    assert "binary.bin" not in found


def test_an_ignored_file_is_not_listed(throwaway):
    (throwaway / ".gitignore").write_text("ignored.md\n", encoding="utf-8")
    (throwaway / "ignored.md").write_text(EM_DASH + "\n", encoding="utf-8")
    assert "ignored.md" not in em_dash_counts(throwaway)
