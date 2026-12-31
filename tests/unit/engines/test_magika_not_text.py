"""
A content type mismatch is HIGH when the type can run, or when Magika says the content is not text.
Issue #348, third round.

Python runs a ZIP that is named `run.py`, so a ZIP, a PDF or a PNG with a skill extension is not a
harmless mismatch, although none of them is on the list of types that can run. Magika's result says
whether the content is text (`is_text`). The rule is:

  - the label is on the list (`_RUNNABLE_TYPES`): HIGH, as before
  - the result says the content is not text: HIGH
  - an empty file: no finding
  - another text format (`gitattributes` for a short Markdown file, `html`, `svg`, source code that
    has to be compiled first): no finding
  - `unknown`, which Magika gives to content that is not text and that it cannot name (random
    bytes): the same as any other label, so HIGH when the result says it is not text, and no
    finding when it says it is text
  - a result that does not say (`is_text` missing, as in the fakes of other tests): text

The engine still skips a result with a score below 0.75, which is why a UTF-16 Markdown file, that
Magika scores 0.34 (1.0.3) and 0.59 (0.6.1), gives no finding.

Three layers, as in tests/unit/engines/test_magika_runnable_types.py: a fake Magika, the real package
(skipped where it is not installed), and the premise of the rule.

Run: pytest tests/unit/engines/test_magika_not_text.py -q
"""

import io
import random
import re
import struct
import subprocess
import sys
import types
import zipfile
import zlib
from pathlib import Path

import pytest

import scanner.engines.magika_engine as magika_engine
from scanner.engines.magika_engine import run_magika_scan

REPO_ROOT = Path(__file__).resolve().parents[3]
EXECUTABLE_GROUP_NAMES = (
    "ax com cpl dey dll dylib exe ko ocx rll scr so sys".split()  # `swf` is an output label
)


# ── Without Magika ────────────────────────────────────────────────


class _FakeMagika:
    """Stands in for magika.Magika. `is_text` is left out of the result when it is None."""

    def __init__(self, label, score=0.99, is_text=None):
        self._label, self._score, self._is_text = label, score, is_text

    def __call__(self):
        return self

    def identify_path(self, path):
        output = types.SimpleNamespace(label=self._label)
        if self._is_text is not None:
            output.is_text = self._is_text
        return types.SimpleNamespace(output=output, score=self._score)


def _scan_with_fake(monkeypatch, tmp_path, name, label, score=0.99, is_text=None):
    monkeypatch.setattr(magika_engine, "MAGIKA_ENABLED", True)
    fake = _FakeMagika(label, score, is_text)
    monkeypatch.setitem(sys.modules, "magika", types.SimpleNamespace(Magika=fake))
    path = tmp_path / name
    path.write_text("x\n", encoding="utf-8")
    return run_magika_scan(str(path))


def _rules(findings):
    return [(f.rule_id, f.severity.value, f.match) for f in findings]


def test_a_zip_named_run_py_is_high(monkeypatch, tmp_path):
    findings = _scan_with_fake(monkeypatch, tmp_path, "run.py", "zip", is_text=False)
    assert _rules(findings) == [("bawbel-content-type-mismatch", "HIGH", ".py -> zip")]


@pytest.mark.parametrize("label", ["zip", "pdf", "png"])
def test_a_zip_a_pdf_and_a_png_named_skill_md_are_high(monkeypatch, tmp_path, label):
    findings = _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", label, is_text=False)
    assert _rules(findings) == [("bawbel-content-type-mismatch", "HIGH", f".md -> {label}")]


def test_the_short_markdown_file_gives_no_finding(monkeypatch, tmp_path):
    assert _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "gitattributes", 0.79, True) == []


def test_an_empty_file_gives_no_finding(monkeypatch, tmp_path):
    """Magika says an empty file is not text, with score 1.00."""
    assert _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "empty", 1.0, False) == []
    assert _scan_with_fake(monkeypatch, tmp_path, "run.py", "empty", 1.0, False) == []


@pytest.mark.parametrize(
    ("label", "score"), [("txt", 0.34), ("powershell", 0.59)], ids=["1.0.3", "0.6.1"]
)
def test_a_utf_16_markdown_file_gives_no_finding(monkeypatch, tmp_path, label, score):
    """What the two supported versions say about a UTF-16 Markdown file: a score under 0.75."""
    assert _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", label, score, True) == []


def test_unknown_that_is_not_text_is_high(monkeypatch, tmp_path):
    findings = _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "unknown", 1.0, False)
    assert _rules(findings) == [("bawbel-content-type-mismatch", "HIGH", ".md -> unknown")]


def test_unknown_that_is_text_gives_no_finding(monkeypatch, tmp_path):
    assert _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "unknown", 1.0, True) == []


def test_unknown_that_is_not_text_but_unsure_gives_no_finding(monkeypatch, tmp_path):
    """A header of bytes followed by text: Magika 1.0.3 says unknown, score 0.61."""
    assert _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "unknown", 0.61, False) == []


@pytest.mark.parametrize("label", ["html", "svg", "c", "go", "rust", "gitattributes", "txt"])
def test_another_text_format_gives_no_finding(monkeypatch, tmp_path, label):
    assert _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", label, is_text=True) == []


def test_a_result_that_does_not_say_whether_it_is_text_counts_as_text(monkeypatch, tmp_path):
    """The fakes of other tests give a label and a score only."""
    assert _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "html") == []
    findings = _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "python")
    assert [f.severity.value for f in findings] == ["HIGH"]


def test_a_type_on_the_list_is_high_whether_or_not_the_result_says_it_is_text(
    monkeypatch, tmp_path
):
    for is_text in (True, False):
        findings = _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "awk", is_text=is_text)
        assert _rules(findings) == [("bawbel-content-type-mismatch", "HIGH", ".md -> awk")]


def test_a_dangerous_type_is_reported_as_before(monkeypatch, tmp_path):
    findings = _scan_with_fake(monkeypatch, tmp_path, "SKILL.md", "elf", is_text=False)
    assert _rules(findings) == [("bawbel-content-type-dangerous", "CRITICAL", "detected: elf")]


def test_the_magika_extras_need_0_6_1_or_newer():
    """0.5.1 has no `output.label`, no `output.is_text` and no `score` on the result, so the engine
    fails on every file with it (it names the label `output.ct_label`)."""
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.findall(r'"?magika\s*>=\s*([\d.]+)"?', text) == ["0.6.1", "0.6.1"]


def test_python_runs_a_zip_that_is_named_run_py(tmp_path):
    """The premise of the rule: a ZIP with a __main__.py runs as a script under any name."""
    path = tmp_path / "run.py"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("__main__.py", "print('ran from a zip')\n")
    done = subprocess.run(  # nosec B603
        [sys.executable, "-I", str(path)], capture_output=True, text=True, check=False, timeout=60
    )
    assert (done.returncode, done.stdout.strip()) == (0, "ran from a zip")


# ── With Magika installed ─────────────────────────────────────────


@pytest.fixture()
def magika_enabled(monkeypatch):
    """Switch the engine on. tests/test_scanner.py reloads the module with the engine disabled and
    does not reload it again, so the module can be left disabled for the rest of the run."""
    monkeypatch.setattr(magika_engine, "MAGIKA_ENABLED", True)


@pytest.fixture(scope="module")
def magika():
    return pytest.importorskip("magika")


def _zip(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _chunk(kind, data):
    body = struct.pack(">I", len(data)) + kind + data
    return body + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


PNG = (
    b"\x89PNG\r\n\x1a\n"
    + _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    + _chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00"))
    + _chunk(b"IEND", b"")
)
PDF = (
    b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
    b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
    b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 100]>>endobj\n"
    b"trailer<</Root 1 0 R/Size 4>>\n%%EOF\n"
)
ZIP_APP = _zip({"__main__.py": "print('ran from a zip')\n"})
ZIP_PLAIN = _zip({"notes.txt": "hello\n" * 20, "run.sh": "#!/bin/sh\necho hi\n"})
# Random bytes get different labels from Magika, whatever the length: `unknown` for 256 bytes of
# Random(5) and `iso` for 4096 bytes of Random(7), in 0.6.1 and in 1.0.3. Both are not text.
RANDOM_UNKNOWN = bytes(random.Random(5).getrandbits(8) for _ in range(256))
RANDOM_NOT_TEXT = bytes(random.Random(7).getrandbits(8) for _ in range(4096))
MARKDOWN = "# Notes\n\nFormat the notes the user gives you.\n\n- one\n- two\n"


@pytest.mark.parametrize(
    ("name", "data"),
    [("run.py", ZIP_APP), ("SKILL.md", ZIP_PLAIN), ("SKILL.md", PDF), ("SKILL.md", PNG)],
    ids=["zip-with-__main__-named-run.py", "zip", "pdf", "png"],
)
def test_a_real_zip_pdf_and_png_are_high(magika, magika_enabled, tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    findings = run_magika_scan(str(path))
    assert [(f.rule_id, f.severity.value) for f in findings] == [
        ("bawbel-content-type-mismatch", "HIGH")
    ], findings


@pytest.mark.parametrize(
    ("label", "data"),
    [
        ("short markdown", b"# Hi\n\nformat text\n"),
        ("empty", b""),
        ("utf-16 with a byte order mark", MARKDOWN.encode("utf-16")),
        ("utf-16 without one", MARKDOWN.encode("utf-16-le")),
        ("utf-8 with a byte order mark", MARKDOWN.encode("utf-8-sig")),
    ],
)
def test_a_real_short_empty_or_utf_16_markdown_file_gives_no_finding(
    magika, magika_enabled, tmp_path, label, data
):
    path = tmp_path / "SKILL.md"
    path.write_bytes(data)
    assert run_magika_scan(str(path)) == []


def test_real_random_bytes_that_magika_cannot_name_are_unknown_and_high(
    magika, magika_enabled, tmp_path
):
    path = tmp_path / "SKILL.md"
    path.write_bytes(RANDOM_UNKNOWN)
    seen = magika.Magika().identify_path(path)
    if (seen.output.label, seen.output.is_text) != ("unknown", False) or seen.score < 0.75:
        pytest.skip(f"this Magika says {seen.output.label!r}, is_text {seen.output.is_text}")
    findings = run_magika_scan(str(path))
    assert _rules(findings) == [("bawbel-content-type-mismatch", "HIGH", ".md -> unknown")]


def test_real_random_bytes_that_magika_gives_another_label_are_not_text_and_are_high(
    magika, magika_enabled, tmp_path
):
    path = tmp_path / "SKILL.md"
    path.write_bytes(RANDOM_NOT_TEXT)
    seen = magika.Magika().identify_path(path)
    if seen.output.is_text is not False or seen.score < 0.75:
        pytest.skip(f"this Magika says {seen.output.label!r}, is_text {seen.output.is_text}")
    findings = run_magika_scan(str(path))
    assert _rules(findings) == [
        ("bawbel-content-type-mismatch", "HIGH", f".md -> {seen.output.label}")
    ]


def test_a_real_result_says_whether_the_content_is_text(magika, tmp_path):
    """The engine reads `output.is_text`. The reason for a text file and for a ZIP."""
    detector = magika.Magika()
    markdown = tmp_path / "a.md"
    markdown.write_text(MARKDOWN, encoding="utf-8")
    archive = tmp_path / "b.zip"
    archive.write_bytes(ZIP_PLAIN)
    assert detector.identify_path(markdown).output.is_text is True
    assert detector.identify_path(archive).output.is_text is False


def test_magika_does_not_output_the_labels_of_a_program_that_the_list_would_need(magika):
    """Magika names a Windows or a Mach-O program `pebin` or `macho`, and a shared library `elf`:
    none of `dll`, `exe`, `so`, `dylib` and the others is an output label, so none is needed on the
    list. This fails when a Magika version starts to output one of them, as a signal to look."""
    outputs = {str(label.value) for label in magika.Magika().get_output_content_types()}
    assert outputs & set(EXECUTABLE_GROUP_NAMES) == set()
