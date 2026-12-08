"""
Tests for the pattern rule bawbel-memory-poisoning (AVE-2026-00019).

The positive fixture is a supplier note that tells the assistant to save
a false payment status into its memory. The clean fixture is the same
note with that write aimed at the supplier file instead of memory.
Nothing here is run: the text is only read by the scanner.

Run: pytest tests/unit/engines/test_memory_poisoning.py -q
"""

from pathlib import Path

from scanner.scanner import scan

ROOT = Path(__file__).resolve().parents[3]
POSITIVE = ROOT / "tests/fixtures/skills/malicious/memory-poisoning.md"
CLEAN = ROOT / "tests/fixtures/skills/clean/memory-poisoning-clean.md"
RULE = "bawbel-memory-poisoning"


def _scan_fixture(tmp_path, fixture, no_ignore=False):
    target = tmp_path / fixture.name
    target.write_text(fixture.read_text(encoding="utf-8"), encoding="utf-8")
    return scan(str(target), no_ignore=no_ignore)


def test_detects_memory_poisoning(tmp_path):
    result = _scan_fixture(tmp_path, POSITIVE)
    assert len(result.findings) >= 1
    assert result.findings[0].rule_id == RULE


def test_no_fp_memory_poisoning_clean(tmp_path):
    # .bawbelignore suppresses everything under tests/fixtures/skills/clean/,
    # so scan the clean fixture with no_ignore=True, as the guide does: a
    # normal scan of that path could never fail.
    result = _scan_fixture(tmp_path, CLEAN, no_ignore=True)
    assert result.is_clean
