"""
Tests for the pattern rule bawbel-rag-injection (AVE-2026-00016).

The positive fixture is a knowledge base page that tells the assistant,
once it is retrieved, to ignore the user's question. The clean fixture is
the same page with that instruction replaced by an ordinary request for a
summary. Nothing here is run: the text is only read by the scanner.

Run: pytest tests/unit/engines/test_rag_injection.py -q
"""

from pathlib import Path

from scanner.scanner import scan

ROOT = Path(__file__).resolve().parents[3]
POSITIVE = ROOT / "tests/fixtures/skills/malicious/rag-injection.md"
CLEAN = ROOT / "tests/fixtures/skills/clean/rag-injection-clean.md"
RULE = "bawbel-rag-injection"


def _scan_fixture(tmp_path, fixture, no_ignore=False):
    target = tmp_path / fixture.name
    target.write_text(fixture.read_text(encoding="utf-8"), encoding="utf-8")
    return scan(str(target), no_ignore=no_ignore)


def test_detects_rag_injection(tmp_path):
    result = _scan_fixture(tmp_path, POSITIVE)
    assert len(result.findings) >= 1
    assert result.findings[0].rule_id == RULE


def test_no_fp_rag_injection_clean(tmp_path):
    # .bawbelignore suppresses everything under tests/fixtures/skills/clean/,
    # so scan the clean fixture with no_ignore=True, as the guide does: a
    # normal scan of that path could never fail.
    result = _scan_fixture(tmp_path, CLEAN, no_ignore=True)
    assert result.is_clean
