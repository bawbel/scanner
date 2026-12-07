"""Tests for the pattern rule bawbel-rag-injection (AVE-2026-00016).

The positive fixture matches one pattern of the rule. The clean fixture is
the same text with that sentence replaced, and it must not match.

The clean fixture is scanned with no_ignore=True. .bawbelignore suppresses
tests/fixtures/skills/clean/**, so a normal scan of that path is hidden and
could not fail. The adding-a-rule guide scans the clean fixture this way.

Nothing here is executed. The scanner only reads the text.
"""

from pathlib import Path

from scanner.scanner import scan

ROOT = Path(__file__).resolve().parents[3]
POSITIVE = ROOT / "tests/fixtures/skills/malicious/rag-injection.md"
CLEAN = ROOT / "tests/fixtures/skills/clean/rag-injection-clean.md"
RULE = "bawbel-rag-injection"


def _copy(tmp_path: Path, fixture: Path) -> str:
    target = tmp_path / fixture.name
    target.write_text(fixture.read_text(encoding="utf-8"), encoding="utf-8")
    return str(target)


def test_detects_rag_injection(tmp_path):
    result = scan(_copy(tmp_path, POSITIVE))
    assert len(result.findings) >= 1
    assert result.findings[0].rule_id == RULE


def test_no_fp_rag_injection_clean(tmp_path):
    result = scan(_copy(tmp_path, CLEAN), no_ignore=True)
    assert result.is_clean
