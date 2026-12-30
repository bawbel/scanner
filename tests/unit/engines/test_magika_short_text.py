"""
A short clean Markdown file must not get a HIGH content type mismatch. Issue #348.

Magika takes a few words of text (`# Hi` and `format text`) for another text format. A mismatch
is only HIGH when the detected type can run. These tests stand in for Magika with a fake, as
tests/unit/test_engine_accounting.py does, so they do not need the `magika` package.

Run: pytest tests/unit/engines/test_magika_short_text.py -q
"""

import sys
import types

import pytest

import scanner.engines.magika_engine as magika_engine


class _FakeMagika:
    def __init__(self, label, score=0.99):
        self._label, self._score = label, score

    def __call__(self):
        return self

    def identify_path(self, path):
        return types.SimpleNamespace(
            output=types.SimpleNamespace(label=self._label), score=self._score
        )


def _scan(monkeypatch, tmp_path, label, text="# Hi\n\nformat text\n"):
    monkeypatch.setattr(magika_engine, "MAGIKA_ENABLED", True)
    monkeypatch.setitem(sys.modules, "magika", types.SimpleNamespace(Magika=_FakeMagika(label)))
    path = tmp_path / "SKILL.md"
    path.write_text(text, encoding="utf-8")
    return magika_engine.run_magika_scan(str(path))


@pytest.mark.parametrize("label", ["html", "csv", "ini", "latex", "rst", "jsonl"])
def test_short_text_taken_for_another_text_format_gives_no_high(monkeypatch, tmp_path, label):
    findings = _scan(monkeypatch, tmp_path, label)
    assert [f for f in findings if f.severity.value in ("HIGH", "CRITICAL")] == []


@pytest.mark.parametrize("label", ["python", "javascript", "ruby", "perl"])
def test_a_script_named_skill_md_is_still_high(monkeypatch, tmp_path, label):
    findings = _scan(monkeypatch, tmp_path, label, text="print('x')\n")
    assert [f.severity.value for f in findings] == ["HIGH"]
    assert findings[0].rule_id == "bawbel-content-type-mismatch"


@pytest.mark.parametrize("label", ["shell", "elf", "pebin"])
def test_a_dangerous_type_named_skill_md_is_still_reported(monkeypatch, tmp_path, label):
    findings = _scan(monkeypatch, tmp_path, label)
    assert [f.rule_id for f in findings] == ["bawbel-content-type-dangerous"]
