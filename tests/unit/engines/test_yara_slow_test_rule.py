"""
The slow rule that the tests of the YARA time limit bring with them (issue #385).

The helper in yara_slow_rule.py gives the tests of the time limit a rule that is slow by its own code, so that
they do not depend on a shipped rule being slow on some word. These tests pin what the others rely on:

  - the helper's rule file is the shipped rule file, unchanged, and one rule more
  - the slow rule does not finish in 1 s on 4 MB, and finds its line in a small file
  - the padding is not slow for any shipped rule, so in the tests that use it the slow rule is the only
    one that can reach a limit
  - the engine reads the helper's file and builds a finding from the slow rule like from any other

The text is only read by the scanner. Nothing here is run.

Run: pytest tests/unit/engines/test_yara_slow_test_rule.py -q
"""

import importlib.util
import time

import pytest

import scanner.engines.yara_engine as yara_engine
from scanner.core.engine_ledger import engine_ledger
from tests.unit.engines.yara_slow_rule import (
    PAD,
    SHIPPED_RULES,
    SLOW_RULE,
    SLOW_RULE_LINE,
    SLOW_RULE_NAME,
    slow_rules_file,
    text_of_size,
    use_the_slow_rule,
)

needs_yara = pytest.mark.skipif(
    importlib.util.find_spec("yara") is None, reason="yara is not installed"
)


def test_the_rule_file_of_the_helper_is_the_shipped_file_and_one_rule_more(tmp_path):
    shipped = SHIPPED_RULES.read_text(encoding="utf-8")
    written = slow_rules_file(tmp_path).read_text(encoding="utf-8")
    assert written.startswith(shipped.rstrip("\n"))
    shipped_names = [name for name, _ in yara_engine._split_rules(shipped)]
    written_names = [name for name, _ in yara_engine._split_rules(written)]
    assert written_names == [*shipped_names, SLOW_RULE_NAME]
    assert SLOW_RULE_NAME not in shipped_names


def test_the_helper_does_not_change_the_shipped_file_or_the_setting_after_the_test(
    monkeypatch, tmp_path
):
    before = SHIPPED_RULES.read_text(encoding="utf-8")
    path = use_the_slow_rule(monkeypatch, tmp_path)
    assert yara_engine.YARA_RULES_PATH == path
    assert SHIPPED_RULES.read_text(encoding="utf-8") == before
    monkeypatch.undo()
    assert yara_engine.YARA_RULES_PATH == SHIPPED_RULES


def test_calling_the_helper_twice_adds_the_rule_once(monkeypatch, tmp_path):
    use_the_slow_rule(monkeypatch, tmp_path)
    second = use_the_slow_rule(monkeypatch, tmp_path)
    assert second.read_text(encoding="utf-8").count(f"rule {SLOW_RULE_NAME}") == 1


@needs_yara
def test_the_slow_rule_finds_its_line_in_a_small_file_and_nothing_in_the_padding_alone():
    import yara

    rules = yara.compile(source=SLOW_RULE)
    with_line = (PAD * 3 + SLOW_RULE_LINE + "\n" + PAD).encode()
    assert [m.rule for m in rules.match(data=with_line, timeout=10)] == [SLOW_RULE_NAME]
    assert rules.match(data=(PAD * 20).encode(), timeout=10) == []


@needs_yara
def test_the_slow_rule_does_not_finish_in_one_second_on_four_megabytes():
    import yara

    rules = yara.compile(source=SLOW_RULE)
    data = (text_of_size(4) + SLOW_RULE_LINE + "\n").encode()
    started = time.perf_counter()
    with pytest.raises(yara.TimeoutError):
        rules.match(data=data, timeout=1)
    assert time.perf_counter() - started < 5, "the library did not stop the rule at its limit"


@needs_yara
def test_the_padding_is_not_slow_for_any_shipped_rule():
    import yara

    rules = yara.compile(str(SHIPPED_RULES))
    started = time.perf_counter()
    rules.match(
        data=text_of_size(4).encode(), timeout=3
    )  # raises yara.TimeoutError when a rule is slow
    assert time.perf_counter() - started < 3


@needs_yara
def test_a_small_file_with_the_slow_rule_gives_a_finding_of_the_slow_rule_and_no_degraded_engine(
    monkeypatch, tmp_path, tmp_path_factory
):
    use_the_slow_rule(monkeypatch, tmp_path_factory.mktemp("rules"))
    path = tmp_path / "SKILL.md"
    path.write_text(PAD * 3 + SLOW_RULE_LINE + "\n", encoding="utf-8")
    with engine_ledger() as ledger:
        findings = yara_engine.run_yara_scan(str(path))
    assert [f.rule_id for f in findings] == [SLOW_RULE_NAME]
    assert "yara" in ledger.engines_run
    assert [d.engine for d in ledger.engines_degraded] == []
