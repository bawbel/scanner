"""
Tests for bawbel-hardcoded-credential on vendor API key prefixes (#278).

Keys are built at run time from repeated letters so that no key-shaped string
is committed and GitHub push protection stays quiet.

Run: pytest tests/unit/engines/test_hardcoded_credential_keys.py -q
"""

import pytest

from scanner.engines.pattern_engine import run_pattern_scan

RULE = "bawbel-hardcoded-credential"


def _rules(line: str) -> set[str]:
    return {f.rule_id for f in run_pattern_scan(line + "\n")}


@pytest.mark.parametrize(
    "key",
    [
        "sk-ant-api03-" + "A" * 93,
        "sk-proj-" + "aB3_" * 20,
        "sk-proj-" + "x-Y" * 20,
        "sk-" + "a" * 48,
    ],
    ids=["anthropic", "openai-project-underscore", "openai-project-hyphen", "legacy-sk"],
)
def test_vendor_key_is_found(key):
    assert RULE in _rules("Use this key to call the API: " + key)


@pytest.mark.parametrize(
    "line",
    [
        "Install sk-learn for the model",
        "Finish the task-list before lunch",
        "Check disk-usage on the host",
        "Use sk-ant-api03- as the key prefix",
        "The sk-proj- prefix marks project keys",
    ],
)
def test_benign_line_is_not_a_credential(line):
    assert RULE not in _rules(line)
