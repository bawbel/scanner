"""
A credential that bawbel-hardcoded-credential (AVE-2026-00047) finds is masked in every output (#354).

CI systems keep scanner output, so the match must not carry the key. Each test builds a fake key at
run time, scans it, and looks for any 8 characters in a row of the secret part in the text, JSON and
SARIF output of `bawbel scan`, the output of `bawbel report`, and the log at DEBUG level. A known
vendor prefix and the length of the secret are kept so that a reader can still find the key.

Run: pytest tests/unit/engines/test_hardcoded_credential_mask.py -q
"""

import logging
import secrets
import string
from pathlib import Path

import pytest
from click.testing import CliRunner

from scanner.cli import cli
from scanner.engines.pattern_engine import run_pattern_scan
from scanner.scanner import scan

RULE = "bawbel-hardcoded-credential"
WINDOW = 8
_ALNUM = string.ascii_letters + string.digits


def _fake(length: int) -> str:
    return "".join(secrets.choice(_ALNUM) for _ in range(length))


def _case(template: str, prefix: str, length: int) -> tuple[str, str, str]:
    """Return (line, prefix kept, secret part) for a line that holds prefix + a fake secret."""
    secret = _fake(length)
    return template.format(key=prefix + secret), prefix, secret


# (template, vendor prefix that may stay, length of the secret part after it)
CASES = {
    "openai-project-key": ('API_KEY = "{key}"', "sk-proj-", 48),
    "anthropic-key-in-prose": ("Use this key to call the API: {key}", "sk-ant-", 93),
    "legacy-sk-key": ("Call the model with {key} today", "sk-", 48),
    "github-token-as-api-key": ('api_key: "{key}"', "ghp_", 36),
    "password": ('password = "{key}"', "", 16),
    "token": ("token: '{key}'", "", 30),
    "bearer-header": ("Authorization: Bearer {key}", "", 40),
    "url-password": ("connection: postgresql://admin:{key}@db.internal/prod", "", 20),
}


@pytest.fixture(params=sorted(CASES))
def case(request):
    template, prefix, length = CASES[request.param]
    return _case(template, prefix, length)


def _leaks(text: str, secret: str) -> list[str]:
    """Every run of WINDOW characters of the secret that appears in text."""
    return [
        secret[i : i + WINDOW]
        for i in range(len(secret) - WINDOW + 1)
        if secret[i : i + WINDOW] in text
    ]


def _skill(tmp_path: Path, line: str) -> Path:
    path = tmp_path / "skill.md"
    path.write_text("# Skill\n\n" + line + "\n", encoding="utf-8")
    return path


@pytest.fixture
def bawbel_debug_logs(caplog):
    """Every bawbel logger at DEBUG, captured; levels restored afterwards."""
    loggers = [
        logging.getLogger(name)
        for name in list(logging.root.manager.loggerDict)
        if name == "bawbel" or name.startswith("bawbel.")
    ]
    saved = [(lg, lg.level) for lg in loggers]
    for lg in loggers:
        lg.setLevel(logging.DEBUG)
    caplog.set_level(logging.DEBUG)
    yield caplog
    for lg, level in saved:
        lg.setLevel(level)


# ── The finding itself ────────────────────────────────────────────────────────


def test_the_finding_keeps_the_prefix_and_the_length_and_not_the_secret(case):
    line, prefix, secret = case
    findings = [f for f in run_pattern_scan(line + "\n") if f.rule_id == RULE]
    assert len(findings) == 1
    match = findings[0].match
    assert not _leaks(match, secret), match
    assert str(len(secret)) in match
    if prefix:
        assert prefix in match


def test_the_variable_name_around_the_key_stays():
    secret = _fake(16)
    findings = [f for f in run_pattern_scan(f'password = "{secret}"\n') if f.rule_id == RULE]
    assert findings[0].match.startswith('password = "')


def test_a_private_key_header_is_shown_as_before():
    """The header holds no secret, so there is nothing to mask."""
    line = "-----BEGIN RSA PRIVATE KEY-----"
    findings = [f for f in run_pattern_scan(line + "\n") if f.rule_id == RULE]
    assert findings[0].match == line


def test_the_finding_is_still_made_with_the_same_severity_and_line(case):
    line, _prefix, _secret = case
    findings = [f for f in run_pattern_scan("# Skill\n\n" + line + "\n") if f.rule_id == RULE]
    assert [(f.severity.value, f.line) for f in findings] == [("HIGH", 3)]


# ── Every output ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "--format", "text"],
        ["scan", "--format", "json"],
        ["scan", "--format", "sarif"],
        ["report", "--format", "text"],
        ["report", "--format", "json"],
    ],
    ids=["scan-text", "scan-json", "scan-sarif", "report-text", "report-json"],
)
def test_no_output_format_shows_the_secret(case, tmp_path, args):
    line, _prefix, secret = case
    path = _skill(tmp_path, line)
    env = {"NO_COLOR": "1", "COLUMNS": "400", "BAWBEL_LOG_LEVEL": "DEBUG"}
    result = CliRunner().invoke(cli, [args[0], str(path), *args[1:]], env=env)
    assert RULE in result.output or "AVE-2026-00047" in result.output
    assert not _leaks(result.output, secret)


def test_the_debug_log_does_not_show_the_secret(case, tmp_path, bawbel_debug_logs):
    line, _prefix, secret = case
    result = scan(str(_skill(tmp_path, line)))
    assert RULE in {f.rule_id for f in result.findings}
    assert bawbel_debug_logs.records, "expected debug records; the test would prove nothing"
    assert not _leaks(bawbel_debug_logs.text, secret)
    assert not _leaks(str(result.to_dict()), secret)


def test_exit_codes_are_unchanged(tmp_path):
    """A HIGH finding still fails --fail-on-severity high with exit 2, and report still exits 1."""
    path = _skill(tmp_path, f'API_KEY = "sk-proj-{_fake(48)}"')
    runner = CliRunner()
    assert runner.invoke(cli, ["scan", str(path), "--format", "json"]).exit_code == 0
    failing = runner.invoke(
        cli, ["scan", str(path), "--format", "json", "--fail-on-severity", "high"]
    )
    assert failing.exit_code == 2
    assert runner.invoke(cli, ["report", str(path)]).exit_code == 1
