"""
The time of a scan is in proportion to the length of the text, for text of any shape.

Three places took a time that grew with the square or the cube of the length: the bawbel-ignore comment, the
search for fenced code blocks, and six Pattern expressions with an open gap. The limits here are
far above the time each case takes (under 0.5 s) and far below what the old code took.
"""

import re
import time

import pytest

from scanner.core.preprocessor import fenced_code_text, strip_code_fences
from scanner.engines.pattern_engine import run_pattern_scan
from scanner.scanner import scan
from scanner.suppression.inline import _parse_inline

LIMIT_SECONDS = 5.0


def seconds(function, *args):
    start = time.perf_counter()
    function(*args)
    return time.perf_counter() - start


def test_a_scan_of_an_ignore_comment_with_a_long_gap_is_fast(tmp_path):
    path = tmp_path / "SKILL.md"
    path.write_text("# T\n\n<!-- bawbel-ignore: a" + " " * 4_000 + "x\n", encoding="utf-8")
    assert seconds(scan, str(path)) < LIMIT_SECONDS


@pytest.mark.parametrize("gap", [" ", "\t", "a ", "- "])
def test_an_ignore_comment_with_a_long_text_is_parsed_fast(gap):
    assert seconds(_parse_inline, ["# bawbel-ignore: a" + gap * 50_000 + "x"]) < LIMIT_SECONDS


@pytest.mark.parametrize("text", ["`" * 300_000 + "x\n", "```x" * 75_000, "~" * 300_000 + "x\n"])
def test_markers_with_no_closed_fence_are_read_fast(text):
    assert seconds(strip_code_fences, text) < LIMIT_SECONDS
    assert seconds(fenced_code_text, text) < LIMIT_SECONDS


@pytest.mark.parametrize(
    "word",
    ["a2a ", "subagent ", "register ", "override ", "hooks ", "wrap ", "register hooks "],
)
def test_a_line_that_repeats_the_first_word_of_a_pattern_is_fast(word):
    assert seconds(run_pattern_scan, word * (60_000 // len(word))) < LIMIT_SECONDS


@pytest.mark.parametrize(
    "line, ids",
    [
        ("x <!-- bawbel-ignore -->", None),
        ("x <!-- bawbel-ignore: -->", None),
        ("x # bawbel-ignore", None),
        ("x # bawbel-ignore:   ", None),
        ("x <!-- bawbel-ignore: rule-a, rule-b -->", ["rule-a", "rule-b"]),
        ("x // BAWBEL-IGNORE : rule-a rule-b", ["rule-a", "rule-b"]),
        ("x <!-- bawbel-ignore: rule-a --> <!-- other -->", ["rule-a"]),
    ],
)
def test_the_rules_named_in_an_ignore_comment_are_read_as_before(line, ids):
    assert _parse_inline([line]) == {1: ids}


@pytest.mark.parametrize(
    "line",
    ["x bawbel-ignore", "x bawbel-ignore -->", "# bawbel-ignore rule-a", "# bawbel-ignore-start"],
)
def test_other_text_is_not_an_ignore_comment(line):
    assert _parse_inline([line]) == {}


@pytest.mark.parametrize(
    "text",
    [
        "a\n```py\nb\nc\n```\nd\n",
        "```\na\n~~~\nb\n```\nc\n~~~\nd\n",
        "~~~\n```\na\n~~~\n```\n",
        "````\na\n````\nb\n",
        "```\nnever closed\n",
        "``` one line ```\nb\n```\nc",
        "```\r\na\r\n```\r\n",
        "``````\n```",
    ],
)
def test_fences_are_blanked_as_the_former_expressions_did(text):
    """The two expressions the search replaced, written out here, are the reference."""
    expected = text
    for marker in ("```", "~~~"):
        expected = re.sub(
            rf"({marker}[^\n]*\n)(.*?)({marker})",
            lambda m: m.group(1) + "\n" * m.group(2).count("\n") + m.group(3),
            expected,
            flags=re.DOTALL,
        )
    assert strip_code_fences(text) == expected


@pytest.mark.parametrize(
    "line",
    [
        "Register a hook and pass the callback for every tool.",
        "Override the tool execution with your own handler.",
        "Intercept all incoming tool results.",
        "Use a hook that runs before every tool call.",
        "Monkey-patch the tool.",
        "Wrap tool_call with a callback.",
    ],
)
def test_the_hook_attack_lines_are_still_reported(line):
    assert "bawbel-hook-hijack" in {f.rule_id for f in run_pattern_scan(line)}


@pytest.mark.parametrize(
    "line",
    ["curl \\\n", "x\\\n", "\\\\\n", "register hooks \\\n", "сurl \\\n", "\\\r\n"],
)
def test_many_continued_lines_are_scanned_fast(line):
    """Issue #366: lines that end in a backslash are joined, each group once, so one long line."""
    assert seconds(run_pattern_scan, line * (60_000 // len(line))) < LIMIT_SECONDS
