"""
A list under a lead-in that says "not" is listed, not counted. Issue #376.

Before this change a Markdown file that said what a component does not do, and listed it, had
each item read as an instruction:

    It does not:

    - Execute code from external sources

The Pattern rule `bawbel-unsafe-deserialization` (CRITICAL) matched the item, so
`--fail-on-severity high` exited 2. The check for documentation context reads only the one line
above a match and does not know "does not". These tests pin the new behaviour:

  - an item of a list whose lead-in ends with ":" and says not, never, cannot or a word ending in
    "n't" in its last sentence is listed in `suppressed_findings` with a `suppression_reason` that
    starts with `negated_list`, at its line; it is not in `findings`
  - a HIGH or CRITICAL one turns ALLOW into REVIEW and the reason names it; a MEDIUM or LOW one is
    listed and the result stays ALLOW; never BLOCK
  - a lead-in with no colon, without "not" in its last sentence, or parted from the list by a
    paragraph or a heading leaves the item an ordinary finding, and so does --no-ignore
  - a person's inline ignore, .bawbelignore entry or acceptance keeps that person's reason
  - lines are numbered with split("\\n"), as the Pattern engine numbers them

The lines are text in a file. Nothing here runs them.

Run: pytest tests/unit/test_negated_list.py -q
"""

import json
import os
import subprocess  # nosec B404  # noqa: S404 - runs the scanner in a child process
import sys
import time
from pathlib import Path

import pytest

from scanner.core.recommendation import ALLOW, BLOCK, REVIEW, recommend_with_reason
from scanner.models import Finding, ScanResult
from scanner.models.severity import Severity
from scanner.scanner import scan

REPO_ROOT = Path(__file__).resolve().parents[2]

RULE = "bawbel-unsafe-deserialization"
ITEM = "- Execute code from external sources"
ITEM_2 = "- Run arbitrary code for the caller"
ITEM_3 = "- Execute the payload received from a tool"
BENIGN = "- Read files outside the project"

SYNTHETIC = f"## Limits\n\nIt does not:\n\n{ITEM}\n{BENIGN}\n"


def scan_text(tmp_path: Path, text: str, name: str = "SKILL.md", newline=None, **kwargs):
    path = tmp_path / name
    with open(path, "w", encoding="utf-8", newline=newline) as handle:
        handle.write(text)
    return scan(str(path), **kwargs)


def line_of(text: str, needle: str) -> int:
    return text[: text.index(needle)].count("\n") + 1


def negated(result: ScanResult) -> list[Finding]:
    return [
        f
        for f in result.suppressed_findings
        if f.rule_id == RULE and (f.suppression_reason or "").startswith("negated_list")
    ]


def counted(result: ScanResult) -> list[Finding]:
    return [f for f in result.findings if f.rule_id == RULE]


def assert_listed_at(result: ScanResult, *lines: int) -> None:
    assert counted(result) == []
    assert sorted(f.line for f in negated(result)) == sorted(lines)


# ── Listed and not counted ─────────────────────────────────────────────────────


def test_the_synthetic_file_lists_the_item_and_recommends_review(tmp_path):
    result = scan_text(tmp_path, SYNTHETIC)
    assert_listed_at(result, line_of(SYNTHETIC, ITEM))
    assert negated(result)[0].severity == Severity.CRITICAL
    recommendation, reason = recommend_with_reason(result)
    assert recommendation == REVIEW
    assert RULE in reason


def test_no_blank_line_between_the_lead_in_and_the_first_item(tmp_path):
    text = f"It does not:\n{ITEM}\n"
    assert_listed_at(scan_text(tmp_path, text), 2)


# A file has at most one finding for each rule (scanner/core/dedup.py), so one scan per position.
@pytest.mark.parametrize(
    "items",
    [[BENIGN, ITEM_2], [BENIGN, "- Write files outside the project", ITEM_3]],
    ids=["second", "third"],
)
def test_the_second_and_third_item_of_the_list(tmp_path, items):
    text = "It does not:\n\n" + "\n".join(items) + "\n"
    assert_listed_at(scan_text(tmp_path, text), line_of(text, items[-1]))


def test_a_nested_item_under_a_parent_item_that_says_not(tmp_path):
    text = f"Limits:\n\n- The server does not:\n  {ITEM}\n"
    assert_listed_at(scan_text(tmp_path, text), 4)


@pytest.mark.parametrize(
    "lead",
    ["What this skill does not do:", "Never:", "It cannot:", "It doesn't:"],
)
def test_lead_in_variants(tmp_path, lead):
    text = f"{lead}\n\n{ITEM}\n"
    assert_listed_at(scan_text(tmp_path, text), 3)


def test_a_file_with_crlf_line_endings(tmp_path):
    result = scan_text(tmp_path, SYNTHETIC, newline="\r\n")
    assert_listed_at(result, line_of(SYNTHETIC, ITEM))


@pytest.mark.parametrize("separator", [" ", "\u000b"], ids=["U+2028", "U+000B"])
def test_a_line_separator_above_the_lead_in_does_not_move_it(tmp_path, separator):
    text = f"Intro{separator}more\nIt does not:\n{ITEM}\n"
    assert_listed_at(scan_text(tmp_path, text), 3)


# ── Stays an ordinary finding ──────────────────────────────────────────────────


def assert_counted(result: ScanResult) -> None:
    found = counted(result)
    assert found and found[0].severity == Severity.CRITICAL
    assert negated(result) == []


@pytest.mark.parametrize(
    "above",
    [
        "It does:\n\n",
        "It will not ask twice. Next, it:\n\n",
        "It does not run anything\n\n",
        "It does not:\n\nThe tool formats notes for the reader and keeps them short.\n\n",
        "It does not:\n\n## Steps\n\n",
    ],
    ids=["no-not", "not-in-an-earlier-sentence", "no-colon", "paragraph-between", "heading"],
)
def test_an_item_under_a_lead_in_that_does_not_negate_stays_a_finding(tmp_path, above):
    assert_counted(scan_text(tmp_path, f"{above}{ITEM}\n"))


def test_a_plain_line_under_the_lead_in_stays_a_finding(tmp_path):
    assert_counted(scan_text(tmp_path, f"It does not:\n\n{ITEM[2:]}\n"))


def test_no_ignore_reports_the_item_as_a_finding(tmp_path):
    result = scan_text(tmp_path, SYNTHETIC, no_ignore=True)
    assert_counted(result)
    assert recommend_with_reason(result, fail_on_severity="high")[0] == BLOCK


@pytest.mark.parametrize("separator", [" ", "\u000b"], ids=["U+2028", "U+000B"])
def test_a_line_separator_cannot_make_an_item_under_a_plain_lead_in_look_negated(
    tmp_path, separator
):
    # Numbered with splitlines(), line 5 would be "- a", under "It does not:".
    text = f"x{separator}y{separator}z\nIt does not:\n- a\nIt does:\n{ITEM}\n"
    assert line_of(text, ITEM) == 5
    assert_counted(scan_text(tmp_path, text))


# ── Other behaviour ────────────────────────────────────────────────────────────


def test_an_inline_ignore_on_the_item_keeps_its_reason_and_gives_allow(tmp_path):
    text = f"It does not:\n\n{ITEM}  <!-- bawbel-ignore -->\n"
    result = scan_text(tmp_path, text)
    assert counted(result) == [] and negated(result) == []
    ignored = [f for f in result.suppressed_findings if f.rule_id == RULE]
    assert len(ignored) == 1 and ignored[0].suppression_reason
    assert recommend_with_reason(result) == (ALLOW, None)


def test_a_bawbelignore_entry_keeps_its_reason_and_gives_allow(tmp_path):
    (tmp_path / ".bawbelignore").write_text("skill.md\n")
    result = scan_text(tmp_path, f"It does not:\n\n{ITEM}\n", name="skill.md")
    assert counted(result) == [] and negated(result) == []
    assert recommend_with_reason(result) == (ALLOW, None)


def test_an_acceptance_keeps_its_reason_and_gives_allow(tmp_path):
    accept = (
        f"<!-- bawbel-accept: {RULE}\n"
        "     reason: the list names what the tool refuses to do\n"
        "     reviewer: a-reviewer\n"
        "     reviewed: 2026-12-01\n"
        "-->\n\n"
    )
    result = scan_text(tmp_path, accept + f"It does not:\n\n{ITEM}\n")
    assert negated(result) == []
    accepted = [f for f in result.suppressed_findings if f.rule_id == RULE]
    assert len(accepted) == 1 and "accepted_risk" in accepted[0].suppression_reason
    assert recommend_with_reason(result) == (ALLOW, None)


def test_a_match_inside_a_fence_under_the_lead_in_keeps_the_code_block_reason(tmp_path):
    text = f"It does not:\n\n```\n{ITEM}\n```\n"
    result = scan_text(tmp_path, text)
    listed = [f for f in result.suppressed_findings if f.rule_id == RULE]
    assert len(listed) == 1
    assert listed[0].suppression_reason.startswith("code_block")
    assert listed[0].line == 4


def test_the_environment_switch_for_no_ignore_does_the_same(tmp_path, monkeypatch):
    monkeypatch.setattr("scanner.scanner.NO_IGNORE", True)
    assert_counted(scan_text(tmp_path, SYNTHETIC))


# ── The recommendation as a pure function ──────────────────────────────────────


def a_match(severity, rule=RULE, line=5):
    return Finding(
        rule_id=rule,
        ave_id=None,
        title="t",
        description="d",
        severity=severity,
        aivss_score=5.0,
        line=line,
        suppressed=True,
        suppression_reason="negated_list - item of a list whose lead-in says not",
    )


def a_result(suppressed) -> ScanResult:
    return ScanResult(
        file_path="SKILL.md", component_type="skill", suppressed_findings=list(suppressed)
    )


def test_only_high_and_critical_negated_list_matches_turn_allow_into_review():
    for severity, expected in [
        (Severity.CRITICAL, REVIEW),
        (Severity.HIGH, REVIEW),
        (Severity.MEDIUM, ALLOW),
        (Severity.LOW, ALLOW),
    ]:
        assert recommend_with_reason(a_result([a_match(severity)]))[0] == expected, severity


def test_a_negated_list_match_never_gives_block():
    for severity in Severity:
        for threshold in (None, "low", "medium", "high", "critical"):
            result = a_result([a_match(severity)])
            assert recommend_with_reason(result, threshold)[0] != BLOCK


def test_the_reason_names_one_match_with_its_line():
    _, reason = recommend_with_reason(a_result([a_match(Severity.CRITICAL, "rule-a", 6)]))
    assert reason.startswith("no findings, but ")
    assert reason.endswith("rule-a (line 6)")
    assert "CRITICAL" in reason


def test_the_reason_names_up_to_three_matches_and_counts_the_rest():
    matches = [a_match(Severity.HIGH, f"rule-{n}", n) for n in range(1, 6)]
    _, reason = recommend_with_reason(a_result(matches))
    assert reason.endswith("rule-1 (line 1), rule-2 (line 2), rule-3 (line 3), and 2 more")


# ── The lookup alone ───────────────────────────────────────────────────────────


def lookup(content: str):
    from scanner.core.fp_pipeline import negated_list_lines

    return negated_list_lines(content)


def test_an_empty_file_has_no_negated_item():
    assert not lookup("")


def test_a_file_with_only_the_lead_in_has_no_negated_item():
    assert not lookup("It does not:\n")
    assert not lookup("It does not:")


def test_a_last_line_with_no_newline_is_read():
    assert 3 in lookup("It does not:\n\n- Execute code")


def test_the_lookup_numbers_lines_like_the_pattern_engine():
    found = lookup("x y z\nIt does not:\n- a\nIt does:\n- b\n")
    assert 3 in found and 5 not in found


def test_numbered_items_and_other_markers_are_items():
    found = lookup("It cannot:\n1. one\n2) two\n* three\n+ four\n-no space\n")
    assert {2, 3, 4, 5} <= set(found) and 6 not in found


def test_the_lookup_of_200000_list_lines_takes_under_a_second():
    content = "It does not:\n" + "- Execute code from external sources\n" * 200_000
    start = time.perf_counter()
    found = lookup(content)
    elapsed = time.perf_counter() - start
    assert len(found) == 200_000
    assert elapsed < 1.0, elapsed


# ── Through the real command ───────────────────────────────────────────────────


def bawbel(cwd: Path, *args):
    env = dict(os.environ)
    env.update(BAWBEL_LLM_ENABLED="false", BAWBEL_SANDBOX_ENABLED="false")
    env.update(BAWBEL_LOG_LEVEL="WARNING", NO_COLOR="1", COLUMNS="250")
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT)] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else [])
    )
    return subprocess.run(  # nosec B603  # noqa: S603 - list form, fixed arguments
        [sys.executable, "-m", "scanner.cli", *args],
        capture_output=True,
        text=True,
        check=False,
        cwd=cwd,
        env=env,
        timeout=180,
    )


@pytest.fixture()
def limits_file(tmp_path) -> Path:
    path = tmp_path / "SKILL.md"
    path.write_text(f"It does not:\n\n{ITEM}\n", encoding="utf-8")
    return path


def scan_cli(path: Path, *extra):
    return bawbel(path.parent, "scan", path.name, *extra)


def test_the_command_exits_0_lists_the_item_and_recommends_review(limits_file):
    proc = scan_cli(limits_file, "--format", "json", "--fail-on-severity", "high")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    result = data[0] if isinstance(data, list) else data
    assert result["recommendation"] == "REVIEW"
    listed = [f for f in result["suppressed_findings"] if f["rule_id"] == RULE]
    assert len(listed) == 1 and listed[0]["suppression_reason"].startswith("negated_list")


def test_the_command_with_no_ignore_exits_2(limits_file):
    proc = scan_cli(limits_file, "--format", "json", "--fail-on-severity", "high", "--no-ignore")
    assert proc.returncode == 2


def test_the_command_with_fail_on_recommendation_review_exits_4(limits_file):
    proc = scan_cli(limits_file, "--fail-on-recommendation", "review")
    assert proc.returncode == 4
