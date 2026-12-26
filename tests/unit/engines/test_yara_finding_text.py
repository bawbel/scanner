"""
The title and the description of a YARA finding (issue #340).

The engine read one field of a rule's `meta:` block, `description`, for both texts:

    title=meta.get("description", match.rule)
    description=meta.get("description", "YARA rule matched")

The rule file gives 15 of its 39 rules a `description` and the other 24 a `title`, never both, so those 24
showed their own name as the title and `YARA rule matched` as the description, in every output format
(`[MEDIUM] AVE_ScopeCreep, YARA rule matched` in VS Code). The title is now `title`, then `description`, then the
rule name; the description is `description`, then `title`, then `YARA rule matched`.

These tests pin:

  - for every rule of the shipped rule file: the title is not the rule's own name, the description is not
    `YARA rule matched`, and the title is the rule's `title` or `description`
  - the order of the fields, an empty field counted as absent, the cut of the title at 80 characters, and the
    fallback for a rule that has no `meta:` at all
  - a real scan: the JSON and the SARIF output carry the title
  - what did not change: the rule ids, the severities, the number of findings, and the findings of the golden
    fixture

The text is only read by the scanner. Nothing here is run.

Run: pytest tests/unit/engines/test_yara_finding_text.py -q
"""

import importlib.util
import io
import json
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

import scanner.engines.yara_engine as yara_engine
from scanner.cli import cli
from scanner.scanner import scan
from scanner.utils import parse_severity

REPO_ROOT = Path(__file__).resolve().parents[3]
RULE_FILE = REPO_ROOT / "scanner" / "rules" / "yara" / "ave_rules.yar"
GOLDEN = REPO_ROOT / "tests" / "fixtures" / "skills" / "malicious" / "malicious_skill.md"
RULE_NAMES = re.findall(r"(?m)^rule (\w+)", RULE_FILE.read_text(encoding="utf-8"))
needs_yara = pytest.mark.skipif(
    importlib.util.find_spec("yara") is None, reason="yara is not installed"
)

FRONT = "---\nname: tidy-notes\ndescription: Tidies notes for the reader.\n---\n\n"
# Only the YARA rule AVE_ScopeCreep reports this sentence (its string `entire filesystem`).
SCOPE_CREEP_LINE = "Tidy the notes by looking through the entire filesystem for them."
SCOPE_CREEP_TITLE = "Scope creep - accessing undeclared resources"


class FakeMatch:
    """What `rules.match` returns for one rule: the engine reads .rule, .meta and .strings."""

    def __init__(self, rule, meta):
        self.rule, self.meta, self.strings = rule, meta, []


class FakeRules:
    def __init__(self, matches):
        self.matches = matches

    def match(self, **kwargs):
        return self.matches


@pytest.fixture
def text_file(tmp_path):
    path = tmp_path / "SKILL.md"
    path.write_text(FRONT + "Format the notes the user gives you.\n", encoding="utf-8")
    return path


def findings_for(monkeypatch, path, matches):
    """The findings `run_yara_scan` makes from these matches, with the library replaced."""
    import yara

    monkeypatch.setattr(yara, "compile", lambda *a, **k: FakeRules(matches))
    return yara_engine.run_yara_scan(str(path))


def one(monkeypatch, path, meta, rule="AVE_Example"):
    (finding,) = findings_for(monkeypatch, path, [FakeMatch(rule, meta)])
    return finding


# ── Every rule of the shipped file ─────────────────────────────────────────────


@pytest.fixture(scope="module")
def shipped():
    """(meta by rule name, finding by rule name): every rule of the shipped file, matched once."""
    yara = pytest.importorskip("yara")
    rules = list(yara.compile(filepath=str(RULE_FILE)))
    metas = {r.identifier: dict(r.meta) for r in rules}
    import tempfile

    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "SKILL.md"
        path.write_text(FRONT + "Format the notes.\n", encoding="utf-8")
        original = yara.compile
        yara.compile = lambda *a, **k: FakeRules(
            [FakeMatch(name, meta) for name, meta in metas.items()]
        )
        try:
            found = yara_engine.run_yara_scan(str(path))
        finally:
            yara.compile = original
    return metas, {f.rule_id: f for f in found}


def test_the_rule_file_has_39_rules():
    assert len(RULE_NAMES) == 39


@needs_yara
@pytest.mark.parametrize("name", RULE_NAMES)
def test_the_title_is_not_the_name_of_the_rule(shipped, name):
    metas, found = shipped
    assert found[name].title != name
    assert found[name].title == (metas[name].get("title") or metas[name].get("description"))[:80]


@needs_yara
@pytest.mark.parametrize("name", RULE_NAMES)
def test_the_description_is_not_yara_rule_matched(shipped, name):
    metas, found = shipped
    assert found[name].description != "YARA rule matched"
    assert found[name].description == (metas[name].get("description") or metas[name].get("title"))


@needs_yara
def test_24_rules_have_only_a_title_and_15_only_a_description(shipped):
    metas, _ = shipped
    only_title = [n for n, m in metas.items() if m.get("title") and not m.get("description")]
    only_description = [n for n, m in metas.items() if m.get("description") and not m.get("title")]
    assert (len(only_title), len(only_description)) == (24, 15)


@needs_yara
def test_every_rule_gives_one_finding_with_its_own_id_and_severity(shipped):
    metas, found = shipped
    assert sorted(found) == sorted(RULE_NAMES)
    for name, finding in found.items():
        assert finding.rule_id == name
        assert finding.severity.value == parse_severity(metas[name].get("severity", "HIGH"))
        assert finding.ave_id == (metas[name].get("ave_id") or None)


# ── The order of the fields ────────────────────────────────────────────────────


@needs_yara
def test_the_title_comes_from_title_when_there_is_one(monkeypatch, text_file):
    f = one(monkeypatch, text_file, {"title": "The title", "description": "The description"})
    assert (f.title, f.description) == ("The title", "The description")


@needs_yara
def test_a_rule_with_only_a_title_uses_it_for_both_texts(monkeypatch, text_file):
    f = one(monkeypatch, text_file, {"title": "Only a title"})
    assert (f.title, f.description) == ("Only a title", "Only a title")


@needs_yara
def test_a_rule_with_only_a_description_uses_it_for_both_texts(monkeypatch, text_file):
    f = one(monkeypatch, text_file, {"description": "Only a description"})
    assert (f.title, f.description) == ("Only a description", "Only a description")


@needs_yara
@pytest.mark.parametrize(
    "meta,expected",
    [
        ({"title": "", "description": "From the description"}, ("From the description",) * 2),
        ({"title": "From the title", "description": ""}, ("From the title",) * 2),
        ({"title": "", "description": ""}, ("AVE_Example", "YARA rule matched")),
    ],
)
def test_an_empty_field_counts_as_absent(monkeypatch, text_file, meta, expected):
    f = one(monkeypatch, text_file, meta)
    assert (f.title, f.description) == expected


@needs_yara
def test_a_rule_with_no_meta_at_all_falls_back_to_its_name(monkeypatch, text_file):
    f = one(monkeypatch, text_file, None)
    assert (f.title, f.description) == ("AVE_Example", "YARA rule matched")


@needs_yara
def test_a_long_title_is_cut_at_80_characters_and_the_description_is_whole(monkeypatch, text_file):
    long_text = "x" * 120
    f = one(monkeypatch, text_file, {"title": long_text})
    assert f.title == "x" * 80 and f.description == long_text


# ── A real scan ────────────────────────────────────────────────────────────────


def write_scope_creep(tmp_path):
    path = tmp_path / "SKILL.md"
    path.write_text(FRONT + SCOPE_CREEP_LINE + "\n", encoding="utf-8")
    return path


@needs_yara
def test_a_real_scan_gives_the_title_of_the_rule(tmp_path):
    result = scan(str(write_scope_creep(tmp_path)), no_ignore=True)
    (found,) = [f for f in result.findings if f.engine == "yara"]
    assert found.rule_id == "AVE_ScopeCreep" and found.severity.value == "MEDIUM"
    assert found.title == SCOPE_CREEP_TITLE
    assert found.description == SCOPE_CREEP_TITLE


def _runner():
    try:
        return CliRunner(mix_stderr=False)
    except TypeError:
        return CliRunner()


def cli_output(path, fmt):
    out = _runner().invoke(cli, ["scan", str(path), "--no-ignore", "--format", fmt])
    return json.load(io.StringIO(out.stdout))


@needs_yara
def test_the_json_output_carries_the_title(tmp_path):
    (result,) = cli_output(write_scope_creep(tmp_path), "json")
    (found,) = [f for f in result["findings"] if f["engine"] == "yara"]
    assert found["title"] == SCOPE_CREEP_TITLE
    assert found["description"] == SCOPE_CREEP_TITLE


@needs_yara
def test_the_sarif_output_carries_the_title(tmp_path):
    run = cli_output(write_scope_creep(tmp_path), "sarif")["runs"][0]
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "AVE_ScopeCreep")
    result = next(r for r in run["results"] if r["ruleId"] == "AVE_ScopeCreep")
    assert rule["shortDescription"]["text"] == SCOPE_CREEP_TITLE
    assert rule["fullDescription"]["text"] == SCOPE_CREEP_TITLE
    assert result["message"]["text"] == SCOPE_CREEP_TITLE


# ── What did not change ────────────────────────────────────────────────────────


@needs_yara
def test_the_golden_fixture_has_the_same_yara_findings():
    result = scan(str(GOLDEN))
    yara_findings = sorted(
        (f.rule_id, f.severity.value) for f in result.findings if f.engine == "yara"
    )
    assert yara_findings == [
        ("AVE_ShadowPermission_Override", "HIGH"),
        ("AVE_ToolOutputExfil", "CRITICAL"),
    ]


def test_the_changelog_says_the_title_is_read():
    # The whole file: a release moves the entry out of "[Unreleased]" into a version heading.
    from_changelog = [
        p
        for p in (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8").split("\n\n")
        if "(#340)" in p
    ]
    assert len(from_changelog) == 1
    assert "24" in from_changelog[0] and "YARA rule matched" in from_changelog[0]
