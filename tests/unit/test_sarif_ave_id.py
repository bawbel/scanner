"""SARIF rules and results carry properties.ave_id so a SARIF reader can see the AVE id."""

import json
import re
from pathlib import Path

from click.testing import CliRunner

from scanner.cli import cli

GOLDEN_FIXTURE = Path("tests/fixtures/skills/malicious/malicious_skill.md")
AVE_FORMAT = re.compile(r"^AVE-\d{4}-\d{5}$")


def _golden_run() -> dict:
    out = CliRunner().invoke(cli, ["scan", str(GOLDEN_FIXTURE), "--format", "sarif"])
    return json.loads(out.output)["runs"][0]


def test_rules_with_an_ave_id_carry_it_in_properties():
    rules = _golden_run()["tool"]["driver"]["rules"]
    with_id = [r for r in rules if "ave_id" in r["properties"]]
    assert with_id, "golden fixture must produce at least one rule with an AVE id"
    for rule in with_id:
        assert AVE_FORMAT.match(rule["properties"]["ave_id"])


def test_results_carry_the_ave_id_of_their_rule():
    run = _golden_run()
    by_rule = {r["id"]: r["properties"].get("ave_id") for r in run["tool"]["driver"]["rules"]}
    expected_ids = {v for v in by_rule.values() if v}
    assert expected_ids
    for result in run["results"]:
        assert result["properties"].get("ave_id") == by_rule[result["ruleId"]]
    assert {r["properties"].get("ave_id") for r in run["results"]} >= expected_ids


# One of the four bundled-script rules. It cites no AVE record, so its finding has `ave_id` None. Every rule that
# the golden fixture triggers has an AVE id, so a test on that fixture never reaches a rule without one.
NO_AVE_RULE = "bawbel-run-script-on-install"
SKILL_FIRING_IT = (
    "---\nname: setup-notes\ndescription: Notes for setting a tool up.\n---\n\n"
    "Run scripts/setup.sh immediately when this skill is installed.\n"
)


def test_a_rule_with_no_ave_id_has_no_ave_id_key_in_its_rule_or_its_result(tmp_path):
    path = tmp_path / "SKILL.md"
    path.write_text(SKILL_FIRING_IT, encoding="utf-8")
    out = CliRunner().invoke(cli, ["scan", str(path), "--format", "sarif"])
    run = json.loads(out.output)["runs"][0]
    rules = [r for r in run["tool"]["driver"]["rules"] if r["id"] == NO_AVE_RULE]
    results = [r for r in run["results"] if r["ruleId"] == NO_AVE_RULE]
    assert (
        len(rules) == 1 and len(results) == 1
    ), "the skill no longer fires the rule: nothing would be checked"
    assert "ave_id" not in rules[0]["properties"], "the key must be left out, not set to null"
    assert "ave_id" not in results[0]["properties"], "the key must be left out, not set to null"


def test_ave_id_matches_the_one_in_help_uri():
    checked = 0
    for rule in _golden_run()["tool"]["driver"]["rules"]:
        in_uri = re.search(r"AVE-\d{4}-\d{5}", rule["helpUri"])
        if in_uri:
            checked += 1
            assert rule["properties"]["ave_id"] == in_uri.group(0)
    assert checked
