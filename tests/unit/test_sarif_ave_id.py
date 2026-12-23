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


def test_rules_without_an_ave_id_have_no_ave_id_key():
    run = _golden_run()
    for rule in run["tool"]["driver"]["rules"]:
        if rule["properties"].get("ave_id") is None:
            assert "ave_id" not in rule["properties"]
    for result in run["results"]:
        if result["properties"].get("ave_id") is None:
            assert "ave_id" not in result["properties"]


def test_ave_id_matches_the_one_in_help_uri():
    checked = 0
    for rule in _golden_run()["tool"]["driver"]["rules"]:
        in_uri = re.search(r"AVE-\d{4}-\d{5}", rule["helpUri"])
        if in_uri:
            checked += 1
            assert rule["properties"]["ave_id"] == in_uri.group(0)
    assert checked
