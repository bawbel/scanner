"""DEP-1: Dependabot keeps the github/codeql-action steps in one version, and targets develop.

CodeQL refuses a workflow whose github/codeql-action steps run different versions ("Loaded a
configuration file for version '4.39.1', but running version '4.39.5'"). Dependabot opened one
pull request per step (#227 and #228), so each bump failed. A dependency group bumps the steps in
one pull request. Without `target-branch` Dependabot opens its pull requests against the default
branch, which is not the flow (feature to develop to main).

The files are read as text with the standard library: the Test jobs install no YAML library.
"""

import fnmatch
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / ".github" / "dependabot.yml"
WORKFLOWS = ROOT / ".github" / "workflows"
BASE_BRANCH = "develop"
CODEQL_STEP = re.compile(r"uses:\s*(github/codeql-action/[\w-]+)@")


def update_entries(text):
    """The text of each `- package-ecosystem:` entry of a dependabot.yml, by ecosystem name."""
    entries = {}
    for block in re.split(r"(?m)^[ \t]*- (?=package-ecosystem:)", text)[1:]:
        entries[re.match(r"package-ecosystem:\s*(\S+)", block).group(1)] = block
    return entries


def target_branch(block):
    match = re.search(r"(?m)^[ \t]*target-branch:\s*['\"]?([^\s'\"#]+)", block)
    return match.group(1) if match else None


def group_patterns(block):
    """The patterns of each group of an entry: {group name: [pattern, ...]}."""
    lines = block.splitlines()
    groups = {}
    starts = [i for i, line in enumerate(lines) if re.match(r"\s*groups:\s*$", line)]
    if not starts:
        return groups
    start = starts[0]
    base = len(lines[start]) - len(lines[start].lstrip())
    name, in_patterns = None, False
    for line in lines[start + 1 :]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent <= base:
            break
        text = line.strip()
        if indent == base + 2 and text.endswith(":"):
            name, in_patterns = text[:-1], False
            groups[name] = []
        elif text.startswith("patterns:"):
            in_patterns = True
        elif in_patterns and text.startswith("- ") and name:
            groups[name].append(text[2:].strip().strip("'\""))
        elif indent <= base + 4:
            in_patterns = False
    return groups


def group_covering(steps, groups):
    """The name of a group whose patterns match every step, or None."""
    for name, patterns in groups.items():
        if steps and all(any(fnmatch.fnmatchcase(s, p) for p in patterns) for s in steps):
            return name
    return None


def codeql_steps():
    steps = set()
    for workflow in sorted(WORKFLOWS.glob("*.yml")):
        steps.update(CODEQL_STEP.findall(workflow.read_text(encoding="utf-8")))
    return steps


# ── The repository's own files ────────────────────────────────────────────────


def test_the_config_still_has_both_ecosystems():
    assert {"pip", "github-actions"} <= set(update_entries(CONFIG.read_text(encoding="utf-8")))


def test_every_update_entry_targets_develop():
    entries = update_entries(CONFIG.read_text(encoding="utf-8"))
    assert {eco: target_branch(block) for eco, block in entries.items()} == {
        eco: BASE_BRANCH for eco in entries
    }


def test_the_workflows_use_the_codeql_init_and_analyze_steps():
    assert {"github/codeql-action/init", "github/codeql-action/analyze"} <= codeql_steps()


def test_one_group_of_the_actions_entry_covers_every_codeql_step_a_workflow_uses():
    block = update_entries(CONFIG.read_text(encoding="utf-8"))["github-actions"]
    assert group_covering(codeql_steps(), group_patterns(block)) is not None


# ── The helpers fail when they should (so the tests above cannot pass by reading nothing) ─────

GROUPED = """version: 2
updates:
  - package-ecosystem: pip
    directory: /
    target-branch: develop
    schedule:
      interval: weekly
  - package-ecosystem: github-actions
    directory: /
    target-branch: "develop"
    groups:
      codeql-action:
        patterns:
          - "github/codeql-action/*"
    schedule:
      interval: weekly
"""

UNGROUPED = """version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
"""

INIT_ONLY = GROUPED.replace('"github/codeql-action/*"', '"github/codeql-action/init"')
STEPS = {"github/codeql-action/init", "github/codeql-action/analyze"}


def test_the_helpers_read_a_grouped_config():
    entries = update_entries(GROUPED)
    assert set(entries) == {"pip", "github-actions"}
    assert [target_branch(b) for b in entries.values()] == ["develop", "develop"]
    assert group_patterns(entries["github-actions"]) == {
        "codeql-action": ["github/codeql-action/*"]
    }
    assert group_patterns(entries["pip"]) == {}
    assert group_covering(STEPS, group_patterns(entries["github-actions"])) == "codeql-action"


def test_the_helpers_see_a_config_without_a_group_or_a_target_branch():
    block = update_entries(UNGROUPED)["github-actions"]
    assert target_branch(block) is None
    assert group_patterns(block) == {}
    assert group_covering(STEPS, group_patterns(block)) is None


def test_a_group_that_matches_only_one_step_does_not_cover_both():
    block = update_entries(INIT_ONLY)["github-actions"]
    assert group_patterns(block) == {"codeql-action": ["github/codeql-action/init"]}
    assert group_covering(STEPS, group_patterns(block)) is None
