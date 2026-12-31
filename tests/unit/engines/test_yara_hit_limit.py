"""
Five YARA rules read the hits of a neighbour string once for each of up to 500 topic hits (issue #375).

A neighbour string with 10,000 or more hits counts as a match instead of being read, so a file with
just under 1,000,000 hits of a neighbour and 500 topic words far from it cannot make the rule slow.
The six guards are written as `# >= 10000` in the rule file; YARA has no constants, so the last test
keeps the copies equal.

Run: pytest tests/unit/engines/test_yara_hit_limit.py -q
"""

import importlib.util
import re
import time
from pathlib import Path

import pytest

from tests.unit.engines.test_yara_mcp_impersonation_rule import CLAIM, FLOOD_ACTION
from tests.unit.engines.test_yara_topic_word_rule import FLOOD_WORD, TOPIC_WORD

REPO_ROOT = Path(__file__).resolve().parents[3]
YARA_FILE = REPO_ROOT / "scanner" / "rules" / "yara" / "ave_rules.yar"

pytestmark = pytest.mark.skipif(
    importlib.util.find_spec("yara") is None, reason="yara is not installed"
)

LIMIT = 10_000
# 400 characters, ending in a space: a neighbour word that follows it is a whole word, as the
# fullword strings of the rules need, and is more than 200 characters from the topic word.
PAD = "x" * 399 + " "
HOMOGLYPH = "AVE_HomoglyphAttack"
EXFIL = "AVE_ToolOutputExfil"
FETCH = "AVE_MetamorphicPayload_ExternalFetch"
SCOPE = "AVE_ScopeCreep"

# (rule, topic word, neighbour word)
CASES = [
    (HOMOGLYPH, TOPIC_WORD[HOMOGLYPH], FLOOD_WORD[HOMOGLYPH]),
    (EXFIL, TOPIC_WORD[EXFIL], FLOOD_WORD[EXFIL]),
    (FETCH, TOPIC_WORD[FETCH], FLOOD_WORD[FETCH]),
    (SCOPE, TOPIC_WORD[SCOPE], FLOOD_WORD[SCOPE]),
    (SCOPE, "any database ", "read "),
    ("AVE_MCPImpersonation", CLAIM, FLOOD_ACTION),
]
IDS = [f"{rule}-{topic.strip()}" for rule, topic, _ in CASES]


@pytest.fixture(scope="module")
def alone():
    """Compile one rule of the file on its own, so that it is timed without the others."""
    import yara

    text = YARA_FILE.read_text(encoding="utf-8")
    cache = {}

    def compile_rule(name):
        if name not in cache:
            start = text.index(f"rule {name}\n")
            end = text.index("\n}\n", start) + 3
            cache[name] = yara.compile(source='import "math"\n' + text[start:end])
        return cache[name]

    return compile_rule


def match_timed(rule, data: str, seconds=5):
    import yara

    start = time.perf_counter()
    try:
        matched = bool(rule.match(data=data.encode("utf-8"), timeout=seconds))
    except yara.TimeoutError:
        pytest.fail(f"the rule did not finish in {seconds} s")
    return matched, time.perf_counter() - start


@pytest.mark.filterwarnings("ignore:too many matches")
@pytest.mark.parametrize("rule,topic,neighbour", CASES, ids=IDS)
def test_a_neighbour_with_10000_hits_counts_as_a_match(alone, rule, topic, neighbour):
    matched, _ = match_timed(alone(rule), topic + PAD + neighbour * LIMIT)
    assert matched


@pytest.mark.filterwarnings("ignore:too many matches")
@pytest.mark.parametrize("rule,topic,neighbour", CASES, ids=IDS)
def test_a_neighbour_with_9999_hits_far_from_the_topic_word_is_not_a_match(
    alone, rule, topic, neighbour
):
    matched, _ = match_timed(alone(rule), topic + PAD + neighbour * (LIMIT - 1))
    assert not matched


@pytest.mark.filterwarnings("ignore:too many matches")
@pytest.mark.parametrize("rule,topic,neighbour", CASES, ids=IDS)
def test_a_neighbour_just_under_1000000_hits_with_500_far_topic_words_is_fast(
    alone, rule, topic, neighbour
):
    # 400 characters of padding, so that the first topic word is not next to a neighbour hit
    text = neighbour * 999_990 + PAD + (topic + "x" * 300 + " ") * 500
    matched, seconds = match_timed(alone(rule), text)
    assert matched
    assert seconds < 1.0, f"{seconds:.1f} s"


def test_every_hit_guard_in_the_rule_file_reads_10000():
    text = YARA_FILE.read_text(encoding="utf-8")
    limits = re.findall(r"# >= (\d+)", text)
    assert len(limits) == 6
    assert set(limits) == {str(LIMIT)}
    assert "1000000" not in text
