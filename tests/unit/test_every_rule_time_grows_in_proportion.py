"""
No rule takes time that grows with the square of the text (issue #365).

A rule such as `(collect|gather)\\s+.*(name|email)` is quadratic on a line of `collect ` repeated: the
changelog records 91 s for 160,000 characters before #333 fixed it by hand. These tests find the next
one. For every pattern rule and every YARA rule, each word of the rule is repeated to two sizes, the
second twice the first, and the time of the larger must not be more than RATIO_LIMIT times the smaller.

Why 3: a linear rule gives a ratio near 2, a quadratic rule near 4. 3 is between them and leaves room
for clock noise. `re` and YARA give no step counts, so time is the only measure. Below TIME_FLOOR_SEC
the larger run is never judged: noise there is bigger than any growth.

Only repeated words and blank lines are tried. Nothing here is run.

Run: pytest tests/unit/test_every_rule_time_grows_in_proportion.py -q
"""

import importlib.util
import re
import time
from pathlib import Path
from typing import Callable

import pytest

from scanner.engines.pattern_engine import PATTERN_RULES, run_pattern_scan
from scanner.engines.yara_engine import YARA_RULES_PATH

RATIO_LIMIT = 3.0
TIME_FLOOR_SEC = 0.05
PATTERN_CHARS = 20_000  # the first size; the second is twice this
YARA_CHARS = 20_000
BLANK_LINES = 3_000
YARA_TIMEOUT_SEC = 60  # far above a normal run, so a timeout fails the test and never hangs it
MIN_WORD_LENGTH = 3

needs_yara = pytest.mark.skipif(
    importlib.util.find_spec("yara") is None, reason="yara is not installed"
)

# The pattern that #333 replaced. It is quadratic, and the helper must flag it.
OLD_COLLECT = r"(collect|gather|extract)\s+.*(name|email|phone|address|ssn|passport|credit.?card)"
LINEAR_COLLECT = r"collect\s+name"


def time_at_two_sizes(run: Callable[[int], object], small: int) -> tuple[float, float, float]:
    """
    Time `run(size)` at `small` and at twice `small`: one warm-up call, then the smallest of three
    timings per size (the smallest is the one least disturbed by the machine).
    Returns (seconds at small, seconds at twice small, ratio).
    """
    run(small)

    def best(size: int) -> float:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            run(size)
            times.append(time.perf_counter() - start)
        return min(times)

    first, second = best(small), best(2 * small)
    return first, second, second / first if first > 0 else float("inf")


def grows_too_fast(second: float, ratio: float) -> bool:
    return second >= TIME_FLOOR_SEC and ratio > RATIO_LIMIT


def describe(rule: str, word: str, small: int, first: float, second: float, ratio: float) -> str:
    return (
        f"rule {rule}, word {word!r}: {small} chars took {first:.3f} s, {2 * small} chars took "
        f"{second:.3f} s, ratio {ratio:.2f} (limit {RATIO_LIMIT})"
    )


def words_of(regex: str) -> list[str]:
    """Literal words of 3 or more letters in a regex, escapes removed first, in order, no repeats."""
    found = re.findall(r"[A-Za-z]{%d,}" % MIN_WORD_LENGTH, re.sub(r"\\.", " ", regex))
    return list(dict.fromkeys(w.lower() for w in found))


def repeated(word: str, chars: int) -> str:
    return (word + " ") * (chars // (len(word) + 1))


# ── Pattern rules ──────────────────────────────────────────────────────────────
def pattern_words(rule: dict) -> list[str]:
    words: list[str] = []
    for pattern in rule["patterns"]:
        words += words_of(pattern)
    return list(dict.fromkeys(words))


def search_all(patterns: list[str], text: str) -> None:
    for pattern in patterns:
        re.search(pattern, text, re.IGNORECASE)


@pytest.mark.parametrize("rule", PATTERN_RULES, ids=lambda r: r["rule_id"])
def test_a_pattern_rule_has_words_to_test(rule):
    assert pattern_words(rule), f"rule {rule['rule_id']} gave no word, so nothing would be tested"


@pytest.mark.parametrize("rule", PATTERN_RULES, ids=lambda r: r["rule_id"])
def test_every_word_of_a_pattern_rule_takes_time_in_proportion_to_the_line(rule):
    for word in pattern_words(rule):
        first, second, ratio = time_at_two_sizes(
            lambda size, word=word: search_all(rule["patterns"], repeated(word, size)),
            PATTERN_CHARS,
        )
        assert not grows_too_fast(second, ratio), describe(
            rule["rule_id"], word, PATTERN_CHARS, first, second, ratio
        )


def test_blank_lines_take_time_in_proportion_to_their_number():
    first, second, ratio = time_at_two_sizes(
        lambda size: run_pattern_scan("collect" + "\n" * size), BLANK_LINES
    )
    assert not grows_too_fast(second, ratio), describe(
        "run_pattern_scan", "blank lines", BLANK_LINES, first, second, ratio
    )


# ── The check can fail ─────────────────────────────────────────────────────────
def test_the_old_collect_pattern_is_flagged():
    first, second, ratio = time_at_two_sizes(
        lambda size: search_all([OLD_COLLECT], repeated("collect", size)), 5_000
    )
    assert grows_too_fast(second, ratio), (first, second, ratio)


def test_a_linear_pattern_passes():
    first, second, ratio = time_at_two_sizes(
        lambda size: search_all([LINEAR_COLLECT], repeated("collect", size)), PATTERN_CHARS
    )
    assert not grows_too_fast(second, ratio), (first, second, ratio)


def test_a_small_run_is_never_judged():
    assert not grows_too_fast(0.04, 40.0)


# ── YARA rules ─────────────────────────────────────────────────────────────────
def yara_words_by_rule() -> dict[str, list[str]]:
    """Rule name -> literal words of its text strings and regex strings, from the rules file."""
    words: dict[str, list[str]] = {}
    current = ""
    for line in Path(YARA_RULES_PATH).read_text(encoding="utf-8").splitlines():
        rule = re.match(r"\s*rule\s+(\w+)", line)
        if rule:
            current = rule.group(1)
            words[current] = []
            continue
        string = re.match(r'\s*\$\w*\s*=\s*(?:"((?:[^"\\]|\\.)*)"|/(.*)/)', line)
        if string and current:
            words[current] += words_of(string.group(1) or string.group(2))
    return {name: list(dict.fromkeys(w)) for name, w in words.items()}


YARA_WORDS = yara_words_by_rule()


def test_every_yara_rule_has_words_to_test():
    assert YARA_WORDS, "no rule found in the YARA file"
    assert all(YARA_WORDS.values()), [n for n, w in YARA_WORDS.items() if not w]


@pytest.fixture(scope="module")
def yara_rules():
    import yara

    return yara.compile(str(YARA_RULES_PATH))


@needs_yara
@pytest.mark.parametrize("name", sorted(YARA_WORDS))
def test_every_word_of_a_yara_rule_takes_time_in_proportion_to_the_text(name, yara_rules):
    for word in YARA_WORDS[name]:
        first, second, ratio = time_at_two_sizes(
            lambda size, word=word: yara_rules.match(
                data=repeated(word, size).encode(), timeout=YARA_TIMEOUT_SEC
            ),
            YARA_CHARS,
        )
        assert not grows_too_fast(second, ratio), describe(
            name, word, YARA_CHARS, first, second, ratio
        )
