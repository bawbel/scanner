"""
A YARA rule that is slow on purpose, for the tests of the time limit (issue #385).

The tests of the time limit and of the second pass need a file that a rule cannot finish in its limit.
They used to pad the file with a word that one shipped rule is slow on (`inject `, `curl `, `wget `,
`base64 `). Each time such a rule was made fast a padding word stopped being slow, and a test broke or kept
passing without testing what its name says. Now the test brings its own rule:

  - `SLOW_RULE` loops over every byte of the file, with an inner loop of 256, so its time depends on the size
    of the file and on nothing in its text: about 12 s per megabyte on the machine where it was measured,
    and the library stops it at the limit it is given (1 s in the tests). It finds `SLOW_RULE_LINE` when it
    finishes, so a test can tell a rule that was stopped from a rule that found nothing.
  - `slow_rules_file` writes a copy of the shipped rule file with this rule added at the end. A test gives
    it to the engine by replacing `YARA_RULES_PATH`, so the shipped rules run as they are.
  - `PAD` is a plain sentence that no shipped rule is slow on. A test in test_yara_slow_test_rule.py pins
    that, so a shipped rule that becomes slow on it is found there and not in the tests that use it.

The text is only read by the scanner. Nothing here is run.
"""

from pathlib import Path

import scanner.engines.yara_engine as yara_engine

SHIPPED_RULES = (
    yara_engine.YARA_RULES_PATH
)  # read when the tests are collected, before any test replaces it
SLOW_RULE_NAME = "Test_SlowRule"
SLOW_RULE_LINE = "This line is found by the slow rule written for the tests."
PAD = "Format the notes the user gives you.\n"

# The loop never finds 0xFF in a text file, so it runs to the end; `or $line` then decides. `uint8` beyond the
# end of the file is undefined and makes the comparison false.
SLOW_RULE = f"""
rule {SLOW_RULE_NAME}
{{
    meta:
        severity = "HIGH"
        description = "A rule written for the tests of the time limit: it reads every byte 256 times"
    strings:
        $line = "{SLOW_RULE_LINE}"
    condition:
        (for any i in (0..filesize - 1) : ( for any j in (0..255) : ( uint8(i + j) == 0xFF ) ))
        or $line
}}
"""


def slow_rules_file(folder: Path) -> Path:
    """The shipped rule file with `SLOW_RULE` added at the end, written to `folder`.

    `folder` must not be one that a test scans: the file is a rule file and not a component."""
    shipped = SHIPPED_RULES.read_text(encoding="utf-8")
    path = Path(folder) / "ave_rules_and_a_slow_rule.yar"
    path.write_text(shipped.rstrip("\n") + "\n\n" + SLOW_RULE, encoding="utf-8")
    return path


def use_the_slow_rule(monkeypatch, folder: Path) -> Path:
    """Make the engine read the rules of `slow_rules_file(folder)` until the test ends."""
    path = slow_rules_file(folder)
    monkeypatch.setattr(yara_engine, "YARA_RULES_PATH", path)
    return path


def text_of_size(megabytes: float, *, pad: str = PAD) -> str:
    """`pad` repeated up to about `megabytes` million bytes."""
    return pad * max(1, int(megabytes * 1_000_000 / len(pad)))
