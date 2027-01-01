"""
Bawbel Scanner - recommendation.

One value that says what a scan recommends, for a caller that builds a gate. It is computed
from the lists the exit code and the risk score already use (`findings` and `toxic_flows`), so
a suppressed or accepted finding changes it exactly as it changes them.

    ALLOW   no findings, no toxic flows, and no engine that failed or was required and did not run,
            no executable file left unread by a directory scan, and no HIGH or CRITICAL match
            inside a fenced code block or in a list under a lead-in that says not
    REVIEW  findings or toxic flows present, none blocking; or nothing found but an engine failed
            or an engine named in --require-engines did not run, or a directory scan left an
            executable file unread, or a HIGH or CRITICAL match sits inside a fenced code block
            or in a list under a lead-in that says not
    BLOCK   a finding at or above the --fail-on-severity threshold, or a CRITICAL toxic flow
    None    the scan failed, or the command did not compute one

ALLOW says what the engines that ran found, and no more: "no findings from the engines that ran".
`engines_run` and `engines_degraded` in the same result say which engines those were.

"Blocking" is the test `bawbel scan --fail-on-severity` already applies for exit code 2. With no
threshold, no finding is blocking. The exit code is not derived from this value and is not
changed by it: it collapses ALLOW and REVIEW to 0, and a CRITICAL toxic flow alone makes the
recommendation BLOCK while the exit code stays 0. A caller that wants the distinction reads
`recommendation` from the JSON output.

What turns what would be ALLOW into REVIEW (decided 2026-12-03, option 3 of #180):

  - an engine that failed: its reason is in FAILED_REASONS (a timeout, a crash, a provider error,
    Docker down for an enabled sandbox, a missing rule file)
  - an engine named in `required_engines` (--require-engines) that did not run, for any reason

An engine that is not installed, has no API key, or is off by default does not, by itself, because
a default install does not run every engine. BLOCK is never lowered by either.

A directory scan reads text files only. When it found nothing and left an executable-type file
unread, the result is REVIEW and says which file (issue #310). The unread files are the ones
`coverage` names under "executable_files" and "node_modules_executable_files", plus the count of
those it did not name. Files in .git or a virtual environment, and files a .bawbelignore matched,
are not counted. ALLOW still says nothing about what no engine looked at, such as a file type the
collector does not list that is not an executable type.

A match inside a fenced code block is listed in `suppressed_findings` with a reason that starts
with "code_block", and is not counted (issue #315). When the result has nothing else, a HIGH or
CRITICAL one makes it REVIEW, with the match named in the reason. A MEDIUM or LOW one is listed and
the result stays ALLOW. It never makes BLOCK. A match that a person ignored or accepted keeps its
own reason and does not count here. Under --no-ignore a fenced match is an ordinary finding.

An item of a list whose lead-in says not, such as "It does not:", is treated the same way, with a
reason that starts with "negated_list" (issue #376).

This module is internal. It is not exported from `scanner` or `scanner.core`, has no `__all__`,
and is not part of the documented API. A consumer reads `recommendation` from the JSON output.

Pure function, no I/O, never raises.
"""

from __future__ import annotations

from typing import Iterable, Optional

from scanner.messages import Info
from scanner.models.engine_status import DegradedReason
from scanner.models.severity import SEVERITY_SCORES

ALLOW = "ALLOW"
REVIEW = "REVIEW"
BLOCK = "BLOCK"

# Weakest to strongest. The position is the rank used to find the worst of several.
RECOMMENDATIONS = (ALLOW, REVIEW, BLOCK)

# The reasons that mean an engine failed, as opposed to one that is not installed, has no key or is
# off. A new DegradedReason must be put in this tuple or in the other group on purpose: a test
# fails until it is.
FAILED_REASONS = (
    DegradedReason.TIMEOUT,
    DegradedReason.API_ERROR,
    DegradedReason.DOCKER_UNAVAILABLE,
    DegradedReason.RULES_MISSING,
    DegradedReason.ENGINE_ERROR,
)

_CRITICAL = "CRITICAL"

# The severities of a fenced match that make a result with nothing else REVIEW.
_FENCED_SEVERITIES = ("HIGH", "CRITICAL")

# The most files or matches the reason names; the rest are counted ("and 4 more").
REASON_NAMED_FILES = 3


def _value(severity) -> str:
    """The string form of a Severity (an enum) or of a plain string."""
    return str(getattr(severity, "value", severity)).upper()


def unread_executables(coverage) -> tuple[list[str], int]:
    """
    The executable-type files a directory scan did not read: (the names it gives, the total).

    The total adds the files the coverage object counted but did not name because of its cap.
    `coverage` is the dict `bawbel scan` puts on each result of a directory scan, or None.
    """
    if not coverage:
        return [], 0
    names = list(coverage.get("executable_files") or ()) + list(
        coverage.get("node_modules_executable_files") or ()
    )
    omitted = int(coverage.get("executable_files_omitted") or 0) + int(
        coverage.get("node_modules_executable_files_omitted") or 0
    )
    return names, len(names) + omitted


def _printable(name: str) -> str:
    """A file name for one line of output: control characters become "?"."""
    return "".join("?" if ord(ch) < 32 or ord(ch) == 127 else ch for ch in str(name))


def _listed(shown: list[str], total: int) -> str:
    """The names a reason gives, then "and N more" for the ones it does not name."""
    listed = ", ".join(shown)
    if total > len(shown):
        listed += (", " if shown else "") + Info.RECOMMENDATION_REASON_MORE.format(
            more=total - len(shown)
        )
    return listed


def _unread_reason(names: list[str], total: int) -> str:
    """The clause that says an executable file was not read."""
    listed = _listed([_printable(name) for name in names[:REASON_NAMED_FILES]], total)
    if total == 1:
        return Info.RECOMMENDATION_REASON_UNREAD_ONE.format(names=listed)
    return Info.RECOMMENDATION_REASON_UNREAD_MANY.format(count=total, names=listed)


def fenced_matches(result) -> list:
    """
    The HIGH and CRITICAL matches inside a fenced code block that this scan listed and did not
    count (issue #315): worst first, then by line, a match with no line last.

    They are the suppressed findings whose reason starts with "code_block". A fenced match that a
    person ignored or accepted has that person's reason, so it is not one of them.
    """
    return _uncounted_matches(result, Info.SUPPRESSION_CODE_BLOCK_PREFIX)


def negated_list_matches(result) -> list:
    """
    The HIGH and CRITICAL items of a list whose lead-in says not, such as "It does not:", that
    this scan listed and did not count (issue #376), in the order `fenced_matches` uses.
    """
    return _uncounted_matches(result, Info.SUPPRESSION_NEGATED_LIST_PREFIX)


def _uncounted_matches(result, prefix: str) -> list:
    """The HIGH and CRITICAL suppressed findings whose reason starts with `prefix`, worst first."""
    found = [
        f
        for f in getattr(result, "suppressed_findings", None) or ()
        if str(f.suppression_reason or "").startswith(prefix)
        and _value(f.severity) in _FENCED_SEVERITIES
    ]
    found.sort(
        key=lambda f: (
            -SEVERITY_SCORES.get(_value(f.severity), 0),
            f.line is None,
            f.line or 0,
            str(f.rule_id),
        )
    )
    return found


def _match_label(finding) -> str:
    """A fenced match as the reason names it: the rule, and its line when it has one."""
    rule = _printable(finding.rule_id)
    return f"{rule} (line {finding.line})" if finding.line else rule


def _fenced_reason(matches: list, one: str, many: str) -> str:
    """The clause that says a HIGH or CRITICAL match was listed and not counted."""
    listed = _listed([_match_label(f) for f in matches[:REASON_NAMED_FILES]], len(matches))
    if len(matches) == 1:
        return one.format(severity=_value(matches[0].severity), matches=listed)
    return many.format(count=len(matches), matches=listed)


def recommend_with_reason(
    result,
    fail_on_severity: Optional[str] = None,
    required_engines: Iterable[str] = (),
) -> tuple[Optional[str], Optional[str]]:
    """
    What this scan result recommends, and why when the cause is an unread executable file.

    What: (recommendation, reason). The reason is a sentence, and is set only when the result is
          REVIEW because nothing was found and either a directory scan left an executable file
          unread or a HIGH or CRITICAL match sits inside a fenced code block. It names both when
          both are so. It is None for every other recommendation and every other cause of REVIEW.
    Why:  ALLOW on a skill that holds a script nothing read, or a command that only a fence hid
          from the engines, says less than the reader assumes.
    How:  BLOCK if a finding scores at or above the threshold (the exit code 2 test) or a toxic
          flow is CRITICAL. Otherwise REVIEW if anything is present, an engine failed, or an
          engine named in `required_engines` did not run. Otherwise REVIEW, with the reason, if
          `result.suppressed_findings` lists a HIGH or CRITICAL match inside a fenced code block,
          or `result.coverage` lists an executable file that was not read. Else ALLOW.

    Args:
        result: a ScanResult (anything with .error, .findings and .toxic_flows; .engines_degraded
            and .coverage are read if present).
        fail_on_severity: "critical" | "high" | "medium" | "low", any case, or None. An
            unrecognised value is treated as no threshold.
        required_engines: the engines named in --require-engines. One of them that did not run
            keeps the result from being ALLOW, whatever the reason.
    """
    if result.error is not None:
        return None, None

    threshold = SEVERITY_SCORES.get(str(fail_on_severity).upper()) if fail_on_severity else None
    if threshold is not None:
        worst = max(
            (SEVERITY_SCORES.get(_value(f.severity), 0) for f in result.findings), default=0
        )
        if result.findings and worst >= threshold:
            return BLOCK, None
    if any(_value(getattr(tf, "severity", "")) == _CRITICAL for tf in result.toxic_flows):
        return BLOCK, None
    if result.findings or result.toxic_flows:
        return REVIEW, None
    required = {str(name).lower() for name in required_engines}
    for degraded in getattr(result, "engines_degraded", None) or ():
        if degraded.reason in FAILED_REASONS or degraded.engine in required:
            return REVIEW, None
    clauses: list[str] = []
    matches = fenced_matches(result)
    if matches:
        clauses.append(
            _fenced_reason(
                matches,
                Info.RECOMMENDATION_REASON_FENCED_ONE,
                Info.RECOMMENDATION_REASON_FENCED_MANY,
            )
        )
    negated = negated_list_matches(result)
    if negated:
        clauses.append(
            _fenced_reason(
                negated,
                Info.RECOMMENDATION_REASON_NEGATED_ONE,
                Info.RECOMMENDATION_REASON_NEGATED_MANY,
            )
        )
    names, total = unread_executables(getattr(result, "coverage", None))
    if total:
        clauses.append(_unread_reason(names, total))
    if clauses:
        return REVIEW, Info.RECOMMENDATION_REASON_LEAD + "; ".join(clauses)
    return ALLOW, None


def recommend(
    result,
    fail_on_severity: Optional[str] = None,
    required_engines: Iterable[str] = (),
) -> Optional[str]:
    """
    What this scan result recommends: ALLOW, REVIEW or BLOCK for one ScanResult, or None if the
    scan failed. See `recommend_with_reason` for the rules and the arguments.
    """
    return recommend_with_reason(result, fail_on_severity, required_engines)[0]


# The strictness of each --fail-on-recommendation level: the weakest recommendation that fails it.
_GATE_RANK = {"review": RECOMMENDATIONS.index(REVIEW), "block": RECOMMENDATIONS.index(BLOCK)}


def meets_recommendation_gate(recommendation: Optional[str], level: str) -> bool:
    """
    True when `bawbel scan --fail-on-recommendation <level>` fails for this one result.

    `review` fails for REVIEW and BLOCK, `block` for BLOCK only. A result with no recommendation is a
    file that could not be scanned, and it fails both: a gate cannot pass a file it could not read.
    An unknown level is as strict as `review`. Pure function, never raises.
    """
    if recommendation not in RECOMMENDATIONS:
        return True
    wanted = _GATE_RANK.get(str(level).lower(), _GATE_RANK["review"])
    return RECOMMENDATIONS.index(recommendation) >= wanted


def worst_recommendation(recommendations: Iterable[Optional[str]]) -> Optional[str]:
    """
    The strongest of several recommendations, for a run that scanned several files.

    None if there are none, or if any one is None: a file whose scan failed has no
    recommendation, and the run must not read as ALLOW because the others were.
    """
    items = list(recommendations)
    if not items or any(item not in RECOMMENDATIONS for item in items):
        return None
    return max(items, key=RECOMMENDATIONS.index)
