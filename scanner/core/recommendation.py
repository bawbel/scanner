"""
Bawbel Scanner - recommendation.

One value that says what a scan recommends, for a caller that builds a gate. It is computed
from the lists the exit code and the risk score already use (`findings` and `toxic_flows`), so
a suppressed or accepted finding changes it exactly as it changes them.

    ALLOW   no findings, no toxic flows, and no engine that failed or was required and did not run
    REVIEW  findings or toxic flows present, none blocking; or nothing found but an engine failed
            or an engine named in --require-engines did not run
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
a default install does not run every engine. BLOCK is never lowered by either. ALLOW still says
nothing about what no engine looked at, such as a file type the collector does not list.

This module is internal. It is not exported from `scanner` or `scanner.core`, has no `__all__`,
and is not part of the documented API. A consumer reads `recommendation` from the JSON output.

Pure function, no I/O, never raises.
"""

from __future__ import annotations

from typing import Iterable, Optional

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


def _value(severity) -> str:
    """The string form of a Severity (an enum) or of a plain string."""
    return str(getattr(severity, "value", severity)).upper()


def recommend(
    result,
    fail_on_severity: Optional[str] = None,
    required_engines: Iterable[str] = (),
) -> Optional[str]:
    """
    What this scan result recommends.

    What: ALLOW, REVIEW or BLOCK for one ScanResult, or None if the scan failed.
    Why:  `--fail-on-severity` is a knob. A gate needs one value and a stated contract.
    How:  BLOCK if a finding scores at or above the threshold (the exit code 2 test) or a toxic
          flow is CRITICAL. Otherwise REVIEW if anything is present, an engine failed, or an
          engine named in `required_engines` did not run. Else ALLOW.

    Args:
        result: a ScanResult (anything with .error, .findings and .toxic_flows; .engines_degraded
            is read if present).
        fail_on_severity: "critical" | "high" | "medium" | "low", any case, or None. An
            unrecognised value is treated as no threshold.
        required_engines: the engines named in --require-engines. One of them that did not run
            keeps the result from being ALLOW, whatever the reason.
    """
    if result.error is not None:
        return None

    threshold = SEVERITY_SCORES.get(str(fail_on_severity).upper()) if fail_on_severity else None
    if threshold is not None:
        worst = max(
            (SEVERITY_SCORES.get(_value(f.severity), 0) for f in result.findings), default=0
        )
        if result.findings and worst >= threshold:
            return BLOCK
    if any(_value(getattr(tf, "severity", "")) == _CRITICAL for tf in result.toxic_flows):
        return BLOCK
    if result.findings or result.toxic_flows:
        return REVIEW
    required = {str(name).lower() for name in required_engines}
    for degraded in getattr(result, "engines_degraded", None) or ():
        if degraded.reason in FAILED_REASONS or degraded.engine in required:
            return REVIEW
    return ALLOW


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
