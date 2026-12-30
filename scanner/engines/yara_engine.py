"""
Bawbel Scanner - YARA detection engine (Stage 1b).

Requires yara-python. Skips silently if not installed.
Rules file: scanner/rules/yara/ave_rules.yar

To add new YARA rules: edit ave_rules.yar only.
No Python code changes needed.
"""

import contextlib
import os
import re
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional

from scanner.ave_meta import get_ave_meta
from scanner.config import YARA_RULE_TIMEOUT_SEC, YARA_SECOND_PASS_TIMEOUT_SEC, YARA_TIMEOUT_SEC
from scanner.core.engine_ledger import error_code, report_degraded, report_ran
from scanner.messages import Errors, Logs  # noqa: F401
from scanner.models import DegradedReason, Finding, Severity
from scanner.utils import (
    Timer,
    ave_record_url,
    get_logger,
    parse_cvss,
    parse_severity,
    truncate_match,
)

log = get_logger(__name__)

YARA_RULES_PATH = Path(__file__).parent.parent / "rules" / "yara" / "ave_rules.yar"
MAX_MATCH_LENGTH = 80


# Compiled rules kept for the life of the process: compiling once per file took 2.6 s of a 3.7 s scan
# of 200 small files (issue #346). The lock keeps concurrent scans from compiling at the same time.
_compiled_lock = threading.Lock()
_compiled: Optional[tuple[object, str, object]] = None  # (compile function, rules path, rules)


def _compiled_rules(yara_module):
    """
    The compiled rules of YARA_RULES_PATH, compiled on first use and then kept.

    The rules are kept per compile function and rules path, so a different library (or a test double
    of it) or a different rules file gets its own compile and never the rules of another. A compile
    that raises is not kept: the error goes to the caller, and the next file tries again.
    """
    global _compiled
    path = str(YARA_RULES_PATH)
    with _compiled_lock:
        kept = _compiled
        if kept is None or kept[0] is not yara_module.compile or kept[1] != path:
            _compiled = (yara_module.compile, path, yara_module.compile(path))
        return _compiled[2]


# The clock of the second pass. A test replaces it.
_now = time.monotonic

# Each rule compiled alone, built only when the one call with all rules reaches its limit, and kept for the
# life of the process like the whole set (issue #372). Same lock, same key as `_compiled`.
_compiled_alone: Optional[tuple[object, str, dict[str, object]]] = None
_RULE_START = re.compile(r"^rule\s+(\w+)", re.M)


def _split_rules(text: str) -> list[tuple[str, str]]:
    """
    The rule file as one source per rule: (name, source), the source being what comes before the first
    rule (the imports) and then that rule alone. The file has no `private` or `global` rule, which could
    not be run alone, and a test pins that every rule compiles alone and finds what the whole file finds.
    """
    starts = list(_RULE_START.finditer(text))
    header = text[: starts[0].start()] if starts else ""
    ends = [m.start() for m in starts[1:]] + [len(text)]
    return [(m.group(1), header + text[m.start() : end]) for m, end in zip(starts, ends)]


def _rules_alone(yara_module) -> dict[str, object]:
    """
    Each rule of YARA_RULES_PATH compiled alone, by name, compiled on first use and then kept (per compile
    function and rules path, like `_compiled_rules`). A compile that raises is not kept: the error goes to
    the caller.
    """
    global _compiled_alone
    path = str(YARA_RULES_PATH)
    with _compiled_lock:
        kept = _compiled_alone
        if kept is None or kept[0] is not yara_module.compile or kept[1] != path:
            text = YARA_RULES_PATH.read_text(encoding="utf-8")
            alone = {
                name: yara_module.compile(source=source) for name, source in _split_rules(text)
            }
            _compiled_alone = (yara_module.compile, path, alone)
        return _compiled_alone[2]


def _is_yara_timeout(yara_module, error: Exception) -> bool:
    """True when `error` is the library's timeout error. A module without that class (a test double)
    never matches, so any other error is still reported as an engine error."""
    timeout_error = getattr(yara_module, "TimeoutError", None)
    return isinstance(timeout_error, type) and isinstance(error, timeout_error)


def _match_each_rule(yara_module, data: bytes, file_path: str) -> tuple[list, list[str]]:
    """
    Run each rule alone on `data`, after the one call with all rules reached its limit (issue #372).

    Each rule gets YARA_RULE_TIMEOUT_SEC seconds, and the whole pass, with the compile of the single rules in
    it, gets YARA_SECOND_PASS_TIMEOUT_SEC. The library takes whole seconds, so a rule is not started with
    less than 1 s left, and the last call gets only what is left: the limits given to the calls add up to
    the limit of the pass.

    Returns the matches of the rules that finished and the names of the rules that did not: those that
    reached their limit and those that were not started. Any other error is raised to the caller.
    """
    deadline = _now() + YARA_SECOND_PASS_TIMEOUT_SEC
    rules_alone = _rules_alone(yara_module)
    matches: list = []
    unfinished: list[str] = []
    for name, rules in rules_alone.items():
        seconds = min(YARA_RULE_TIMEOUT_SEC, int(deadline - _now()))
        if seconds < 1:
            unfinished.append(name)
            continue
        try:
            matches.extend(rules.match(data=data, timeout=seconds))
        except Exception as error:
            if not _is_yara_timeout(yara_module, error):
                raise
            unfinished.append(name)
    if unfinished:
        log.warning(
            Logs.YARA_RULES_UNFINISHED,
            len(unfinished),
            len(rules_alone),
            file_path,
            ", ".join(unfinished),
        )
    return matches, unfinished


def run_yara_scan(
    file_path: str,
    stripped_content: Optional[str] = None,
) -> list[Finding]:
    """
    Run YARA rules against the component file.

    Requires yara-python - skips silently if not installed.
    All rule metadata (severity, ave_id, owasp) is read from the
    YARA meta: block - no Python code changes needed to add rules.

    Args:
        file_path:        Resolved absolute path to the component file.
        stripped_content: Pre-processed content with code fences blanked.
                          When provided, YARA scans this content instead
                          of the raw file, reducing FP from doc examples.
                          Line numbers still map to the original file
                          because blanked lines preserve line count.

    Returns:
        List of Findings, may be empty
    """
    findings: list[Finding] = []

    try:
        import yara  # optional
    except ImportError:
        log.info(Logs.ENGINE_UNAVAILABLE, "yara")
        report_degraded("yara", DegradedReason.NOT_INSTALLED)
        return findings

    if not YARA_RULES_PATH.exists():
        log.warning(Logs.RULES_MISSING, "yara", YARA_RULES_PATH)
        report_degraded("yara", DegradedReason.RULES_MISSING)
        return findings

    log.debug(Logs.ENGINE_START, "yara", file_path)

    # If stripped_content provided, write to a temp file so YARA scans
    # de-fenced content while line numbers stay accurate
    tmp_path = None
    scan_target = file_path

    if stripped_content is not None:
        try:
            fd, tmp_path = tempfile.mkstemp(suffix=".md", prefix="bawbel_yara_")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(stripped_content)
            scan_target = tmp_path
        except OSError as e:
            log.warning("YARA: could not write temp file, scanning original - %s", e)
            tmp_path = None
            scan_target = file_path

    unfinished: list[str] = []
    with Timer() as t:
        try:
            rules = _compiled_rules(yara)

            # Use data= to avoid YARA treating special characters in the path
            # (e.g. [ ] * ?) as glob wildcards
            path_obj = Path(scan_target)
            file_data = path_obj.read_bytes()
            try:
                matches = rules.match(data=file_data, timeout=YARA_TIMEOUT_SEC)
            except Exception as first_error:
                if not _is_yara_timeout(yara, first_error):
                    raise
                # The one call with all rules did not finish. Each rule runs alone on the same bytes, so
                # the findings of the rules that finish are kept (issue #372). A file that is slow for the
                # rules must not be a way to look clean: a rule that does not finish keeps the engine
                # degraded with the reason "timeout", and the file is REVIEW at best (issue #338).
                log.warning(Logs.ENGINE_TIMEOUT, "yara", file_path, YARA_TIMEOUT_SEC)
                matches, unfinished = _match_each_rule(yara, file_data, file_path)

        except yara.SyntaxError as e:
            log.error(Logs.ENGINE_ERROR, "yara", file_path, type(e).__name__)
            log.debug("YARA syntax error detail: %s", e)
            report_degraded(
                "yara", DegradedReason.ENGINE_ERROR, error_code(Errors.YARA_COMPILE_FAILED)
            )
            if tmp_path:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
            return findings

        except Exception as e:  # nosec B110
            log.error(Logs.ENGINE_ERROR, "yara", file_path, type(e).__name__)
            report_degraded(
                "yara", DegradedReason.ENGINE_ERROR, error_code(Errors.YARA_SCAN_FAILED)
            )
            if tmp_path:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
            return findings

    if tmp_path:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)

    for match in matches:
        meta = match.meta or {}
        severity_str = parse_severity(meta.get("severity", "HIGH"))

        match_text: Optional[str] = None
        if match.strings:
            try:
                first_string = match.strings[0]
                raw = getattr(first_string, "instances", [])
                match_text = str(raw[0])[:MAX_MATCH_LENGTH] if raw else None
            except Exception:  # nosec B110
                match_text = None

        ave_id = meta.get("ave_id") or None
        record_url = ave_record_url(ave_id)
        ave_meta = get_ave_meta(ave_id, "yara")
        title, description = _finding_text(match.rule, meta)

        findings.append(
            Finding(
                rule_id=match.rule,
                ave_id=ave_id,
                title=title,
                description=description,
                severity=Severity(severity_str),
                aivss_score=parse_cvss(meta.get("aivss", 7.0)),
                line=None,
                match=truncate_match(match_text, MAX_MATCH_LENGTH),
                engine="yara",
                owasp=[s.strip() for s in meta.get("owasp", "").split(",") if s.strip()],
                owasp_mcp=[s.strip() for s in meta.get("owasp_mcp", "").split(",") if s.strip()],
                piranha_url=record_url,
                ave_url=record_url,
                confidence=ave_meta.confidence_baseline,
                evidence_kind=ave_meta.evidence_kind,
                detection_stage=ave_meta.detection_stage,
                detection_layer=ave_meta.detection_layer,
            )
        )
        log.debug(
            Logs.FINDING_DETECTED,
            match.rule,
            severity_str,
            "yara",
            None,
        )

    if unfinished:
        report_degraded("yara", DegradedReason.TIMEOUT, error_code(Errors.SEMGREP_TIMEOUT))
    else:
        report_ran("yara")
    log.debug(Logs.ENGINE_COMPLETE, "yara", len(findings), t.elapsed_ms)
    return findings


def _finding_text(rule_name: str, meta: dict) -> tuple[str, str]:
    """
    The title and the description of a finding, from the `meta:` block of the rule.

    A rule file gives a rule a `title` or a `description`. The title is `title`, then `description`, then
    the name of the rule, cut at MAX_MATCH_LENGTH. The description is `description`, then `title`, then
    "YARA rule matched", which only a rule with neither would show; none of the shipped rules is one. An
    empty field counts as absent. The engine read only `description` before issue #340, so a rule with a
    `title` showed its own name and "YARA rule matched".
    """
    title = meta.get("title") or meta.get("description") or rule_name
    description = meta.get("description") or meta.get("title") or "YARA rule matched"
    return title[:MAX_MATCH_LENGTH], description
