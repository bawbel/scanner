"""
Bawbel Scanner - Semgrep detection engine (Stage 1c).

Requires semgrep CLI. Skips silently if not installed.
Rules file: scanner/rules/semgrep/ave_rules.yaml

To add new Semgrep rules: edit ave_rules.yaml only.
No Python code changes needed.
"""

import contextlib
import os
import re
import tempfile
from pathlib import Path
from typing import Optional

from scanner.ave_meta import get_ave_meta
from scanner.core.engine_ledger import error_code, report_degraded, report_ran
from scanner.messages import Errors, Logs
from scanner.models import DegradedReason, Finding, Severity
from scanner.utils import (
    Timer,
    ave_record_url,
    get_logger,
    mask_credentials,
    parse_cvss,
    parse_json_safe,
    run_subprocess,
    truncate_match,
)

log = get_logger(__name__)

SEMGREP_RULES_PATH = Path(__file__).parent.parent / "rules" / "semgrep" / "ave_rules.yaml"
MAX_SCAN_TIMEOUT_SEC = 30
MAX_MATCH_LENGTH = 80

# Semgrep severity -> AVE severity
_SEV_MAP: dict[str, str] = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}

# Strip "AVE-2026-XXXXX [SEV score] " or "[SEV] " prefix from messages
_MSG_PREFIX = re.compile(
    r"^(?:AVE-\d{4}-\d{5}\s+)?" r"\[(?:CRITICAL|HIGH|MEDIUM|LOW)(?:\s+[\d.]+)?\]\s*",
    re.IGNORECASE,
)


def _clean_title(msg: str) -> str:
    """
    Extract a clean human-readable title from a semgrep message.

    Strips AVE/severity prefix then takes the first sentence.
    Splits on '. ' not '.' to avoid cutting decimal numbers like 8.4.
    """
    stripped = _MSG_PREFIX.sub("", msg).strip()
    parts = stripped.split(". ")
    return parts[0][:MAX_MATCH_LENGTH]


def _match_from_file(file_path: str, line_no: int) -> str:
    """
    Read the actual matched line from the source file.

    semgrep's extra.lines field returns content from the rules YAML itself
    when scanning generic-language files - not the scanned file.
    Reading the source file directly is always correct.
    """
    try:
        lines = Path(file_path).read_text(encoding="utf-8", errors="ignore").splitlines()
        if 1 <= line_no <= len(lines):
            return truncate_match(mask_credentials(lines[line_no - 1].strip()), MAX_MATCH_LENGTH)
    except OSError:
        pass
    return ""


def _write_temp_file(text: str) -> str:
    """Write `text` to a new temporary .md file and return its path. Raises OSError."""
    fd, tmp_path = tempfile.mkstemp(suffix=".md", prefix="bawbel_")
    try:
        os.close(fd)
        Path(tmp_path).write_text(text, encoding="utf-8")
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise
    return tmp_path


def _finding_from_result(r: dict, file_path: str) -> Finding:
    """One Semgrep result as a Finding. The match text is read from the original file."""
    extra = r.get("extra", {})
    meta = extra.get("metadata", {})
    msg = extra.get("message", r.get("check_id", ""))
    sev_raw = extra.get("severity", "WARNING")
    sev_str = _SEV_MAP.get(sev_raw, "MEDIUM")
    line_no = r.get("start", {}).get("line")

    # Read match text from original source file
    match_text = _match_from_file(file_path, line_no) if line_no else ""

    ave_id = meta.get("ave_id") or None
    record_url = ave_record_url(ave_id)
    ave_meta = get_ave_meta(ave_id, "semgrep")

    log.debug(Logs.FINDING_DETECTED, r.get("check_id", ""), sev_str, "semgrep", line_no)
    return Finding(
        rule_id=r.get("check_id", "semgrep-unknown"),
        ave_id=ave_id,
        title=_clean_title(msg),
        description=msg,
        severity=Severity(sev_str),
        aivss_score=parse_cvss(meta.get("aivss_score", 5.0)),
        line=line_no,
        match=match_text,
        engine="semgrep",
        owasp=meta.get("owasp_mapping", []),
        owasp_mcp=meta.get("owasp_mcp", []),
        piranha_url=record_url,
        ave_url=record_url,
        confidence=ave_meta.confidence_baseline,
        evidence_kind=ave_meta.evidence_kind,
        detection_stage=ave_meta.detection_stage,
        detection_layer=ave_meta.detection_layer,
    )


def run_semgrep_scan(file_path: str, stripped_content: Optional[str] = None) -> list[Finding]:
    """
    Run Semgrep rules against the component file.

    Requires semgrep CLI - skips silently if not installed.
    All rule metadata (severity, ave_id, owasp) is read from ave_rules.yaml.

    Args:
        file_path:        Resolved absolute path to the component file.
        stripped_content: Pre-processed content with code fences blanked.
                          If provided, Semgrep scans this content via a temp
                          file instead of the raw file - reduces false
                          positives from documentation examples inside fences.
                          Line numbers in findings still map to the original
                          file because blanked lines preserve line count.

    Returns:
        List of Findings, may be empty
    """
    return _run_semgrep(file_path, [stripped_content])[0]


def run_semgrep_scan_with_fences(
    file_path: str, stripped_content: str, fenced_content: str
) -> tuple[list[Finding], list[Finding]]:
    """
    Run Semgrep rules over the text with its fences blanked and over the text inside the fences,
    in one Semgrep process (issue #318).

    A Semgrep process spends most of its time starting up, so two processes cost about twice as
    much as one that is given two files. Both texts are written to temporary files, both are named
    in one invocation, and each result is given to the text whose file its `path` names.

    Args:
        file_path:       Resolved absolute path to the component file.
        stripped_content: The file with its fences blanked (what `run_semgrep_scan` is given).
        fenced_content:  The file with everything outside its fences blanked
                         (`fenced_code_text`). Line numbers map to the original file.

    Returns:
        (findings of the first text, matches inside fences). Both are empty when Semgrep is not
        installed, times out or fails: that is reported once, for the engine. If the second
        temporary file cannot be written it is skipped, and the second list is empty.
    """
    first, fenced = _run_semgrep(file_path, [stripped_content, fenced_content])
    return first, fenced


def _run_semgrep(file_path: str, texts: list[Optional[str]]) -> list[list[Finding]]:
    """
    One Semgrep process over one temporary file per text. Returns one list of Findings per text.

    texts[0] is the text the original file stands for: None scans the original file itself, and a
    temporary file that cannot be written falls back to it. Any other text that cannot be written
    is skipped. A result whose path is none of the files stays with the first text, the direction
    that does not hide a match.
    """
    found: list[list[Finding]] = [[] for _ in texts]

    if not SEMGREP_RULES_PATH.exists():
        log.warning(Logs.RULES_MISSING, "semgrep", SEMGREP_RULES_PATH)
        report_degraded("semgrep", DegradedReason.RULES_MISSING)
        return found

    temp_files: list[str] = []
    try:
        # ── Resolve the scan targets: one file per text ───────────────────────
        targets: list[Optional[str]] = []
        for index, text in enumerate(texts):
            if text is None:
                targets.append(file_path if index == 0 else None)
                continue
            try:
                tmp_path = _write_temp_file(text)
            except OSError as e:
                if index == 0:
                    log.warning("Semgrep: could not write temp file, scanning original - %s", e)
                    targets.append(file_path)
                else:
                    log.warning("Semgrep: could not write temp file, skipping it - %s", e)
                    targets.append(None)
                continue
            temp_files.append(tmp_path)
            targets.append(tmp_path)

        scan_targets = [t for t in targets if t is not None]
        log.debug(Logs.ENGINE_START, "semgrep", file_path)

        with Timer() as t:
            stdout, err = run_subprocess(
                args=[
                    "semgrep",
                    "--config",
                    str(SEMGREP_RULES_PATH),
                    "--json",
                    "--quiet",
                    # Started with neither option, Semgrep looks up semgrep.dev for a version check,
                    # and, for a caller who is logged in or has SEMGREP_SEND_METRICS=on, sends
                    # metrics too.
                    "--metrics=off",
                    "--disable-version-check",
                    *scan_targets,
                ],
                timeout=MAX_SCAN_TIMEOUT_SEC,
                label="semgrep",
            )
    finally:
        # ── Clean up the temp files ───────────────────────────────────────────
        for tmp_path in temp_files:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)

    if stdout is None:
        # (None, None): the semgrep CLI is not installed. (None, "E013..."): it timed out.
        # Anything else: it failed. All three are reported, none raises.
        if err is None:
            report_degraded("semgrep", DegradedReason.NOT_INSTALLED)
        else:
            log.warning(Logs.ENGINE_ERROR, "semgrep", file_path, err)
            timed_out = error_code(err) == error_code(Errors.SEMGREP_TIMEOUT)
            reason = DegradedReason.TIMEOUT if timed_out else DegradedReason.ENGINE_ERROR
            report_degraded("semgrep", reason, error_code(err))
        return found

    if err:
        log.warning(Logs.ENGINE_ERROR, "semgrep", file_path, err)
        report_degraded("semgrep", DegradedReason.ENGINE_ERROR, error_code(err))
        return found

    data, parse_err = parse_json_safe(stdout, label="semgrep")
    if parse_err or not data:
        log.warning(Logs.ENGINE_ERROR, "semgrep", file_path, parse_err)
        report_degraded(
            "semgrep", DegradedReason.ENGINE_ERROR, error_code(Errors.SEMGREP_PARSE_FAILED)
        )
        return found

    report_ran("semgrep")

    # Which text each result belongs to: the one whose file its `path` names. Semgrep prints a
    # path as it was given. With one file there is nothing to tell apart.
    owner_of = {target: i for i, target in enumerate(targets) if target is not None}
    owner_of_normalised = {os.path.normpath(target): i for target, i in owner_of.items()}
    only_owner = next(iter(owner_of.values())) if len(owner_of) == 1 else None

    total = 0
    for r in data.get("results", []):
        try:
            owner = only_owner
            if owner is None:
                path = r.get("path")
                owner = owner_of.get(path)
                if owner is None and isinstance(path, str):
                    owner = owner_of_normalised.get(os.path.normpath(path))
                if owner is None:
                    log.warning(
                        "Semgrep: a result names a file that was not scanned, "
                        "keeping it as an ordinary finding: check_id=%s",
                        r.get("check_id", "unknown"),
                    )
                    owner = 0
            found[owner].append(_finding_from_result(r, file_path))
            total += 1

        except Exception as e:  # nosec B110  # noqa: S110
            log.warning(
                "Semgrep result parse error: check_id=%s error_type=%s",
                r.get("check_id", "unknown"),
                type(e).__name__,
            )
            continue

    log.debug(Logs.ENGINE_COMPLETE, "semgrep", total, t.elapsed_ms)
    return found
