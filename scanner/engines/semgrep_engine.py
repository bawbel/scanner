"""
Bawbel Scanner - Semgrep detection engine (Stage 1c).

Requires semgrep CLI. Skips silently if not installed.
Rules file: scanner/rules/semgrep/ave_rules.yaml

To add new Semgrep rules: edit ave_rules.yaml only.
No Python code changes needed.
"""

import contextlib
import re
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
            return truncate_match(lines[line_no - 1].strip(), MAX_MATCH_LENGTH)
    except OSError:
        pass
    return ""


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
    import tempfile
    import os as _os

    findings: list[Finding] = []

    if not SEMGREP_RULES_PATH.exists():
        log.warning(Logs.RULES_MISSING, "semgrep", SEMGREP_RULES_PATH)
        report_degraded("semgrep", DegradedReason.RULES_MISSING)
        return findings

    # ── Resolve scan target ───────────────────────────────────────────────────
    tmp_path = None
    scan_target = file_path

    if stripped_content is not None:
        try:
            fd, tmp_path = tempfile.mkstemp(suffix=".md", prefix="bawbel_")
            with _os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(stripped_content)
            scan_target = tmp_path
        except OSError as e:
            log.warning("Semgrep: could not write temp file, scanning original - %s", e)
            tmp_path = None
            scan_target = file_path

    log.debug(Logs.ENGINE_START, "semgrep", file_path)

    with Timer() as t:
        stdout, err = run_subprocess(
            args=[
                "semgrep",
                "--config",
                str(SEMGREP_RULES_PATH),
                "--json",
                "--quiet",
                # Started with neither option, Semgrep looks up semgrep.dev for a version check, and,
                # for a caller who is logged in or has SEMGREP_SEND_METRICS=on, sends metrics too.
                "--metrics=off",
                "--disable-version-check",
                scan_target,
            ],
            timeout=MAX_SCAN_TIMEOUT_SEC,
            label="semgrep",
        )

    # ── Clean up temp file ────────────────────────────────────────────────────
    if tmp_path:
        with contextlib.suppress(OSError):
            _os.unlink(tmp_path)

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
        return findings

    if err:
        log.warning(Logs.ENGINE_ERROR, "semgrep", file_path, err)
        report_degraded("semgrep", DegradedReason.ENGINE_ERROR, error_code(err))
        return findings

    data, parse_err = parse_json_safe(stdout, label="semgrep")
    if parse_err or not data:
        log.warning(Logs.ENGINE_ERROR, "semgrep", file_path, parse_err)
        report_degraded(
            "semgrep", DegradedReason.ENGINE_ERROR, error_code(Errors.SEMGREP_PARSE_FAILED)
        )
        return findings

    report_ran("semgrep")

    for r in data.get("results", []):
        try:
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

            findings.append(
                Finding(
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
            )
            log.debug(
                Logs.FINDING_DETECTED,
                r.get("check_id", ""),
                sev_str,
                "semgrep",
                line_no,
            )

        except Exception as e:  # nosec B110  # noqa: S110
            log.warning(
                "Semgrep result parse error: check_id=%s error_type=%s",
                r.get("check_id", "unknown"),
                type(e).__name__,
            )
            continue

    log.debug(Logs.ENGINE_COMPLETE, "semgrep", len(findings), t.elapsed_ms)
    return findings
