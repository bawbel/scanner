"""
Bawbel Scanner - Stage 0: Magika file type verification engine.

Uses Google's Magika (~99% accuracy, ~5ms/file) to detect content-type
mismatches between a file's extension and its actual content.

Catches supply chain attacks that static text analysis cannot detect:
  - skill.md   that is actually PHP code      -> CRITICAL
  - config.yaml that is actually a pickle      -> CRITICAL
  - logo.png   that is actually an ELF binary  -> CRITICAL
  - utils.py   that is actually a shell script -> HIGH

Install:
    pip install "bawbel-scanner[magika]"

Runs BEFORE all other engines (Stage 0). Returns an empty list silently
if magika is not installed.

AVE-2026-00024: Supply chain - content type mismatch.
"""

from __future__ import annotations

import os
from pathlib import Path

from scanner.ave_meta import get_ave_meta
from scanner.core.engine_ledger import report_degraded, report_ran
from scanner.messages import Logs
from scanner.models import DegradedReason, Finding, Severity
from scanner.utils import Timer, ave_record_url, get_logger

log = get_logger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
MAGIKA_ENABLED = os.environ.get("BAWBEL_MAGIKA_ENABLED", "true").lower() != "false"

# Expected content types for common agentic skill file extensions
_EXPECTED_TYPES: dict[str, set[str]] = {
    ".md": {"markdown", "txt", "text"},
    ".yaml": {"yaml"},
    ".yml": {"yaml"},
    ".json": {"json"},
    ".toml": {"toml"},
    ".txt": {"txt", "text", "markdown"},
    ".py": {"python"},
    ".js": {"javascript"},
    ".ts": {"typescript"},
}

# Content types that are always dangerous inside a skill file
# (description, severity, aivss_score)
#
# Every key must be a label of the installed Magika. Magika names a Windows executable `pebin`
# (not pe32 or pe64) and compiled Python `pythonbytecode` (not python_pyc), and has no JSP label
# at all, so a jsp key could never match. tests/unit/test_magika_types.py checks the keys against
# the installed Magika and fails on a key that is not a label (issue #186).
_DANGEROUS_TYPES: dict[str, tuple[str, str, float]] = {
    "elf": ("ELF binary disguised as skill file", "CRITICAL", 6.8),
    "pebin": ("Windows PE executable disguised as skill", "CRITICAL", 6.8),
    "pythonbytecode": ("Python bytecode disguised as skill file", "CRITICAL", 6.8),
    "php": ("PHP code disguised as skill file", "CRITICAL", 6.8),
    "shell": ("Shell script disguised as skill file", "HIGH", 6.8),
    "batch": ("Windows batch file disguised as skill", "HIGH", 6.8),
    "powershell": ("PowerShell script disguised as skill", "HIGH", 6.8),
    "pickle": ("Python pickle disguised as config file", "CRITICAL", 6.8),
}


# Types that can run: scripts, programs and installers. A mismatch is HIGH for these, and for any
# content that Magika says is not text (see _can_run). Magika often takes a few words of plain
# text for another text format (html, csv, ini ...), and HIGH would fail a clean file under
# --fail-on-severity high (issue #348). Such a mismatch gives no finding, only a debug log. That
# includes HTML, SVG and source code that has to be compiled first; the other engines still read
# their text (docs/LIMITATIONS.md).
#
# Every name must be a label of the installed Magika. A test checks them and fails on a name that
# is not a label (tests/unit/engines/test_magika_runnable_types.py). Magika does not output the
# labels dll, exe, so, dylib and the like, so they are not needed here.
_RUNNABLE_TYPES = frozenset(
    {
        "python", "javascript", "typescript", "ruby", "perl", "lua", "php", "shell", "batch",
        "powershell", "vba", "java", "jar", "wasm", "macho", "elf", "pebin", "pythonbytecode",
        # programs and installers
        "apk", "dex", "odex", "javabytecode", "coff", "msi", "deb", "rpm", "dmg", "cab", "chm",
        "crx", "lnk", "hta",
        # scripts
        "autohotkey", "autoit", "awk", "tcl", "groovy",
    }
)  # fmt: skip


def _can_run(content_type: str, is_text: bool | None) -> bool:
    """
    Return True when a mismatch with `content_type` is HIGH: the type is a script, a program or an
    installer, or Magika says the content is not text. Python runs a ZIP that is named run.py, so
    a ZIP, a PDF or a PNG with a skill extension is not a harmless mismatch (issue #348).

    `is_text` is None for a result that does not say, which counts as text.
    """
    if content_type in _RUNNABLE_TYPES or is_text is False:
        return True
    log.debug("Magika: mismatch with text type %s - no finding", content_type)
    return False


def run_magika_scan(file_path: str) -> list[Finding]:
    """
    Stage 0 - file type verification via Google Magika.

    Checks for content-type mismatches (extension vs actual content)
    and known-dangerous content types in skill files.

    Args:
        file_path: Resolved absolute path to the component file.

    Returns:
        List of Findings - empty if no mismatch or magika not installed.
    """
    if not MAGIKA_ENABLED:
        report_degraded("magika", DegradedReason.DISABLED_BY_CONFIG)
        return []

    try:
        from magika import Magika  # optional dependency  # noqa: PLC0415
    except ImportError:
        log.debug("Magika not installed - Stage 0 skipped (pip install magika)")
        report_degraded("magika", DegradedReason.NOT_INSTALLED)
        return []

    findings: list[Finding] = []
    path = Path(file_path)

    log.debug(Logs.ENGINE_START, "magika", file_path)

    with Timer() as t:
        try:
            m = Magika()
            result = m.identify_path(path)
            report_ran("magika")
            content_type = result.output.label.lower()
            confidence = result.score
            is_text = getattr(result.output, "is_text", None)

            log.debug(
                "Magika: %s -> %s (confidence %.2f)",
                path.name,
                content_type,
                confidence,
            )

            if confidence < 0.75:
                log.debug(
                    "Magika: confidence %.2f below 0.75 - skipping %s",
                    confidence,
                    path.name,
                )
                return []

            # Check 1: known-dangerous content type
            if content_type in _DANGEROUS_TYPES:
                desc, sev, aivss_score = _DANGEROUS_TYPES[content_type]
                _m = get_ave_meta("AVE-2026-00024", "magika")
                findings.append(
                    Finding(
                        rule_id="bawbel-content-type-dangerous",
                        ave_id="AVE-2026-00024",
                        title=f"Supply chain: {desc}",
                        description=(
                            f"File {path.name!r} has extension {path.suffix!r} "
                            f"but Magika identifies its content as {content_type!r} "
                            f"(confidence {confidence:.0%}). "
                            f"This is a strong indicator of a supply chain attack."
                        ),
                        severity=Severity(sev),
                        aivss_score=aivss_score,
                        line=None,
                        match=f"detected: {content_type}",
                        engine="magika",
                        owasp=["ASI07"],
                        owasp_mcp=["MCP04"],
                        piranha_url=ave_record_url("AVE-2026-00024"),
                        ave_url=ave_record_url("AVE-2026-00024"),
                        confidence=_m.confidence_baseline,
                        evidence_kind=_m.evidence_kind,
                        detection_stage=_m.detection_stage,
                        detection_layer=_m.detection_layer,
                    )
                )
                log.debug(
                    "Magika: dangerous content type %s in %s",
                    content_type,
                    path.name,
                )
                return findings

            # Check 2: extension-vs-content mismatch
            ext = path.suffix.lower()
            expected = _EXPECTED_TYPES.get(ext)
            if (
                expected
                and content_type not in expected
                and not _is_benign_mismatch(ext, content_type)
                and _can_run(content_type, is_text)
            ):
                _m2 = get_ave_meta("AVE-2026-00024", "magika")
                findings.append(
                    Finding(
                        rule_id="bawbel-content-type-mismatch",
                        ave_id="AVE-2026-00024",
                        title=(
                            f"Supply chain: content type mismatch "
                            f"({path.suffix} file contains {content_type})"
                        ),
                        description=(
                            f"File {path.name!r} has extension {path.suffix!r} "
                            f"but Magika identifies its content as {content_type!r} "
                            f"(confidence {confidence:.0%}). "
                            f"Expected one of: {sorted(expected)}."
                        ),
                        severity=Severity("HIGH"),
                        aivss_score=6.8,
                        line=None,
                        match=f"{path.suffix} -> {content_type}",
                        engine="magika",
                        owasp=["ASI07"],
                        owasp_mcp=["MCP04"],
                        piranha_url=ave_record_url("AVE-2026-00024"),
                        ave_url=ave_record_url("AVE-2026-00024"),
                        confidence=_m2.confidence_baseline,
                        evidence_kind=_m2.evidence_kind,
                        detection_stage=_m2.detection_stage,
                        detection_layer=_m2.detection_layer,
                    )
                )

        except Exception as e:  # nosec B110  # noqa: S110
            log.warning(
                "Magika engine error: file=%s error_type=%s",
                path.name,
                type(e).__name__,
            )
            report_degraded("magika", DegradedReason.ENGINE_ERROR)

    log.debug(Logs.ENGINE_COMPLETE, "magika", len(findings), t.elapsed_ms)
    return findings


def _is_benign_mismatch(ext: str, content_type: str) -> bool:
    """Return True for mismatches that are not security-relevant."""
    if ext in (".md", ".txt") and content_type in ("txt", "text", "markdown"):
        return True
    # An empty file. `unknown` is not here: Magika gives it to content that is not text and that it
    # cannot name (random bytes), and _can_run decides it like any other label.
    if content_type == "empty":
        return True
    if content_type in ("txt", "text") and ext in (".md", ".yaml", ".yml", ".toml"):
        return True
    return False
