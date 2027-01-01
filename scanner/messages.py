"""
Bawbel Scanner - Centralised message definitions.

All user-facing error messages, log messages, and status strings live here.
Never inline message strings in scanner.py, cli.py, or utils.py.
Import from this module and reuse.

Usage:
    from scanner.messages import Errors, Logs, Info
    return ScanResult(error=Errors.FILE_NOT_FOUND.format(path=file_path))
"""


class Errors:
    """
    User-facing error messages returned in ScanResult.error.

    Security rules:
    - NEVER include internal exception details (e, str(e))
    - NEVER include absolute internal paths (RULES_DIR, __file__)
    - NEVER include Python version, library versions, or system info
    - File paths in messages use basename only, never absolute paths
    - Error codes are stable - do not rename without updating docs
    """

    # Path / file validation
    INVALID_PATH = "E001: Invalid file path provided."
    PATH_RESOLVE_FAILED = "E002: Could not resolve the provided path."
    FILE_NOT_FOUND = "E003: File not found: {name}"
    NOT_A_FILE = "E004: Path is not a regular file: {name}"
    SYMLINK_REJECTED = (
        "E005: Symlinks are not scanned for security reasons. "
        "Resolve the symlink and scan the target file directly."
    )
    FILE_TOO_LARGE = (
        "E006: File too large ({size_kb}KB) - "
        "maximum is {max_mb}MB. "
        "Agentic components should not exceed this size."
    )
    CANNOT_STAT_FILE = "E007: Could not read file metadata."
    CANNOT_READ_FILE = "E008: Could not read file content."

    # Engine errors
    YARA_COMPILE_FAILED = "E010: YARA rule compilation failed. Check rule syntax."
    YARA_SCAN_FAILED = "E011: YARA scan failed."
    SEMGREP_PARSE_FAILED = "E012: Could not parse scanner output."
    SEMGREP_TIMEOUT = "E013: Scan timed out after {timeout}s."

    # Rules
    RULES_FILE_MISSING = "E020: Required rules file is missing. Re-install the scanner."

    # Network / fetch
    INVALID_URL_SCHEME = "E030: URL must start with http:// or https://"
    FETCH_HTTP_ERROR = "E031: Remote server returned an error. Check the URL and try again."
    FETCH_CONNECTION_FAILED = "E032: Could not connect to the remote server."
    FETCH_INVALID_RESPONSE = "E033: Remote server returned an unexpected response."
    SERVER_CARD_NOT_FOUND = "E034: No MCP server-card found at that URL."


class Logs:
    """Structured log messages - used with the logger."""

    # Scan lifecycle
    SCAN_START = "Scan started: path=%s component_type=%s size_kb=%d"
    SCAN_COMPLETE = "Scan complete: path=%s findings=%d risk=%.1f time_ms=%d"
    SCAN_ERROR = "Scan error: path=%s error=%s"
    SCAN_SKIPPED = "Scan skipped: path=%s reason=%s"

    # Configuration
    CONFIG_URL_IGNORED = "Ignoring %s: not an http(s) URL"
    CONFIG_INT_IGNORED = "Ignoring %s: not a positive integer; using %d"

    # Path validation
    SYMLINK_REJECTED = "Symlink rejected: path=%s"
    FILE_TOO_LARGE = "File too large, skipping: path=%s size_kb=%d max_kb=%d"
    COMPONENT_TYPE = "Component type detected: path=%s type=%s ext=%s"

    # Engine lifecycle
    ENGINE_UNAVAILABLE = "Engine unavailable (not installed): engine=%s"
    BYTECODE_HEADER_UNREADABLE = "Bytecode check: header not read: file=%s error_type=%s"
    ENGINE_START = "Engine started: engine=%s path=%s"
    ENGINE_COMPLETE = "Engine complete: engine=%s findings=%d time_ms=%d"
    ENGINE_ERROR = "Engine error: engine=%s path=%s error=%s"
    ENGINE_TIMEOUT = "Engine timeout: engine=%s path=%s timeout_sec=%d"
    YARA_RULES_UNFINISHED = "YARA: %d of %d rules did not finish: path=%s rules=%s"

    # LLM inference usage (issue #150)
    INFERENCE_NOT_REPORTED = "LLM call reported no usage, so none is recorded: model=%s"
    INFERENCE_NOT_RECORDED = "LLM usage could not be read: model=%s error_type=%s"

    # Rules
    RULES_LOADED = "Rules loaded: engine=%s path=%s rule_count=%d"
    RULES_MISSING = "Rules file missing: engine=%s path=%s"

    # Deduplication
    DEDUP_COMPLETE = "Deduplication complete: before=%d after=%d"
    FINDING_DEDUPED = "Finding deduplicated: rule_id=%s kept_severity=%s"

    # Finding
    FINDING_DETECTED = "Finding detected: rule_id=%s severity=%s engine=%s line=%s"

    # CLI
    CLI_SCAN_REQUEST = "CLI scan request: path=%s format=%s recursive=%s"
    CLI_SCAN_FILES = "Files to scan: count=%d"
    CLI_COMPLETE = "CLI scan complete: files=%d total_findings=%d"


class Info:
    """Informational strings shown in the UI (not errors, not logs)."""

    # No findings: say what was not found. Never a verdict: no rule matching proves nothing.
    CLEAN_COMPONENT = "No findings from the engines that ran"
    CLEAN_DESCRIPTION = "No rule matched. This is not proof that the component is safe."
    CLEAN_RISK_SCORE = "0.0 / 10  (no findings, not a safety verdict)"
    # Stands in for the secret part of a found credential in Finding.match (issue #354).
    CREDENTIAL_MASK = "[{length} characters hidden]"
    # What each recommendation means, shown next to it. Not a verdict on the component.
    RECOMMENDATION_LABEL = "Recommendation:"
    RECOMMENDATION_ALLOW = "no findings from the engines that ran"
    RECOMMENDATION_REVIEW = (
        "findings present, none blocking; or an engine failed or a required engine did not run; "
        "or an executable file was not read; or a HIGH or CRITICAL match is inside a fenced "
        "code block or in a list under a lead-in that says not"
    )
    # Why a result with no findings is REVIEW. The reason is the lead and then one clause for each
    # cause, joined with "; ". A cause is an executable file a directory scan left unread (issue
    # #310), a HIGH or CRITICAL match inside a fenced code block (issue #315) or one in a list
    # under a lead-in that says not (issue #376).
    # {names} and {matches} are comma separated lists of at most three items, then "and N more".
    RECOMMENDATION_REASON_LEAD = "no findings, but "
    RECOMMENDATION_REASON_UNREAD_ONE = "an executable file was not read: {names}"
    RECOMMENDATION_REASON_UNREAD_MANY = "{count} executable files were not read: {names}"
    RECOMMENDATION_REASON_FENCED_ONE = (
        "a {severity} match inside a fenced code block is not counted: {matches}"
    )
    RECOMMENDATION_REASON_FENCED_MANY = (
        "{count} HIGH or CRITICAL matches inside fenced code blocks are not counted: {matches}"
    )
    RECOMMENDATION_REASON_MORE = "and {more} more"
    # suppression_reason of a match inside a fenced code block. The recommendation looks for the
    # prefix; the rest is for the reader. A match a person ignored or accepted keeps their reason.
    SUPPRESSION_CODE_BLOCK_PREFIX = "code_block"
    SUPPRESSION_CODE_BLOCK = "code_block - match inside a fenced code block, listed and not counted"
    # suppression_reason of an item of a list whose lead-in says not, such as "It does not:"
    # (issue #376). Routed like a fenced match.
    SUPPRESSION_NEGATED_LIST_PREFIX = "negated_list"
    SUPPRESSION_NEGATED_LIST = (
        "negated_list - item of a list whose lead-in says not, listed and not counted"
    )
    RECOMMENDATION_REASON_NEGATED_ONE = (
        "a {severity} match in a list under a lead-in that says not is not counted: {matches}"
    )
    RECOMMENDATION_REASON_NEGATED_MANY = (
        "{count} HIGH or CRITICAL matches in lists under a lead-in that says not are not "
        "counted: {matches}"
    )
    RECOMMENDATION_BLOCK = "a finding at or above the threshold, or a CRITICAL toxic flow"
    # --fail-on-recommendation: written to stderr when the gate fails (exit 4), never to stdout.
    RECOMMENDATION_GATE_SUMMARY = (
        "bawbel: {count} of {total} results fail --fail-on-recommendation {level}"
    )
    RECOMMENDATION_GATE_RESULT = "bawbel:   {name}: {recommendation}"
    RECOMMENDATION_GATE_NOT_SCANNED = "bawbel:   {name}: could not be scanned ({code})"
    RECOMMENDATION_GATE_MORE = "bawbel:   and {more} more"
    RECOMMENDATION_GATE_NOTHING_SCANNED = (
        "bawbel: found nothing it can scan, which fails --fail-on-recommendation {level}"
    )
    RECOMMENDATION_GATE_WATCH = (
        "--fail-on-recommendation has no effect with --watch, which does not exit on a result"
    )
    REPORT_COMING_SOON = "Full A-BOM report generation coming in v0.2.0"
    NO_FILES_FOUND = "No scannable files found in: {path}"
    # What a directory scan did not read. A result with no findings covers only the files read.
    NOT_SCANNED_LINE = (
        "Not scanned: {items}  (a result with no findings covers only the files that were read)"
    )
    # The two precompiled-bytecode findings (AVE-2026-00075). Both say the contents were not
    # analysed: only the header and the presence of a source file are checked.
    PYC_UNCHECKED_TITLE = "Precompiled bytecode that Python loads without checking its source"
    PYC_UNCHECKED_DESCRIPTION = (
        "File {name!r} is precompiled Python bytecode whose header says hash-based with source "
        "checking off (PEP 552 unchecked hash), so Python will load it without checking its "
        "source. Contents not analysed. This does not show that the bytecode differs from any "
        "source."
    )
    PYC_NO_SOURCE_TITLE = "Precompiled bytecode with no matching source file"
    PYC_NO_SOURCE_DESCRIPTION = (
        "File {name!r} is precompiled Python bytecode and {source!r} is not beside it. A normal "
        "import writes a .pyc only for a source file it compiled. Contents not analysed. This "
        "does not show that the bytecode is harmful."
    )
    ENGINE_SKIPPED_MISSING = "Engine skipped - not installed: {engine}"
