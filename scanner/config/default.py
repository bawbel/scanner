"""
Bawbel Scanner - Default configuration.

All tuneable values live here. Never hardcode these in scanner.py,
engine files, or cli.py. Import from this module.

To override at runtime: set environment variables.
To change defaults for a deployment: edit this file only.
"""

import logging
import os
import re
from pathlib import Path
from typing import Optional
from urllib.parse import quote, urlsplit

from scanner.messages import Logs

# ── Paths ──────────────────────────────────────────────────────────────────────

PACKAGE_ROOT = Path(__file__).parent.parent.parent
RULES_DIR = PACKAGE_ROOT / "scanner" / "rules"
YARA_RULES = RULES_DIR / "yara" / "ave_rules.yar"
SEMGREP_RULES = RULES_DIR / "semgrep" / "ave_rules.yaml"


# ── Security limits ────────────────────────────────────────────────────────────
# Do not lower these without a security review.

MAX_FILE_SIZE_BYTES = int(os.environ.get("BAWBEL_MAX_FILE_SIZE_MB", "10")) * 1024 * 1024
MAX_MATCH_LENGTH = 80  # chars - prevents CI log leakage
# Characters of the line shown on each side of a match for a rule whose match is one short word
# (issue #366): a match under 6 characters costs 0.2 confidence in scanner/core/fp_pipeline.py.
MATCH_CONTEXT_CHARS = 30
# Vendor prefixes a masked credential keeps, so a reader can tell which key to rotate (issue #354).
# Longest first: the first one the secret starts with is kept.
SECRET_KEY_PREFIXES = ("github_pat_", "sk-proj-", "sk-ant-", "xoxb-", "xoxp-", "ghp_", "sk-")
# The patterns of bawbel-hardcoded-credential (AVE-2026-00047). The same list masks a credential in
# the match of every rule and engine (issue #361), so the two cannot drift apart. The group named
# "secret" is the part that is masked; the header of a private key holds no secret and has none.
CREDENTIAL_PATTERNS = (
    r'(?:api[_-]?key|apikey)\s*[:=]\s*["\'](?P<secret>[a-zA-Z0-9_-]{16,})["\']',
    r'(?:secret|token|password|passwd|pwd)\s*[:=]\s*["\'](?P<secret>[^"\' ]{8,})["\']',
    r"(?P<secret>sk-[a-zA-Z0-9]{20,})",
    # Vendor prefixes with a hyphen right after "sk-ant"/"sk-proj", which the plain
    # sk- pattern cannot cross. The minimum length keeps prefix names in prose quiet.
    r"(?P<secret>sk-ant-[a-zA-Z0-9_-]{40,})",
    r"(?P<secret>sk-proj-[a-zA-Z0-9_-]{40,})",
    r"Bearer\s+(?P<secret>[a-zA-Z0-9\-_\.]{20,})",
    r"(?:ANTHROPIC|OPENAI|GEMINI|MISTRAL|GROQ)_API_KEY\s*[:=]\s*" r'["\'](?P<secret>[^"\' ]+)["\']',
    r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----",
    # A credential in a URL. Starts only at the start of a word: without the lookbehind the
    # leading [\w\-]+ is retried from every position of a long word and takes time
    # proportional to the square of its length (issue #198).
    r"(?<![\w\-])[\w\-]+://[\w\-]+:(?P<secret>[^/@\s]{8,})@[\w\-\.]+",
)
MAX_SCAN_TIMEOUT_SEC = int(os.environ.get("BAWBEL_SCAN_TIMEOUT_SEC", "30"))


# ── Component type detection ───────────────────────────────────────────────────

COMPONENT_EXTENSIONS: dict[str, str] = {
    ".md": "skill",
    ".json": "mcp",
    ".yaml": "prompt",
    ".yml": "prompt",
    ".txt": "prompt",
}


# The file types a directory scan reads (`bawbel scan`, `chain`, `creds`, `report`, and --watch).
# Matched on the end of the file name, case-insensitively, so `NOTES.MD` is read. One place, so
# the collector and the watcher cannot disagree.
SCANNED_EXTENSIONS: tuple[str, ...] = (
    ".md",
    ".json",
    ".yaml",
    ".yml",
    ".txt",
    ".markdown",
    ".toml",
)


# ── Suppression comments ───────────────────────────────────────────────────────

# The longest bawbel-ignore / bawbel-accept HTML comment, in characters, whose text is kept
# out of content analysis. A comment that does not close within this span is scanned as
# ordinary text, so an unterminated comment cannot swallow the content after it.
SUPPRESSION_COMMENT_MAX_CHARS = 1000

# The scanner's own configuration, written by `bawbel init`. Skipped at the root of a
# directory scan. The same names deeper in a tree, or named on the command line, are scanned.
SCANNER_CONFIG_FILES: tuple[str, ...] = (".bawbelignore", "bawbel.yml")

# ── Coverage: what a directory scan did not read (issue 182) ──────────────────

# File types a component can carry code in. A directory scan does not read them, and the coverage
# report names the ones it found. Lower case, with the dot. Only types with evidence in the
# issue 177 report are listed; no other type is flagged by presence.
EXECUTABLE_EXTENSIONS: tuple[str, ...] = (
    ".py",
    ".pyc",
    ".js",
    ".mjs",
    ".ts",
    ".sh",
    ".ps1",
    ".bat",
    ".rb",
)

# Directories whose files the coverage report counts as ignored. A directory that holds
# VENV_MARKER_FILE is a virtual environment and is treated the same way. This changes what is
# counted, not what is scanned: a text file inside one is still scanned.
COVERAGE_EXCLUDED_DIRS: tuple[str, ...] = (".git", "node_modules")
VENV_MARKER_FILE = "pyvenv.cfg"

# The excluded directories whose executable-type files the coverage report also names (capped at
# COVERAGE_MAX_NAMED_FILES, with a count of the rest), because a skill can ship a script there that
# nothing reads. The files are still counted as ignored. Executables inside any other excluded
# directory (.git, a virtual environment) are counted and never named.
COVERAGE_NAMED_IGNORED_DIRS: tuple[str, ...] = ("node_modules",)

# The most executable-type files the coverage report names (the rest are counted), and the most
# extensions it lists (the rest are folded into "(other)"). Both bound the size of the output.
COVERAGE_MAX_NAMED_FILES = 50
COVERAGE_MAX_EXTENSION_KEYS = 50

# Precompiled bytecode. The header is read, never the code object.
PYC_EXTENSION = ".pyc"
PYC_HEADER_BYTES = 16
# First magic number whose header carries the PEP 552 flags field (Python 3.7a4, from the table in
# importlib._bootstrap_external). Older files have a timestamp in that position instead.
PYC_PEP552_MIN_MAGIC = 3392


# ── Logging ────────────────────────────────────────────────────────────────────

LOG_LEVEL = os.environ.get("BAWBEL_LOG_LEVEL", "WARNING").upper()


# ── External endpoints ─────────────────────────────────────────────────────────
# The one place that sets them. Each is overridable from the environment, and a value
# that is not an http(s) URL is ignored with a warning, never used.

AVE_API_URL_DEFAULT = "https://api.aveproject.org"


# host or host:port, letters, digits, dots, and hyphens only: no credentials, no spaces,
# no quotes.
_HOST_PORT = re.compile(r"^[A-Za-z0-9.-]+(:[0-9]{1,5})?$")


def env_http_url(var: str) -> Optional[str]:
    """Return the http(s) URL in environment variable var, normalised, or None.

    The value must parse as http(s) with a plain host[:port]. The result is rebuilt from
    scheme, host, and percent-encoded path, without query, fragment, or trailing slash.
    None when var is unset or empty, or when the value does not qualify; the last case
    logs a warning so a misconfiguration is visible.
    """
    raw = (os.environ.get(var) or "").strip()
    if not raw:
        return None
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme in ("http", "https") and _HOST_PORT.match(parts.netloc):
        path = quote(parts.path, safe="/%")
        return f"{scheme}://{parts.netloc}{path}".rstrip("/")
    logging.getLogger(__name__).warning(Logs.CONFIG_URL_IGNORED, var)
    return None


def env_int(var: str, default: int, minimum: int = 1) -> int:
    """Return the integer in environment variable var, or default.

    default when var is unset or empty, or when its value is not an integer of at least
    minimum; the last case logs a warning.
    """
    raw = (os.environ.get(var) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = minimum - 1
    if value < minimum:
        logging.getLogger(__name__).warning(Logs.CONFIG_INT_IGNORED, var, default)
        return default
    return value


# Outbound HTTP: one timeout for server-card fetches and MCP registry lookups.
HTTP_TIMEOUT_SEC = env_int("BAWBEL_HTTP_TIMEOUT_SEC", 10)

# YARA: the seconds that the first call, with all YARA rules, may take for one file (one call of rules.match).
# Measured on the 2,516 text files of the three pinned skill repositories: the slowest file takes 5.5 ms and a
# normal 9.9 MB text 0.14 s, so 3 s is 20 times the second. A 9.1 MB file of one repeated word takes 10 s to
# 27 s (issue #338). When the call reaches the limit, each rule runs alone (issue #372): YARA_RULE_TIMEOUT_SEC
# seconds for each rule, and YARA_SECOND_PASS_TIMEOUT_SEC seconds for the whole second pass, with the compile
# of the single rules in it. The library takes whole seconds only. A rule that does not finish, or is not
# started because less than 1 s of the second pass is left, makes the engine degraded with reason "timeout",
# and the file is REVIEW at best, never ALLOW.
YARA_TIMEOUT_SEC = env_int("BAWBEL_YARA_TIMEOUT_SEC", 3)
YARA_RULE_TIMEOUT_SEC = env_int("BAWBEL_YARA_RULE_TIMEOUT_SEC", 1)
YARA_SECOND_PASS_TIMEOUT_SEC = env_int("BAWBEL_YARA_SECOND_PASS_TIMEOUT_SEC", 10)

# AVE records. Findings link to {AVE_API_URL}/records/{ave_id} as ave_url and
# piranha_url (same value until 2.0).
AVE_API_URL = env_http_url("BAWBEL_AVE_API_URL") or AVE_API_URL_DEFAULT
AVE_RECORD_URL_TEMPLATE = AVE_API_URL + "/records/{ave_id}"

# Opt-in false-positive signal (suppression/justified.py). No default: the hosted
# PiranhaDB API is offline, so nothing is sent unless BAWBEL_PIRANHA_URL is set.
FP_SIGNAL_URL = env_http_url("BAWBEL_PIRANHA_URL")
FP_SIGNAL_TIMEOUT_SEC = 5  # the signal is best-effort; never hold up the caller

# Bawbel Scanner's homepage, reported as the SARIF tool informationUri.
PROJECT_HOMEPAGE_URL = "https://bawbel.io"

# The AVE project, linked from SARIF rules that have no AVE record.
AVE_PROJECT_URL = "https://github.com/aveproject/ave"

# Official MCP registry, used by `bawbel conform` to look up a server by name.
MCP_REGISTRY_URL_DEFAULT = "https://registry.modelcontextprotocol.io"
MCP_REGISTRY_URL = env_http_url("BAWBEL_MCP_REGISTRY_URL") or MCP_REGISTRY_URL_DEFAULT


# ── Stage 2: LLM semantic analysis ────────────────────────────────────────────

LLM_ENABLED = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("OPENAI_API_KEY"))
LLM_MODEL = os.environ.get("BAWBEL_LLM_MODEL", "claude-sonnet-4-20250514")
LLM_MAX_TOKENS = int(os.environ.get("BAWBEL_LLM_MAX_TOKENS", "1000"))
LLM_TIMEOUT = int(os.environ.get("BAWBEL_LLM_TIMEOUT_SEC", "60"))

# litellm fetches its model price list over the network when it is imported, unless this
# variable is "True". The scanner sets it before every import of litellm (utils.import_litellm).
LITELLM_LOCAL_COST_MAP_ENV = "LITELLM_LOCAL_MODEL_COST_MAP"


# ── Stage 3: sandbox, a text search in a container ──────────────────────────────────────

SANDBOX_ENABLED = os.environ.get("BAWBEL_SANDBOX_ENABLED", "false").lower() == "true"
SANDBOX_TIMEOUT = int(os.environ.get("BAWBEL_SANDBOX_TIMEOUT_SEC", "120"))


# ── CI/CD ──────────────────────────────────────────────────────────────────────

# Exit code when findings at or above threshold
EXIT_CODE_FINDINGS = 2
EXIT_CODE_CLEAN = 0
EXIT_CODE_WARNING = 1
# A required engine (--require-engines) did not run. Takes precedence over EXIT_CODE_FINDINGS.
EXIT_CODE_ENGINE_MISSING = 3
# --fail-on-recommendation: a result is REVIEW or BLOCK, or a file could not be scanned. Given only when
# the exit code would have been 0: 3 and EXIT_CODE_FINDINGS (2) take precedence.
EXIT_CODE_RECOMMENDATION = 4
