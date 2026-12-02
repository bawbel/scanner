"""
Bawbel Scanner — Configuration package.

Import config values from here, not from scanner.config.default directly.
This ensures a stable public interface even if the config internals change.

Usage:
    from scanner.config import MAX_FILE_SIZE_BYTES, COMPONENT_EXTENSIONS, LOG_LEVEL
"""

from scanner.config.default import (
    # Paths
    PACKAGE_ROOT,
    RULES_DIR,
    YARA_RULES,
    SEMGREP_RULES,
    # Security limits
    MAX_FILE_SIZE_BYTES,
    MAX_MATCH_LENGTH,
    MAX_SCAN_TIMEOUT_SEC,
    # Component detection
    COMPONENT_EXTENSIONS,
    # Suppression comments
    SUPPRESSION_COMMENT_MAX_CHARS,
    SCANNER_CONFIG_FILES,
    # Logging
    LOG_LEVEL,
    # External endpoints
    AVE_API_URL,
    AVE_PROJECT_URL,
    AVE_RECORD_URL_TEMPLATE,
    FP_SIGNAL_TIMEOUT_SEC,
    FP_SIGNAL_URL,
    HTTP_TIMEOUT_SEC,
    MCP_REGISTRY_URL,
    PROJECT_HOMEPAGE_URL,
    # Stage 2 LLM
    LLM_ENABLED,
    LLM_MODEL,
    LLM_MAX_TOKENS,
    LLM_TIMEOUT,
    LITELLM_LOCAL_COST_MAP_ENV,
    # Stage 3 Sandbox
    SANDBOX_ENABLED,
    SANDBOX_TIMEOUT,
    # CI/CD exit codes
    EXIT_CODE_FINDINGS,
    EXIT_CODE_CLEAN,
    EXIT_CODE_WARNING,
    EXIT_CODE_ENGINE_MISSING,
)

__all__ = [
    "PACKAGE_ROOT",
    "RULES_DIR",
    "YARA_RULES",
    "SEMGREP_RULES",
    "MAX_FILE_SIZE_BYTES",
    "MAX_MATCH_LENGTH",
    "MAX_SCAN_TIMEOUT_SEC",
    "COMPONENT_EXTENSIONS",
    "SUPPRESSION_COMMENT_MAX_CHARS",
    "SCANNER_CONFIG_FILES",
    "LOG_LEVEL",
    "AVE_API_URL",
    "AVE_PROJECT_URL",
    "AVE_RECORD_URL_TEMPLATE",
    "FP_SIGNAL_TIMEOUT_SEC",
    "FP_SIGNAL_URL",
    "HTTP_TIMEOUT_SEC",
    "MCP_REGISTRY_URL",
    "PROJECT_HOMEPAGE_URL",
    "LLM_ENABLED",
    "LLM_MODEL",
    "LLM_MAX_TOKENS",
    "LLM_TIMEOUT",
    "LITELLM_LOCAL_COST_MAP_ENV",
    "SANDBOX_ENABLED",
    "SANDBOX_TIMEOUT",
    "EXIT_CODE_FINDINGS",
    "EXIT_CODE_CLEAN",
    "EXIT_CODE_WARNING",
    "EXIT_CODE_ENGINE_MISSING",
]
