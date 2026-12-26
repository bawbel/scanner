"""
Bawbel Scanner — Detection engines.

Each engine is a separate module. Adding a new engine = adding a new file here
and registering it in scanner.py. No other files need to change.

Engine contract:
    def run_X_scan(file_path: str) -> list[Finding]:
        - Never raises — returns [] on any failure
        - Returns [] if an optional dependency is not installed, and says so: it calls
          report_degraded(engine, reason, code) from scanner.core.engine_ledger. It calls
          report_ran(engine) when it ran. Both are no-ops outside a scan. The detail is an
          error code, never exception text
        - Uses Timer() for elapsed time measurement
        - Uses Logs.ENGINE_* for all log messages
        - Uses _make_finding() for all Finding construction
        - Logs exception type at WARNING — never exception message

Current engines:
    pattern  — regex matching, stdlib only, always runs     (scanner/engines/pattern_engine.py)
    yara     — YARA rules, requires yara-python             (scanner/engines/yara_engine.py)
    semgrep  — Semgrep rules, requires semgrep CLI          (scanner/engines/semgrep_engine.py)
    llm      — LLM semantic analysis, requires API key      (scanner/engines/llm_engine.py)

Optional, off by default:
    sandbox  - Text search inside a Docker container    (scanner/engines/sandbox_engine.py)
"""

from scanner.engines.pattern_engine import run_pattern_scan
from scanner.engines.yara_engine import run_yara_scan
from scanner.engines.semgrep_engine import run_semgrep_scan, run_semgrep_scan_with_fences
from scanner.engines.llm_engine import run_llm_scan

__all__ = [
    "run_pattern_scan",
    "run_yara_scan",
    "run_semgrep_scan",
    "run_semgrep_scan_with_fences",
    "run_llm_scan",
]
