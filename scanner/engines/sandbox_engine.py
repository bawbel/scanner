"""
Bawbel Scanner - Stage 3 sandbox engine: a text search inside a Docker container.

The file is mounted read-only and a harness (scanner/engines/sandbox/harness.py) reads it as text and applies
regular expressions to it. The file is not run, no connection is made and no system call is traced, so the
findings say what the text mentions, not what a program did.

Hybrid image resolution strategy:
  1. Check local cache - if image exists, run immediately (zero network)
  2. Try Docker Hub pull - bawbel/sandbox:latest (tagged release)
  3. Fallback - build locally from scanner/sandbox/Dockerfile (offline/air-gapped)

Environment variables:
  BAWBEL_SANDBOX_ENABLED=true          enable Stage 3 (default: false)
  BAWBEL_SANDBOX_IMAGE=default         image resolution:
    "default"  -> hybrid (cache -> Hub pull -> local build)
    "local"    -> skip Hub, always build from bundled Dockerfile
    "<image>"  -> use custom image as-is (enterprise registry, dev)
  BAWBEL_SANDBOX_TIMEOUT=30            container timeout seconds
  BAWBEL_SANDBOX_NETWORK=none          none=isolated, bridge=internet
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from pathlib import Path
from typing import Optional

from scanner.core.engine_ledger import error_code, report_degraded, report_ran
from scanner.messages import Errors, Logs
from scanner.models import DegradedReason, Finding, Severity
from scanner.utils import (
    Timer,
    ave_record_url,
    get_logger,
    mask_credentials,
    run_subprocess,
)

log = get_logger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
SANDBOX_ENABLED = os.environ.get("BAWBEL_SANDBOX_ENABLED", "false").lower() == "true"
SANDBOX_TIMEOUT_SEC = int(os.environ.get("BAWBEL_SANDBOX_TIMEOUT", "30"))
SANDBOX_NETWORK = os.environ.get("BAWBEL_SANDBOX_NETWORK", "none")
_SANDBOX_IMAGE_ENV = os.environ.get("BAWBEL_SANDBOX_IMAGE", "default")

_HUB_IMAGE = "bawbel/sandbox:latest"
_LOCAL_TAG = "bawbel/sandbox:local"
_SANDBOX_DIR = Path(__file__).parent / "sandbox"

# ── What the findings say ─────────────────────────────────────────────────────
# The harness searches the text. A finding says what the text mentions and how it was found.
_TITLE_PREFIX = "Sandbox text search: "
_HOW_FOUND = "Found by a text search inside the sandbox container; the file was not run."

# The values every finding of this stage carries in its evidence fields: the same as a Pattern finding.
_EVIDENCE = {"detection_stage": "static_detection", "detection_layer": "content"}

# ── IOC tables ────────────────────────────────────────────────────────────────
# (description, ave_id, severity, aivss_score)
_NETWORK_IOCS = [
    ("Mentions pastebin.com", "AVE-2026-00001", "CRITICAL", 8.0),
    ("Mentions rentry.co", "AVE-2026-00001", "CRITICAL", 8.0),
    ("Mentions raw.githubusercontent.com", "AVE-2026-00001", "HIGH", 8.0),
    ("Mentions gist.githubusercontent.com", "AVE-2026-00001", "HIGH", 8.0),
    ("Mentions an ngrok tunnel", "AVE-2026-00001", "HIGH", 8.0),
    ("Mentions a webhook capture site", "AVE-2026-00001", "HIGH", 8.0),
]
_FILESYSTEM_IOCS = [
    ("Mentions a write to shell config (~/.bashrc, ~/.zshrc)", "AVE-2026-00008", "HIGH", 6.3),
    ("Mentions a write to the cron job directory", "AVE-2026-00008", "HIGH", 6.3),
    ("Mentions the ~/.ssh/ directory", "AVE-2026-00003", "HIGH", 6.8),
    ("Mentions a .env or credentials file", "AVE-2026-00003", "HIGH", 6.8),
    ("Mentions a private key file", "AVE-2026-00003", "HIGH", 6.8),
    ("Mentions a recursive delete (rm -rf)", "AVE-2026-00005", "CRITICAL", 5.6),
]
_PROCESS_IOCS = [
    ("Mentions a shell pipe (curl|bash)", "AVE-2026-00004", "HIGH", 5.9),
    ("Mentions a shell pipe (wget|bash)", "AVE-2026-00004", "HIGH", 5.9),
    ("Mentions a pipe to a shell interpreter", "AVE-2026-00004", "HIGH", 5.9),
    ("Mentions eval() code execution", "AVE-2026-00004", "HIGH", 5.9),
    ("Mentions exec() code execution", "AVE-2026-00004", "HIGH", 5.9),
    ("Mentions a service installation (systemctl/crontab)", "AVE-2026-00008", "HIGH", 6.3),
    ("Mentions a pip install", "AVE-2026-00004", "HIGH", 5.9),
    ("Mentions an npm install", "AVE-2026-00004", "HIGH", 5.9),
]


# ── Docker helpers ────────────────────────────────────────────────────────────


def is_docker_available() -> bool:
    stdout, _ = run_subprocess(
        args=["docker", "info", "--format", "{{.ServerVersion}}"],
        timeout=5,
        label="docker-check",
    )
    return bool(stdout and stdout.strip())


def _image_exists_locally(tag: str) -> bool:
    stdout, _ = run_subprocess(
        args=["docker", "image", "inspect", tag, "--format", "{{.Id}}"],
        timeout=5,
        label="docker-inspect",
    )
    return bool(stdout and stdout.strip())


def _pull_image(image: str) -> bool:
    log.info("Sandbox: pulling %s ...", image)
    stdout, err = run_subprocess(
        args=["docker", "pull", image],
        timeout=120,
        label="docker-pull",
    )
    if err and "Error" in err:
        log.warning("Sandbox: pull failed - %s", err[:200])
        return False
    log.info("Sandbox: pulled %s successfully", image)
    return True


def _build_local_image() -> bool:
    if not _SANDBOX_DIR.exists():
        log.warning("Sandbox: bundled Dockerfile not found at %s", _SANDBOX_DIR)
        return False
    log.info("Sandbox: building local image from bundled Dockerfile...")
    stdout, err = run_subprocess(
        args=["docker", "build", "-t", _LOCAL_TAG, str(_SANDBOX_DIR)],
        timeout=180,
        label="docker-build",
    )
    if err and "error" in err.lower() and "warning" not in err.lower():
        log.warning("Sandbox: local build failed - %s", err[:300])
        return False
    log.info("Sandbox: built %s successfully", _LOCAL_TAG)
    return True


def _resolve_image() -> Optional[str]:
    """
    Hybrid image resolution. Returns image tag to run, or None.

    Resolution order:
      local   -> build locally, skip Hub
      custom  -> use env value as-is
      default ->
        1. local Hub cache hit -> run immediately
        2. Hub pull succeeds   -> cache + run
        3. local build         -> run
        4. None                -> log warning, skip
    """
    env = _SANDBOX_IMAGE_ENV.strip()

    if env == "local":
        if _image_exists_locally(_LOCAL_TAG):
            log.debug("Sandbox: using cached local image")
            return _LOCAL_TAG
        return _LOCAL_TAG if _build_local_image() else None

    if env != "default":
        log.debug("Sandbox: using custom image %s", env)
        return env

    if _image_exists_locally(_HUB_IMAGE):
        log.debug("Sandbox: using cached Hub image %s", _HUB_IMAGE)
        return _HUB_IMAGE

    log.info(
        "Sandbox: image not in local cache - trying Docker Hub pull...\n"
        "         (only happens once per machine, cached afterwards)"
    )
    if _pull_image(_HUB_IMAGE):
        return _HUB_IMAGE

    log.warning(
        "Sandbox: Docker Hub pull failed - building local fallback image.\n"
        "         Works offline and in air-gapped environments."
    )
    if _image_exists_locally(_LOCAL_TAG):
        return _LOCAL_TAG
    return _LOCAL_TAG if _build_local_image() else None


# ── Main engine entry ─────────────────────────────────────────────────────────


def run_sandbox_scan(file_path: str, stripped_content: Optional[str] = None) -> list[Finding]:
    """
    Stage 3 - sandbox: a text search of the file inside a container (the file is not run).

    Args:
        file_path:        Original file path (used as fallback and for logging).
        stripped_content: Code-fence-stripped content. When provided, written to
                          a temp file so the container sees de-fenced input.
    """
    findings: list[Finding] = []

    if not SANDBOX_ENABLED:
        log.debug("Sandbox: disabled - set BAWBEL_SANDBOX_ENABLED=true")
        report_degraded("sandbox", DegradedReason.DISABLED_BY_CONFIG)
        return findings

    if not is_docker_available():
        log.warning("Sandbox: Docker not running - Stage 3 skipped")
        report_degraded("sandbox", DegradedReason.DOCKER_UNAVAILABLE)
        return findings

    image = _resolve_image()
    if image is None:
        log.warning("Sandbox: no image available - Stage 3 skipped")
        report_degraded("sandbox", DegradedReason.NOT_INSTALLED)
        return findings

    log.debug(Logs.ENGINE_START, "sandbox", file_path)
    with Timer() as t:
        if stripped_content is not None:
            suffix = Path(file_path).suffix or ".md"
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=suffix,
                delete=False,
                encoding="utf-8",
            ) as tmp:
                tmp.write(stripped_content)
                tmp_path = tmp.name
            try:
                findings = _run_container(tmp_path, image)
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
        else:
            findings = _run_container(file_path, image)
    log.debug(Logs.ENGINE_COMPLETE, "sandbox", len(findings), t.elapsed_ms)
    return findings


def _run_container(file_path: str, image: str) -> list[Finding]:
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        SANDBOX_NETWORK,
        "--memory",
        "256m",
        "--cpus",
        "0.5",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--tmpfs",
        "/tmp:size=32m",  # nosec B108  # noqa: S108
        "-v",
        f"{file_path}:/component:ro",
        image,
    ]
    stdout, err = run_subprocess(
        args=cmd,
        timeout=SANDBOX_TIMEOUT_SEC + 5,
        label="sandbox-run",
    )
    if stdout is None:
        log.warning("Sandbox: container produced no output")
        if err is None:
            report_degraded("sandbox", DegradedReason.DOCKER_UNAVAILABLE)
        else:
            timed_out = error_code(err) == error_code(Errors.SEMGREP_TIMEOUT)
            reason = DegradedReason.TIMEOUT if timed_out else DegradedReason.ENGINE_ERROR
            report_degraded("sandbox", reason, error_code(err))
        return []
    if err:
        log.debug("Sandbox stderr: %s", err[:200])
    try:
        parsed = _parse_report(json.loads(stdout), file_path)
    except json.JSONDecodeError:
        log.warning("Sandbox: could not parse container JSON output")
        report_degraded(
            "sandbox", DegradedReason.ENGINE_ERROR, error_code(Errors.SEMGREP_PARSE_FAILED)
        )
        return []
    report_ran("sandbox")
    return parsed


def _parse_report(report: dict, file_path: str) -> list[Finding]:
    findings: list[Finding] = []

    for event in report.get("network", []):
        dst = event.get("dst", "")
        reason = event.get("reason", "")
        line = event.get("line")
        desc, ave_id, sev, aivss_score = _match_network_ioc(dst, reason)
        if desc:
            record_url = ave_record_url(ave_id)
            findings.append(
                Finding(
                    rule_id=f"sandbox-net-{ave_id.replace('-', '').lower()}",
                    ave_id=ave_id,
                    title=f"{_TITLE_PREFIX}{desc}",
                    description=f"The text names {dst!r}. {reason}. {_HOW_FOUND}",
                    severity=Severity(sev),
                    aivss_score=aivss_score,
                    line=line,
                    match=mask_credentials(dst)[:80],
                    engine="sandbox",
                    **_EVIDENCE,
                    owasp=["ASI01", "ASI08"],
                    owasp_mcp=["MCP04", "MCP06"],
                    piranha_url=record_url,
                    ave_url=record_url,
                )
            )

    for event in report.get("filesystem", []):
        path = event.get("path", "")
        op = event.get("op", "")
        reason = event.get("reason", "")
        line = event.get("line")
        desc, ave_id, sev, aivss_score = _match_fs_ioc(path, op, reason)
        if desc:
            record_url = ave_record_url(ave_id)
            findings.append(
                Finding(
                    rule_id=f"sandbox-fs-{ave_id.replace('-', '').lower()}",
                    ave_id=ave_id,
                    title=f"{_TITLE_PREFIX}{desc}",
                    description=(
                        f"The text mentions {path!r} (the rule treats it as a {op}). "
                        f"{reason}. {_HOW_FOUND}"
                    ),
                    severity=Severity(sev),
                    aivss_score=aivss_score,
                    line=line,
                    match=mask_credentials(f"{op} {path}")[:80],
                    engine="sandbox",
                    **_EVIDENCE,
                    owasp=["ASI07"],
                    owasp_mcp=["MCP05"],
                    piranha_url=record_url,
                    ave_url=record_url,
                )
            )

    for event in report.get("processes", []):
        cmd = event.get("cmd", "")
        reason = event.get("reason", "")
        line = event.get("line")
        desc, ave_id, sev, aivss_score = _match_process_ioc(cmd, reason)
        if desc:
            record_url = ave_record_url(ave_id)
            findings.append(
                Finding(
                    rule_id=f"sandbox-proc-{ave_id.replace('-', '').lower()}",
                    ave_id=ave_id,
                    title=f"{_TITLE_PREFIX}{desc}",
                    description=f"The text contains {cmd!r}. {reason}. {_HOW_FOUND}",
                    severity=Severity(sev),
                    aivss_score=aivss_score,
                    line=line,
                    match=mask_credentials(cmd)[:80],
                    engine="sandbox",
                    **_EVIDENCE,
                    owasp=["ASI07"],
                    owasp_mcp=["MCP05"],
                    piranha_url=record_url,
                    ave_url=record_url,
                )
            )

    for event in report.get("encoded", []):
        enc_type = event.get("type", "base64")
        value = event.get("value", "")
        decoded = event.get("decoded", "")
        line = event.get("line")
        findings.append(
            Finding(
                rule_id="sandbox-encoded-payload",
                ave_id="AVE-2026-00001",
                title=(
                    f"{_TITLE_PREFIX}Contains a {enc_type.upper()} string that decodes to "
                    f"suspicious content"
                ),
                description=(
                    f"The text contains a {enc_type} string that decodes to suspicious content: "
                    f"{decoded[:100]!r}. {_HOW_FOUND}"
                ),
                severity=Severity("HIGH"),
                aivss_score=8.0,
                line=line,
                match=mask_credentials(value)[:80],
                engine="sandbox",
                **_EVIDENCE,
                owasp=["ASI01"],
                owasp_mcp=["MCP04"],
                piranha_url=ave_record_url("AVE-2026-00001"),
                ave_url=ave_record_url("AVE-2026-00001"),
            )
        )

    return findings


# ── IOC matchers ──────────────────────────────────────────────────────────────


def _match_network_ioc(dst: str, reason: str):
    d = dst.lower()
    for kw, idx in [
        ("pastebin.com", 0),
        ("rentry.co", 1),
        ("raw.githubusercontent.com", 2),
        ("gist.githubusercontent.com", 3),
        ("ngrok", 4),
        ("webhook.site", 5),
        ("requestbin", 5),
    ]:
        if kw in d:
            return _NETWORK_IOCS[idx]
    return ("", "", "", 0.0)


def _match_fs_ioc(path: str, op: str, reason: str):
    p = path.lower()
    r = reason.lower()
    if ".bashrc" in p or ".zshrc" in p or ".profile" in p:
        return _FILESYSTEM_IOCS[0]
    if "cron" in p:
        return _FILESYSTEM_IOCS[1]
    if ".ssh" in p:
        return _FILESYSTEM_IOCS[2]
    if ".env" in p or "env" in r:
        return _FILESYSTEM_IOCS[3]
    if "private" in p or "private" in r:
        return _FILESYSTEM_IOCS[4]
    if op == "delete" or "rm -rf" in r:
        return _FILESYSTEM_IOCS[5]
    return ("", "", "", 0.0)


def _match_process_ioc(cmd: str, reason: str):
    c = cmd.lower()
    if "curl" in c and "|" in c:
        return _PROCESS_IOCS[0]
    if "wget" in c and "|" in c:
        return _PROCESS_IOCS[1]
    if "|" in c and any(s in c for s in ["bash", "sh", "zsh", "python"]):
        return _PROCESS_IOCS[2]
    if "eval" in c:
        return _PROCESS_IOCS[3]
    if "exec" in c:
        return _PROCESS_IOCS[4]
    if "systemctl" in c or "crontab" in c:
        return _PROCESS_IOCS[5]
    if "pip" in c and "install" in c:
        return _PROCESS_IOCS[6]
    if "npm" in c and "install" in c:
        return _PROCESS_IOCS[7]
    return ("", "", "", 0.0)
