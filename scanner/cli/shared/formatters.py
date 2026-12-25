"""
Bawbel Scanner - CLI output formatters.

JSON and SARIF serialisation for scan results. Both functions write
directly to stdout (print) so they can be piped without buffering.
"""

import json
from scanner import __version__
from scanner.config import AVE_PROJECT_URL, PROJECT_HOMEPAGE_URL
from scanner.models import ScanResult
from scanner.cli.shared.display import sev_value
from scanner.core.recommendation import worst_recommendation
from scanner.owasp_mcp_map import get_owasp_mcp
from scanner.utils import ave_record_url


def print_json(results: list[ScanResult]) -> None:
    """Print results as JSON - includes suppressed findings for audit."""

    def _finding_dict(f, suppressed: bool = False) -> dict:
        d = {
            "rule_id": f.rule_id,
            "ave_id": f.ave_id,
            "title": f.title,
            "description": f.description,
            "severity": sev_value(f.severity),
            "aivss_score": f.aivss_score,
            "aivss": f.to_aivss_dict(),
            "line": f.line,
            "match": f.match,
            "engine": f.engine,
            "owasp": f.owasp,
            "owasp_mcp": f.owasp_mcp or get_owasp_mcp(f.ave_id),
            "piranha_url": f.piranha_url,
            "ave_url": f.ave_url,
        }
        if suppressed:
            d["suppressed"] = True
            d["suppression_reason"] = f.suppression_reason
        return d

    output = []
    for r in results:
        output.append(
            {
                "file_path": r.file_path,
                "component_type": r.component_type,
                "risk_score": r.risk_score,
                "max_severity": sev_value(r.max_severity) if r.max_severity else None,
                "recommendation": r.recommendation,
                "recommendation_reason": r.recommendation_reason,
                "scan_time_ms": r.scan_time_ms,
                "has_error": r.has_error,
                "engines_run": list(r.engines_run),
                "engines_degraded": [d.to_dict() for d in r.engines_degraded],
                "metadata": {"inference_usage": [u.to_dict() for u in r.inference_usage]},
                "coverage": r.coverage,
                "findings": [_finding_dict(f) for f in r.findings],
                "suppressed_findings": [
                    _finding_dict(f, suppressed=True) for f in r.suppressed_findings
                ],
                "toxic_flows": [tf.to_dict() for tf in getattr(r, "toxic_flows", [])],
            }
        )
    print(json.dumps(output, indent=2, default=str))


def _sarif_invocation(results: list[ScanResult]) -> dict:
    """SARIF invocation: one warning notification per engine that did not run.

    SARIF 2.1.0 puts these on runs[].invocations[].toolExecutionNotifications. One run covers
    every file, so an engine is reported once, with how many files it did not run on.
    """
    not_run: dict[str, list] = {}
    ran: set[str] = set()
    for r in results:
        ran.update(r.engines_run)
        for d in r.engines_degraded:
            not_run.setdefault(d.engine, []).append(d)
    notifications = [
        {
            "level": "warning",
            "descriptor": {"id": "bawbel-engine-degraded"},
            "message": {
                "text": (
                    f"Engine {engine} did not run on {len(items)} of {len(results)} file(s): "
                    f"{items[0].reason}"
                )
            },
            "properties": {
                "engine": engine,
                "reason": items[0].reason,
                "detail": items[0].detail,
            },
        }
        for engine, items in not_run.items()
    ]
    # Every result of a directory scan carries the same coverage object, and a single file has none.
    coverage = next((r.coverage for r in results if r.coverage), None)
    if coverage and coverage.get("files_skipped"):
        by_extension = coverage["skipped_by_extension"]
        listed = ", ".join(f"{ext} {count}" for ext, count in by_extension.items())
        notifications.append(
            {
                "level": "warning",
                "descriptor": {"id": "bawbel-files-skipped"},
                "message": {
                    "text": f"{coverage['files_skipped']} file(s) were not scanned: {listed}"
                },
                "properties": {
                    "skippedByExtension": by_extension,
                    "executableFiles": coverage["executable_files"],
                },
            }
        )
    reason = next((r.recommendation_reason for r in results if r.recommendation_reason), None)
    if reason and coverage:
        notifications.append(
            {
                "level": "warning",
                "descriptor": {"id": "bawbel-executables-not-read"},
                "message": {"text": reason},
                "properties": {
                    "executableFiles": coverage.get("executable_files", []),
                    "executableFilesOmitted": coverage.get("executable_files_omitted", 0),
                    "nodeModulesExecutableFiles": coverage.get("node_modules_executable_files", []),
                    "nodeModulesExecutableFilesOmitted": coverage.get(
                        "node_modules_executable_files_omitted", 0
                    ),
                },
            }
        )
    return {
        "executionSuccessful": all(r.error is None for r in results),
        "toolExecutionNotifications": notifications,
        "properties": {
            "enginesRun": sorted(ran),
            "coverage": coverage,
            "recommendation": worst_recommendation(r.recommendation for r in results),
            "recommendationReason": reason,
        },
    }


def _ave_id_property(f) -> dict:
    """{"ave_id": id} when the finding has one, else {}.

    Why: a SARIF reader cannot see an AVE id that only appears inside helpUri.
    The key is left out, not null, so a rule with no AVE id carries no ave_id.
    """
    return {"ave_id": f.ave_id} if f.ave_id else {}


def print_sarif(results: list[ScanResult]) -> None:
    """Print results as SARIF 2.1.0 (for GitHub Security tab integration)."""
    rules: list[dict] = []
    rule_ids_seen: set[str] = set()
    run_results: list[dict] = []

    for r in results:
        for f in r.findings:
            if f.rule_id not in rule_ids_seen:
                rule_ids_seen.add(f.rule_id)
                rules.append(
                    {
                        "id": f.rule_id,
                        "name": f.rule_id.replace("-", " ").title(),
                        "shortDescription": {"text": f.title},
                        "fullDescription": {"text": f.description},
                        "helpUri": ave_record_url(f.ave_id) or AVE_PROJECT_URL,
                        "properties": {
                            "tags": f.owasp,
                            "precision": "high",
                            "problem.severity": sev_value(f.severity).lower(),
                            **_ave_id_property(f),
                        },
                    }
                )

            run_results.append(
                {
                    "ruleId": f.rule_id,
                    "level": {
                        "CRITICAL": "error",
                        "HIGH": "error",
                        "MEDIUM": "warning",
                        "LOW": "note",
                        "INFO": "none",
                    }.get(sev_value(f.severity), "warning"),
                    "message": {"text": f.description},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": r.file_path},
                                "region": {"startLine": f.line or 1},
                            }
                        }
                    ],
                    "properties": {
                        "aivss_score": f.aivss_score,
                        "owasp_mcp": f.owasp_mcp or get_owasp_mcp(f.ave_id),
                        "piranha_url": f.piranha_url,
                        "ave_url": f.ave_url,
                        **_ave_id_property(f),
                    },
                }
            )

    sarif = {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec"
            "/master/Schemata/sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "bawbel-scanner",
                        "version": __version__,
                        "informationUri": PROJECT_HOMEPAGE_URL,
                        "rules": rules,
                    }
                },
                "invocations": [_sarif_invocation(results)],
                "results": run_results,
            }
        ],
    }
    print(json.dumps(sarif, indent=2))
