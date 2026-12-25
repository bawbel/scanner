"""
Bawbel Scanner - `bawbel scan` command.

Scans a file or directory for AVE vulnerabilities.
Supports text, JSON, and SARIF output formats.
Supports watch mode (re-scans on every file change).
"""

import sys
from pathlib import Path

import click

from scanner.scanner import scan, SEVERITY_SCORES
from scanner.cli.shared import (
    console,
    print_banner,
    print_not_scanned,
    print_scan_result,
    print_json,
    print_sarif,
    worst_severity_score,
)
from scanner.cli.shared.coverage import (
    add_bytecode_findings,
    build_coverage,
    bytecode_results,
)
from scanner.cli.shared.utils import (
    collect_files,
    collection_root,
    missing_required_engines,
    parse_required_engines,
)
from scanner.config import EXIT_CODE_ENGINE_MISSING, EXIT_CODE_RECOMMENDATION, SCANNED_EXTENSIONS
from scanner.core.engine_ledger import error_code
from scanner.core.recommendation import meets_recommendation_gate, recommend, recommend_with_reason
from scanner.messages import Info
from scanner.utils import resolve_path


def _engines_option(_ctx: click.Context, _param: click.Parameter, value: str) -> list[str]:
    """Click callback: parse --require-engines, turning an unknown name into a usage error."""
    try:
        return parse_required_engines(value or "")
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc


# ── Watch helper ───────────────────────────────────────────────────────────────


def _run_watch(path: str, fmt: str, fail_on_severity: str, recursive: bool) -> None:
    """Watch a path for changes and re-scan on every modification."""
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
    except ImportError:
        console.print(
            "[red]watchdog not installed.[/] " 'Run: [bold]pip install "bawbel-scanner\\[watch]"[/]'
        )
        sys.exit(1)

    import time

    path_obj, path_err = resolve_path(path)
    if path_err:
        console.print(f"[bold red]Error:[/] {path_err}")
        sys.exit(1)
    watch_dir = path_obj if path_obj.is_dir() else path_obj.parent

    WATCHED_EXTS = set(SCANNED_EXTENSIONS)

    def _do_scan(changed_path: str | None = None) -> None:
        target = changed_path or path
        files = collect_files(Path(target) if changed_path else path_obj, recursive)
        if not files:
            return
        from datetime import datetime, timezone

        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        console.print(f"\n[dim]{ts}[/]  [bold #1DB894]↺[/]  Re-scanning after change...\n")
        results = []
        for f in files:
            result = scan(str(f), scan_root=str(watch_dir))
            result.recommendation = recommend(result, fail_on_severity)
            results.append(result)
            if fmt == "text":
                print_scan_result(result, show_report_hint=False)
        if fmt == "json":
            print_json(results)
        elif fmt == "sarif":
            print_sarif(results)

    class _Handler(FileSystemEventHandler):
        def __init__(self) -> None:
            self._last: float = 0.0

        def on_modified(self, event) -> None:  # type: ignore[override]
            if event.is_directory:
                return
            if Path(event.src_path).suffix.lower() not in WATCHED_EXTS:
                return
            now = time.monotonic()
            if now - self._last < 0.5:
                return
            self._last = now
            _do_scan(event.src_path if path_obj.is_dir() else None)

        on_created = on_modified  # type: ignore[assignment]

    print_banner()
    console.print(f"[bold]Watching:[/]  [white]{path_obj}[/]\n[dim]Press Ctrl+C to stop[/]\n")
    _do_scan()

    observer = Observer()
    observer.schedule(_Handler(), str(watch_dir), recursive=recursive)
    observer.start()

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        observer.stop()
        console.print("\n[dim]Watch stopped.[/]")
    finally:
        observer.join()


# ── Recommendation gate ────────────────────────────────────────────────────────

MAX_FAILING_LISTED = 20


def _display_name(file_path: str) -> str:
    """The path relative to the working directory when it is under it, else as given."""
    try:
        return str(Path(file_path).relative_to(Path.cwd()))
    except ValueError:
        return file_path


def _say_which_results_fail(failing: list, total: int, level: str) -> None:
    """Why exit 4: one line to stderr, then one per result (the first MAX_FAILING_LISTED)."""
    click.echo(
        Info.RECOMMENDATION_GATE_SUMMARY.format(count=len(failing), total=total, level=level),
        err=True,
    )
    for result in failing[:MAX_FAILING_LISTED]:
        name = _display_name(result.file_path)
        if result.recommendation is None:
            code = error_code(result.error) or "no recommendation"
            click.echo(Info.RECOMMENDATION_GATE_NOT_SCANNED.format(name=name, code=code), err=True)
        else:
            click.echo(
                Info.RECOMMENDATION_GATE_RESULT.format(
                    name=name, recommendation=result.recommendation
                ),
                err=True,
            )
    if len(failing) > MAX_FAILING_LISTED:
        click.echo(
            Info.RECOMMENDATION_GATE_MORE.format(more=len(failing) - MAX_FAILING_LISTED), err=True
        )


# ── Command ────────────────────────────────────────────────────────────────────


@click.command("scan")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["text", "json", "sarif"]),
    default="text",
    show_default=True,
    help="Output format",
)
@click.option(
    "--fail-on-severity",
    "fail_on_severity",
    type=click.Choice(["critical", "high", "medium", "low"]),
    default=None,
    help="Exit code 2 if findings at or above this severity",
)
@click.option(
    "--fail-on-recommendation",
    "fail_on_recommendation",
    type=click.Choice(["review", "block"]),
    default=None,
    help=(
        f"Exit code {EXIT_CODE_RECOMMENDATION} if a result is REVIEW or BLOCK (review) or BLOCK (block). "
        "A file that could not be scanned, and a scan that finds nothing it can scan, count for both. "
        "Exit 2 and 3 come first."
    ),
)
@click.option("--recursive", "-r", is_flag=True, help="Scan directory recursively")
@click.option("--watch", "-w", is_flag=True, help="Watch for changes and re-scan")
@click.option(
    "--no-ignore",
    is_flag=True,
    default=False,
    help="Ignore all bawbel-ignore suppressions - audit mode",
)
@click.option(
    "--require-engines",
    "require_engines",
    default="",
    callback=_engines_option,
    metavar="ENGINES",
    help=(
        "Comma-separated engines that must run, for example yara,semgrep. "
        f"Exit {EXIT_CODE_ENGINE_MISSING} if one did not."
    ),
)
def scan_cmd(  # noqa: PLR0913
    path: str,
    fmt: str,
    fail_on_severity: str,
    fail_on_recommendation: str,
    recursive: bool,
    watch: bool,
    no_ignore: bool,
    require_engines: list[str],
) -> None:
    """Scan an agentic AI component for AVE vulnerabilities.

    Each result carries a recommendation (ALLOW, REVIEW or BLOCK) next to the exit code. Of the
    commands that scan, only this one computes it. ALLOW means no findings from the engines that
    ran: the output lists which engines ran and which did not.
    """
    if watch:
        if fail_on_recommendation:
            raise click.UsageError(Info.RECOMMENDATION_GATE_WATCH)
        _run_watch(path, fmt, fail_on_severity, recursive)
        return

    path_obj, path_err = resolve_path(path)
    if path_err:
        console.print(f"[bold red]Error:[/] {path_err}")
        sys.exit(1)
    files = collect_files(path_obj, recursive)
    scan_root = Path.cwd()

    # A directory scan says what it did not read (issue #182), and checks the header of any .pyc
    # file. The contents of a .pyc file are not analysed.
    coverage = None
    bytecode = []
    if path_obj.is_dir():
        report = build_coverage(path_obj, recursive, files, no_ignore=no_ignore)
        coverage = report.summary
        bytecode = bytecode_results(report.pyc_paths)

    if not files and not bytecode:
        console.print("[yellow]No scannable files found.[/]")
        if fmt == "text":
            print_not_scanned(coverage)
        # No result to test. With the gate it is not a pass: a gate cannot pass a scan that read nothing.
        if fail_on_recommendation:
            click.echo(
                Info.RECOMMENDATION_GATE_NOTHING_SCANNED.format(level=fail_on_recommendation),
                err=True,
            )
            sys.exit(EXIT_CODE_RECOMMENDATION)
        sys.exit(0)

    results = []
    if fmt == "text":
        print_banner()

    for f in files:
        result = scan(str(f), no_ignore=no_ignore, scan_root=str(collection_root(path_obj)))
        if f.suffix.lower() == ".pyc":  # named on the command line: add the header findings
            add_bytecode_findings(result, f, no_ignore=no_ignore)
        result.coverage = coverage  # the recommendation reads it: an unread executable is REVIEW
        result.recommendation, result.recommendation_reason = recommend_with_reason(
            result, fail_on_severity, require_engines
        )
        results.append(result)
        if fmt == "text":
            print_scan_result(
                result,
                show_report_hint=(len(files) == 1),
                scan_root=scan_root,
            )

    for result in bytecode:
        result.coverage = coverage
        result.recommendation, result.recommendation_reason = recommend_with_reason(
            result, fail_on_severity, require_engines
        )
        results.append(result)
        if fmt == "text":
            print_scan_result(result, show_report_hint=False, scan_root=scan_root)

    for result in results:
        result.coverage = coverage
    if fmt == "text":
        print_not_scanned(coverage)

    if fmt == "json":
        print_json(results)
    elif fmt == "sarif":
        print_sarif(results)

    # Fails closed: results from a scan that lacked a required engine cannot be trusted, so
    # this takes precedence over the severity threshold.
    missing = missing_required_engines(results, require_engines)
    for engine, reason in missing:
        click.echo(f"bawbel: required engine did not run: {engine} ({reason})", err=True)
    if missing:
        sys.exit(EXIT_CODE_ENGINE_MISSING)

    if fail_on_severity:
        threshold = SEVERITY_SCORES.get(fail_on_severity.upper(), 0)
        if worst_severity_score(results) >= threshold:
            sys.exit(2)

    # Opt-in, and last: given only when the exit would have been 0. The exit code above tests findings
    # against a threshold; this tests the recommendation, which also sees a fenced command, a CRITICAL
    # toxic flow, and a file that could not be scanned.
    if fail_on_recommendation:
        failing = [
            r
            for r in results
            if meets_recommendation_gate(r.recommendation, fail_on_recommendation)
        ]
        if failing:
            _say_which_results_fail(failing, len(results), fail_on_recommendation)
            sys.exit(EXIT_CODE_RECOMMENDATION)

    sys.exit(0)
