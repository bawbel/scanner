"""
`bawbel version` starts Semgrep with its version check off (SCAN-70, issue #236).

`bawbel version` runs `semgrep --version` to report whether the engine is installed. Started as it
was, that makes Semgrep look up semgrep.dev for a version check, with or without a login: 4 attempts,
measured with Semgrep 1.186.0 and with 1.60.0, the lowest version pyproject.toml allows, offline, with a
logger of name lookups and connection attempts. With SEMGREP_ENABLE_VERSION_CHECK=0 in the environment
of that call, 0 attempts on both. The environment setting is used and not `--disable-version-check`: a
Semgrep that does not know the setting ignores it, one that does not know the option would refuse the call
and `bawbel version` would say Semgrep is not installed.

What these tests hold the scanner to:
  - the call carries SEMGREP_ENABLE_VERSION_CHECK=0, whatever the caller has set, and the rest of the
    caller's environment is kept (without PATH, semgrep would not be found)
  - `bawbel version` still asks for `--version` and prints what Semgrep answers
  - with the real Semgrep started by `bawbel version`, with a login and SEMGREP_SEND_METRICS=on in the
    caller's environment, no name lookup and no connection attempt is made. The logger ends the process at
    its first attempt, so nothing leaves the machine. A control shows the logger sees what a plain
    `semgrep --version` does; if it sees none, the zero would prove nothing and the test is skipped

The logger sees the Python part of Semgrep, where the version check runs. This file has its own copy of
the logger of tests/unit/test_semgrep_command_line.py (SCAN-62), so that the two changes stand alone.

Run: pytest tests/unit/test_semgrep_version_check.py -q -rs
"""

import os
import shutil
import subprocess  # nosec B404 - runs the scanner and semgrep in child processes
import sys
import textwrap
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

# What the caller may have: a login, and metrics asked for.
LOGGED_IN_AND_METRICS_ON = {
    "SEMGREP_APP_TOKEN": "dummy-token-for-the-test",
    "SEMGREP_SEND_METRICS": "on",
}

LOGGER = textwrap.dedent("""\
    # Test helper: record the first name lookup or connection attempt of this Python process, and end it.
    # Ending it at once stops Semgrep retrying a refused lookup for a minute, and nothing is sent.
    import os, socket

    _LOG = os.environ["NETLOG"]

    def _record(kind, target):
        with open(_LOG, "a") as handle:
            handle.write(kind + " " + str(target) + "\\n")
        os._exit(75)

    def _lookup(host, *args, **kwargs):
        _record("lookup", host)

    def _connect(self, address):
        _record("connect", address)

    socket.getaddrinfo = _lookup
    socket.socket.connect = _connect
    """)


def semgrep_with_python_launcher():
    """The semgrep executable, when it is a Python script, so the logger can be loaded into it."""
    path = shutil.which("semgrep")
    if path is None:
        return None
    try:
        first_line = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return None
    return path if first_line.startswith("#!") and "python" in first_line else None


@pytest.fixture
def logged_run(tmp_path):
    """Run a command with the caller logged in and metrics on, and the logger loaded."""
    if semgrep_with_python_launcher() is None:
        pytest.skip("semgrep is not installed as a Python program, so the logger cannot see it")
    (tmp_path / "logger").mkdir()
    (tmp_path / "logger" / "sitecustomize.py").write_text(LOGGER, encoding="utf-8")
    log = tmp_path / "network.log"
    log.write_text("", encoding="utf-8")

    def run(argv, extra_env=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SEMGREP", "PYTHONPATH"))}
        env.update(LOGGED_IN_AND_METRICS_ON)
        env.update(extra_env or {})
        env["PYTHONPATH"] = os.pathsep.join([str(ROOT), str(tmp_path / "logger")])
        env["NETLOG"] = str(log)
        env["HOME"] = str(tmp_path / "home")
        done = subprocess.run(  # nosec B603 - fixed argv, no shell
            argv,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        attempts = [line for line in log.read_text(encoding="utf-8").splitlines() if line]
        log.write_text("", encoding="utf-8")
        return done, attempts

    return run


def hosts(attempts):
    return sorted({line.split(" ", 1)[1].strip("()'\"").split("'")[0] for line in attempts})


VERSION_IN_A_CHILD = textwrap.dedent("""\
    from scanner.cli import cli

    try:
        cli.main(args=["version"], standalone_mode=True)
    except SystemExit:
        pass
    """)


@pytest.fixture
def semgrep_calls_of_bawbel_version(monkeypatch):
    """Run `bawbel version` with subprocess.run replaced. Returns the one semgrep call and the output."""
    from click.testing import CliRunner

    from scanner.cli import cli

    calls = []

    def fake_run(args, **kwargs):
        calls.append((list(args), kwargs))
        return types.SimpleNamespace(returncode=0, stdout="1.186.0\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = CliRunner().invoke(cli, ["version"])
    assert result.exit_code == 0, result.output
    found = [c for c in calls if c[0] and c[0][0] == "semgrep"]
    assert len(found) == 1, "bawbel version did not start semgrep exactly once"
    return types.SimpleNamespace(args=found[0][0], kwargs=found[0][1], output=result.output)


def test_bawbel_version_still_asks_semgrep_for_its_version(semgrep_calls_of_bawbel_version):
    assert "--version" in semgrep_calls_of_bawbel_version.args
    assert "1.186.0" in semgrep_calls_of_bawbel_version.output


def test_bawbel_version_starts_semgrep_with_the_version_check_off(semgrep_calls_of_bawbel_version):
    env = semgrep_calls_of_bawbel_version.kwargs.get("env")
    assert env is not None, "semgrep was started with the caller's environment, as it is"
    assert env.get("SEMGREP_ENABLE_VERSION_CHECK") == "0", env.get("SEMGREP_ENABLE_VERSION_CHECK")


def test_the_rest_of_the_callers_environment_is_kept(semgrep_calls_of_bawbel_version):
    """With PATH lost, semgrep would not be found and `bawbel version` would say it is not installed."""
    env = semgrep_calls_of_bawbel_version.kwargs.get("env") or {}
    assert env.get("PATH") == os.environ.get("PATH")
    assert env.get("HOME") == os.environ.get("HOME")


def test_a_caller_who_turns_the_version_check_on_does_not_change_it(monkeypatch):
    monkeypatch.setenv("SEMGREP_ENABLE_VERSION_CHECK", "1")
    from click.testing import CliRunner

    from scanner.cli import cli

    seen = []

    def fake_run(args, **kwargs):
        seen.append((list(args), kwargs))
        return types.SimpleNamespace(returncode=0, stdout="1.186.0\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    CliRunner().invoke(cli, ["version"])
    env = [kw.get("env") for a, kw in seen if a and a[0] == "semgrep"][0]
    assert env is not None and env.get("SEMGREP_ENABLE_VERSION_CHECK") == "0"


def test_the_control_a_plain_semgrep_version_makes_an_attempt_the_logger_sees(logged_run):
    """If this saw nothing, the zero below would prove nothing."""
    done, attempts = logged_run([shutil.which("semgrep"), "--version"])
    if not attempts:
        pytest.skip("this Semgrep made no attempt for --version as it is started")
    assert hosts(attempts), "an attempt was logged with no host"


def test_bawbel_version_makes_no_attempt_with_a_login_and_metrics_on(logged_run):
    """The real Semgrep, started by `bawbel version`. The price-list setting keeps litellm, if it is
    installed, out of the measure: the scanner sets it itself only once the change for it is in."""
    done, attempts = logged_run(
        [sys.executable, "-c", VERSION_IN_A_CHILD], {"LITELLM_LOCAL_MODEL_COST_MAP": "True"}
    )
    assert done.returncode == 0, done.stderr
    assert attempts == [], f"bawbel version tried to reach {hosts(attempts)}"
