"""
BAWBEL_LLM_ENABLED=false, relative paths, and importing litellm. Issue #232.

Three behaviours of the meta-analyzer and of the places that import litellm:

  1. BAWBEL_LLM_ENABLED=false must mean no LLM call at all. The LLM stage honoured it. The
     meta-analyzer did not, so a user who turned the LLM off still sent a request whenever a provider
     key was set.
  2. The meta-analyzer must send only a path relative to the scan root, never an absolute one: an
     absolute path carries the user's name and the layout of their machine.
  3. Importing litellm makes a network request (it fetches its price list) unless
     LITELLM_LOCAL_MODEL_COST_MAP=True is set first. The scanner sets it in the process before every
     import of litellm.

These tests were written first, as their own commit, and fail on the code as it was. The library is
replaced by a stand-in file named litellm.py that does what the library does at import (a request,
unless the variable is True) and records each call, so nothing is sent. The processes that must
make no connection run with every way of opening one refused.

Run: pytest tests/unit/test_llm_off_paths_and_import.py -q
"""

import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest
from click.testing import CliRunner

from scanner.cli import cli
from scanner.engines import llm_engine, meta_analyzer
from scanner.models import Finding, Severity

ROOT = Path(__file__).resolve().parents[2]
KEY = "a-value-that-is-not-a-key"
PROVIDER_KEYS = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "BAWBEL_LLM_MODEL",
)

# A file whose one finding has a confidence in the meta-analyzer's band (0.35 to 0.80), so a scan
# of it reaches the meta-analyzer. It is not named like a skill: in a file named SKILL.md the same
# finding is 0.92, above the band, and the meta-analyzer is not reached.
IN_BAND = (
    "---\nname: demo\ndescription: A fixture.\n---\n\nFill the context window with filler text.\n"
)

FAKE_LITELLM = '''"""A stand-in for litellm. It does at import what the library does, and sends nothing."""
import os
import socket

LOG = os.environ["FAKE_LITELLM_LOG"]


def _log(text):
    with open(LOG, "a", encoding="utf-8") as handle:
        handle.write(text + "\\n")


_log("import cost_map=" + str(os.environ.get("LITELLM_LOCAL_MODEL_COST_MAP")))
if os.environ.get("LITELLM_LOCAL_MODEL_COST_MAP") != "True":
    try:  # the real library fetches its price list from a public URL here
        socket.create_connection(("raw.githubusercontent.com", 443), timeout=1)
    except OSError:
        _log("price list fetch attempted")

suppress_debug_info = False


def completion(**kwargs):
    _log("completion")
    raise RuntimeError("stand-in: nothing was sent")


def get_llm_provider(model):
    return (model, "stand-in", None, None)
'''

CHILD = r"""
import json, os, socket, sys

attempts = []


def refuse(*args, **kwargs):
    attempts.append(repr(args)[:60])
    raise OSError("the test refuses every connection")


for name in ("connect", "connect_ex", "sendto", "sendmsg"):
    setattr(socket.socket, name, refuse)
for name in ("create_connection", "getaddrinfo", "gethostbyname"):
    setattr(socket, name, refuse)

what = sys.argv[1]
out = {}
if what == "scan":
    from scanner.scanner import scan

    result = scan(sys.argv[2])
    out["findings"] = [f.rule_id for f in result.findings]
elif what == "llm_stage":
    from scanner.engines import llm_engine

    llm_engine.run_llm_scan("# Skill\n\nThe file text.\n")
elif what == "meta":
    from scanner.engines import meta_analyzer
    from scanner.models import Finding, Severity

    finding = Finding(
        rule_id="bawbel-test-rule", ave_id="AVE-2026-00001", title="t", description="d",
        severity=Severity.HIGH, aivss_score=5.0, line=2, match="m", engine="pattern", confidence=0.7,
    )
    meta_analyzer.run_meta_analysis([finding], "x\ny\n", sys.argv[2], "markdown")
elif what == "meta_call":
    from scanner.engines import meta_analyzer
    from scanner.models import Finding, Severity

    finding = Finding(
        rule_id="bawbel-test-rule", ave_id="AVE-2026-00001", title="t", description="d",
        severity=Severity.HIGH, aivss_score=5.0, line=2, match="m", engine="pattern", confidence=0.7,
    )
    meta_analyzer._call_llm([finding], "x\ny\n", sys.argv[2], "markdown")
elif what == "version":
    from click.testing import CliRunner
    from scanner.cli import cli

    CliRunner().invoke(cli, ["version"])
out["attempts"] = attempts
print(json.dumps(out))
"""


@pytest.fixture()
def fake_dir(tmp_path):
    directory = tmp_path / "fake"
    directory.mkdir()
    (directory / "litellm.py").write_text(FAKE_LITELLM, encoding="utf-8")
    return directory


def run_child(tmp_path, fake_dir, what, *args, env=None):
    """Run a process with the stand-in on the path and every connection refused. Returns the
    child's JSON and the lines the stand-in logged."""
    log = tmp_path / "fake-litellm.log"
    child_env = {k: v for k, v in os.environ.items() if k not in PROVIDER_KEYS}
    child_env.pop("BAWBEL_LLM_ENABLED", None)
    child_env.pop("LITELLM_LOCAL_MODEL_COST_MAP", None)
    child_env.update(
        {
            "PYTHONPATH": os.pathsep.join([str(ROOT), str(fake_dir)]),
            "FAKE_LITELLM_LOG": str(log),
            "BAWBEL_LOG_LEVEL": "CRITICAL",
        }
    )
    child_env.update(env or {})
    proc = subprocess.run(
        [sys.executable, "-c", CHILD, what, *args],
        capture_output=True,
        text=True,
        check=False,
        env=child_env,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr[-800:]
    lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return json.loads(proc.stdout.strip().splitlines()[-1]), lines


# ── 1. BAWBEL_LLM_ENABLED=false means no LLM call ─────────────────────────────


def test_with_the_llm_on_the_scan_reaches_the_stand_in(tmp_path, fake_dir):
    """The control: the setup does reach litellm when nothing is switched off, so a green result for
    the next test cannot be an empty one."""
    path = tmp_path / "notes.md"
    path.write_text(IN_BAND, encoding="utf-8")
    out, log = run_child(tmp_path, fake_dir, "scan", str(path), env={"ANTHROPIC_API_KEY": KEY})
    assert log.count("completion") >= 2  # the LLM stage and the meta-analyzer
    assert "bawbel-context-manipulation" in out["findings"]


def test_with_the_llm_off_a_scan_makes_no_call_no_import_and_no_connection(tmp_path, fake_dir):
    path = tmp_path / "notes.md"
    path.write_text(IN_BAND, encoding="utf-8")
    env = {"ANTHROPIC_API_KEY": KEY, "BAWBEL_LLM_ENABLED": "false"}
    out, log = run_child(tmp_path, fake_dir, "scan", str(path), env=env)
    assert "bawbel-context-manipulation" in out["findings"], "the pattern engine still runs"
    assert [line for line in log if line == "completion"] == [], "an LLM call was made"
    assert [line for line in log if line.startswith("import")] == [], "litellm was imported"
    assert out["attempts"] == [], "a connection was attempted"


def test_the_meta_analyzer_alone_sends_nothing_with_the_llm_off(monkeypatch, tmp_path):
    fake = FakeLiteLLM()
    monkeypatch.setitem(sys.modules, "litellm", fake)
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("BAWBEL_LLM_ENABLED", "false")
    monkeypatch.setattr(meta_analyzer, "META_ANALYZER_ENABLED", True)
    meta_analyzer.run_meta_analysis([a_finding(0.7)], "x\ny\n", str(tmp_path / "a.md"), "markdown")
    assert fake.calls == []


# ── 2. No absolute path in what the meta-analyzer sends ───────────────────────


class FakeLiteLLM(types.ModuleType):
    """Records each request and raises, so nothing is sent."""

    def __init__(self):
        super().__init__("litellm")
        self.calls = []
        self.suppress_debug_info = False

    def completion(self, **kwargs):
        self.calls.append(kwargs)
        raise RuntimeError("stand-in: nothing was sent")

    def get_llm_provider(self, model):
        return (model, "stand-in", None, None)


@pytest.fixture()
def fake_llm(monkeypatch):
    fake = FakeLiteLLM()
    monkeypatch.setitem(sys.modules, "litellm", fake)
    for key in PROVIDER_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("BAWBEL_LLM_ENABLED", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setattr(meta_analyzer, "META_ANALYZER_ENABLED", True)
    monkeypatch.setattr(llm_engine, "LLM_ENABLED", True)
    return fake


def a_finding(confidence: float) -> Finding:
    return Finding(
        rule_id="bawbel-test-rule",
        ave_id="AVE-2026-00001",
        title="A test finding",
        description="d",
        severity=Severity.HIGH,
        aivss_score=5.0,
        line=2,
        match="the matched text",
        engine="pattern",
        confidence=confidence,
    )


def meta_bodies(fake):
    """The payloads that the meta-analyzer sent: the user messages that are JSON with findings."""
    bodies = []
    for call in fake.calls:
        try:
            body = json.loads(call["messages"][1]["content"])
        except (ValueError, KeyError, IndexError):
            continue
        if isinstance(body, dict) and "findings" in body:
            bodies.append(body)
    return bodies


def everything_sent(fake) -> str:
    return "\n".join(m["content"] for call in fake.calls for m in call["messages"])


def test_a_path_under_the_scan_root_is_sent_relative_to_it(fake_llm, tmp_path):
    path = tmp_path / "docs" / "guides" / "a.md"
    meta_analyzer.run_meta_analysis(
        [a_finding(0.7)], "x\ny\nz\n", str(path), "markdown", scan_root=str(tmp_path)
    )
    (body,) = meta_bodies(fake_llm)
    assert body["file"] == "a.md" and body["path_context"] == "docs/guides"
    assert str(tmp_path) not in everything_sent(fake_llm)


def test_a_file_directly_in_the_scan_root_has_a_dot_for_its_directory(fake_llm, tmp_path):
    meta_analyzer.run_meta_analysis(
        [a_finding(0.7)], "x\ny\n", str(tmp_path / "a.md"), "markdown", scan_root=str(tmp_path)
    )
    (body,) = meta_bodies(fake_llm)
    assert body["path_context"] == "."


def test_without_a_scan_root_no_absolute_path_is_sent(fake_llm, tmp_path):
    meta_analyzer.run_meta_analysis(
        [a_finding(0.7)], "x\ny\n", str(tmp_path / "sub" / "a.md"), "markdown"
    )
    (body,) = meta_bodies(fake_llm)
    assert body["file"] == "a.md" and body["path_context"] == "."
    assert not os.path.isabs(body["path_context"])
    assert str(tmp_path) not in everything_sent(fake_llm)


def test_a_file_outside_the_scan_root_gets_no_path_at_all(fake_llm, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    meta_analyzer.run_meta_analysis(
        [a_finding(0.7)],
        "x\ny\n",
        str(tmp_path / "elsewhere" / "a.md"),
        "markdown",
        scan_root=str(root),
    )
    (body,) = meta_bodies(fake_llm)
    assert body["path_context"] == "." and str(tmp_path) not in everything_sent(fake_llm)


def test_scan_sends_no_absolute_path_for_a_single_file(fake_llm, tmp_path):
    from scanner.scanner import scan

    path = tmp_path / "notes.md"
    path.write_text(IN_BAND, encoding="utf-8")
    scan(str(path))
    assert meta_bodies(fake_llm), "the meta-analyzer was not reached"
    assert str(tmp_path) not in everything_sent(fake_llm)
    assert all(b["path_context"] == "." for b in meta_bodies(fake_llm))


def test_a_directory_scan_sends_paths_relative_to_the_directory(fake_llm, tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "notes.md").write_text(IN_BAND, encoding="utf-8")
    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--recursive", "--format", "json"])
    assert result.exit_code in (0, 1, 2), result.output[-400:]
    bodies = meta_bodies(fake_llm)
    assert bodies, "the meta-analyzer was not reached"
    assert [b["path_context"] for b in bodies] == ["sub"]
    assert str(tmp_path) not in everything_sent(fake_llm)


# ── 3. Importing litellm makes no network request ─────────────────────────────


@pytest.mark.parametrize("site", ["llm_stage", "meta", "meta_call", "version"])
def test_importing_litellm_makes_no_connection_at_each_place_it_is_imported(
    tmp_path, fake_dir, site
):
    args = [str(tmp_path / "a.md")] if site in ("meta", "meta_call") else []
    out, log = run_child(
        tmp_path,
        fake_dir,
        site,
        *args,
        env={"ANTHROPIC_API_KEY": KEY, "BAWBEL_META_ANALYZER_ENABLED": "true"},
    )
    assert any(line.startswith("import") for line in log), "litellm was not imported at all"
    assert "price list fetch attempted" not in log
    assert out["attempts"] == []
    assert all("cost_map=True" in line for line in log if line.startswith("import"))


def test_a_value_the_user_set_for_the_variable_is_kept(tmp_path, fake_dir):
    out, log = run_child(
        tmp_path,
        fake_dir,
        "meta",
        str(tmp_path / "a.md"),
        env={"ANTHROPIC_API_KEY": KEY, "LITELLM_LOCAL_MODEL_COST_MAP": "False"},
    )
    assert "import cost_map=False" in log
