"""
What the LLM code paths send, and when they run (SCAN-66, issue #231, follows #195).

The rules these tests hold the scanner to:
  - BAWBEL_LLM_ENABLED=false means no LLM call at all: the meta-analyzer (FP-4) neither
    imports litellm nor calls it, with the network blocked
  - the meta-analyzer sends a path relative to the scan root, never an absolute path (an
    absolute path carries the user name)
  - litellm is imported with LITELLM_LOCAL_MODEL_COST_MAP=True already set when the user has not
    set it, from each place that imports it, so the import makes no network call to fetch its
    price list. A value the user did set is left as it was

Every check runs in a child process, so the module-level settings are read the way a user's
environment sets them. litellm is replaced by a fake module that writes each import and each
call to a log file. One test imports the real litellm, and is skipped when it is not installed.

Run: pytest tests/unit/test_llm_privacy.py -q
"""

import http.server
import json
import os
import subprocess  # nosec B404 - runs the scanner in a child process
import sys
import textwrap
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

FAKE_LITELLM = textwrap.dedent("""
    import json, os
    _LOG = os.environ["FAKE_LITELLM_LOG"]

    def _write(record):
        with open(_LOG, "a") as handle:
            handle.write(json.dumps(record) + "\\n")

    _write({"event": "import", "cost_map": os.environ.get("LITELLM_LOCAL_MODEL_COST_MAP")})
    suppress_debug_info = False

    class _Message:
        content = "[]"

    class _Choice:
        message = _Message()

    class _Response:
        choices = [_Choice()]
        usage = None

    def completion(**kwargs):
        _write({"event": "completion", "model": kwargs.get("model"),
                "messages": kwargs.get("messages")})
        return _Response()

    def get_llm_provider(model):
        return (model, "fake")
    """)

# The child blocks the network the way a user running offline would, and counts the attempts.
BLOCK_NETWORK = textwrap.dedent("""
    import json, socket
    ATTEMPTS = []

    def _blocked(*args, **kwargs):
        ATTEMPTS.append(1)
        raise OSError("network blocked by the test")

    socket.socket.connect = _blocked
    socket.create_connection = _blocked
    socket.getaddrinfo = _blocked
    """)
REPORT_ATTEMPTS = 'print(json.dumps({"network_attempts": len(ATTEMPTS)}))\n'

# One medium-confidence finding, handed straight to the meta-analyzer.
META_ANALYSIS = textwrap.dedent("""
    import os
    from scanner.engines import meta_analyzer
    from scanner.models import Finding, Severity

    finding = Finding(
        rule_id="r1", ave_id="AVE-2026-00001", title="t", description="d",
        severity=Severity.HIGH, aivss_score=7.0, line=1, match="m", engine="pattern",
        confidence=0.5,
    )
    meta_analyzer.run_meta_analysis(
        [finding], "one\\ntwo\\n", os.environ["TEST_FILE"], "markdown"
    )
    """)

# A whole scan() of one file, with every finding medium-confidence so the meta-analyzer has work.
SCAN_ONE_FILE = textwrap.dedent("""
    import os
    from scanner.scanner import scan

    scan(os.environ["TEST_FILE"])
    """)

# A directory scan through the command line, the way a user runs it.
SCAN_A_DIRECTORY = textwrap.dedent("""
    import os, sys
    from scanner.cli import cli

    try:
        cli.main(args=["scan", os.environ["TEST_ROOT"], "--recursive"], standalone_mode=True)
    except SystemExit:
        pass
    """)

GOLDEN = ROOT / "tests" / "fixtures" / "skills" / "malicious" / "malicious_skill.md"
LLM_ON = {"BAWBEL_LLM_ENABLED": "true"}
EVERY_FINDING_IS_MEDIUM = {"BAWBEL_META_MIN_CONFIDENCE": "0", "BAWBEL_META_MAX_CONFIDENCE": "1"}


def run_child(tmp_path, code, extra_env=None, with_fake=True, block_network=True):
    """Run `code` in a fresh interpreter. Returns (exit code, litellm log, network attempts)."""
    fake_dir = tmp_path / "fake"
    if with_fake:
        (fake_dir / "litellm").mkdir(parents=True, exist_ok=True)
        (fake_dir / "litellm" / "__init__.py").write_text(FAKE_LITELLM, encoding="utf-8")
    log = tmp_path / "litellm-log.jsonl"
    log.write_text("", encoding="utf-8")

    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("BAWBEL_", "LITELLM_")) and k != "PYTHONPATH"
    }
    env.update(
        {
            "PYTHONPATH": os.pathsep.join([str(ROOT)] + ([str(fake_dir)] if with_fake else [])),
            "FAKE_LITELLM_LOG": str(log),
            "ANTHROPIC_API_KEY": "dummy-key-for-the-test",
            "HOME": str(tmp_path / "home"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    env.update(extra_env or {})

    program = (BLOCK_NETWORK if block_network else "import json\n") + code
    program += REPORT_ATTEMPTS if block_network else ""
    done = subprocess.run(  # nosec B603 - fixed argv, no shell
        [sys.executable, "-c", program],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]
    attempts = None
    for line in done.stdout.splitlines():
        if line.startswith('{"network_attempts"'):
            attempts = json.loads(line)["network_attempts"]
    return done.returncode, records, attempts, done


def calls(records):
    return [r for r in records if r["event"] == "completion"]


def payloads(records):
    """What the meta-analyzer sent: the user message of each completion that is a JSON object.

    The Stage 2 engine also calls litellm when the LLM is on, with the file text as its message,
    which is not JSON and is not what these tests are about.
    """
    found = []
    for record in calls(records):
        user = [m for m in record["messages"] if m["role"] == "user"][0]["content"]
        try:
            parsed = json.loads(user)
        except ValueError:
            continue
        if isinstance(parsed, dict) and "path_context" in parsed:
            found.append(parsed)
    return found


@pytest.fixture
def project(tmp_path):
    """A skill under a path that carries a user name: <tmp>/home/alice/proj/skills/helper/SKILL.md.

    Its text is a copy of the golden fixture, which the pattern engine flags with findings that
    survive the false-positive pipeline, so a scan of it reaches the meta-analyzer. (A file under
    docs/ would have its findings demoted before that point.) The fixture itself is only read.
    """
    root = tmp_path / "home" / "alice" / "proj"
    skill = root / "skills" / "helper" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(GOLDEN.read_text(encoding="utf-8"), encoding="utf-8")
    return root, skill


# ── 1. BAWBEL_LLM_ENABLED=false: no LLM call at all ──────────────────────────


class TestLlmOff:
    @pytest.mark.parametrize("value", ["false", "False", "FALSE"])
    def test_meta_analyzer_makes_no_llm_call_and_no_import(self, tmp_path, project, value):
        _, doc = project
        code, records, attempts, done = run_child(
            tmp_path, META_ANALYSIS, {"BAWBEL_LLM_ENABLED": value, "TEST_FILE": str(doc)}
        )
        assert code == 0, done.stderr
        assert records == [], f"litellm was imported or called with BAWBEL_LLM_ENABLED={value}"
        assert attempts == 0

    def test_a_full_scan_makes_no_llm_call_and_no_import(self, tmp_path, project):
        _, doc = project
        env = {"BAWBEL_LLM_ENABLED": "false", "TEST_FILE": str(doc), **EVERY_FINDING_IS_MEDIUM}
        code, records, attempts, done = run_child(tmp_path, SCAN_ONE_FILE, env)
        assert code == 0, done.stderr
        assert records == [], "a scan with the LLM off imported or called litellm"
        assert attempts == 0

    def test_control_the_meta_analyzer_does_call_when_the_llm_is_on(self, tmp_path, project):
        # Without this, the tests above would also pass if the meta-analyzer never ran at all.
        _, doc = project
        code, records, _, done = run_child(
            tmp_path, META_ANALYSIS, {**LLM_ON, "TEST_FILE": str(doc)}, block_network=False
        )
        assert code == 0, done.stderr
        assert len(calls(records)) == 1

    def test_control_a_full_scan_reaches_the_meta_analyzer_when_the_llm_is_on(
        self, tmp_path, project
    ):
        _, doc = project
        env = {**LLM_ON, "TEST_FILE": str(doc), **EVERY_FINDING_IS_MEDIUM}
        code, records, _, done = run_child(tmp_path, SCAN_ONE_FILE, env, block_network=False)
        assert code == 0, done.stderr
        assert payloads(records), "the scan never reached the meta-analyzer"


# ── 2. The payload carries a path relative to the scan root ──────────────────


class TestPayloadPath:
    def assert_no_machine_path(self, records, tmp_path):
        text = json.dumps([r["messages"] for r in calls(records)])
        assert str(tmp_path) not in text, "an absolute path is in the prompt"
        assert "alice" not in text, "the user name is in the prompt"
        assert "/home/" not in text

    def test_a_single_file_scan_sends_no_directory_path(self, tmp_path, project):
        _, doc = project
        env = {**LLM_ON, "TEST_FILE": str(doc), **EVERY_FINDING_IS_MEDIUM}
        code, records, _, done = run_child(tmp_path, SCAN_ONE_FILE, env, block_network=False)
        assert code == 0, done.stderr
        sent = payloads(records)
        assert sent, "the scan made no LLM call, so there is no payload to check"
        assert sent[0]["file"] == "SKILL.md"
        assert sent[0]["path_context"] == "."
        self.assert_no_machine_path(records, tmp_path)

    def test_a_directory_scan_sends_the_path_relative_to_the_directory_given(
        self, tmp_path, project
    ):
        root, _ = project
        env = {**LLM_ON, "TEST_ROOT": str(root), **EVERY_FINDING_IS_MEDIUM}
        code, records, _, done = run_child(tmp_path, SCAN_A_DIRECTORY, env, block_network=False)
        assert code == 0, done.stderr
        sent = payloads(records)
        assert sent, "the scan made no LLM call, so there is no payload to check"
        assert sent[0]["file"] == "SKILL.md"
        assert sent[0]["path_context"] == "skills/helper"
        self.assert_no_machine_path(records, tmp_path)


# ── 3. litellm is imported with its price list kept local ────────────────────

COST_MAP_ENV = "LITELLM_LOCAL_MODEL_COST_MAP"

IMPORT_SITES = {
    "llm_engine": (
        "from scanner.engines import llm_engine\n"
        'llm_engine._call_llm("some-model", "a skill file")\n'
    ),
    "meta_analyzer.run_meta_analysis": META_ANALYSIS,
    "meta_analyzer._call_llm": textwrap.dedent("""
        import os
        from scanner.engines import meta_analyzer
        from scanner.models import Finding, Severity

        finding = Finding(
            rule_id="r1", ave_id=None, title="t", description="d", severity=Severity.HIGH,
            aivss_score=7.0, line=1, match="m", engine="pattern", confidence=0.5,
        )
        meta_analyzer._call_llm([finding], "one\\n", os.environ["TEST_FILE"], "markdown")
        """),
    "scanner.utils.import_litellm": "from scanner.utils import import_litellm\nimport_litellm()\n",
    "bawbel version": textwrap.dedent("""
        from scanner.cli import cli

        try:
            cli.main(args=["version"], standalone_mode=True)
        except SystemExit:
            pass
        """),
}


class TestLitellmImport:
    @pytest.mark.parametrize("site", sorted(IMPORT_SITES))
    def test_the_local_cost_map_is_set_before_litellm_is_imported(self, tmp_path, project, site):
        _, doc = project
        env = {**LLM_ON, "TEST_FILE": str(doc)}
        code, records, _, done = run_child(tmp_path, IMPORT_SITES[site], env, block_network=False)
        assert code == 0, done.stderr
        imports = [r for r in records if r["event"] == "import"]
        assert imports, f"{site} never imported litellm, so the test checks nothing"
        assert imports[0]["cost_map"] == "True", (
            f"{site}: LITELLM_LOCAL_MODEL_COST_MAP was {imports[0]['cost_map']!r} when litellm "
            "was imported, so litellm fetches its price list from the network"
        )

    @pytest.mark.parametrize("site", sorted(IMPORT_SITES))
    @pytest.mark.parametrize(
        "value", ["False", "0", "True", ""], ids=["False", "0", "True", "empty"]
    )
    def test_a_value_the_user_set_is_left_as_it_was(self, tmp_path, project, site, value):
        """The user's own setting wins: the variable is set only when it is unset, and an empty
        value is a value the user set."""
        _, doc = project
        env = {**LLM_ON, "TEST_FILE": str(doc), COST_MAP_ENV: value}
        code, records, _, done = run_child(tmp_path, IMPORT_SITES[site], env, block_network=False)
        assert code == 0, done.stderr
        imports = [r for r in records if r["event"] == "import"]
        assert imports, f"{site} never imported litellm, so the test checks nothing"
        assert imports[0]["cost_map"] == value, (
            f"{site}: the user set {COST_MAP_ENV}={value!r} and litellm saw "
            f"{imports[0]['cost_map']!r}"
        )

    def test_the_variable_stays_in_the_process_as_the_user_set_it(self, tmp_path):
        code_text = (
            "import os\n"
            "from scanner.utils import import_litellm\n"
            "import_litellm()\n"
            f"print('COST_MAP=' + repr(os.environ.get('{COST_MAP_ENV}')))\n"
        )
        for value, shown in ((None, "'True'"), ("False", "'False'")):
            env = {} if value is None else {COST_MAP_ENV: value}
            code, _, _, done = run_child(tmp_path, code_text, env, block_network=False)
            assert code == 0, done.stderr
            assert f"COST_MAP={shown}" in done.stdout, (value, done.stdout)


def price_list_requests(tmp_path, code_text):
    """Run code_text with the real litellm and a local price-list URL. Returns (requests, run)."""
    requests = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - the name http.server calls
            requests.append(self.path)
            self.send_response(404)
            self.end_headers()

        do_HEAD = do_GET

        def log_message(self, *args):  # silence the server
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/model_prices.json"
        code, _, _, done = run_child(
            tmp_path,
            code_text,
            {"LITELLM_MODEL_COST_MAP_URL": url},
            with_fake=False,
            block_network=False,
        )
    finally:
        server.shutdown()
    assert code == 0, done.stderr
    return requests


class TestTheRealLitellm:
    """The real library, with the variable unset. Skipped when litellm is not installed."""

    @pytest.fixture(autouse=True)
    def _real_litellm(self):
        pytest.importorskip("litellm")

    def test_the_control_a_plain_import_with_the_variable_unset_makes_a_request(self, tmp_path):
        """If this found no request, the zero below would prove nothing."""
        assert price_list_requests(tmp_path, "import litellm\n") != []

    def test_the_helper_with_the_variable_unset_makes_zero_requests(self, tmp_path):
        code_text = "from scanner.utils import import_litellm\nimport_litellm()\n"
        assert price_list_requests(tmp_path, code_text) == []

    def test_bawbel_version_with_the_variable_unset_makes_zero_requests(self, tmp_path):
        # `bawbel version` imports litellm to report whether Stage 2 is installed.
        requests = price_list_requests(tmp_path, IMPORT_SITES["bawbel version"])
        assert requests == [], f"importing litellm requested {requests} from the price-list URL"
