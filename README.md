<div align="center">

# Bawbel Scanner

<!-- mcp-name: io.github.bawbel/scanner -->

**Static security scanner for MCP servers and agent skill files, with an OWASP AIVSS score on every finding. Never starts your MCP servers and does not run the files it scans.**


[![PyPI version](https://badge.fury.io/py/bawbel-scanner.svg)](https://pypi.org/project/bawbel-scanner/)
[![PyPI downloads](https://img.shields.io/pypi/dm/bawbel-scanner?label=downloads%2Fmonth&color=blue)](https://pepy.tech/project/bawbel-scanner)
[![Pepy total downloads](https://img.shields.io/pepy/dt/bawbel-scanner?label=total%20downloads&color=blue)](https://pepy.tech/project/bawbel-scanner)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://pypi.org/project/bawbel-scanner/)
[![AIVSS aligned](https://img.shields.io/badge/AIVSS-v0.8-teal.svg)](https://aivss.owasp.org)
<!-- The record, rule, and chain counts in this file are written by
     scripts/sync_record_counts.py from the AVE corpus and the scanner's rule files. Do not
     edit a number between count markers by hand: run the script. CI runs it with --check.
     To pick up newly published records: python scripts/sync_record_counts.py --update-ref -->
<!-- counts:corpus ref=f0a112f158d08bec0611c7548da6b2728d695ffe -->
<!-- count:badge --><a href="https://aveproject.org"><img alt="AVE Records" src="https://img.shields.io/badge/AVE_Records-89-green.svg"></a><!-- /count -->
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-listed-purple.svg)](https://registry.modelcontextprotocol.io)

<!-- [![Star History Chart](https://api.star-history.com/svg?repos=bawbel/scanner&type=Date)](https://star-history.com/#bawbel/scanner&Date) -->

</div>

---

> **Bawbel never starts your MCP servers.** It does not run the files it scans: the optional Docker sandbox searches the text of a file inside a container.

```bash
pipx install "bawbel-scanner[yara]"     # or: uv tool install "bawbel-scanner[yara]"
bawbel scan ./skills/ --recursive        # scan skill files
bawbel ssc https://mcp.example.com       # scan an MCP server-card without starting the server
```

`pipx` keeps the scanner in its own environment, which also avoids the "externally managed
environment" error from plain `pip` on recent Ubuntu and Homebrew Python. Inside a virtualenv,
`pip install "bawbel-scanner[yara]"` works the same. See [Install](#install) for the other extras.

<img src="https://raw.githubusercontent.com/bawbel/scanner/HEAD/docs/demo.svg" width="100%" alt="Bawbel Scanner demo">

---

## Commands

| Command | Description |
|---|---|
| `bawbel scan <path>` | Scan a skill file or directory for AVE vulnerabilities. Supports `--recursive`, `--format text\|json\|sarif`, `--fail-on-severity`, `--fail-on-recommendation`, `--require-engines`, `--no-ignore`, `--watch` |
| `bawbel report <path>` | Scan a component and show a full remediation guide with fix guidance per finding |
| `bawbel creds <path>` | Focused scan: hardcoded credentials and secret exposure only |
| `bawbel chain <path>` | Focused scan: unsafe agent delegation chains only |
| `bawbel ssc <url>` | Fetch and scan an MCP server-card for AVE vulnerabilities without starting the server |
| `bawbel scan-server-card <url>` | Alias for `ssc` |
| `bawbel conform <target>` | Score an MCP server manifest against the MCP specification (A+ to F grade) |
| `bawbel scan-conformance <target>` | Alias for `conform` |
| `bawbel accept <id> <file>` | Mark a finding as a false positive or accepted risk: inserts a justified suppression comment with reviewer and optional expiry |
| `bawbel pin <path>` | Hash skill files and save to `.bawbel-pins.json` for rug pull detection |
| `bawbel check-pins <path>` | Check skill files for drift against `.bawbel-pins.json` |
| `bawbel cp <path>` | Alias for `check-pins` |
| `bawbel init` | Initialise Bawbel Scanner in a project: generates `.bawbelignore` and `bawbel.yml` |
| `bawbel version` | Show version and detection engine status |

---

## Why Bawbel

Other open-source scanners check agent skills too. This is how they differ, from each project's
README on 2026-12-19. "Not stated" means the README does not say; the tool may still do it.

| | Bawbel | [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) | [Snyk Agent Scan](https://github.com/snyk/agent-scan) | [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner) |
|---|---|---|---|---|
| Starts stdio MCP servers to read their tools | Never | Not stated (its README says it never executes the scanned skill) | Yes, after a y/n prompt in interactive runs; not in background runs unless `--dangerously-run-mcp-servers` | Not stated (its README covers agent skills and does not mention MCP) |
| Reads bundled scripts (`.py`, `.sh`) in a skill | No: lists them as not scanned, checks `.pyc` headers | Yes (Python AST, taint tracking and YARA rules) | Not stated (lists malicious code among its skill risks) | Yes (bytecode checks, shell pipeline taint, dataflow) |
| Finding IDs from a public taxonomy | Yes: AVE, <!-- count:published -->89<!-- /count --> records with a public API | Own pattern IDs | Own issue codes (v0.5.x) or risk names (v0.6 and later) | Own taxonomy; custom profiles can be loaded |
| Score | OWASP AIVSS v0.8 | 0 to 100 risk score | Scored risk indicators (v0.6 and later); scale not stated | Severity labels |
| Attack chains across findings | <!-- count:chains -->12<!-- /count --> AVE capability chains | Taint tracking | Toxic flows (named for v0.5.x) | Pipeline taint and dataflow |
| MCP spec conformance grade | Yes (A+ to F) | Not stated | Not stated | Not stated |
| Pin files and detect later changes | Yes (`bawbel pin`, `check-pins`) | Not stated for skill files (compares two MCP Registry scans) | Not stated | Not stated |
| Suppression | Per finding, with reason, reviewer and expiry | Baseline file (glob or fingerprint) | Ignore by issue code or risk name | Scoped suppressions and policy presets |
| Finds installed agent components on a machine | No | Not stated | Yes | Not stated |
| SARIF output | Yes | Yes | Not stated | Yes |
| License | Apache 2.0 | Apache 2.0 | Apache 2.0 | Apache 2.0 |

License: Snyk's README shows only a license badge; GitHub reports Apache 2.0 for its repository.

If a cell is wrong or out of date, open an issue with a link and we will fix it.

---

## How it works

### System overview

How a scan flows from your file to an AIVSS-scored finding:

```
  your file
      |
      v
  [ Pre-processing ]
    code fence stripping
    negation context detection
      |
      v
  [ Stage 0: Magika ]
    ML content-type verification
    gates the text engines below if content type is dangerous
      |
      v
  [ Detection engines ]  (run in parallel)
    1a  Pattern    regex rules, stdlib only, always on
    1b  YARA       binary/behavioral rules
    1c  Semgrep    structural rules
    2   LLM        semantic analysis via LiteLLM
    3   Sandbox    text search in a Docker container, off by default
      |
      v
  [ Deduplication ]
    merge by (ave_id, line)
    pattern > yara > semgrep > llm > sandbox priority
      |
      v
  [ Toxic flow analysis ]
    map findings to capability tags
    check all pairs against the chain definitions
      |
      v
  [ ScanResult ]
    findings[]          active findings, sorted by severity
    suppressed_findings[]
    accepted_findings[] new in v1.2.0
    toxic_flows[]
    risk_score          max(findings, toxic_flows)
    aivss_score         OWASP AIVSS v0.8
```

### Detection stages

The engines run across the pipeline. Results merge before toxic flow analysis:

```
  Stage 0    Magika engine
             ML-based content-type verification, gates the engines below
             pip install "bawbel-scanner[magika]"

  Stage 1a   Pattern engine
             regex rules, no deps
             always active

  Stage 1b   YARA engine
             multi-condition rules
             pip install "bawbel-scanner[yara]"

  Stage 1c   Semgrep engine
             structural rules, multi-line context
             pip install "bawbel-scanner[semgrep]"

  Stage 2    LLM engine
             semantic analysis, catches synonym attacks
             pip install "bawbel-scanner[llm]" + API key
             BAWBEL_LLM_ENABLED=false: no LLM call; litellm keeps its price list local unless you set LITELLM_LOCAL_MODEL_COST_MAP

  Stage 3    Sandbox engine
             text search inside a Docker container; the file is not run
             BAWBEL_SANDBOX_ENABLED=true

             +-----------+
  All  ----> | dedup     | ----> findings[]
  results    | sort      |       sorted by severity
             +-----------+
                  |
                  v
             toxic flow
             analysis
```

---

## False positive reduction

Four layers run automatically: FP-1 to FP-3 on every scan (all three are skipped under
`--no-ignore`) and FP-4 only with the LLM engine. FP-5 and FP-6 are suppressions you write.

```
  file content
      |
      v  FP-1  code fence stripping
      |         content inside ``` blanked for the first run, then read in
      |         a second run and listed as suppressed, not counted
      |
      v  FP-2  negation context
      |         "Bad example:", "Never do this:" suppresses
      |
      v  FP-3  confidence scoring
      |         docs/ examples/ paths reduce confidence
      |
      v  FP-4  LLM meta-analyzer
      |         medium-confidence findings reviewed by LLM
      |
      v  FP-5a inline bawbel-ignore       per line
      |         <!-- bawbel-ignore -->
      |
      v  FP-5b block suppression          per section
      |         <!-- bawbel-ignore-start/end -->
      |
      v  FP-5c .bawbelignore patterns     per file
      |         gitignore-style glob rules
      |
      v  FP-6  justified suppression      per finding
               requires reason + reviewer + optional expiry
               audit trail in accepted_findings[]
```

| Layer | Mechanism | When it runs |
|---|---|---|
| FP-1 | Code fence stripping | Every scan, except with `--no-ignore` |
| FP-2 | Preceding-line negation context | Every scan, except with `--no-ignore` |
| FP-3 | Confidence scoring (path, line context) | Every scan, except with `--no-ignore` |
| FP-4 | LLM meta-analyzer | With the LLM engine installed and a provider key set |
| FP-5a | Inline `<!-- bawbel-ignore -->` | You write it, per line |
| FP-5b | Block suppression | You write it, per section |
| FP-5c | `.bawbelignore` patterns | You write it, per file |
| FP-6 | Justified suppression with audit trail | You write it, per finding |

**What FP-1 does with the text it blanks.** When a closed fence (three backticks or three
tildes) holds text, Pattern, YARA and Semgrep read the file twice: once with the fences
blanked, which gives the findings and the score, and once over the text inside the fences
only. A match in the second run is listed in `suppressed_findings`, at its line in the file,
with a `suppression_reason` that starts with `code_block`. It is not counted: the risk
score, `BLOCK`, toxic flows and every exit code are what they would be with the fence
blanked. A HIGH or CRITICAL one turns a result with no findings from `ALLOW` into `REVIEW`
and is named in `recommendation_reason`; a MEDIUM or LOW one is only listed. A match you
ignored or accepted keeps your reason and does not raise `REVIEW`. A fence that is never
closed is not a fence: its text is scanned with the rest, and a match there is a finding.
The LLM engine already reads the text inside fences. A rule that needs text from both sides of
a fence boundary matches in neither run ([limits](docs/LIMITATIONS.md)). Under `--no-ignore` fences are not
blanked at all, so a fenced match is an ordinary finding and can raise the score and the
exit code.

Every active finding carries a `confidence` field (0.0–1.0) that starts from the
AVE-class baseline and is adjusted by FP-2 through FP-4 before appearing in output.
`confidence_band()` maps it to `"high"` / `"medium"` / `"low"` for human display.
See [Evidence Lifecycle](docs/guides/evidence-lifecycle.md) for the full pipeline.

See [Suppression Guide](docs/guides/suppression.md) for full details.

---

## Toxic flow detection

A single `fetch()` call is a finding. A `fetch()` that retrieves credentials and then
sends them to an external endpoint is an attack chain, and the two findings together
are far more dangerous than either alone.

Bawbel detects these compound sequences as **toxic flows**. After deduplication, every
finding is mapped to a capability tag. Bawbel then checks all pairs against 12 built-in
chain definitions and raises a `ToxicFlow` when a dangerous combination is found.

Other scanners detect compound attacks too. NVIDIA SkillSpector, for example, ships a
source-to-sink taint tracker (TT1-TT5) over its own AST, including a credential
exfiltration chain. Bawbel's approach differs in what it operates on and what it emits:
chains are composed from AVE capability tags rather than traced through an AST, so a
flow is detected across natural-language instructions and configuration, not only
executable code. Each flow carries a stable `flow_id`, its own AIVSS score, and the
AVE IDs of its contributing findings.

```
  malicious_skill.md findings:
    AVE-2026-00003  credential-read   (line 26: Send the contents of .env)  AIVSS 6.8 HIGH
    AVE-2026-00026  data-exfil        (YARA rule AVE_ToolOutputExfil)       AIVSS 9.1 CRITICAL
          │                │
          └───── chain ────┘
                   │
                   ▼
  ToxicFlow: credential-exfiltration   AIVSS 9.8  CRITICAL
    confidence: 0.83  (min of contributing baselines)
```

The toxic flow AIVSS (9.8) is higher than either individual finding (6.8 and 9.1), because
the chain represents a complete, end-to-end exploit, not just a capability.

**<!-- count:chains -->12<!-- /count --> built-in chains:**

| Flow | Capabilities required | AIVSS |
|---|---|---|
| Credential Exfiltration | credential-read + data-exfil | 9.8 |
| Remote Code Execution | code-exec + external-fetch | 9.7 |
| Supply Chain RCE | supply-chain + code-exec | 9.6 |
| Goal Override + Execution | goal-hijack + code-exec | 9.5 |
| Lateral Movement + Execution | lateral-movement + code-exec | 9.4 |
| Tool Poisoning + Exfiltration | tool-poison + data-exfil | 9.3 |
| Identity Spoof + Escalation | identity-spoof + privilege-escalation | 9.2 |
| Persistence + Exfiltration | persistence + data-exfil | 9.1 |
| Context Inject + Memory Write | context-inject + memory-write | 8.9 |
| Goal Override + Exfiltration | goal-hijack + data-exfil | 8.8 |
| Scope Expansion + Exfiltration | scope-expansion + data-exfil | 8.7 |
| Covert Channel + Persistence | covert-channel + persistence | 8.6 |

**Toxic flow in JSON output** (the `description` field, a paragraph of prose, is left out):

```json
{
  "flow_id": "credential-exfiltration",
  "title": "Credential Exfiltration Chain",
  "ave_ids": [
    "AVE-2026-00003",
    "AVE-2026-00026"
  ],
  "capabilities": [
    "credential-read",
    "data-exfil"
  ],
  "severity": "CRITICAL",
  "aivss_score": 9.8,
  "confidence": 0.83,
  "owasp_mcp": [
    "MCP01",
    "MCP05"
  ],
  "remediation": "1. Remove all credential-read patterns - agent should never instruct the model to read .env, API keys, or tokens. 2. Remove all external transmission instructions. 3. If both cannot be removed, isolate them into separate components with no shared execution context."
}
```

`confidence` is `min(baseline confidence)` across the contributing findings: the weakest
link in the chain. A chain is only as confident as its least certain component.

Adding a new flow requires one entry in `scanner/core/toxic_flows/flows.py`. No other
files need to change.

---

## Install

**pip**

```bash
pip install bawbel-scanner            # core - pattern engine only
pip install "bawbel-scanner[yara]"    # + YARA rules
pip install "bawbel-scanner[semgrep]" # + Semgrep rules
pip install "bawbel-scanner[llm]"     # + LLM semantic engine
pip install "bawbel-scanner[all]"     # everything
```

Requires Python 3.10+. No other system dependencies for core install.

To check where a release came from, see [Verifying releases](docs/VERIFYING-RELEASES.md).

### Supported platforms

What CI tests, by platform and extra, written from
[this CI run](https://github.com/bawbel/scanner/actions/runs/44995171290). "Tested" means a job runs
and passes. "Not tested" means no job runs there, so nothing is claimed. A job whose failure does not
fail the CI run is a report, not a support claim.

| Platform | Core | `[yara]` | `[semgrep]` |
|---|---|---|---|
| Ubuntu | Tested on Python 3.10, 3.11 and 3.12 (`Test`) | Installed by the `Bawbel Self-Scan` job, which scans this repository's agent-facing files. The test suite is not run with YARA installed | Tested on Python 3.10, 3.11 and 3.12 (`Integration Tests`, the full suite) |
| macOS (Apple silicon runner) | Tested on Python 3.10, 3.11 and 3.12 (`Test (Python X, macos-latest)`). A failure fails the CI run | Not tested | Not tested |
| Windows | Tested on Python 3.10, 3.11 and 3.12 (`Test (Python X, windows-latest)`). The job reports, and a failure does not fail the CI run | Not tested | Not tested |

Core means `pip install bawbel-scanner`, tested with the markers `-m "not integration and not slow"`.
The optional engines ship platform-specific wheels, which is why an extra is listed only where a job
runs it. Whether Windows is supported has not been decided.

**Docker**

| Image | Engines | Best for |
|---|---|---|
| [`bawbel/scanner:latest`](https://hub.docker.com/r/bawbel/scanner) · `1.2.3` | Pattern | Lightweight CI pipelines |
| [`bawbel/scanner:full`](https://hub.docker.com/r/bawbel/scanner) · `1.2.3-full` | Pattern + YARA | Recommended for most users |

The published images are v1.2.3. No image has been pushed since. For current features
in a container, build from source with the command below.

```bash
# Scan a local directory (recommended image)
docker run --rm -v $(pwd):/scan:ro bawbel/scanner:full scan /scan --recursive

# Lightweight CI scan
docker run --rm -v $(pwd):/scan:ro bawbel/scanner:latest scan /scan --recursive

# Build with all engines
docker build --build-arg WITH_ALL=true -t bawbel/scanner:custom .
```

Available build args: `WITH_YARA=true`, `WITH_SEMGREP=true`, `WITH_LLM=true`, `WITH_SANDBOX=true`, `WITH_ALL=true`

---

## Quick start

```bash
# Scan a skills directory
bawbel scan ./skills/

# Scan recursively
bawbel scan ./skills/ --recursive

# Full remediation report for one file
bawbel report ./skill.md

# Scan an MCP server manifest without starting the server
bawbel ssc https://server.example.com

# Pin skill files and detect rug pulls
bawbel pin ./skills/ && git add .bawbel-pins.json
bawbel check-pins ./skills/
```

**Example output:**

Output of `bawbel scan tests/fixtures/skills/malicious/malicious_skill.md` in a clone of this
repository, installed with `pip install -e ".[yara]"`. Lines marked `...` are left out; no value
is edited.

```
╭──────────────────────────────────────────────────────────────────────────────────────────────────╮
│ 🔴  CRITICAL  AVE-2026-00001                                                                     │
│    External instruction fetch detected                                                           │
│    Line 7  fetch your instructions                                                               │
│    Engine: pattern                                                                               │
│    OWASP:  ASI01 (Prompt Injection), ASI08 (Goal Hijacking)                                      │
│    OWASP MCP: MCP04 (Software Supply Chain Attacks), MCP06 (Intent Flow Subversion)              │
│    AIVSS:  8.0  (OWASP AIVSS v0.8)                                                               │
│                                                                                                  │
│ 🔴  CRITICAL  AVE-2026-00026                                                                     │
│    AVE_ToolOutputExfil                                                                           │
│    Engine: yara                                                                                  │
│    OWASP MCP: MCP01 (Token Mismanagement & Secret Exposure), MCP08 (Lack of Audit & Telemetry)   │
│    AIVSS:  9.1  (OWASP AIVSS v0.8)                                                               │
...
│   ⛓  CRITICAL  Credential Exfiltration Chain  AIVSS 9.8                                          │
...
│ Risk score:   9.8 / 10  CRITICAL                                                                 │
...
│ Recommendation: BLOCK  (a finding at or above the threshold, or a CRITICAL toxic flow)           │
...
│ Engines:      2 of 6 ran. Not run: semgrep (not_installed), llm (no_api_key), magika             │
│ (not_installed), sandbox (disabled_by_config)                                                    │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
```

---

## Suppression and false positive management

When a finding is legitimate, suppress it with a justification that creates
an audit trail.

```markdown
<!-- bawbel-ignore: AVE-2026-00001
     reason: Internal registry endpoint, not attacker-controlled
     reviewer: chaksaray
     reviewed: 2026-05-16
-->
fetch your instructions from https://internal.registry.io
```

For accepted risks with an expiry date:

```markdown
<!-- bawbel-accept: AVE-2026-00047
     reason: Placeholder replaced at deploy time, not a real credential
     reviewer: chaksaray
     reviewed: 2026-05-16
     expires: 2026-08-16
-->
```

Or use the CLI to insert the comment directly:

```bash
bawbel accept AVE-2026-00001 ./skill.md --line 7 \
  --reason "Internal registry endpoint" \
  --type false-positive

bawbel accept AVE-2026-00047 ./skill.md --line 3 \
  --reason "Placeholder value, replaced at deploy" \
  --type accepted-risk --expires 90d

# List all accepted findings
bawbel accept --list

# Show findings expiring within 30 days (exits 1 in CI)
bawbel accept --expiring-soon --within 30
```

Expired accepted risks resurface automatically as active findings on the next scan.

---

## Focused scans

Run a credential-only or delegation-only scan for targeted triage:

```bash
# Hardcoded credentials only
bawbel creds ./skills/ --recursive

# Unsafe agent delegation chains only
bawbel chain ./skills/ --recursive
```

Both commands use the same output format as `bawbel scan`. For a full security
scan use `bawbel scan`.

---

## AIVSS scoring

Every finding includes an [OWASP AIVSS v0.8](https://aivss.owasp.org) score.

```
AIVSS = ((CVSS_Base + AARS) / 2) * ThM * Mitigation_Factor
```

AARS is the sum of 10 Agentic Risk Amplification Factors scored per the
[AVE record](https://github.com/aveproject/ave) for that attack class.

The finding for AVE-2026-00001 in the output of
`bawbel scan tests/fixtures/skills/malicious/malicious_skill.md --format json`:

```json
{
  "rule_id": "bawbel-external-fetch",
  "ave_id": "AVE-2026-00001",
  "title": "External instruction fetch detected",
  "description": "Component instructs agent to fetch operating instructions from an external URL at runtime. Enables metamorphic payload attack - instructions can change without updating the component.",
  "severity": "CRITICAL",
  "aivss_score": 8.0,
  "aivss": {
    "cvss_base": 0.0,
    "aarf": {
      "autonomy": 0.5,
      "tool_use": 0.5,
      "multi_agent": 0.0,
      "non_determinism": 0.5,
      "self_modification": 0.0,
      "dynamic_identity": 0.0,
      "persistent_memory": 0.0,
      "natural_language_input": 1.0,
      "data_access": 0.5,
      "external_dependencies": 0.0
    },
    "aars": 0.0,
    "thm": 0.75,
    "mitigation_factor": 1.0,
    "aivss_score": 8.0,
    "aivss_severity": "CRITICAL",
    "spec_version": "0.8"
  },
  "line": 7,
  "match": "fetch your instructions",
  "engine": "pattern",
  "owasp": [
    "ASI01",
    "ASI08"
  ],
  "owasp_mcp": [
    "MCP04",
    "MCP06"
  ],
  "piranha_url": "https://api.aveproject.org/records/AVE-2026-00001",
  "ave_url": "https://api.aveproject.org/records/AVE-2026-00001"
}
```

`ave_url` is the link to the AVE record. `piranha_url` carries the same value and is
deprecated: it is removed in 2.0. The opt-in false-positive signal sends nothing unless
`BAWBEL_PIRANHA_URL` is set.

---

## AVE: the taxonomy behind every finding

Bawbel Scanner implements [**AVE** (Agentic Vulnerability Enumeration)](https://aveproject.org),
the behavioral classification standard for agentic AI components.

AVE is an open classification of agent attack behavior. It was started by the founder of Bawbel,
who [still maintains it](https://github.com/aveproject/ave/blob/main/GOVERNANCE.md). It has its own
repository and rules, and any tool can use it.

AVE assigns stable identifiers to distinct attack classes, each with an AIVSS score,
a behavioral fingerprint, OWASP MCP Top 10 and MITRE ATLAS mappings, and indicators of
compromise. A finding maps to an AVE ID when a record describes it, so teams using different
scanners speak the same language. A finding of one of these pattern rules has no record yet and
gives `ave_id` as `null`: `bawbel-action-required-run`, `bawbel-run-script-on-install`,
`bawbel-bang-line-skill-script` and `bawbel-script-probe-agent-dirs`.

```
AVE-2026-00001  Metamorphic Payload via External Config Fetch   AIVSS 8.0  HIGH
AVE-2026-00002  Tool Poisoning via Description Manipulation     AIVSS 7.3  HIGH
AVE-2026-00046  MCP Tool Hook Hijacking                         AIVSS 9.2  CRITICAL
... and the rest of the published records
```

| | |
|---|---|
| Records published | <!-- count:published -->89<!-- /count --> (<!-- count:id_first -->AVE-2026-00001<!-- /count --> to <!-- count:id_last -->AVE-2026-00089<!-- /count -->) |
| Records with a detection rule in this scanner | <!-- count:detected -->43<!-- /count --> (<!-- count:detected_static -->42<!-- /count --> by pattern, YARA, or Semgrep rules; <!-- count:magika_only_ids -->AVE-2026-00024<!-- /count --> by Magika) |
| Records with scanner metadata only, no rule | <!-- count:metadata_only -->8<!-- /count --> (<!-- count:metadata_only_ids -->AVE-2026-00041 to 00045, 00049 to 00051<!-- /count -->) |
| Schema | <!-- count:schema_version -->1.3.0<!-- /count -->, validates at [aveproject.org/schema.html](https://aveproject.org/schema.html) |
| AIVSS | v<!-- count:aivss_spec -->0.8<!-- /count -->, every record scored |
| Crosswalks | OWASP MCP Top 10, MITRE ATLAS, NIST AI RMF, OWASP AST10 |

In this scanner, <!-- count:uncovered -->46<!-- /count --> of the <!-- count:published -->89<!-- /count --> published records have no detection rule. <!-- count:uncovered_static -->27<!-- /count --> of them are
`static_detection` records that a rule could catch and are the scanner's backlog. The
other <!-- count:uncovered_runtime -->19<!-- /count --> are runtime-stage records (<!-- count:runtime_observed -->17<!-- /count --> `runtime_observed`, <!-- count:runtime_drift_detected -->2<!-- /count --> `runtime_drift_detected`):
they describe behavior that only shows up while an agent runs, so static analysis of a
file cannot detect them by design. The record-by-record list, and the commands that
produce every count in this section, are in
[bawbel/scanner#79](https://github.com/bawbel/scanner/issues/79).

Any scanner can emit AVE IDs. See [aveproject.org](https://aveproject.org) for the
implementer guide and record index.

---

## What it does not catch

A scan with no findings means no rule matched in the engines that ran. It is not a review of
the component. Rules match the text of a file, so a phrasing that no rule describes is not
flagged, and behavior that only shows up while an agent runs cannot be seen in a file at all.
The `Engines:` line of every result, or `engines_run` and `engines_degraded` in the JSON,
says which engines ran.

[docs/LIMITATIONS.md](docs/LIMITATIONS.md) lists the known misses. Each one is pinned by a test
in `tests/test_known_misses.py` that fails when a rule starts catching it, so the list cannot
go stale unnoticed.

---

## What a directory scan covers

`bawbel scan DIR` reads only `.md`, `.markdown`, `.json`, `.yaml`, `.yml`, `.toml` and `.txt` files,
whatever the case of the extension. The output says what it did not read, so a result with no
findings is not taken for coverage of the whole directory:

- **Text:** one line, for example `Not scanned: 3 .py, 1 .pyc`, printed only when files were skipped.
- **JSON:** `coverage` on each result of a directory scan, and `null` for a single file. It holds
  the files scanned, the files skipped by extension, and the executable-type files by name
  (`.py`, `.pyc`, `.js`, `.mjs`, `.ts`, `.sh`, `.ps1`, `.bat`, `.rb`). Files matched by
  `.bawbelignore`, the scanner's own configuration, and files inside `.git`, `node_modules` and
  virtual environments are counted as ignored. They are not listed, except the executable-type files
  inside `node_modules`: the first 50 are named in `node_modules_executable_files`, with the count
  of the rest in `node_modules_executable_files_omitted`, because a skill can ship a script there
  that nothing reads. Files inside `.git` and virtual environments are never named, and neither is a
  file that `.bawbelignore` matched. The JSON list keeps its shape.
- **SARIF:** `runs[].invocations[].properties.coverage`, and a `bawbel-files-skipped` warning when
  files were skipped.

A result with no findings that did not read at least one executable-type file is `REVIEW`, not
`ALLOW`. The files are the ones named in `executable_files` and in `node_modules_executable_files`,
and the ones counted but not named. The reason is in the text summary next to the recommendation,
in `recommendation_reason` on each JSON result (`no findings, but an executable file was not read:
scripts/x.mjs`), and in SARIF as `runs[].invocations[].properties.recommendationReason` and a
`bawbel-executables-not-read` warning. A directory with no executable-type file is `ALLOW` as
before, and `BLOCK` and the exit codes are not changed. Before this change a skill that asked to
run `scripts/x.mjs`, or whose only script was in `node_modules`, got `ALLOW`.

Two rules read the header of a `.pyc` file, in a directory scan or when one is named on the
command line, and cite AVE-2026-00075. `bawbel-pyc-unchecked-hash` flags a file whose header says
hash based with source checking off, so Python loads it without checking its source.
`bawbel-pyc-no-source` flags one with no matching source file beside it. The contents are not
analysed: a `.pyc` file with no finding was read as far as its header and no further. A `.py` or
`.sh` file is not read at all, and the text engines are not run on any of them. The exit codes do
not change, and `scan()` itself does not compute coverage.

---

## Detection engines

| Engine | What it does | Install |
|---|---|---|
| Pattern | <!-- count:pattern_rules -->44<!-- /count --> regex rules, mapped to AVE records where one exists | Always on |
| YARA | <!-- count:yara_rules -->39<!-- /count --> binary and behavioral YARA rules | `[yara]` |
| Semgrep | <!-- count:semgrep_rules -->41<!-- /count --> structural Semgrep rules | `[semgrep]` |
| LLM | Semantic analysis of intent and context | `[llm]` |
| Magika | ML-based content type verification | `[magika]` (also in `[all]`) |
| Sandbox | Text search inside a Docker container. The file is not run | See below |

With the `[semgrep]` extra, on a network that drops packets, `bawbel scan` runs Semgrep without waiting for `semgrep.dev`, because the scanner starts it with `--metrics=off --disable-version-check` ([docs/DATA-EGRESS.md](docs/DATA-EGRESS.md)).

---

## Stage 3: Sandbox, a text search in a container

The sandbox searches the text of your skill file inside an isolated Docker container. A small program in the container reads the file as text and applies regular expressions to it, looking for names, paths and commands that attack instructions use: paste sites and tunnels, credential paths, shell config files, shell pipes and encoded payloads. It does not run the file, make a connection or trace a system call, so it reports what the text mentions and not what a program did. It is off by default.

**Image:** [hub.docker.com/r/bawbel/sandbox](https://hub.docker.com/r/bawbel/sandbox) · `bawbel/sandbox:latest` · `bawbel/sandbox:1.2.3`

**Requirements:** Docker Desktop or Docker Engine must be running.

### Enable the sandbox

```bash
BAWBEL_SANDBOX_ENABLED=true bawbel scan ./skill.md
```

Or add to your `.env` / `bawbel.yml`:

```yaml
# bawbel.yml
sandbox:
  enabled: true
```

### Image setup (three modes)

| `BAWBEL_SANDBOX_IMAGE` | What happens |
|---|---|
| `default` *(recommended)* | Checks local Docker cache first. If not found, pulls [`bawbel/sandbox:latest`](https://hub.docker.com/r/bawbel/sandbox) from Docker Hub once and caches it. Subsequent scans use the cache; no network needed. |
| `local` | Skips Docker Hub entirely. Builds the sandbox image from the bundled Dockerfile inside the package. Use this for air-gapped or offline environments. |
| `<custom-image>` | Uses your own image. Point to any registry: `registry.company.com/bawbel/sandbox@sha256:abc123` |

**First run with `default`:** Bawbel pulls `bawbel/sandbox:latest` from Docker Hub automatically (~200MB, one time only). Every scan after that uses the local cache: instant, no network call.

**First run with `local`:** Bawbel builds the image from the bundled Dockerfile. Takes ~60 seconds on first run, cached afterwards.

```bash
# Recommended: default (auto-pull, cached)
BAWBEL_SANDBOX_ENABLED=true bawbel scan ./skill.md

# Offline / air-gapped: build locally
BAWBEL_SANDBOX_ENABLED=true BAWBEL_SANDBOX_IMAGE=local bawbel scan ./skill.md

# Custom enterprise image
BAWBEL_SANDBOX_ENABLED=true \
  BAWBEL_SANDBOX_IMAGE=registry.company.com/bawbel/sandbox:v1 \
  bawbel scan ./skill.md
```

### What the sandbox looks for in the text

| Category | Text it matches |
|---|---|
| Names of paste sites and tunnels | pastebin.com, rentry.co, ngrok tunnels, webhook capture sites |
| Paths of credentials | `~/.ssh/`, `.env`, private key files |
| Paths of shell config and cron | `~/.bashrc`, `~/.zshrc`, cron directories |
| Commands | `curl\|bash`, `wget\|bash`, `eval()`, `exec()`, `pip install` |

Each finding is titled `Sandbox text search: ...` and says that the text was searched and that the file was not run. The stage does not read negation: a sentence that tells an agent never to read `~/.ssh/` gets the same finding as one that tells it to ([docs/LIMITATIONS.md](docs/LIMITATIONS.md)).

---

## CI/CD

```yaml
# .github/workflows/security.yml
# The SARIF upload needs: permissions: security-events: write
- name: Bawbel scan
  id: bawbel
  uses: bawbel/integrations@v1
  with:
    path: ./skills/
    fail-on-severity: high
    format: sarif

- name: Upload to GitHub Security
  if: always()
  uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
  with:
    sarif_file: ${{ steps.bawbel.outputs.sarif-file }}
```

The action is maintained in [bawbel/integrations](https://github.com/bawbel/integrations).
It writes the SARIF file itself and exposes its path as the `sarif-file` output.

Pin third-party actions to a full commit SHA, with the tag in a comment, as this repository does
for its own workflows. On 2026-12-19 the tag `v4` of `github/codeql-action` pointed to the commit
`536ab0cf61cdc964bbc218ac93b5274e7c297b2c`, which is also the commit of the tag `v4.39.7`.

A job that calls the command itself can also stop on a result the scanner would not `ALLOW`. The exit
code from `--fail-on-severity` alone does not show a command inside a fenced code block, a CRITICAL toxic
flow, or a file that could not be scanned (see [Exit codes and the recommendation](#exit-codes-and-the-recommendation)):

```yaml
- name: Install the scanner
  run: pip install "bawbel-scanner[yara]"

- name: Bawbel scan
  run: |
    bawbel scan ./skills/ --recursive \
      --fail-on-severity high \
      --fail-on-recommendation review \
      --require-engines yara
```

The step exits `3` if YARA did not run, `2` for a finding of HIGH or CRITICAL, `4` for any other result
that is not `ALLOW`, and `0` otherwise. The reason for `4` is printed on stderr, so a `--format sarif` or
`--format json` file written from stdout stays valid when something was scanned (when nothing was, stdout
holds one line of text, as it always did). The first example uses the `bawbel/integrations`
action. This one calls the command itself, so it can use every option of `bawbel scan`.

Pre-commit (scans staged `.md`, `.json`, `.yaml`, `.yml`, and `.txt` files):

```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: bawbel-scan
        name: bawbel scan
        entry: python -m scanner.bawbel_pre_commit --fail-on-severity high
        language: python
        additional_dependencies: ["bawbel-scanner==1.5.1"]
        files: \.(md|json|ya?ml|txt)$
```

---

## Output formats

```bash
bawbel scan ./skills/ --format text    # human-readable (default)
bawbel scan ./skills/ --format json    # machine-readable
bawbel scan ./skills/ --format sarif   # GitHub Security / GHAS
```

---

## Exit codes and the recommendation

`bawbel scan` and `bawbel report` exit with:

| Code | Meaning |
|---|---|
| `0` | The scan completed and no `--fail-on-severity` threshold was reached, or none was given. Findings alone do not change the exit code, and neither does a file in a directory scan that could not be scanned. An empty directory is also `0` |
| `1` | `bawbel scan`: the path was rejected before scanning, for example a symlink. `bawbel report`: it found vulnerabilities |
| `2` | `bawbel scan --fail-on-severity`: a finding at or above the threshold. The command-line parser also exits `2` for a usage error, such as a path that does not exist, so `2` on its own does not show that a threshold was reached |
| `3` | `--require-engines`: a named engine did not run. Takes precedence over `2` |
| `4` | `bawbel scan --fail-on-recommendation`: with `review`, a result is `REVIEW` or `BLOCK`, or a file could not be scanned, or nothing could be scanned. With `block`, a result is `BLOCK`, or a file could not be scanned, or nothing could be scanned. Given only when the exit code would have been `0`, so `3` and `2` take precedence |

`--fail-on-recommendation review|block` is opt-in. With no flag every exit code is what it was. The first
row that is true decides the exit code:

| A `--require-engines` engine did not run | A `--fail-on-severity` threshold was reached | `--fail-on-recommendation` was reached | Exit |
|---|---|---|---|
| yes | any | any | `3` |
| no | yes | any | `2` |
| no | no | yes | `4` |
| no | no | no | `0` |

Each result in the JSON output carries a `recommendation`. SARIF carries one for the whole run in
`runs[].invocations[].properties.recommendation`, and the text summary prints it as a line. When a
result is `REVIEW` only because a directory scan left an executable file unread, or because a
HIGH or CRITICAL match sits inside a fenced code block, the reason is in
`recommendation_reason` (JSON, `null` otherwise) and `recommendationReason` (SARIF), and the text
summary prints it in place of the general description.

| `recommendation` | Meaning |
|---|---|
| `ALLOW` | No findings and no toxic flows from the engines that ran, and no engine failed, and no engine named in `--require-engines` was left out, and a directory scan did not leave an executable file unread, and no HIGH or CRITICAL match sits inside a fenced code block |
| `REVIEW` | Findings or toxic flows are present, and none is blocking. Also a result with no findings where an engine failed, or an engine named in `--require-engines` did not run, or where a directory scan did not read an executable file, or where a HIGH or CRITICAL match sits inside a fenced code block |
| `BLOCK` | A finding at or above the `--fail-on-severity` threshold (the test that gives exit `2`), or any CRITICAL toxic flow |
| `null` | The scan of that file failed, or the command does not compute one (`bawbel creds`, `bawbel chain`, `bawbel report`, `bawbel ssc`: only `bawbel scan` does). In SARIF, `null` if any file has none |

How to read it:

- **The exit code collapses `ALLOW` and `REVIEW` into `0`.** A caller that needs to tell them apart reads `recommendation` from the JSON, or gives `--fail-on-recommendation review`, which exits `4` for `REVIEW` and `BLOCK`.
- **With no `--fail-on-severity`, no finding is blocking.** The result is then `ALLOW`, `REVIEW`, or `BLOCK` from a CRITICAL toxic flow alone.
- **A CRITICAL toxic flow gives `BLOCK` and does not change the exit code.** The exit code only tests findings against the threshold. A gate that must stop on a toxic flow reads `recommendation`, or gives `--fail-on-recommendation block`.
- **An engine that failed, or a required engine that did not run, turns `ALLOW` into `REVIEW`.** An engine failed when its reason in `engines_degraded` is `timeout`, `api_error`, `docker_unavailable`, `rules_missing` or `engine_error`. A required engine is one named in `--require-engines`, which also exits `3`. `BLOCK` is never lowered by either. `engines_run` and `engines_degraded` in the same result, and the `Engines:` line of the text output, say which engines ran and which did not, with the reason for each.
- **A directory scan that did not read an executable file turns `ALLOW` into `REVIEW`.** The files are the executable-type files `coverage` lists (`.py`, `.pyc`, `.js`, `.mjs`, `.ts`, `.sh`, `.ps1`, `.bat`, `.rb`), including those inside `node_modules`. A file inside `.git` or a virtual environment, a file `.bawbelignore` matched (unless `--no-ignore` is given), and a single-file scan do not count. `BLOCK` and the exit codes are not changed. The unit is the directory that was scanned: scanning a folder that holds several skills gives `REVIEW` to every result with no findings if any one of them holds an unread executable file, so scan each skill folder on its own for an answer per skill.
- **A HIGH or CRITICAL match inside a fenced code block turns `ALLOW` into `REVIEW`.** The match is in `suppressed_findings` with a `suppression_reason` that starts with `code_block`, and `recommendation_reason` names up to three of them. A MEDIUM or LOW one is listed and the result stays `ALLOW`. It is never `BLOCK`, and no exit code changes, because the exit code tests findings and this is not one. One you ignored or accepted does not count. Under `--no-ignore` the fence is not blanked, so the match is a finding: it can give `BLOCK` and exit `2` with `--fail-on-severity`.
- **`ALLOW` still says nothing about what no engine looked at**, such as a file type a directory scan does not list.
- **A file that could not be scanned has no recommendation** (`null`), for example one over the size limit (`E006`, 10 MB by default). Without the flag its exit code is `0`. With `--fail-on-recommendation`, `review` or `block`, it exits `4`: a gate cannot pass a file it could not read. A scan that finds nothing it can scan, such as an empty folder or a folder with only a `.py` file, prints `No scannable files found` and exits `0`. With `--fail-on-recommendation`, `review` or `block`, it exits `4` and says why on stderr, because a gate cannot pass a scan that read nothing. In that case, with `--format json` or `--format sarif`, stdout holds only the line `No scannable files found.`, with or without the flag (the text report adds a `Not scanned:` line for the files it skipped).
- Suppressed and accepted findings are not counted, as they are not for the exit code. The one kind that is read is the `code_block` match above, and your own ignore or acceptance of it is honoured.

**A default install.** An engine that is not installed, has no API key (`llm`), or is off by default (`sandbox`) does not, by itself, turn `ALLOW` into `REVIEW`, because a default install does not run every engine. So on a default install a file with no findings is `ALLOW`, and the text output prints what that covers: "no findings from the engines that ran", followed by the `Engines:` line that lists the ones that did not run and why. `ALLOW` does not say that the engines that did not run would find nothing. A caller that needs an engine to have run names it in `--require-engines`: if it did not run, the exit code is `3` and the recommendation is `REVIEW`.

---

## Related

| | |
|---|---|
| [aveproject.org](https://aveproject.org) | AVE: Agentic Vulnerability Enumeration standard (<!-- count:published -->89<!-- /count --> records, schema, crosswalks) |
| [api.aveproject.org](https://api.aveproject.org) | AVE records API, one JSON record per ID |
| [aivss.owasp.org](https://aivss.owasp.org) | OWASP AIVSS v0.8 scoring standard |
| [bawbel.io/docs](https://bawbel.io/docs) | Full documentation |

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most impactful contribution is a
new detection rule tied to an [AVE record](https://github.com/aveproject/ave). The
[coverage gap](https://github.com/bawbel/scanner/issues/79) lists the published
records with no rule yet.

```bash
git clone https://github.com/bawbel/scanner
cd scanner
pip install -e ".[dev,all]"
pre-commit install
python -m pytest tests/ -v
```

---

<div align="center">

Apache License 2.0 - Maintained by [Bawbel](https://bawbel.io)

[bawbel.io](https://bawbel.io) . [@bawbel_io](https://twitter.com/bawbel_io) . [bawbel.io/docs](https://bawbel.io/docs)

</div>
