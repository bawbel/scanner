# Configuration - Bawbel Scanner

All configuration is controlled via environment variables.
No config files required.

---

## Environment Variables

### Logging

| Variable | Default | Description |
|---|---|---|
| `BAWBEL_LOG_LEVEL` | `WARNING` | Log verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR` |

```bash
# Silent (default - production)
bawbel scan ./skill.md

# Lifecycle events only
BAWBEL_LOG_LEVEL=INFO bawbel scan ./skill.md

# Full debug output (development)
BAWBEL_LOG_LEVEL=DEBUG bawbel scan ./skill.md
```

### Security Limits

| Variable | Default | Description |
|---|---|---|
| `BAWBEL_MAX_FILE_SIZE_MB` | `10` | Skip files larger than N megabytes |
| `BAWBEL_SCAN_TIMEOUT_SEC` | `30` | Subprocess timeout for Semgrep |
| `BAWBEL_YARA_TIMEOUT_SEC` | `3` | Seconds that the first YARA call, with all rules, may take for one file. When it reaches the limit, each rule runs alone and the findings of the rules that finish are kept. A rule that does not finish makes the engine degraded (reason `timeout`, code `E013`) and the file is `REVIEW` at best, never `ALLOW`. A value that is not a positive integer is ignored with a warning |
| `BAWBEL_YARA_RULE_TIMEOUT_SEC` | `1` | Seconds that one rule may take when it runs alone after the first call reached its limit. A value that is not a positive integer is ignored with a warning |
| `BAWBEL_YARA_SECOND_PASS_TIMEOUT_SEC` | `10` | Seconds for all the rules together in that second pass, with the compile of the single rules. A rule is not started with less than 1 s left, and it then counts as not finished. A value that is not a positive integer is ignored with a warning |

```bash
# Allow larger files
BAWBEL_MAX_FILE_SIZE_MB=50 bawbel scan ./large-skill.md

# Shorter timeout for CI
BAWBEL_SCAN_TIMEOUT_SEC=10 bawbel scan ./skills/
```

### External endpoints

| Variable | Default | Description |
|---|---|---|
| `BAWBEL_AVE_API_URL` | `https://api.aveproject.org` | Base URL for AVE record links. Findings get `ave_url` (and the deprecated `piranha_url`) = `<base>/records/<ave_id>` |
| `BAWBEL_PIRANHA_URL` | unset | Endpoint for the opt-in false-positive signal. Unset means nothing is sent |
| `BAWBEL_MCP_REGISTRY_URL` | `https://registry.modelcontextprotocol.io` | MCP registry used by `bawbel conform` to look up a server by name |
| `BAWBEL_HTTP_TIMEOUT_SEC` | `10` | Timeout for server-card fetches and MCP registry lookups. A value that is not a positive integer is ignored with a warning |

Both must be `http://` or `https://` URLs. Any other value is ignored with a warning: the
AVE base falls back to its default, and the false-positive signal stays off.

#
## Stage 0 - Magika

```bash
BAWBEL_MAGIKA_ENABLED=true          # enable file type verification (default: true)
                                    # requires: pip install "bawbel-scanner[magika]"
```

## Meta-Analyzer (FP-4)

```bash
BAWBEL_META_ANALYZER_ENABLED=true   # enable LLM-based FP filter (default: true)
BAWBEL_META_MIN_CONFIDENCE=0.35     # lower bound for meta-analysis
BAWBEL_META_MAX_CONFIDENCE=0.80     # upper bound - high-confidence findings skip LLM
                                    # requires: BAWBEL_LLM_ENABLED=true + API key
```

## Stage 2: LLM Semantic Analysis (optional)

Stage 2 uses [LiteLLM](https://docs.litellm.ai) - works with any LLM provider.
Install first: `pip install "bawbel-scanner[llm]"`

| Variable | Default | Description |
|---|---|---|
| `BAWBEL_LLM_MODEL` | auto-detected | LiteLLM model string - any provider |
| `BAWBEL_LLM_MAX_CHARS` | `8000` | Max content chars sent to LLM |
| `BAWBEL_LLM_TIMEOUT` | `30` | LLM call timeout in seconds |
| `BAWBEL_LLM_ENABLED` | `true` | Set `false` for no LLM call at all: Stage 2 and the meta-analyzer (FP-4) |

Provider API keys - set whichever you use:

| Key | Default model |
|---|---|
| `ANTHROPIC_API_KEY` | `claude-haiku-4-5-20251001` |
| `OPENAI_API_KEY` | `gpt-4o-mini` |
| `GEMINI_API_KEY` | `gemini/gemini-1.5-flash` |
| `MISTRAL_API_KEY` | `mistral/mistral-small` |
| `GROQ_API_KEY` | `groq/llama3-8b-8192` |

### LLM usage in the JSON output

Each LLM call that the provider reported token counts for adds one entry to
`metadata.inference_usage` in the JSON output of the file. This covers Stage 2 and the
false-positive filter (FP-4).

| Field | Meaning |
|---|---|
| `provider` | the provider as LiteLLM resolves it, or `null` if it could not |
| `model` | the model name |
| `prompt_tokens`, `completion_tokens` | the counts the provider reported |
| `latency_ms` | measured by the scanner around the call |
| `model_source` | `response` if the provider named the model, `request` if the name is the one asked for |
| `usage_source` | `provider_response`: the counts are never estimated |

Each of these is held by a test in `tests/unit/test_inference_usage.py`:

- A call whose provider reported no token counts, or only one of the two, has no entry. With no
  LLM call the list is empty, and the key is still present.
- There is no cost field. A cost is a price table applied to token counts, which is an estimate.
- An entry holds the seven fields above and nothing else: no API key, no prompt text, no file content.
- The list is in the JSON output and not in SARIF.

Stage 2 activates as soon as `litellm` is installed and a key (or model) is set:

```bash
# Anthropic
pip install "bawbel-scanner[llm]"
export ANTHROPIC_API_KEY=sk-ant-...
bawbel scan ./skill.md

# OpenAI
export OPENAI_API_KEY=sk-...
bawbel scan ./skill.md

# Local Ollama (no API key needed)
export BAWBEL_LLM_MODEL=ollama/mistral
bawbel scan ./skill.md

# Explicit model override (any LiteLLM model string)
export BAWBEL_LLM_MODEL=gemini/gemini-1.5-flash
export GEMINI_API_KEY=...
bawbel scan ./skill.md
```

### Stage 3: Sandbox, a text search in a container (optional)

Stage 3 searches the text of the file inside an isolated Docker container. It does not run the file.
Uses a **hybrid image strategy** - Hub cache, Hub pull, then local build fallback.
Skips silently if Docker is not running.

| Variable | Default | Description |
|---|---|---|
| `BAWBEL_SANDBOX_ENABLED` | `false` | Set `true` to enable Stage 3 |
| `BAWBEL_SANDBOX_IMAGE` | `default` | Image strategy - see below |
| `BAWBEL_SANDBOX_TIMEOUT` | `30` | Container timeout in seconds |
| `BAWBEL_SANDBOX_NETWORK` | `none` | `none`=isolated, `bridge`=internet |

`BAWBEL_SANDBOX_IMAGE` values:

| Value | Behaviour |
|---|---|
| `default` | Hybrid: local cache → Hub pull → local build (recommended) |
| `local` | Skip Hub, always build from bundled Dockerfile |
| `<image>` | Custom image - enterprise registry or dev/test |

```bash
# Enable with Docker running
export BAWBEL_SANDBOX_ENABLED=true
bawbel scan ./my-skill.md

# Force local build (air-gapped)
export BAWBEL_SANDBOX_IMAGE=local

# Enterprise registry
export BAWBEL_SANDBOX_IMAGE=registry.company.com/bawbel/sandbox@sha256:abc
```

See [Detection Engines Guide](engines.md) for full hybrid strategy docs, diagrams, and testing guide.

---

## bawbel.yml (project config file)

Create a `bawbel.yml` in your project root to configure scans permanently:

```yaml
# bawbel.yml
version: "1"

scan:
  recursive: true
  fail_on_severity: high
  component_types:
    - skill
    - mcp
    - prompt

output:
  format: sarif
  file: bawbel-results.sarif

llm:
  enabled: false          # set true to enable Stage 2 (requires bawbel-scanner[llm])
  model: claude-haiku-4-5 # any LiteLLM model string
```

---

## Checking Available Engines

```bash
python3 -c "
try:
    import yara
    print('✓ yara-python - Stage 1b enabled')
except ImportError:
    print('✗ yara-python - install: pip install yara-python')

import subprocess
r = subprocess.run(['semgrep', '--version'], capture_output=True)
if r.returncode == 0:
    print('✓ semgrep - Stage 1c enabled')
else:
    print('✗ semgrep - install: pip install semgrep')

try:
    import litellm
    from scanner.engines.llm_engine import _resolve_model
    model = _resolve_model()
    if model:
        print(f'✓ LLM Stage 2 enabled - model={model}')
    else:
        print('✗ LLM installed but no model set - set BAWBEL_LLM_MODEL or a provider API key')
except ImportError:
    print('✗ litellm not installed - pip install "bawbel-scanner[llm]"')
"
```
