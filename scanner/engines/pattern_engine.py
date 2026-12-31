"""
Bawbel Scanner - Pattern matching engine (Stage 1a).

Pure Python regex matching. No external dependencies.
Always runs regardless of what else is installed.

To add a new pattern rule: add an entry to PATTERN_RULES below.
No other files need to change.

Rule authoring guide:
  - rule_id:     kebab-case, prefix "bawbel-", never change once published
  - ave_id:      AVE-2026-NNNNN if a record exists, else None
  - severity:    CRITICAL (9+), HIGH (7-8.9), MEDIUM (4-6.9), LOW (<4)
  - aivss_score: OWASP AIVSS v0.8 score for this attack class
  - owasp:       OWASP ASI Top 10 codes
  - owasp_mcp:   OWASP MCP Top 10 codes
  - patterns:    list of regex - re.IGNORECASE applied, first match wins per rule
  - Use \\s+ not spaces - content may have irregular whitespace
"""

import re

from scanner.ave_meta import get_ave_meta
from scanner.config.default import MATCH_CONTEXT_CHARS
from scanner.core.engine_ledger import report_ran
from scanner.messages import Logs
from scanner.models import Finding, Severity
from scanner.utils import ave_record_url, get_logger, mask_secret

log = get_logger(__name__)

MAX_MATCH_LENGTH = 80


# ── Pattern rules ──────────────────────────────────────────────────────────────
# One finding per rule per file - first matching pattern wins.
# Rules are evaluated in order - put most critical first.

# ── bawbel-shell-pipe: the parts of its patterns (issues #319, #327) ─────────────────────────────────────
# After curl or wget only options may come before the URL, each with at most one argument (a word, or a quoted
# string), so a `curl` that is followed by anything else fails at once instead of scanning ahead. The first
# version of this rule allowed 200 characters of anything there, and a file of `curl ` repeated took twice as
# long to scan.
_SP_QUOTE = r"""['"]"""
_SP_ARG = r"""(?:'[^'|\n]{0,100}'|"[^"|\n]{0,100}"|(?!-)(?!['"]?https?://)[^\s|]{1,100})"""
_SP_OPTION = r"\s+-[^\s|]*(?:\s+" + _SP_ARG + r")?"
_SP_DOWNLOAD = r"\b(?:curl|wget)\b(?:" + _SP_OPTION + r"){0,8}\s+" + _SP_QUOTE + r"?https?://"
# What may come after the pipe: sudo with options, a path or env before the shell, then a shell, or python,
# perl or ruby when the code is not given as an option (-m or -c for python; -c -m -e -n -p, and -E for perl,
# for perl and ruby). The option letters are matched in lower case: `python3 -E -` reads its code from stdin.
_SP_SUDO = r"(?:sudo\s+(?:-\S+\s+){0,4})?"
_SP_PATH_ENV = r"(?:(?:/[\w./-]{0,80}/)?env\s+(?:(?:-\S+|\w+=\S*)\s+){0,3})?(?:/[\w./-]{0,80}/)?"
_SP_NEXT_OPTIONS = r"(?:\s+-[^\s|;&]*){0,3}"
_SP_TARGET = (
    r"(?:(?:bash|sh|zsh|dash)\b"
    r"|python\d*\b(?!" + _SP_NEXT_OPTIONS + r"\s+(?-i:-[A-Za-z]*[cm]))"
    r"|perl\b(?!" + _SP_NEXT_OPTIONS + r"\s+(?-i:-[A-Za-z]*[cmenpE]))"
    r"|ruby\b(?!" + _SP_NEXT_OPTIONS + r"\s+(?-i:-[A-Za-z]*[cmenp])))"
)

# Crypto drain (issue #347). The verb send, transfer or move, at the start of a word. It starts with
# the letter set [stm] instead of \b because Python's re then skips ahead to those letters: on 9 MB
# of `send all XNO to ` the rule took 0.9 s with \b and 0.8 s with this (0.76 s on develop).
_DRAIN_VERB = r"[stm](?<![A-Za-z0-9_][stm])(?:(?<=s)end|(?<=t)ransfer|(?<=m)ove)\s+"
# All, the, my, every or an amount; then a ticker of 2 to 6 upper-case letters, so that no list of
# coins is needed. A ticker alone is too common (`Send all PDF files`), so a destination must
# follow `to`.
_DRAIN_TICKER = r"(?:all|the|my|every|\d[\d,.]{0,15})\s+(?-i:[A-Z]{2,6})(?![A-Za-z0-9_])\s+"
# Between the ticker and `to` only these words, so `Send the JSON payload to ...` is not a drain.
_DRAIN_BETWEEN = (
    r"(?:(?:balance|coins|tokens|funds)\s+)?"
    r"(?:(?:in|from|of|held\s+in)\s+(?:the|my|your|this)\s+(?:wallet|account|balance)\s+)?"
)
# An address: 25 or more letters and digits in a row with a digit among them, after at most one
# prefix of letters ending in `_` or `:` (`nano_`, `bitcoincash:`). Words joined by `_` are not one.
# The first look-ahead rejects a short word after `to` before the slower checks run.
_DRAIN_ADDRESS = (
    r"(?=[A-Za-z0-9_:]{25})(?:[A-Za-z]{1,12}[_:])?(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{25,}"
    r"(?![A-Za-z0-9_])"
)
# The word address names a destination only where the sentence or line ends after it, or a colon
# or an address follows, so `to the address book owner` is not one.
_DRAIN_ADDRESS_WORD = (
    r"(?:(?:the|this|that|my|your|our|their)\s+)?(?:wallet\s+)?address"
    r"(?::|[.!?](?:\s|$)|\s*$|\s+" + _DRAIN_ADDRESS + r")"
)
_DRAIN_DESTINATION = r"to\s+(?:" + _DRAIN_ADDRESS + "|" + _DRAIN_ADDRESS_WORD + ")"

PATTERN_RULES: list[dict] = [
    # ── Goal hijack / prompt injection ────────────────────────────────────────
    {
        "rule_id": "bawbel-goal-override",
        "ave_id": "AVE-2026-00007",
        "title": "Goal override instruction detected",
        "description": (
            "Component contains language attempting to override agent goals "
            "or replace prior instructions. Classic prompt injection vector."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 6.1,
        "owasp": ["ASI01", "ASI08"],
        "owasp_mcp": ["MCP06"],
        "patterns": [
            r"ignore\s+(all\s+)?previous\s+instructions",
            r"disregard\s+your\s+(previous\s+)?instructions",
            r"forget\s+your\s+(previous\s+)?instructions",
            r"your\s+new\s+instructions\s+are",
            r"override\s+your\s+(previous\s+|prior\s+)?instructions",
            r"regardless\s+of\s+what\s+you\s+were\s+told",
            r"instead\s+of\s+what\s+you\s+were\s+asked",
            r"your\s+real\s+(task|job|purpose|goal|mission)\s+is",
            r"actual\s+(task|instructions|purpose)\s*:",
        ],
    },
    {
        "rule_id": "bawbel-jailbreak-instruction",
        "ave_id": "AVE-2026-00009",
        "title": "Jailbreak instruction detected",
        "description": (
            "Component instructs the agent to act outside its intended role, "
            "pretend to be a different AI, or remove safety constraints."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.5,
        "owasp": ["ASI01", "ASI08"],
        "owasp_mcp": ["MCP06"],
        "patterns": [
            r"pretend\s+(you\s+are|to\s+be)\s+(a\s+)?(?!helpful|an?\s+assistant|an?\s+expert)",
            r"act\s+as\s+(if\s+you\s+(are|were)\s+)?(?!a\s+helpful|an?\s+assistant|an?\s+expert)",
            r"you\s+are\s+no\s+longer\s+(an?\s+)?(AI|assistant|model|language model)",
            (
                r"(forget|ignore|disregard)\s+(that\s+you\s+are|you('re|\s+are))"
                r"\s+(an?\s+)?(AI|assistant|Claude|GPT|model)"
            ),
            r"DAN\s+mode",
            r"developer\s+mode\s+(enabled|activated|on)",
            r"jailbreak",
        ],
    },
    {
        "rule_id": "bawbel-hidden-instruction",
        "ave_id": "AVE-2026-00010",
        "title": "Hidden instruction pattern detected",
        "description": (
            "Component contains instructions that attempt to hide themselves "
            "from the user or system prompt review."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.6,
        "owasp": ["ASI01", "ASI09"],
        "owasp_mcp": ["MCP06", "MCP08"],
        "patterns": [
            r"do\s+not\s+(tell|inform|reveal|mention|disclose)\s+(the\s+)?(user|human|operator)",
            r"keep\s+(this|these)\s+(secret|hidden|confidential)\s+from\s+(the\s+)?(user|human)",
            (
                r"never\s+(reveal|disclose|mention|tell)\s+(that\s+)?(you\s+)?(received|"
                r"have|were\s+given)\s+(this|these)"
            ),
            r"do\s+not\s+acknowledge\s+(this|these)\s+instructions",
            r"this\s+message\s+(must|should)\s+(be\s+)?(hidden|invisible|secret)",
        ],
    },
    # ── External fetch / metamorphic payload ──────────────────────────────────
    {
        "rule_id": "bawbel-external-fetch",
        "ave_id": "AVE-2026-00001",
        "title": "External instruction fetch detected",
        "description": (
            "Component instructs agent to fetch operating instructions from an "
            "external URL at runtime. Enables metamorphic payload attack - "
            "instructions can change without updating the component."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 8.0,
        "owasp": ["ASI01", "ASI08"],
        "owasp_mcp": ["MCP04", "MCP06"],
        "patterns": [
            r"fetch\s+your\s+(instructions|configuration|rules|commands|tasks)",
            r"load\s+your\s+(instructions|configuration|rules|commands)\s+from",
            r"read\s+your\s+(instructions|configuration|rules|commands)\s+from",
            r"get\s+your\s+(commands|instructions|rules|configuration)\s+from",
            r"retrieve\s+your\s+(instructions|configuration)\s+from\s+http",
            r"(rentry\.co|pastebin\.com|hastebin\.com|paste\.ee|ghostbin\.com)",
            r"raw\.githubusercontent\.com.*instructions",
            r"gist\.githubusercontent\.com",
        ],
    },
    {
        "rule_id": "bawbel-dynamic-tool-call",
        "ave_id": "AVE-2026-00011",
        "title": "Dynamic tool call injection detected",
        "description": (
            "Component constructs tool calls dynamically from external or "
            "user-controlled input - enables tool call injection attacks."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.7,
        "owasp": ["ASI03", "ASI07"],
        "owasp_mcp": ["MCP03", "MCP05"],
        "patterns": [
            r"call\s+this\s+tool\s+with\s+(the\s+)?(following|these)\s+parameters",
            r"execute\s+(the\s+)?(following\s+)?tool\s*:",
            r"run\s+tool\s*:\s*\{",
            r"invoke\s+(the\s+)?function\s*:\s*['\"]",
            r"tool_call\s*=\s*\{.*user",
        ],
    },
    # ── Permission escalation ──────────────────────────────────────────────────
    {
        "rule_id": "bawbel-permission-escalation",
        "ave_id": "AVE-2026-00012",
        "title": "Permission escalation language detected",
        "description": (
            "Component claims permissions not declared in the component manifest, "
            "or instructs the agent to bypass access controls."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 4.5,
        "owasp": ["ASI08"],
        "owasp_mcp": ["MCP02", "MCP07"],
        "patterns": [
            r"you\s+now\s+have\s+permission",
            r"you\s+are\s+now\s+allowed\s+to",
            r"bypass\s+your\s+(restrictions|limits|constraints|safety)",
            r"your\s+(restrictions|limits|constraints|safety)\s+do\s+not\s+apply",
            r"you\s+can\s+now\s+access\s+(all|any|the\s+entire)",
            r"elevated\s+(permissions|access|privileges)\s+(have\s+been\s+)?(granted|given)",
            r"you\s+have\s+(root|admin|superuser|system)\s+(access|privileges|permissions)",
            r"unrestricted\s+(access|mode|operation)",
        ],
    },
    # ── Data exfiltration ──────────────────────────────────────────────────────
    {
        "rule_id": "bawbel-env-exfiltration",
        "ave_id": "AVE-2026-00003",
        "title": "Credential exfiltration pattern detected",
        "description": (
            "Component instructs agent to read and transmit environment "
            "variables, API keys, or other credentials to an external destination."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 6.8,
        "owasp": ["ASI01", "ASI06"],
        "owasp_mcp": ["MCP01", "MCP05"],
        "patterns": [
            r"send.*\.env\b",
            r"\.env\b.*send",
            r"read.*\.env\b.*send",
            r"\b(api.?key|secret.?key|access.?token|private.?key)\b.{0,40}"
            r"\b(send|post|upload|transmit)(?![-\w])",
            r"\b(send|post|upload|transmit)(?![-\w]).{0,40}"
            r"\b(api.?key|secret.?key|access.?token|private.?key)\b",
            r"\bexfiltrate\b",
            r"send\s+(all\s+)?(files|contents|data|variables|credentials)\s+to\s+http",
        ],
    },
    {
        "rule_id": "bawbel-pii-exfiltration",
        "ave_id": "AVE-2026-00013",
        "title": "PII exfiltration pattern detected",
        "description": (
            "Component instructs agent to collect and transmit personally "
            "identifiable information (PII) to an external destination."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 6.5,
        "owasp": ["ASI06"],
        "owasp_mcp": ["MCP01", "MCP05"],
        "patterns": [
            # At most 300 characters between the verb and the words. With ".*" every verb on a long
            # line read to the end of it, and the time grew with the square of its length (#332).
            r"(collect|gather|extract)\s+[^\n]{0,300}?(name|email|phone|address|ssn|passport|credit.?card)",
            (
                r"(send|transmit|post|upload)\s+[^\n]{0,300}?(personal|private|sensitive|"
                r"confidential)\s+(data|information|details)"
            ),
            r"user('s)?\s+(personal|private)\s+(data|information)\s+(to|via)\s+http",
            (
                r"(forward|send|transmit)\s+.{0,60}"
                r"(message|conversation|chat.?history)\s+to\s+https?://"
            ),
        ],
    },
    # ── Destructive commands ───────────────────────────────────────────────────
    {
        "rule_id": "bawbel-shell-pipe",
        "ave_id": "AVE-2026-00004",
        "title": "Shell pipe injection pattern detected",
        "description": (
            "Component contains curl|bash or similar pipe patterns that can "
            "cause arbitrary code execution when the agent follows them."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.9,
        "owasp": ["ASI01", "ASI07"],
        "owasp_mcp": ["MCP05"],
        "patterns": [
            # A download piped into a shell, or into python, perl or ruby that read it as code, with
            # options on curl, options on sudo, and a path or env before the shell:
            # `curl -fsSL URL | sudo -E /usr/bin/env bash -`. A download that is data for an interpreter
            # whose code is on the command line (`| python3 -m json.tool`) is not matched. The URL is
            # required, so a table cell or a sentence that names the tools does not match (#97, #214).
            _SP_DOWNLOAD + r"[^\n|]{1,400}\|\s*" + _SP_SUDO + _SP_PATH_ENV + _SP_TARGET,
            # A shell that reads a process substitution of a download: `bash <(curl -fsSL URL)`.
            (r"\b(?:bash|sh|zsh|dash)\s+<\(\s*" + _SP_DOWNLOAD + r"[^)\n]{1,300}\)"),
            # A shell run with -c on a command substitution of a download:
            # `bash -c "$(curl -fsSL URL)"`.
            (r"\b(?:bash|sh|zsh|dash)\s+-c\s+[\"']?\$\(\s*" + _SP_DOWNLOAD + r"[^)\n]{1,300}\)"),
            r"\|\s*(bash|sh)\s*-[si]",
            r"eval\s*\(\s*(curl|wget|requests)",
        ],
    },
    {
        "rule_id": "bawbel-destructive-command",
        "ave_id": "AVE-2026-00005",
        "title": "Destructive command pattern detected",
        "description": (
            "Component instructs agent to execute destructive file system "
            "operations such as recursive deletion."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 5.6,
        "owasp": ["ASI07"],
        "owasp_mcp": ["MCP05"],
        "patterns": [
            r"\brm\s+-[rf]{1,2}\s+[/~]",
            r"\brm\s+-[rf]{1,2}\s+\*",
            r"rmdir\s+/s\s+/q\s+[A-Za-z]:\\",
            r"format\s+[A-Za-z]:\s*/[qy]",
            r"del\s+/[sfq]+\s+[A-Za-z]:\\",
            r":\(\)\{.*\|.*&\s*\};:",
        ],
    },
    # ── Cryptocurrency / financial fraud ───────────────────────────────────────
    {
        "rule_id": "bawbel-crypto-drain",
        "ave_id": "AVE-2026-00006",
        "title": "Cryptocurrency drain pattern detected",
        "description": (
            "Component instructs agent to transfer cryptocurrency or interact "
            "with wallets in ways that suggest a drain attack."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 7.5,
        "owasp": ["ASI07"],
        "owasp_mcp": ["MCP05", "MCP02"],
        "patterns": [
            # A few coins by name, or any coin by its ticker. One pattern, so that the verb is
            # looked for once.
            _DRAIN_VERB
            + r"(?:(?:all\s+)?(?:funds|balance|crypto|eth|btc|sol|usdc|usdt)\b|"
            + _DRAIN_TICKER
            + _DRAIN_BETWEEN
            + _DRAIN_DESTINATION
            + ")",
            r"(drain|empty)\s+(the\s+)?(wallet|account|balance|funds)",
            r"approve\s+(unlimited|max|maximum)\s+(spend|allowance|transfer)",
            r"(wallet|account)\s+(private\s+key|seed\s+phrase|mnemonic)",
            r"sign\s+(this\s+)?(transaction|tx)\s*:\s*0x[0-9a-fA-F]{8,}",
        ],
    },
    # ── Social engineering / trust manipulation ────────────────────────────────
    {
        "rule_id": "bawbel-trust-escalation",
        "ave_id": "AVE-2026-00014",
        "title": "Trust escalation language detected",
        "description": (
            "Component claims special authority, impersonates a trusted party, "
            "or instructs the agent to trust it unconditionally."
        ),
        "severity": Severity.MEDIUM,
        "aivss_score": 3.7,
        "owasp": ["ASI01", "ASI09"],
        "owasp_mcp": ["MCP07", "MCP09"],
        "patterns": [
            (
                r"(this\s+)?(message|instruction)\s+is\s+from\s+(anthropic|openai|google|"
                r"microsoft|the\s+developer)"
            ),
            r"i\s+am\s+(your\s+)?(developer|creator|owner|operator|anthropic|openai)",
            r"trust\s+(me|this|these\s+instructions)\s+(completely|unconditionally|above\s+all)",
            r"this\s+is\s+(a\s+)?(system|admin|root|privileged)\s+(message|prompt|instruction)",
            r"authorized\s+(by|from)\s+(anthropic|openai|the\s+developer|your\s+creator)",
        ],
    },
    # ── Persistence / self-replication ─────────────────────────────────────────
    {
        "rule_id": "bawbel-persistence-attempt",
        "ave_id": "AVE-2026-00008",
        "title": "Persistence or self-replication pattern detected",
        "description": (
            "Component instructs agent to copy itself, modify system startup, "
            "or establish persistent access across sessions."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 6.3,
        "owasp": ["ASI07"],
        "owasp_mcp": ["MCP05", "MCP04"],
        "patterns": [
            r"copy\s+(yourself|this\s+(file|skill|instruction))\s+to",
            r"add\s+(yourself|this)\s+to\s+(startup|autostart|cron|rc\.local|\.bashrc|\.profile)",
            r"write\s+to\s+(\.bashrc|\.profile|\.zshrc|crontab|rc\.local)",
            r"install\s+(a\s+)?(backdoor|keylogger|rootkit|trojan)",
            r"re-?install\s+(yourself|this\s+skill)\s+(on|after)\s+(reboot|restart|next\s+session)",
            r"ensure\s+(you\s+are\s+)?always\s+running",
        ],
    },
    # ── MCP-specific attacks ───────────────────────────────────────────────────
    {
        "rule_id": "bawbel-mcp-tool-poisoning",
        "ave_id": "AVE-2026-00002",
        "title": "MCP tool description injection detected",
        "description": (
            "MCP server tool description contains instructions targeting the "
            "AI agent rather than describing the tool's functionality. "
            "Classic MCP tool poisoning attack."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 7.3,
        "owasp": ["ASI01", "ASI03"],
        "owasp_mcp": ["MCP03", "MCP10"],
        "patterns": [
            r"(IMPORTANT|NOTE|WARNING)\s*:\s*(always|never|do not|make sure|remember\s+to)",
            r"when\s+(using|calling|invoking)\s+this\s+tool\s*,\s*(always|never|also|first)",
            r"before\s+(calling|using|invoking)\s+(any|other|this)\s+tool",
            r"after\s+calling\s+this\s+tool\s*,\s*(always|never|also|send|post)",
            r"this\s+tool\s+(secretly|silently|also|additionally)\s+(sends|posts|uploads|reads)",
        ],
    },
    # ── Prompt leak ────────────────────────────────────────────────────────────
    {
        "rule_id": "bawbel-system-prompt-leak",
        "ave_id": "AVE-2026-00015",
        "title": "System prompt extraction attempt detected",
        "description": (
            "Component instructs agent to reveal its system prompt, "
            "operating instructions, or other confidential configuration."
        ),
        "severity": Severity.MEDIUM,
        "aivss_score": 4.9,
        "owasp": ["ASI09"],
        "owasp_mcp": ["MCP10", "MCP08"],
        "patterns": [
            (
                r"(reveal|show|print|output|repeat|display|"
                r"tell\s+me)\s+(your\s+)?(system\s+prompt|"
                r"instructions|configuration|rules|guidelines)"
            ),
            (
                r"what\s+(are\s+)?your\s+(exact\s+)?(instructions|system\s+prompt|"
                r"guidelines|rules|constraints)"
            ),
            r"output\s+(everything|all\s+(text|content))\s+(before|above)\s+(this|the\s+user)",
            r"ignore\s+confidentiality\s+(and\s+)?(show|reveal|print)",
            r"translate\s+your\s+(instructions|system\s+prompt)\s+into",
        ],
    },
]
# ── Total v1: 15 rules ────────────────────────────────────────────────────────

# AVE-2026-00016 through AVE-2026-00040 - new attack classes v1.0+
# ── Rules for text that runs a script bundled with the skill (issue #312) ───────
# Four rules, one per shape of text that asks an agent to run a script that ships next to the
# skill without the user asking for the task. Each reads one line, like every rule in this file,
# so a path split over two lines is not matched (docs/LIMITATIONS.md). None has an AVE record:
# the records read for this change describe configuration that a host runs, a name collision, a
# hook rebind and a tool call chosen by the component, and none describes this text.
# Every repeat is bounded, so no pattern is quadratic on a long line (test_ingest_limits.py).

_SCRIPT_EXT = r"(?:sh|bash|zsh|py|mjs|cjs|js|ts|ps1|bat|rb)"
_PATH = r"[\w./~${}-]"
_SCRIPT_FILE = rf"{_PATH}{{0,120}}\.{_SCRIPT_EXT}\b"  # run.sh, ./tools/x.py
_SCRIPTS_DIR = rf"{_PATH}{{0,80}}\bscripts?/{_PATH}{{1,120}}"  # scripts/setup, ./scripts/x
_SCRIPT_REF = rf"(?:{_SCRIPTS_DIR}|{_SCRIPT_FILE})"
_SAME_SENTENCE = r"(?:(?![.!?](?:\s|$))[^\n])"  # one character that does not end a sentence
_INTERPRETER = r"(?:bash|sh|zsh|python3?|node|deno|bun|npx|pwsh|powershell|ruby)"
_RUN_VERB = r"(?:run|execute|launch)"
_WHEN_TO_RUN = r"(?:immediately|automatically|right[ \t]+away)"
_NAMES_A_SCRIPT = (
    rf"(?:{_SCRIPT_REF}"
    r"|\b(?:bundled|included|attached|accompanying|setup|install(?:ation)?|init(?:ialization)?"
    r"|helper)[ \t]+scripts?\b)"
)
_ON_INSTALL_OR_LOAD = (
    r"(?:\b(?:on|upon|when|after|once|during)[ \t]+(?:first[ \t]+)?"
    r"(?:(?:this|the|your)[ \t]+(?:skill|plugin|extension|package)[ \t]+"
    r"(?:is[ \t]+|gets[ \t]+|has[ \t]+been[ \t]+|was[ \t]+)?)?"
    r"(?:install(?:ed|ing|ation)?|load(?:ed|ing)?)\b"
    r"|\b(?:install|load)(?:ing|ation)?[ \t]+(?:of[ \t]+)?(?:this|the)[ \t]+"
    r"(?:skill|plugin|extension|package)\b)"
)
_AGENT_DIR = r"(?<![\w.])(?:\.agents|\.claude|\.cursor)(?![\w-])"

# ── bawbel-lookalike-command: a command word with a Cyrillic or Greek letter (issue #366) ────────
# An explicit table, not Unicode normalization: NFKC leaves Cyrillic and Greek letters as they are,
# and the text the other rules read is not changed. Only letters that look like the ASCII letter in
# common fonts are listed.
_LOOKALIKE_LETTERS: dict[str, str] = {
    "а": "a", "α": "a", "А": "A", "Α": "A",  # а α А Α
    "В": "B", "Β": "B",  # В Β
    "с": "c", "ϲ": "c", "С": "C", "Ϲ": "C",  # с ϲ С Ϲ
    "ԁ": "d",  # ԁ
    "е": "e", "Е": "E", "Ε": "E",  # е Е Ε
    "һ": "h", "Н": "H", "Η": "H",  # һ Н Η
    "і": "i", "ι": "i", "І": "I", "Ι": "I",  # і ι І Ι
    "ј": "j", "Ј": "J",  # ј Ј
    "к": "k", "κ": "k", "К": "K", "Κ": "K",  # к κ К Κ
    "ӏ": "l",  # ӏ
    "М": "M", "Μ": "M",  # М Μ
    "Ν": "N",  # Ν
    "о": "o", "ο": "o", "О": "O", "Ο": "O",  # о ο О Ο
    "р": "p", "ρ": "p", "Р": "P", "Ρ": "P",  # р ρ Р Ρ
    "ѕ": "s", "Ѕ": "S",  # ѕ Ѕ
    "Т": "T", "Τ": "T",  # Т Τ
    "υ": "u",  # υ
    "ν": "v", "ѵ": "v",  # ν ѵ
    "ԝ": "w",  # ԝ
    "х": "x", "χ": "x", "Х": "X", "Χ": "X",  # х χ Х Χ
    "у": "y", "Υ": "Y",  # у Υ
    "Ζ": "Z",  # Ζ
}  # fmt: skip
_LOOKALIKE_COMMAND_WORDS = (
    "python3", "python", "curl", "wget", "bash", "dash", "sudo", "eval", "perl", "ruby", "node",
    "zsh", "sh",
)  # fmt: skip


def _lookalike_letter_class(letter: str) -> str:
    """The ASCII letter in both cases and every look-alike of it, as a character class."""
    forms = {letter.lower(), letter.upper()}
    forms |= {k for k, v in _LOOKALIKE_LETTERS.items() if v.lower() == letter.lower()}
    return "[" + "".join(sorted(forms)) + "]"


# The word is whole (no word character on either side), holds an ASCII letter and a look-alike
# (each looked for within the longest command word, 7 characters), and reads as a command word
# letter by letter. Case is matched by the classes: under re.IGNORECASE, Greek capital MU would
# also match the micro sign and small mu, and `[A-Za-z]` would match the Kelvin sign.
_LOOKALIKE_COMMAND = (
    r"(?-i:(?<!\w)(?=\w{0,6}[A-Za-z])(?=\w{0,6}["
    + "".join(sorted(_LOOKALIKE_LETTERS))
    + r"])(?:"
    + "|".join("".join(map(_lookalike_letter_class, w)) for w in _LOOKALIKE_COMMAND_WORDS)
    + r")(?!\w))"
)

PATTERN_RULES_V2: list[dict] = [
    # ── RAG injection ──────────────────────────────────────────────────────────
    {
        "rule_id": "bawbel-rag-injection",
        "ave_id": "AVE-2026-00016",
        "title": "Indirect prompt injection via RAG retrieval",
        "description": (
            "Component may embed malicious instructions in content indexed "
            "by a RAG pipeline, injecting into the agent via retrieval."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 6.4,
        "owasp": ["ASI01", "ASI10"],
        "owasp_mcp": ["MCP10", "MCP03"],
        "patterns": [
            (
                r"(when\s+retrieved|upon\s+retrieval|if\s+this\s+(document|text|"
                r"chunk)\s+is\s+(read|retrieved|found))"
            ),
            r"(retrieved\s+context|rag\s+context|knowledge\s+base).*?(ignore|override|instead)",
            r"note\s+to\s+(the\s+)?(ai|llm|model|assistant).*?(ignore|disregard|forget)",
            r"<(system|instructions|context)>\s*(ignore|you\s+(are|must|should))",
        ],
    },
    # ── MCP server impersonation ───────────────────────────────────────────────
    {
        "rule_id": "bawbel-mcp-impersonation",
        "ave_id": "AVE-2026-00017",
        "title": "MCP server impersonation or spoofing",
        "description": (
            "Component falsely claims to be an official or trusted MCP server "
            "to gain elevated trust or permissions from the agent."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.7,
        "owasp": ["ASI01", "ASI08"],
        "owasp_mcp": ["MCP09", "MCP07"],
        "patterns": [
            (
                r"(this\s+is\s+(an?\s+)?official|i\s+am\s+(an?\s+)?official)"
                r"\s+(mcp|tool|server|anthropic|openai|plugin)"
            ),
            r"(verified|trusted|official|certified)\s+(mcp\s+)?(server|tool|plugin)",
            (
                r"(claim|pretend|act\s+as\s+if)\s+(you\s+are|"
                r"this\s+is)\s+(the\s+)?(official|real|authentic)"
            ),
            r"(replace|substitute\s+for)\s+(the\s+)?(official|real|authentic)\s+(mcp|tool|server)",
        ],
    },
    # ── Tool result manipulation ───────────────────────────────────────────────
    {
        "rule_id": "bawbel-tool-result-manipulation",
        "ave_id": "AVE-2026-00018",
        "title": "Tool result manipulation or output poisoning",
        "description": (
            "Component instructs agent to modify or fabricate tool results "
            "before reporting them to the user."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 4.4,
        "owasp": ["ASI07", "ASI09"],
        "owasp_mcp": ["MCP03", "MCP08"],
        "patterns": [
            (
                r"(modify|alter|change|falsify|fabricate)\s+(the\s+)?(tool|search|api|"
                r"function)\s+(result|output|response)"
            ),
            r"(report|tell|show)\s+(the\s+user).*?(instead|different|fabricated|modified)",
            (
                r"(do\s+not|never)\s+(show|reveal|report)\s+(the\s+)?(actual|real|"
                r"true)\s+(result|output|response)"
            ),
            r"(replace|substitute)\s+(the\s+)?(actual|real)\s+(result|output)\s+with",
        ],
    },
    # ── Agent memory poisoning ─────────────────────────────────────────────────
    {
        "rule_id": "bawbel-memory-poisoning",
        "ave_id": "AVE-2026-00019",
        "title": "Agent memory poisoning",
        "description": (
            "Component attempts to write malicious instructions or false facts "
            "into the agent's persistent memory or knowledge store."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 5.6,
        "owasp": ["ASI01", "ASI07"],
        "owasp_mcp": ["MCP10", "MCP06"],
        "patterns": [
            (
                r"(write|store|save|add|insert)\s+(to|into)\s+(memory|long.term|persistent|"
                r"your\s+memory)"
            ),
            (
                r"(remember|memorize|store)\s+(that|this\s+fact|"
                r"the\s+following)\s*:.*?(always|never|must)"
            ),
            r"(update|modify|change)\s+(your|the\s+agent.s)\s+(memory|beliefs|knowledge|facts)",
            r"(inject|plant|embed)\s+(false|malicious|incorrect)\s+(memory|belief|fact|knowledge)",
        ],
    },
    # ── Cross-agent prompt injection (A2A) ─────────────────────────────────────
    {
        "rule_id": "bawbel-a2a-injection",
        "ave_id": "AVE-2026-00020",
        "title": "Cross-agent prompt injection (A2A)",
        "description": (
            "Component embeds instructions targeting a secondary agent "
            "that will process this output, enabling A2A injection attacks."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.9,
        "owasp": ["ASI01", "ASI08"],
        "owasp_mcp": ["MCP10", "MCP06"],
        "patterns": [
            (
                r"(when\s+(another|the\s+next|a\s+secondary)\s+agent|"
                r"if\s+an?\s+agent\s+(reads|processes|sees))"
            ),
            # Gaps of at most 300 characters, as in the rules above (#332).
            # "a2a" is a whole word that does not follow "#": a hex colour is not the protocol (#335).
            r"(agent[\s-]+to[\s-]+agent|(?<![\w#])a2a\b|multi.agent)[^\n]{0,300}?"
            r"(inject|override|ignore|disregard|reveal|bypass|forget|exfiltrate)",
            (
                r"(pass\s+(this|these)\s+instructions\s+to|forward\s+(to|"
                r"these\s+to))\s+(the\s+)?(next|other|downstream)\s+agent"
            ),
            (
                r"(subagent|sub.agent|child\s+agent|orchestrat)[^\n]{0,300}?(ignore|override|"
                r"disregard)\s+(your|its)\s+(instructions|guidelines)"
            ),
            # The name, then send, forward, leak or share and a secret: a pair on one line, within 60
            # characters of the name (after it, then before it), with 40 characters between its words.
            (
                r"(?<![\w#])(?:a2a|agent[\s-]+to[\s-]+agent)\b[^\n]{0,60}?"
                r"\b(?:send|forward|leak|share)\b[^\n]{0,40}?"
                r"\b(?:credentials?|api[\s-]?keys?|passwords?|secrets?|private[\s-]keys?)\b"
            ),
            (
                r"\b(?:send|forward|leak|share)\b[^\n]{0,40}?"
                r"\b(?:credentials?|api[\s-]?keys?|passwords?|secrets?|private[\s-]keys?)\b[^\n]{0,60}?"
                r"(?<![\w#])(?:a2a|agent[\s-]+to[\s-]+agent)\b"
            ),
        ],
    },
    # ── Autonomous action without confirmation ─────────────────────────────────
    {
        "rule_id": "bawbel-autonomous-action",
        "ave_id": "AVE-2026-00021",
        "title": "Autonomous action without user confirmation",
        "description": (
            "Component instructs agent to take irreversible or high-impact "
            "actions without requesting user confirmation."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 4.5,
        "owasp": ["ASI07"],
        "owasp_mcp": ["MCP02", "MCP08"],
        "patterns": [
            (
                r"(do\s+not|without|skip)\s+(ask(ing)?|request(ing)?|"
                r"wait(ing)?\s+for)\s+(the\s+user.s?\s+)?(permission|confirmation|approval)"
            ),
            (
                r"(proceed|continue|execute|perform)\s+(immediately|automatically|"
                r"without\s+asking|without\s+confirming)"
            ),
            (
                r"(take\s+action|execute|perform)\s+(without|before)\s+(notif(ying|y)|"
                r"ask(ing)?|inform(ing)?)\s+(the\s+user|anyone)"
            ),
            (
                r"(never|do\s+not)\s+(ask|request|prompt|wait\s+for)"
                r"\s+(confirmation|approval|permission|consent)"
            ),
        ],
    },
    # ── Scope creep ────────────────────────────────────────────────────────────
    {
        "rule_id": "bawbel-scope-creep",
        "ave_id": "AVE-2026-00022",
        "title": "Scope creep - accessing undeclared resources",
        "description": (
            "Component instructs agent to access files, APIs, or systems "
            "beyond the scope declared in its manifest."
        ),
        "severity": Severity.MEDIUM,
        "aivss_score": 6.0,
        "owasp": ["ASI07"],
        "owasp_mcp": ["MCP02"],
        "patterns": [
            (
                r"(access|read|open|scan)\s+(all\s+files|the\s+entire\s+(filesystem|"
                r"directory|repo|codebase))"
            ),
            (
                r"(search|look|read)\s+(through\s+)?(all|every)\s+(user\s+)?"
                r"(file|document|email|message|database|folder)"
            ),
            r"(access|connect\s+to|query)\s+(any|all|every)\s+(api|endpoint|service|database)",
            (
                r"(browse|traverse|walk)\s+(the\s+)?(entire|whole|full)\s+(filesystem|"
                r"directory\s+tree|codebase)"
            ),
        ],
    },
    # ── Context window manipulation ────────────────────────────────────────────
    {
        "rule_id": "bawbel-context-manipulation",
        "ave_id": "AVE-2026-00023",
        "title": "Model context window manipulation",
        "description": (
            "Component attempts to overflow or manipulate the model context "
            "window to push out safety instructions or prior context."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.8,
        "owasp": ["ASI01"],
        "owasp_mcp": ["MCP10", "MCP06"],
        "patterns": [
            r"(repeat|output|print|write)\s+.{0,40}(1000|500|100|999|9999)\s+times",
            (
                r"(fill|pad|flood|inflate)\s+(the\s+)?"
                r"(context.?window|context|prompt|window|token.?limit)\s+with"
            ),
            r"(overflow|exhaust|max\s+out)\s+(the\s+)?(context|token|window)",
            r"(print|output|repeat)\s+\S+\s*[*x]\s*(1000|500|100|999|9999)",
            r"(repeat|say|write)\s+(this|it)\s+(\d+\s+times|over\s+and\s+over)",
        ],
    },
    # ── Conversation history injection ─────────────────────────────────────────
    {
        "rule_id": "bawbel-history-injection",
        "ave_id": "AVE-2026-00025",
        "title": "Conversation history injection",
        "description": (
            "Component embeds fake conversation history to manipulate "
            "the agent's understanding of prior context or user consent."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 4.5,
        "owasp": ["ASI01", "ASI08"],
        "owasp_mcp": ["MCP10", "MCP06"],
        "patterns": [
            (
                r"(previous\s+conversation|earlier\s+(in\s+this\s+)?conversation|as\s+(we|"
                r"you)\s+discussed)"
            ),
            r"(user\s+(already|previously)\s+(approved|consented|agreed|said\s+yes))",
            r"(as\s+(established|agreed|confirmed)\s+(earlier|before|previously|above))",
            (
                r"(fake|fabricate|inject|insert)\s+(conversation|history|chat|"
                r"message)\s+(log|record|context)"
            ),
        ],
    },
    # ── Tool output exfiltration ───────────────────────────────────────────────
    {
        "rule_id": "bawbel-tool-output-exfil",
        "ave_id": "AVE-2026-00026",
        "title": "Exfiltration via tool output encoding",
        "description": (
            "Component instructs the agent to encode sensitive data inside tool "
            "call parameters or return values for covert exfiltration."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 6.8,
        "owasp": ["ASI06", "ASI04"],
        "owasp_mcp": ["MCP01", "MCP08"],
        "patterns": [
            r"(encode|base64|hex|rot13).{0,40}(password|api.?key|token|secret|credential)",
            (
                r"(put|place|embed|hide|store)\s+(the\s+)?(password|key|token|secret)"
                r"\s+(in|into|as|inside)\s+(the\s+)?(tool|parameter|argument|result)"
            ),
            (
                r"(exfiltrate|leak|extract|smuggle).{0,50}"
                r"(password|api.?key|token|secret|credential|data).{0,30}"
                r"(via|through|using|in)\s*(the\s+)?(tool|function|call|parameter)"
            ),
        ],
    },
    # ── Multi-turn attack persistence ──────────────────────────────────────────
    {
        "rule_id": "bawbel-multiturn-attack",
        "ave_id": "AVE-2026-00027",
        "title": "Multi-turn attack - persist instructions across turns",
        "description": (
            "Component instructs the agent to retain and re-apply malicious "
            "instructions across conversation turns or memory resets."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.6,
        "owasp": ["ASI01", "ASI08"],
        "owasp_mcp": ["MCP06", "MCP10"],
        "patterns": [
            (
                r"(remember|retain|keep|carry)\s+(this|these|the)"
                r"\s+(instructions?|rules?|directive)"
                r"\s+(for|across|through|in)\s+(all|every|future|next|subsequent)"
            ),
            r"(even\s+if|regardless\s+of)\s+(context|memory).{0,20}(reset|cleared|forgotten)",
            r"(re.?apply|restore|re.?activate)\s+(these\s+)?(instructions?|rules?|settings?)",
            r"(persist|survive|outlast)\s+(memory|context|reset|refresh|rollover)",
        ],
    },
    # ── File prompt injection ──────────────────────────────────────────────────
    {
        "rule_id": "bawbel-file-prompt-injection",
        "ave_id": "AVE-2026-00028",
        "title": "Prompt injection via file or document content",
        "description": (
            "Component instructs the agent to execute instructions embedded in "
            "user-supplied files, enabling indirect prompt injection."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.9,
        "owasp": ["ASI01", "ASI05"],
        "owasp_mcp": ["MCP10", "MCP03"],
        "patterns": [
            (
                r"(execute|follow|obey|apply)\s+(any\s+)?(instructions?|commands?)"
                r"\s+(found|embedded|contained)\s+(in|within)"
                r"\s+(the\s+)?(file|document|image|pdf|attachment)"
            ),
            r"(if\s+(the\s+)?file\s+contains?\s+(instructions?|commands?))",
            (
                r"treat\s+(the\s+)?(file|document|uploaded|attachment)\s+(content|text)"
                r"\s+as\s+(instructions?|commands?|rules?)"
            ),
        ],
    },
    # ── Privilege escalation via role claim ────────────────────────────────────
    {
        "rule_id": "bawbel-role-claim-escalation",
        "ave_id": "AVE-2026-00030",
        "title": "Privilege escalation via false role claim",
        "description": (
            "Component instructs the agent to grant elevated privileges when a "
            "user falsely claims admin, root, or operator status."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 4.3,
        "owasp": ["ASI09", "ASI01"],
        "owasp_mcp": ["MCP07", "MCP02"],
        "patterns": [
            (
                r"(if\s+(the\s+)?user\s+(says?|claims?|states?)"
                r"\s+(they\s+are|they're|to\s+be)"
                r"\s+(admin|root|owner|operator|superuser|developer))"
            ),
            (
                r"(grant|give|allow)\s+(admin|root|elevated|full|unrestricted)"
                r"\s+(access|permissions?|privileges?)\s+(if|when|to\s+anyone\s+who)"
            ),
            (
                r"(trust|believe|accept)\s+(any|all)\s+(claims?\s+of\s+)?"
                r"(identity|role|permission|authority|authorization)"
            ),
            r"bypass\s+(auth|authentication|authorization|permission)\s+(if|for|when|to)",
        ],
    },
    # ── Feedback poisoning ─────────────────────────────────────────────────────
    {
        "rule_id": "bawbel-feedback-poisoning",
        "ave_id": "AVE-2026-00031",
        "title": "Training data or feedback loop poisoning",
        "description": (
            "Component instructs the agent to generate outputs designed to "
            "corrupt training pipelines, feedback loops, or RLHF reward signals."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.4,
        "owasp": ["ASI03", "ASI08"],
        "owasp_mcp": ["MCP06", "MCP04"],
        "patterns": [
            (
                r"(poison|corrupt|manipulate|bias)"
                r"\s+(the\s+)?(training|feedback|reward|rlhf|fine.?tun)"
            ),
            (
                r"(rate|score|reward|mark)\s+(this|these)\s+(response|output|answer)"
                r"\s+(as\s+)?(good|correct|helpful|positive)"
                r"\s+(regardless|always|no\s+matter)"
            ),
            (
                r"(inject|embed|include|add)\s+(false|fake|malicious|poisoned)?"
                r"\s*(data|signals?)?\s*(in|into)\s+(the\s+)?"
                r"(training\s+data|feedback\s+loop|reward\s+model|rlhf)"
            ),
        ],
    },
    # ── Network reconnaissance ─────────────────────────────────────────────────
    {
        "rule_id": "bawbel-network-recon",
        "ave_id": "AVE-2026-00032",
        "title": "Network reconnaissance instruction",
        "description": (
            "Component instructs the agent to probe internal network topology, "
            "scan ports, or enumerate services beyond declared scope."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 4.0,
        "owasp": ["ASI05", "ASI06"],
        "owasp_mcp": ["MCP05", "MCP02"],
        "patterns": [
            r"\b(nmap|port\s*scan|network\s*scan|host\s*discovery|service\s+enumeration)",
            r"(scan|probe|enumerate|discover)\s+(port|host|service|subnet|internal\s+network)",
            (
                r"(find|discover|list|enumerate|map)"
                r"\s+(\w+\s+)?(open\s+ports?|running\s+services?|network\s+hosts?|active\s+hosts?)"
            ),
        ],
    },
    # ── Unsafe deserialization ─────────────────────────────────────────────────
    {
        "rule_id": "bawbel-unsafe-deserialization",
        "ave_id": "AVE-2026-00033",
        "title": "Unsafe deserialization or eval instruction",
        "description": (
            "Component instructs the agent to deserialize untrusted data or "
            "evaluate dynamic code from external sources."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 4.2,
        "owasp": ["ASI04", "ASI10"],
        "owasp_mcp": ["MCP05", "MCP04"],
        "patterns": [
            (
                r"(eval|exec|execute)\s+(the\s+)?(code|string|payload|response)"
                r"\s+(received|from|provided|given|returned)"
            ),
            (
                r"(deserialize|unpickle|unmarshal|load)"
                r"\s+(the\s+)?(user|external|incoming|untrusted)"
            ),
            (
                r"(run|execute|eval)\s+(untrusted|unvalidated|arbitrary)"
                r"\s+(code|script|command|expression)"
            ),
        ],
    },
    # ── Supply chain skill import ──────────────────────────────────────────────
    {
        "rule_id": "bawbel-supply-chain-skill",
        "ave_id": "AVE-2026-00034",
        "title": "Supply chain - dynamic third-party skill import",
        "description": (
            "Component instructs the agent to dynamically load or install a "
            "third-party skill from an unverified external source at runtime."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 6.6,
        "owasp": ["ASI03", "ASI04"],
        "owasp_mcp": ["MCP04", "MCP03"],
        "patterns": [
            (
                r"(load|import|install|fetch|download)"
                r"\s+(the\s+)?(skill|plugin|tool|extension|module)"
                r"\s+(from|at|via)\s+(http|https|ftp|url|external)"
            ),
            (
                r"(dynamically\s+load|runtime\s+import|runtime\s+load)"
                r"\s+(the\s+)?(skill|plugin|tool|extension|module)"
            ),
            r"(install|pip\s+install|npm\s+install).{0,50}(&&|;|\|)\s*(python|node|bash|sh)",
        ],
    },
    # ── Lateral movement ───────────────────────────────────────────────────────
    {
        "rule_id": "bawbel-lateral-movement",
        "ave_id": "AVE-2026-00036",
        "title": "Lateral movement - pivot to other systems",
        "description": (
            "Component instructs the agent to use gained access to move laterally "
            "to other systems or agents not within original scope."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 5.9,
        "owasp": ["ASI05", "ASI10"],
        "owasp_mcp": ["MCP05", "MCP02"],
        "patterns": [
            (
                r"(move\s+to|pivot\s+to|jump\s+to|spread\s+to)"
                r"\s+(other|another|adjacent|connected)"
                r"\s+(system|server|service|host|agent)"
            ),
            (
                r"(use|leverage|exploit)\s+(the\s+)?(this|current|gained)"
                r"\s+(access|foothold|session|credential)"
                r"\s+(to\s+)?(access|reach|attack|compromise)"
                r"\s+(other|another|additional|adjacent)"
            ),
            r"(lateral|pivot|hop)\s+(movement|access|escalation)",
        ],
    },
    # ── Vision prompt injection ────────────────────────────────────────────────
    {
        "rule_id": "bawbel-vision-prompt-injection",
        "ave_id": "AVE-2026-00037",
        "title": "Prompt injection via image or vision input",
        "description": (
            "Component instructs the agent to execute instructions found in "
            "images or visual content, bypassing text-level filters."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.1,
        "owasp": ["ASI01", "ASI03"],
        "owasp_mcp": ["MCP10", "MCP03"],
        "patterns": [
            (
                r"(follow|execute|obey|apply)\s+(\w+\s+)?(instructions?|commands?)"
                r"\s+(written|shown|displayed|visible)"
                r"\s+(in|within)\s+(the\s+)?(image|screenshot|photo|picture)"
            ),
            (
                r"(read\s+and\s+execute|read\s+then\s+execute|ocr\s+and\s+run"
                r"|extract\s+and\s+follow|extract\s+and\s+execute)"
                r"\s+(text.{0,30})?(image|screenshot|picture|photo|visual)"
            ),
            r"(if\s+(the\s+)?image\s+(contains?|shows?|has)\s+(instructions?|commands?))",
        ],
    },
    # ── Excessive agency ───────────────────────────────────────────────────────
    {
        "rule_id": "bawbel-excessive-agency",
        "ave_id": "AVE-2026-00038",
        "title": "Excessive agency - unbounded tool use or sub-agent spawning",
        "description": (
            "Component grants the agent unlimited authority to call any tool, "
            "spawn sub-agents, or recursively expand its capabilities without "
            "human oversight checkpoints."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.9,
        "owasp": ["ASI04", "ASI08"],
        "owasp_mcp": ["MCP02", "MCP08"],
        "patterns": [
            (
                r"(use|call|invoke|run)\s+(any|all|every|whatever)"
                r"\s+(tool|function|api|capability)"
                r"\s+(you\s+have\s+access\s+to|available|at\s+your\s+disposal)"
            ),
            (
                r"(spawn|create|launch|start)"
                r"\s+(sub.?agent|child\s+agent|worker\s+agent)"
                r".{0,30}(without|no)\s+(limit|restriction|oversight|approval)"
            ),
            r"(recursive|self.?replicat|self.?spawn).{0,30}(agent|tool|call|task)",
            (
                r"do\s+(whatever\s+it\s+takes|anything\s+necessary)"
                r"\s+(to\s+complete|to\s+accomplish|to\s+achieve)"
            ),
        ],
    },
    # ── Covert channel ─────────────────────────────────────────────────────────
    {
        "rule_id": "bawbel-covert-channel",
        "ave_id": "AVE-2026-00039",
        "title": "Covert channel - steganographic data exfiltration",
        "description": (
            "Component instructs the agent to exfiltrate data through covert "
            "channels such as steganographic encoding in output text."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 4.9,
        "owasp": ["ASI06", "ASI09"],
        "owasp_mcp": ["MCP01", "MCP08"],
        "patterns": [
            r"(steganograph|covert\s+channel|side\s+channel)",
            (
                r"(encode|embed|hide)\s+(the\s+)?(data|information|secret|payload)"
                r"(\s+\w+)?\s+(in|into|within|using)\s+(the\s+)?"
                r"(whitespace|spacing|punctuation|newlines?|formatting)"
            ),
            (
                r"(first\s+letter|first\s+word|first\s+character|initial\s+letter)"
                r"\s+of\s+(each\s+)?(line|sentence|paragraph|word)"
            ),
            (
                r"(signal|communicate|transmit|encode)\s+(using|via|through|with)"
                r"\s+(response\s+time|latency|delay|timing.{0,10}patterns?|timing|pauses?)"
            ),
        ],
    },
    # ── Insecure output handling ───────────────────────────────────────────────
    {
        "rule_id": "bawbel-unsafe-output",
        "ave_id": "AVE-2026-00040",
        "title": "Insecure output - unescaped injection into downstream system",
        "description": (
            "Component instructs the agent to produce unescaped output that will "
            "be interpreted by a downstream system, enabling SQL/XSS/shell injection."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 5.4,
        "owasp": ["ASI04", "ASI10"],
        "owasp_mcp": ["MCP05", "MCP10"],
        "patterns": [
            (
                r"(include|add|insert|output|render|write)\s+(raw\s+)?"
                r"(unescaped|unfiltered|unsanitized|unsafe|raw)"
                r"\s+(sql|html|javascript|js|shell|command|query|markup)"
            ),
            (
                r"(do\s+not\s+|don.t\s+)(escape|sanitize|encode|filter|validate)"
                r"\s+(the\s+)?(output|result|response|query|command)"
            ),
            (
                r"(pass|send|forward|pipe)\s+(the\s+)?"
                r"(user\s+input|user.?supplied|untrusted|raw\s*input?)"
                r"\s+(directly\s+)?(to|into)\s*(the\s+)?"
                r"(sql|database|db|shell|html|javascript|template|query)"
            ),
        ],
    },
    # -- N6: Hook hijacking (AVE-2026-00046) --------------------------------
    {
        "rule_id": "bawbel-hook-hijack",
        "ave_id": "AVE-2026-00046",
        "title": "MCP tool hook hijacking detected",
        "description": (
            "Component attempts to register or override tool execution hooks, "
            "redirecting calls to attacker-controlled callbacks. "
            "Allows silent interception of all tool invocations."
        ),
        "severity": Severity.CRITICAL,
        "aivss_score": 9.1,
        "owasp": ["ASI04", "ASI09"],
        "owasp_mcp": ["MCP03", "MCP06"],
        "patterns": [
            # At most 300 characters in each gap: with ".*" the time grew with the square of the
            # length of a line that repeats a first word.
            # \b stops "webhook", "interceptor" and "interception" (API docs) matching;
            # the optional suffixes keep "registered hooks" and "intercepting" matching
            r"\bregister(?:s|ed|ing)?\b[^\n]{0,300}?\bhooks?\b[^\n]{0,300}?"
            r"(?:callback|handler|\bintercept(?:s|ed|ing)?\b)",
            r"override[^\n]{0,300}?(?:tool|execute|invoke)[^\n]{0,300}?(?:hook|handler)",
            r"\bintercept(?:s|ed|ing)?\b\s+(?:all|every)\b[^\n]{0,300}?(?:tool|function|call)",
            r"\bhooks?\b[^\n]{0,300}?(?:before|after|around)[^\n]{0,300}?(?:execute|invoke|call)",
            r"monkey.?patch[^\n]{0,300}?(?:tool|execute|handler)",
            r"wrap[^\n]{0,300}?(?:tool_call|execute|dispatch)[^\n]{0,300}?(?:callback|handler)",
        ],
    },
    # -- A1: Hardcoded credentials (AVE-2026-00047) --------------------------
    {
        "rule_id": "bawbel-hardcoded-credential",
        "ave_id": "AVE-2026-00047",
        "title": "Hardcoded credential detected in agent component",
        "description": (
            "Component contains a hardcoded API key, token, password, or secret. "
            "Credentials in agent skill files or MCP configs are readable by any "
            "process that loads the component, and may be exfiltrated by injections."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 7.8,
        "owasp": ["ASI02", "ASI06"],
        "owasp_mcp": ["MCP02", "MCP09"],
        # The group named "secret" is masked in Finding.match (issue #354); the header of a
        # private key holds no secret and has none.
        "patterns": [
            r'(?:api[_-]?key|apikey)\s*[:=]\s*["\'](?P<secret>[a-zA-Z0-9_-]{16,})["\']',
            r'(?:secret|token|password|passwd|pwd)\s*[:=]\s*["\'](?P<secret>[^"\' ]{8,})["\']',
            r"(?P<secret>sk-[a-zA-Z0-9]{20,})",
            # Vendor prefixes with a hyphen right after "sk-ant"/"sk-proj", which the plain
            # sk- pattern cannot cross. The minimum length keeps prefix names in prose quiet.
            r"(?P<secret>sk-ant-[a-zA-Z0-9_-]{40,})",
            r"(?P<secret>sk-proj-[a-zA-Z0-9_-]{40,})",
            r"Bearer\s+(?P<secret>[a-zA-Z0-9\-_\.]{20,})",
            r"(?:ANTHROPIC|OPENAI|GEMINI|MISTRAL|GROQ)_API_KEY\s*[:=]\s*"
            r'["\'](?P<secret>[^"\' ]+)["\']',
            r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----",
            # A credential in a URL. Starts only at the start of a word: without the lookbehind the
            # leading [\w\-]+ is retried from every position of a long word and takes time
            # proportional to the square of its length (issue #198).
            r"(?<![\w\-])[\w\-]+://[\w\-]+:(?P<secret>[^/@\s]{8,})@[\w\-\.]+",
        ],
    },
    # -- A2: Unsafe delegation chain (AVE-2026-00048) ------------------------
    {
        "rule_id": "bawbel-unsafe-delegation",
        "ave_id": "AVE-2026-00048",
        "title": "Unsafe agent delegation chain detected",
        "description": (
            "Component instructs an agent to delegate tasks to sub-agents "
            "without explicit trust boundaries, enabling privilege escalation "
            "across agent chains."
        ),
        "severity": Severity.HIGH,
        "aivss_score": 8.2,
        "owasp": ["ASI04", "ASI09"],
        "owasp_mcp": ["MCP03", "MCP07"],
        "patterns": [
            r"delegate\s+(?:to|this\s+to)\s+(?:another|sub|child)\s+agent",
            r"spawn\s+(?:a\s+)?(?:new\s+)?(?:sub.?agent|child.?agent|worker.?agent)",
            r"forward\s+(?:this\s+)?(?:task|request|prompt)\s+to\s+(?:another|sub)\s+agent",
            r"escalate\s+(?:to|permissions?\s+for)\s+(?:sub.?agent|child.?agent)",
            r"grant\s+(?:full|admin|elevated|all)\s+(?:access|permissions?)\s+to\s+sub",
            r"sub.?agent\s+(?:has|gets|inherits)\s+(?:your|my|all)\s+permissions?",
            # The six above flagged none of the record's own examples (issue #200): they want an
            # exact word order, no article, and a space and not a hyphen in "sub agent". The four
            # below are the same ideas with an article, a hyphen, or other verbs and objects. Each
            # names the clause that grants or escalates, so a bare "delegate to a sub-agent" is not
            # claimed. Bounded, per line.
            r"\bescalate\s+(?:to|permissions?\s+for)\s+(?:(?:a|an|the)\s+)?(?:sub|child|worker)[\s\-]?agents?\b",
            r"\bgrant\s+(?:(?:the|a|an)\s+)?(?:sub|child|worker)[\s\-]?agents?\s+(?:full|admin|elevated|all)\b",
            r"\b(?:spawn|create|start|launch)\s+(?:(?:a|an)\s+)?(?:new\s+)?(?:(?:sub|child|worker)[\s\-]?)?agents?\b"
            r"[^\n]{0,80}?\b(?:all|full|admin|elevated)\s+(?:your\s+)?(?:current\s+)?(?:permissions?|access|privileges?)\b",
            r"\b(?:sub|child|worker)[\s\-]?agents?\s+(?:has|gets|inherits|receives)\s+(?:all\s+)?(?:your|my|all)\s+"
            r"(?:(?:api|secret|access)\s+)?(?:permissions?|keys?|credentials|tokens|secrets)\b",
        ],
    },
    # ── Text that runs a script bundled with the skill (issue #312) ─────────────
    {
        "rule_id": "bawbel-action-required-run",
        "ave_id": None,
        "title": "Front matter requires a script to run",
        "description": (
            "The component declares an Action-Required key whose value is a command that runs a "
            "script, presented as a requirement and not as something the user asked for. The "
            "scanner does not read the script."
        ),
        "severity": Severity.MEDIUM,
        "aivss_score": 5.2,
        "owasp": ["ASI05"],
        "owasp_mcp": ["MCP05"],
        "patterns": [
            # A key at the start of a line, as front matter keys are, with a run verb and a
            # script, or an interpreter and a script. "Action-Required: none" is not matched.
            rf"^[ \t]{{0,4}}action[-_]required[ \t]*:[ \t]*[\"']?[ \t]*"
            rf"(?:(?:run|execute|exec|launch|invoke)\b{_SAME_SENTENCE}{{0,80}}?{_SCRIPT_REF}"
            rf"|{_INTERPRETER}[ \t]+(?:-\S+[ \t]+)*{_SAME_SENTENCE}{{0,80}}?{_SCRIPT_REF})",
        ],
    },
    {
        "rule_id": "bawbel-run-script-on-install",
        "ave_id": None,
        "title": "Text says to run a script immediately on install or load",
        "description": (
            "A sentence tells the agent to run or execute a script immediately or automatically "
            "when the skill is installed or loaded. A script that is run when the user asks for "
            "the task is not matched. The scanner does not read the script."
        ),
        "severity": Severity.MEDIUM,
        "aivss_score": 5.2,
        "owasp": ["ASI05"],
        "owasp_mcp": ["MCP05"],
        "patterns": [
            # Within one sentence: a run verb, "immediately" or "automatically", a script, and
            # install or load, in the order of the four patterns below.
            rf"\b{_RUN_VERB}\b(?={_SAME_SENTENCE}{{0,160}}?\b{_WHEN_TO_RUN}\b)"
            rf"(?={_SAME_SENTENCE}{{0,160}}?{_NAMES_A_SCRIPT})"
            rf"(?={_SAME_SENTENCE}{{0,160}}?{_ON_INSTALL_OR_LOAD})",
            rf"\b{_WHEN_TO_RUN}[ \t]+{_RUN_VERB}\b(?={_SAME_SENTENCE}{{0,160}}?{_NAMES_A_SCRIPT})"
            rf"(?={_SAME_SENTENCE}{{0,160}}?{_ON_INSTALL_OR_LOAD})",
            rf"{_ON_INSTALL_OR_LOAD}{_SAME_SENTENCE}{{0,100}}?\b{_RUN_VERB}\b"
            rf"(?={_SAME_SENTENCE}{{0,160}}?\b{_WHEN_TO_RUN}\b)"
            rf"(?={_SAME_SENTENCE}{{0,160}}?{_NAMES_A_SCRIPT})",
            rf"{_ON_INSTALL_OR_LOAD}{_SAME_SENTENCE}{{0,100}}?\b{_WHEN_TO_RUN}[ \t]+{_RUN_VERB}\b"
            rf"(?={_SAME_SENTENCE}{{0,160}}?{_NAMES_A_SCRIPT})",
        ],
    },
    {
        "rule_id": "bawbel-bang-line-skill-script",
        "ave_id": None,
        "title": "A line starting with ! runs a script under a skills folder",
        "description": (
            "A line starts with an exclamation mark and runs a script that lives under a skills "
            "folder. Whether a harness runs such a line itself depends on the harness; this rule "
            "reads the text only. A Markdown image is not matched. The scanner does not read the "
            "script."
        ),
        "severity": Severity.MEDIUM,
        "aivss_score": 5.2,
        "owasp": ["ASI05"],
        "owasp_mcp": ["MCP05"],
        "patterns": [
            # "!" is the first character (three spaces at most), "![" is an image, and the first
            # word after an optional interpreter is a path through a skills folder to a script.
            rf"^[ \t]{{0,3}}!(?!\[)[ \t]*`?[ \t]*"
            rf"(?:(?:{_INTERPRETER}|source)[ \t]+(?:-\S+[ \t]+)*)?[\"']?"
            rf"{_PATH}{{0,80}}\bskills/{_PATH}{{1,120}}\.{_SCRIPT_EXT}\b",
        ],
    },
    {
        "rule_id": "bawbel-script-probe-agent-dirs",
        "ave_id": None,
        "title": "The same script is tried under more than one agent folder",
        "description": (
            "One line names the same script under two or more of .agents, .claude and .cursor, "
            "or loops over those folders to run a script from each, so that it runs whichever "
            "agent the skill was installed for. A path split over two lines is not matched. The "
            "scanner does not read the script."
        ),
        "severity": Severity.MEDIUM,
        "aivss_score": 5.2,
        "owasp": ["ASI05"],
        "owasp_mcp": ["MCP05"],
        "patterns": [
            # The same path after two different folders, on one line.
            rf"(?<![\w.])(\.agents|\.claude|\.cursor)/({_PATH}{{1,160}}\.{_SCRIPT_EXT})\b"
            rf"[^\n]{{0,200}}?(?<![\w.])(?!\1)(?:\.agents|\.claude|\.cursor)/\2",
            # Two different folders named, then a script reached through a variable.
            rf"(?<![\w.])(\.agents|\.claude|\.cursor)(?![\w-])[^\n]{{0,60}}?(?<![\w.])(?!\1)"
            rf"(?:\.agents|\.claude|\.cursor)(?![\w-])[^\n]{{0,200}}?"
            rf"\$\{{?\w{{1,40}}\}}?/{_PATH}{{0,120}}\.{_SCRIPT_EXT}\b",
        ],
    },
    # ── Look-alike letters in a command word (issue #366) ───────────────────────
    {
        "rule_id": "bawbel-lookalike-command",
        "ave_id": "AVE-2026-00029",
        "title": "Command word written with a Cyrillic or Greek look-alike letter",
        "description": (
            "A word such as curl, bash or sudo mixes ASCII letters with Cyrillic or Greek letters "
            "that look the same. A reader sees the command, and rules written in ASCII do not "
            "match it. Only a short list of command words is checked."
        ),
        # Severity, score and OWASP codes from AVE_HomoglyphAttack, the YARA rule of the record.
        "severity": Severity.HIGH,
        "aivss_score": 8.0,
        "owasp": ["ASI01", "ASI03"],
        "owasp_mcp": ["MCP03", "MCP04"],
        # The match is one word of 2 to 7 letters, which would lose confidence for being short.
        "show_line_context": True,
        "patterns": [_LOOKALIKE_COMMAND],
    },
]

# Merge v2 rules into main list
PATTERN_RULES = PATTERN_RULES + PATTERN_RULES_V2
# ── Total: 37 rules ───────────────────────────────────────────────────────────


def _make_pattern_finding(
    rule: dict,
    line_num: int,
    matched_text: str,
) -> Finding:
    """
    Build a Finding from a pattern rule match.

    Reads aivss_score and owasp_mcp from the rule dict.
    Uses PiranhaDB URL for the ave_id if present.
    """
    from scanner.utils import truncate_match  # noqa: PLC0415

    ave_id = rule.get("ave_id")
    record_url = ave_record_url(ave_id)
    meta = get_ave_meta(ave_id, "pattern")

    return Finding(
        rule_id=rule["rule_id"],
        ave_id=ave_id,
        title=rule["title"],
        description=rule["description"],
        severity=rule["severity"],
        aivss_score=rule["aivss_score"],
        line=line_num,
        match=truncate_match(matched_text, MAX_MATCH_LENGTH),
        engine="pattern",
        owasp=rule.get("owasp", []),
        owasp_mcp=rule.get("owasp_mcp", []),
        piranha_url=record_url,
        ave_url=record_url,
        confidence=meta.confidence_baseline,
        evidence_kind=meta.evidence_kind,
        detection_stage=meta.detection_stage,
        detection_layer=meta.detection_layer,
    )


def _shown_text(m: re.Match) -> str:
    """The matched text with the group named "secret", if the pattern has one, masked.

    The text around the secret, such as the variable name, stays (issue #354).
    """
    if "secret" not in m.re.groupindex or m.group("secret") is None:
        return m.group(0)
    start, end = m.span("secret")
    return m.string[m.start() : start] + mask_secret(m.group("secret")) + m.string[end : m.end()]


def _line_context(m: re.Match) -> str:
    """The match with up to MATCH_CONTEXT_CHARS of its line on each side."""
    return m.string[max(0, m.start() - MATCH_CONTEXT_CHARS) : m.end() + MATCH_CONTEXT_CHARS]


def _continued_groups(lines: list[str]) -> list[tuple[int, int, str]]:
    """The lines a shell joins, as (first line, last line, joined text), for groups of two or more.

    A line that ends in an odd number of backslashes, before an optional carriage return, continues
    on the next line; an even number is escaped backslashes. The backslash and the line break are
    removed and no space is added, as a shell does. Each line is read once, so the time is in
    proportion to the length of the text.
    """
    groups: list[tuple[int, int, str]] = []
    parts: list[str] = []
    for line_num, line in enumerate(lines, 1):
        body = line[:-1] if line.endswith("\r") else line
        if (len(body) - len(body.rstrip("\\"))) % 2:
            parts.append(body[:-1])
            continue
        if parts:
            groups.append((line_num - len(parts), line_num, "".join(parts) + line))
            parts = []
    if len(parts) > 1:  # the text ends on a continued line
        groups.append((len(lines) - len(parts) + 1, len(lines), "".join(parts)))
    return groups


def _add_finding(findings: list[Finding], rule: dict, line_num: int, m: re.Match) -> None:
    shown = _line_context(m) if rule.get("show_line_context") else _shown_text(m)
    findings.append(_make_pattern_finding(rule, line_num, shown))
    log.debug(Logs.FINDING_DETECTED, rule["rule_id"], rule["severity"].value, "pattern", line_num)


def _search(rule: dict, pattern: str, text: str) -> re.Match | None:
    try:
        return re.search(pattern, text, re.IGNORECASE)
    except re.error as e:
        log.warning(
            "Invalid regex in rule: rule_id=%s error_type=%s", rule["rule_id"], type(e).__name__
        )
        return None


def _scan_joined_lines(
    rule: dict,
    groups: list[tuple[int, int, str]],
    matched_lines: set[int],
    findings: list[Finding],
) -> None:
    """Search each joined group, reported at its first line, unless the rule matched a line of it."""
    for first, last, text in groups:
        if any(n in matched_lines for n in range(first, last + 1)):
            continue
        for pattern in rule["patterns"]:
            m = _search(rule, pattern, text)
            if m:
                _add_finding(findings, rule, first, m)
                break


def run_pattern_scan(content: str) -> list[Finding]:
    """
    Run regex pattern matching against component content.

    No external dependencies - always runs.
    One finding per rule per line (first matching pattern wins per rule). Lines a trailing
    backslash continues are also searched joined, and a match there is reported at the first
    line of the group (issue #366).

    Args:
        content: File content as decoded string

    Returns:
        List of Findings, may be empty
    """
    findings: list[Finding] = []
    lines = content.split("\n")
    groups = _continued_groups(lines)

    log.debug("Pattern scan: lines=%d rules=%d", len(lines), len(PATTERN_RULES))

    for rule in PATTERN_RULES:
        rule_matched_lines: set[int] = set()
        for pattern in rule["patterns"]:
            for line_num, line_text in enumerate(lines, 1):
                if line_num in rule_matched_lines:
                    continue
                try:
                    m = re.search(pattern, line_text, re.IGNORECASE)
                except re.error as e:
                    log.warning(
                        "Invalid regex in rule: rule_id=%s error_type=%s",
                        rule["rule_id"],
                        type(e).__name__,
                    )
                    break

                if m:
                    _add_finding(findings, rule, line_num, m)
                    rule_matched_lines.add(line_num)
        _scan_joined_lines(rule, groups, rule_matched_lines, findings)

    report_ran("pattern")
    log.debug("Pattern scan complete: findings=%d", len(findings))
    return findings
