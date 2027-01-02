# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.5.x | Active |
| < 1.5 | Not supported, please update |

---

## Verifying a release

Releases on PyPI carry signed build provenance. [docs/VERIFYING-RELEASES.md](docs/VERIFYING-RELEASES.md)
shows how to check a file against it, and what a pass does and does not mean.

---

## Reporting a vulnerability in Bawbel Scanner

**Do not open a public GitHub issue.** Report privately, using either:

- GitHub private vulnerability reporting: the "Report a vulnerability" button under this
  repository's Security tab.
- Email: **bawbel.io@gmail.com**
Subject: `SECURITY: bawbel-scanner [brief description]`

We will acknowledge within 48 hours and coordinate disclosure.

---

## Reporting a new agentic vulnerability (AVE submission)

If you found a vulnerability in an MCP server, skill file, or other agentic
component, that is a candidate for a new AVE record.

AVE is a separate project, also maintained by the founder of Bawbel. See
[aveproject/ave CONTRIBUTING.md](https://github.com/aveproject/ave/blob/main/CONTRIBUTING.md),
or email **aveproject.org@gmail.com**.

---

## Scope

This policy covers:

- `bawbel-scanner` PyPI package
- `github.com/bawbel/scanner` source repository
- `bawbel.io` website

---

## Security design principles

Bawbel Scanner is itself a security tool and must not be exploitable.

**Never execute scanned content.** The scanner reads files as text. It never
evaluates, imports, or runs any content it scans. This is intentional and must
be preserved in all contributions.

**No shell=True.** All subprocess calls use list args. Never pass user input
to a shell.

**No network calls during scan.** The scanner fetches AVE records at startup
and caches them locally. Scan-time network calls are prohibited.

**Sandboxed LLM engine.** The LLM engine sends file content to a remote API.
It must never send credentials, environment variables, or system paths.
