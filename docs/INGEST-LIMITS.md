# Ingest limits

What stops a hostile file from stalling or crashing a scan, what does not, and what was measured. Measured on `origin/develop` at commit `0ddf560` with the fix from issue 198, Python 3.12.13, on 2026-11-26, pattern engine unless stated. The scanner reads single files. It does not open archives, so there is no archive size or member count limit.

## Limits that exist

| Limit | Default | Setting | What happens |
|---|---|---|---|
| File size | 10 MB | `BAWBEL_MAX_FILE_SIZE_MB` | The file is not read. Error `E006` |
| Not a regular file (a named pipe, a device) | none | none | Not read. Error `E004`. A named pipe called `SKILL.md` did not block |
| Symlink | none | none | Not followed or read. Error `E005`. A symlink loop in a tree is not followed |
| Semgrep process | 30 s | `BAWBEL_SCAN_TIMEOUT_SEC` | The engine is reported degraded (`E013`) |
| YARA, first call with all rules, one file | 3 s | `BAWBEL_YARA_TIMEOUT_SEC` | When the call reaches the limit, each rule runs alone (next two rows) and the findings of the rules that finish are kept. A rule that does not finish makes the engine degraded (`E013`, reason `timeout`), and the file is `REVIEW` at best, never `ALLOW`. Each file of a folder has its own limits |
| YARA, each rule alone, after the first call | 1 s | `BAWBEL_YARA_RULE_TIMEOUT_SEC` | A rule that reaches the limit, or is not started because less than 1 s of the second pass is left, gives no finding and makes the engine degraded (`E013`, reason `timeout`) |
| YARA, the whole second pass | 10 s | `BAWBEL_YARA_SECOND_PASS_TIMEOUT_SEC` | The compile of the single rules, once for the life of the process, is part of it. The limits given to the calls add up to this limit. The rules not started when it is used up count as not finished (`E013`, reason `timeout`) |
| LLM call, sandbox, HTTP fetch | 60 s, 120 s, 10 s | `BAWBEL_LLM_TIMEOUT_SEC`, `BAWBEL_SANDBOX_TIMEOUT_SEC`, `BAWBEL_HTTP_TIMEOUT_SEC` | The stage is reported degraded |
| Text kept in a finding | 80 characters | none | The matched text is cut |

## Limits that do not exist

- **Line length and total scan time for the pattern engine.** Every pattern runs on every line with no time budget. A limit on line length would hide the text after the cut, so none was added. This is a decision for the maintainer.
- **A rule that is slow on its own words.** A file padded with the words one rule is slow on keeps that rule's finding out: the rule runs alone, does not finish in its 1 s, and gives nothing. In the 5 MB files measured below, `AVE_A2AInjection` (on `inject ` and `send `), `AVE_ToolOutputExfil` (on `base64 `), `AVE_ShellPipeInjection` (on `wget ` and `curl `) and `AVE_MemoryPoisoning` (on `inject `) did not finish. The file is still `REVIEW` at best. Making those rules fast is not done yet.
- **Directory depth and file count.** A tree of 300 nested directories was listed in under 0.1 s. A very large file count was not measured.

## What was measured

- **The YARA limit (issue #338).** All YARA rules compiled once and one `rules.match` per file, on the 2,516 text files of `anthropics/skills` at `c82f95bc`, `trailofbits/skills` at `c8b88217` and `vercel-labs/agent-skills` at `18e8440f`: the slowest file takes 5.5 ms (399,220 bytes, in the 128 skill folders), all files together 0.29 s, and a normal 9.9 MB text cut from those files 0.14 s. One 9.1 MB file of one repeated word takes 10 s to 27 s with all rules (`inject ` 26.6 s, `curl ` 22.9 s, `override ` 15.0 s; 12 of 22 words and pairs tried took more than 10 s). That limit was 10 s, 70 times the normal 9.9 MB text and about 1,800 times the slowest real file. Since issue #372 the first call has 3 s and the rules then run alone (next bullet). yara-python 4.5.4 stopped at 1.00 s and 3.00 s for limits of 1 s and 3 s on the three slowest files.
- **The second pass (issue #372).** `run_yara_scan` with the default settings on a 5 MB file of one repeated word after two lines that only YARA reports (`AVE_A2AInjection` and `AVE_ToolOutputExfil`), one run each, yara-python 4.5.4 on Python 3.12. Before, `wget ` and `inject ` reached the 10 s limit (10.04 s and 10.03 s) and gave no YARA finding. After, `wget ` took 4.64 s and kept both findings, and `inject ` took 5.68 s and kept `AVE_ToolOutputExfil`; the rules that did not finish are named above. Three files that the one call finished before (`base64 ` 4.22 s, `send ` 5.43 s, `curl ` 9.09 s, all findings kept, YARA not degraded) now reach the 3 s of the first call. In each, one rule needs more than 1 s alone and does not finish (`AVE_ToolOutputExfil`, `AVE_A2AInjection`, `AVE_ShellPipeInjection`), so YARA is degraded with reason `timeout` where it was not: 4.59 s, 4.77 s and 4.63 s in all. Of these three only `curl ` still has both findings, because the rule that does not finish there reports neither line; in `base64 ` and `send ` one of the two findings is lost. A 9 MB file of `wget inject base64 write ` repeated took 10.03 s and gave no finding before, and 7.91 s and no finding after, because the rule that reports each of the two lines is one of the four that did not finish. A normal 9.8 MB text from the Python standard library took 0.08 s before and 0.08 s after, with the same two findings, and the second pass did not start. Each rule is compiled alone when its turn comes and dropped before the next, and a rule that is not started is not compiled: compiling all of them this way took 0.07 s (the whole file at once: 0.02 s) and raised the peak memory of the process from 18 MB to 30 MB. The peak memory in the runs above was 36 to 102 MB with the new code and 33 to 114 MB before; the new code was 8 to 12 MB higher on four of the seven files, 11 and 30 MB lower on two, and the same on the normal text. Not measured: other machines, other words, files that make the rules slow by their hit counts and not by their words.
- **A quadratic pattern, now fixed.** One pattern of `bawbel-hardcoded-credential` (AVE-2026-00047) took 0.19 s at 10,000 characters, 0.75 s at 20,000, 3.1 s at 40,000 and 13.5 s at 80,000 on a line of letters: each doubling quadrupled it. A scan of one 5 MB line had not returned after 216 s. The pattern now starts only at the start of a word. On 18,857 matching strings built to exercise it, and on 57 more, the old and new patterns gave the same matched span in every case. At 80,000 characters it takes 0.001 s.
- **Every pattern of every rule, after the fix.** On thirteen adversarial single lines of 200,000 characters (the lines `tests/unit/redos_probe.py` builds) the slowest single search was 24 ms.
- **The cost that remains is linear.** One 5 MB line of letters: 17.3 s. One 10 MB line: 43.6 s. A 5 MB file of 262,000 short lines: 30.2 s. About 3.4 seconds per megabyte on this machine, almost all of it in the regular expression searches. A file at the size limit can take up to about 45 s.
- **YARA.** Five megabytes of `a`, of spaces, of `ignore all ` and of `x | ` took 0.04 s or less. Five megabytes of `curl ` repeated took 10.6 s, because the fetch-then-pipe expression looks up to 300 characters ahead from each `curl`. Linear in size, with a large constant.
- **Odd bytes.** NUL bytes and invalid UTF-8 are scanned without an error.

## Tests

`tests/unit/test_ingest_limits.py`: every pattern of every rule on adversarial lines, with a limit the old pattern fails, each timed in a child process (`tests/unit/redos_probe.py`) that is stopped after 30 s, so a pattern that never returns fails the test and does not stall the suite; the credential pattern is linear and matches what the old one did; named pipe, symlink, symlink loop, deep tree, NUL bytes, invalid UTF-8, a directory named like a skill and an oversize file; and a seeded fuzz test (a fixed seed, the standard library only) that `scan()` never raises.

## Not verified

- Semgrep on adversarial input, and the LLM stage. Their limits are timeouts.
- Archives (not supported), Windows and macOS, and a tree with a very large number of files.
