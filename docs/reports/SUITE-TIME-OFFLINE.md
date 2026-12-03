# Why the suite on develop does not finish in 900 s with the network blocked (SCAN-71)

Task SCAN-71, report only. It changes no code, no rule and no test, and it decides nothing.

Measured on 2026-12-03 on `origin/develop` at `170df15`, in a container with no network (`docker run
--network none`), with the real Semgrep 1.186.0 and yara-python installed, as a user with no Semgrep
setting in the environment. The slowest tests are in
[`suite-time-offline-2026-12-03/durations-top30.txt`](suite-time-offline-2026-12-03/durations-top30.txt).

## The question

An earlier run of the suite on `develop` (`7b95f24`) in that environment did not finish within 900 s and
showed a failure in `tests/test_scanner.py`, while the branch of #209 finished in 381 s. The hypothesis
to test, not to assume: Semgrep's network lookups time out when the network is blocked.

## The answer

The hypothesis holds for the stall and for the failure. Started as the scanner starts it, Semgrep looks up
`semgrep.dev` for a version check, the lookup cannot succeed, and Semgrep keeps trying. The scanner stops
it after its own 30 s timeout and reports the engine as degraded. Every `scan()` that reaches Semgrep
costs 30 s instead of about 2 s. The 900 s limit was also too short for the suite as it is today, for a
second and separate reason.

## Evidence

One Semgrep scan, with the rules of `develop`, one small file, no network:

```text
no Semgrep setting (as the scanner started it)             97.8 s     97.8 s     (two runs)
SEMGREP_ENABLE_VERSION_CHECK=0 and SEMGREP_SEND_METRICS=off   2.2 s      2.3 s     (two runs)
```

The five golden-fixture tests of `tests/test_scanner.py` (`-k golden`), run both ways:

```text
no Semgrep setting     1 failed, 4 passed in 120.55 s    four tests of 30.04 to 30.09 s each
lookups off            5 passed in 8.15 s                each about 1.8 to 2.1 s
the failure            test_golden_fixture_scan_time_under_500ms: "Scan took 30065ms - exceeded 15s limit"
```

The test is named "under 500 ms" but its limit is 15 s. A scan that waits the 30 s timeout exceeds it. That is
the one failure of the earlier run, and it is the fifth test of the file, which is where the output
showed the `F`.

The whole suite on `develop` at `170df15`, with the lookups off:

```text
4 failed, 1503 passed, 16 skipped, 21 xfailed in 1274 s (21 minutes)
```

The 4 failures are not about Semgrep: they are the four parameters of
`test_a_yara_rule_that_wants_two_words_does_not_fire_on_one` in `tests/unit/test_scan_level_records.py`,
strict `xfail` marks that now pass because #220 and #221 fixed those rules. They fail in the Integration
Tests of `develop` itself.

How many tests reach Semgrep: 262 of the tests that have a recorded duration take 1 s or more (their calls
sum to 1227 s): 173 in `tests/test_scanner.py`, 23 in `tests/unit/test_scan_level_records.py`, 13 in
`tests/unit/test_coverage.py`, 10 in `tests/unit/test_suppression_text_not_scanned.py`, and the rest in
other files. If each of those waited 28 s more, as the golden tests do, the run would take at least
about 7,300 s longer, which is about 2.4 hours more than the 1274 s. That total was **not measured end to
end**; it is an estimate from the count.

## The second cause: the suite is long without any stall

With the lookups off, the suite needs 1274 s, so a limit of 900 s would stop it anyway. One test is 511 s of
that: `tests/unit/test_ingest_limits.py::test_scan_never_raises_and_returns_a_result_for_random_input`
makes 250 `scan()` calls on random files, each about 2 s with Semgrep. With the lookups on it fails on its
first call, because it asserts that each scan takes under 10 s.

For the earlier numbers: at `7b95f24` the run was stopped at 900 s (exit code 124) with `develop` as it was,
and the same commit with the flags of #209 finished in 381 s. At today's size, the branch of #209 (the
flags, no stall) finished in 1130 s with the same four failures, which is of the same order as the 1274 s with
the lookups off (a busy machine, so not a precise comparison).

## What this means for CI

None of it affects the CI of this repository: the runners have a network, the lookup succeeds at once, and the
Integration Tests job takes about 13 minutes (786 s on the run of #237). It affects a developer who runs the
suite with the network blocked, or in a sandbox.

## For the maintainer

- #237 passes `--metrics=off` and `--disable-version-check` on the scan call. It removes the stall, and the
  numbers above for "lookups off" are what the scan call does with the flags.
- Until it merges, an offline run of the suite is usable with `SEMGREP_ENABLE_VERSION_CHECK=0` and
  `SEMGREP_SEND_METRICS=off` in the environment.
- Whether the suite should be shorter, for example by running the 250-call test with fewer files, is not
  decided here.

## What this report does not say

- One scanner commit, one machine, container runs, Semgrep 1.186.0. Why Semgrep itself keeps trying for
  97.8 s with no network was not examined.
- The full run with the lookups on was not made: it would take hours. The estimate above is from the count of tests.
- The run times are from a machine that was also running other work, so they carry a spread.
- It proposes no change to the tests. The four `xfail` failures are reported on their own.
