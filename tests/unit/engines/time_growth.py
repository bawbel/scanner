"""
A timing check that compares two sizes of the same text (issue #387).

A test that says "this rule takes under 2 seconds on 9 MB" measures the machine as much as the rule. With
20 busy processes on 8 cores, the same linear rule took 2 to 8 times longer, and 7 of 13 inputs of such
tests took over 2 s at 9 MB (the numbers are in issue #387). What those tests are for is to catch a time
that grows with the square of the length. That shows in how the time changes with the size, so this
helper times the same text at two sizes and compares the two times.

  - the large size is four times the small one: a rule whose time is in proportion to the size gives a
    ratio of 4 and a rule whose time grows with the square gives 16
  - the limit is 8, between the two
  - the time is CPU time of the process (time.process_time), not wall time. Other processes that compete
    for the CPU stretch the wall time of a run, and a long run more than a short one, so the smallest wall
    times of many rounds still gave a ratio over 8 for a linear rule. The CPU time of the run hardly
    changes. Measured on 13 inputs of the crypto drain rule: the ratio was 1.9 to 4.1 on a quiet machine
    (three rounds); with 20 busy processes on 8 cores (five rounds) it was 2.0 to 4.2 by CPU time and
    2.2 to 10.1 by wall time
  - the rounds of the two sizes alternate and the smallest time of each size counts, because anything
    that disturbs a run only adds to it
  - when the ratio is over the limit after the first rounds, more rounds are added up to a maximum, so a
    burst of noise at the wrong moment does not fail a test; a time that grows with the square stays over
  - a backstop for the time at the large size catches a rule that is linear and has become many times
    slower. It is far above any time measured, and it is not a benchmark

A function that waits (sleeps, reads a file, calls another process) uses no CPU time here. The rules
this helper is used for only compute. Pass `clock=time.perf_counter` to time a function that waits.

Nothing here is run but the function it is given.
"""

import time
from dataclasses import dataclass
from typing import Callable, TypeVar

SMALL_BYTES = 2_250_000
LARGE_BYTES = 9_000_000
SIZE_FACTOR = LARGE_BYTES // SMALL_BYTES  # 4: a linear rule gives a ratio of 4, a square gives 16
MAX_RATIO = 8.0
ROUNDS = 3
MAX_ROUNDS = 15
# After the first rounds, no more rounds are started once this much wall time is used.
BUDGET_SECONDS = 60.0
BACKSTOP_SECONDS = 30.0
TIMER_FLOOR_SECONDS = 0.001  # a time below this is timer noise, so it is not used as a divisor
CPU_CLOCK = time.process_time

T = TypeVar("T")


@dataclass(frozen=True)
class Growth:
    small: float  # the smallest time of the small size, in seconds
    large: float  # the smallest time of the large size, in seconds
    rounds: int

    @property
    def ratio(self) -> float:
        return self.large / max(self.small, TIMER_FLOOR_SECONDS)


def measure(
    small: Callable[[], object],
    large: Callable[[], object],
    *,
    limit: float = MAX_RATIO,
    rounds: int = ROUNDS,
    max_rounds: int = MAX_ROUNDS,
    budget_seconds: float = BUDGET_SECONDS,
    clock: Callable[[], float] = CPU_CLOCK,
) -> Growth:
    """Time `small` and `large` in turn, `rounds` times; add rounds while the ratio is over `limit`."""
    started = time.perf_counter()
    best_small = best_large = float("inf")
    done = 0
    while done < max_rounds:
        for run in (small, large):
            began = clock()
            run()
            took = clock() - began
            if run is small:
                best_small = min(best_small, took)
            else:
                best_large = min(best_large, took)
        done += 1
        if done >= rounds:
            if Growth(best_small, best_large, done).ratio <= limit:
                break
            if time.perf_counter() - started > budget_seconds:
                break
    return Growth(best_small, best_large, done)


def check_growth(
    build: Callable[[int], T],
    run: Callable[[T], object],
    what: str,
    *,
    limit: float = MAX_RATIO,
    backstop_seconds: float = BACKSTOP_SECONDS,
    clock: Callable[[], float] = CPU_CLOCK,
) -> Growth:
    """
    Build the text at the two sizes, time `run` on each, and fail when the time at the large size is more
    than `limit` times the time at the small size, or over `backstop_seconds`. `what` names the input in
    the message. The text is built before the timing, so building it is not part of the time.
    """
    small_text, large_text = build(SMALL_BYTES), build(LARGE_BYTES)
    growth = measure(lambda: run(small_text), lambda: run(large_text), limit=limit, clock=clock)
    kind = "of CPU time" if clock is CPU_CLOCK else "of time"
    assert growth.ratio <= limit, (
        f"{what}: {SMALL_BYTES} bytes took {growth.small:.3f} s {kind}, {LARGE_BYTES} bytes took "
        f"{growth.large:.3f} s, ratio {growth.ratio:.1f} over the limit {limit} "
        f"(a time in proportion to the size gives {SIZE_FACTOR}, its square gives {SIZE_FACTOR ** 2}); "
        f"{growth.rounds} rounds"
    )
    assert growth.large < backstop_seconds, (
        f"{what}: {LARGE_BYTES} bytes took {growth.large:.1f} s {kind}, over the backstop of "
        f"{backstop_seconds} s, with a ratio of {growth.ratio:.1f}"
    )
    return growth
