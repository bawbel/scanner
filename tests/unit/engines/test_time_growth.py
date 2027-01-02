"""
The helper that compares the time at two sizes (issue #387): it passes a time in proportion to the size,
fails a time that grows with the square, counts CPU time and not the time a run spends waiting, and is
not fooled by a round that was slowed by other work.

Two kinds of function are timed. Some sleep for a set time and are timed with the wall clock, so those
tests do not depend on how fast the machine is. Some do a set number of loop steps and are timed with
the default clock, CPU time, as the rules are. A sleep can run a little long on a busy machine, which
only makes a time longer; the limits below leave room for that.

Run: pytest tests/unit/engines/test_time_growth.py -q
"""

import time

import pytest

from tests.unit.engines.time_growth import (
    CPU_CLOCK,
    LARGE_BYTES,
    MAX_RATIO,
    SIZE_FACTOR,
    SMALL_BYTES,
    check_growth,
    measure,
)

WALL = time.perf_counter
UNIT = 0.01  # seconds a sleeping run takes at the small size
STEPS = 200_000  # loop steps a busy run takes at the small size


def linear(size: int) -> None:
    time.sleep(UNIT * size / SMALL_BYTES)


def square(size: int) -> None:
    time.sleep(UNIT * (size / SMALL_BYTES) ** 2)


def constant(size: int) -> None:
    time.sleep(UNIT)


def burn(steps: int) -> int:
    total = 0
    for step in range(steps):
        total += step
    return total


def busy_linear(size: int) -> None:
    burn(STEPS * (size // SMALL_BYTES))


def busy_square(size: int) -> None:
    burn(STEPS * (size // SMALL_BYTES) ** 2)


def busy_constant(size: int) -> None:
    burn(STEPS)


def ints(size: int) -> int:
    return size


# ── The limit sits between a linear time and a square ──────────────────────────


def test_the_large_size_is_four_times_the_small_size():
    assert LARGE_BYTES == 4 * SMALL_BYTES == SIZE_FACTOR * SMALL_BYTES


def test_the_limit_is_between_a_linear_time_and_its_square():
    assert SIZE_FACTOR < MAX_RATIO < SIZE_FACTOR**2


def test_the_default_clock_is_the_cpu_time_of_the_process():
    assert CPU_CLOCK is time.process_time


# ── What it passes and what it fails, by CPU time ──────────────────────────────


def test_a_busy_run_in_proportion_to_the_size_is_inside_the_limit():
    growth = check_growth(ints, busy_linear, "busy, linear")
    assert 1 < growth.ratio <= MAX_RATIO


def test_a_busy_run_of_the_same_cost_at_both_sizes_is_inside_the_limit():
    growth = check_growth(ints, busy_constant, "busy, constant")
    assert growth.ratio <= MAX_RATIO


def test_a_busy_run_that_grows_with_the_square_of_the_size_fails():
    with pytest.raises(AssertionError) as caught:
        check_growth(ints, busy_square, "busy, square")
    message = str(caught.value)
    assert "busy, square:" in message and "ratio" in message and "of CPU time" in message


def test_time_spent_waiting_is_not_counted_by_the_default_clock():
    growth = measure(lambda: time.sleep(0.05), lambda: time.sleep(0.2), rounds=1, max_rounds=1)
    assert growth.large < 0.02


def test_a_wait_that_only_the_large_size_gets_does_not_change_the_ratio_by_cpu_time():
    """As when other processes take the CPU from a long run: the run waits, it does not compute more."""

    def small():
        burn(STEPS)

    def large():
        burn(STEPS * SIZE_FACTOR)
        time.sleep(0.2)

    by_cpu_time = measure(small, large, rounds=3, max_rounds=3)
    by_wall_time = measure(small, large, rounds=3, max_rounds=3, clock=WALL)
    assert by_cpu_time.ratio <= MAX_RATIO < by_wall_time.ratio


# ── What it passes and what it fails, by wall time ─────────────────────────────


def test_a_sleeping_run_in_proportion_to_the_size_is_inside_the_limit():
    growth = check_growth(ints, linear, "linear", clock=WALL)
    assert 1 < growth.ratio <= MAX_RATIO


def test_a_sleeping_run_of_the_same_time_at_both_sizes_is_inside_the_limit():
    growth = check_growth(ints, constant, "constant", clock=WALL)
    assert growth.ratio <= MAX_RATIO


def test_a_sleeping_run_that_grows_with_the_square_of_the_size_fails():
    with pytest.raises(AssertionError) as caught:
        check_growth(ints, square, "square", clock=WALL)
    assert "square:" in str(caught.value)
    assert "ratio" in str(caught.value)


def test_the_message_has_both_sizes_both_times_and_the_number_of_rounds():
    with pytest.raises(AssertionError) as caught:
        check_growth(ints, square, "the input that grows with the square", clock=WALL)
    message = str(caught.value)
    assert "the input that grows with the square" in message
    assert f"{SMALL_BYTES} bytes took" in message and f"{LARGE_BYTES} bytes took" in message
    assert "rounds" in message and "over the limit" in message


def test_a_ratio_of_the_linear_time_is_still_over_a_limit_below_it():
    with pytest.raises(AssertionError):
        check_growth(ints, linear, "linear against a limit of 2", limit=2.0, clock=WALL)


def test_a_linear_time_over_the_backstop_fails_even_when_the_ratio_is_fine():
    with pytest.raises(AssertionError) as caught:
        check_growth(ints, linear, "slow and linear", backstop_seconds=UNIT, clock=WALL)
    assert "backstop" in str(caught.value)


# ── Rounds ─────────────────────────────────────────────────────────────────────


def test_the_two_sizes_are_timed_in_turn():
    order = []
    measure(lambda: order.append("small"), lambda: order.append("large"), rounds=4, max_rounds=4)
    assert order == ["small", "large"] * 4


def test_no_round_is_added_when_the_ratio_is_inside_the_limit():
    calls = []

    def small():
        calls.append("small")
        linear(SMALL_BYTES)

    measure(small, lambda: linear(LARGE_BYTES), rounds=3, max_rounds=10, clock=WALL)
    assert len(calls) == 3


def test_rounds_are_added_up_to_the_maximum_while_the_ratio_is_over_the_limit():
    calls = []

    def small():
        calls.append("small")
        square(SMALL_BYTES)

    growth = measure(small, lambda: square(LARGE_BYTES), rounds=3, max_rounds=6, clock=WALL)
    assert len(calls) == growth.rounds == 6
    assert growth.ratio > MAX_RATIO


def test_the_budget_stops_the_extra_rounds_but_not_the_first_ones():
    calls = []
    measure(
        lambda: calls.append(1),
        lambda: time.sleep(0.01),
        rounds=2,
        max_rounds=10,
        budget_seconds=0,
        limit=0.0001,
        clock=WALL,
    )
    assert len(calls) == 2


def test_a_round_that_another_process_slowed_does_not_fail_a_linear_time():
    """The first two rounds of the large size take 10 times longer, as under load; a later one is clean."""
    seen = []

    def large():
        seen.append(1)
        time.sleep(UNIT * 4 * (10 if len(seen) <= 2 else 1))

    growth = measure(lambda: linear(SMALL_BYTES), large, rounds=3, max_rounds=10, clock=WALL)
    assert growth.ratio <= MAX_RATIO
    assert len(seen) == 3


def test_the_smallest_time_counts_so_a_slow_last_round_does_not_raise_the_ratio():
    """The last of three rounds of the large size takes 10 times longer; the first two are clean."""
    seen = []

    def large():
        seen.append(1)
        time.sleep(UNIT * 4 * (10 if len(seen) == 3 else 1))

    growth = measure(lambda: linear(SMALL_BYTES), large, rounds=3, max_rounds=3, clock=WALL)
    assert growth.ratio <= MAX_RATIO


def test_extra_rounds_can_bring_a_ratio_that_load_raised_back_inside_the_limit():
    """Three rounds slowed by 10 times on the large size are over the limit; a fourth round is clean."""
    seen = []

    def large():
        seen.append(1)
        time.sleep(UNIT * 4 * (10 if len(seen) <= 3 else 1))

    growth = measure(lambda: linear(SMALL_BYTES), large, rounds=3, max_rounds=10, clock=WALL)
    assert len(seen) == 4
    assert growth.ratio <= MAX_RATIO


def test_a_time_below_the_timer_floor_is_not_used_as_a_divisor():
    growth = measure(lambda: None, lambda: time.sleep(0.02), rounds=2, max_rounds=2, clock=WALL)
    assert growth.ratio == pytest.approx(growth.large / 0.001)
