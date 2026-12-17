/* SPDX-License-Identifier: GPL-2.0 */

#include <scx/common.bpf.h>

#include <lib/sdt_task.h>
#include <lib/walt.h>

#include "selftest.h"

#define ST_WINDOW	((u32)WALT_WINDOW_DFL_NS)
#define ST_BASE		(100ULL * ST_WINDOW)

/*
 * A freshly zeroed walt_data must adopt the first timestamp it sees rather
 * than charging from the epoch, or every new task would arrive looking like
 * it had been idle since boot.
 */
static
int scx_selftest_walt_bootstrap(void)
{
	struct walt_data wd = {};

	walt_charge(&wd, 0, ST_BASE + 1234, ST_WINDOW);

	/* the window being filled is the one that contains ->last_at */
	if (wd.last_at != ST_BASE + 1234)
		return -EINVAL;
	if (wd.nr_hist)
		return -EINVAL;
	if (walt_read(&wd, ST_BASE + 1234, ST_WINDOW, WALT_POLICY_MAX))
		return -EINVAL;

	return 0;
}

/* A continuously busy entity must read as fully busy under every policy. */
static
int scx_selftest_walt_full(void)
{
	struct walt_data wd = {};
	u64 now = ST_BASE;
	int i;

	walt_charge(&wd, 0, now, ST_WINDOW);

	bpf_for(i, 0, 2 * WALT_HIST_SIZE) {
		now += ST_WINDOW;
		walt_charge(&wd, ST_WINDOW, now, ST_WINDOW);
	}

	if (wd.nr_hist != WALT_HIST_SIZE)
		return -EINVAL;
	if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_RECENT) != WALT_SCALE_MAX)
		return -EINVAL;
	if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_MAX) != WALT_SCALE_MAX)
		return -EINVAL;
	if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_AVG) != WALT_SCALE_MAX)
		return -EINVAL;

	return 0;
}

/*
 * The property the library exists for: a single busy window is visible on the
 * very next read, stays visible under MAX for exactly WALT_HIST_SIZE windows,
 * and is then gone. A decayed average can do neither end of that.
 */
static
int scx_selftest_walt_burst(void)
{
	struct walt_data wd = {};
	u64 now = ST_BASE;
	int i;

	walt_charge(&wd, 0, now, ST_WINDOW);

	now += ST_WINDOW;
	walt_charge(&wd, ST_WINDOW, now, ST_WINDOW);

	if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_RECENT) != WALT_SCALE_MAX)
		return -EINVAL;

	bpf_for(i, 1, WALT_HIST_SIZE) {
		now += ST_WINDOW;
		walt_sync(&wd, now, ST_WINDOW);

		if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_MAX) != WALT_SCALE_MAX)
			return -EINVAL;
		if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_RECENT))
			return -EINVAL;
	}

	now += ST_WINDOW;
	walt_sync(&wd, now, ST_WINDOW);

	if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_MAX))
		return -EINVAL;

	return 0;
}

/* Busy time that straddles a window boundary belongs to both windows. */
static
int scx_selftest_walt_split(void)
{
	struct walt_data wd = {};
	u32 prev, expect = WALT_SCALE_MAX / 4;

	walt_charge(&wd, 0, ST_BASE + ST_WINDOW - ST_WINDOW / 4, ST_WINDOW);
	walt_charge(&wd, ST_WINDOW / 2, ST_BASE + ST_WINDOW + ST_WINDOW / 4,
		    ST_WINDOW);

	prev = wd.hist[(wd.head + WALT_HIST_SIZE - 1) & WALT_HIST_MASK];
	if (prev < expect - 64 || prev > expect + 64)
		return -EINVAL;
	if (wd.curr_exec != ST_WINDOW / 4)
		return -EINVAL;

	return 0;
}

/*
 * An arbitrarily long sleep must clear the history in bounded work. This is
 * the case that would be an unbounded loop in a naive window-by-window
 * implementation, and the one the verifier would reject.
 */
static
int scx_selftest_walt_long_sleep(void)
{
	struct walt_data wd = {};
	u64 now = ST_BASE;
	int i;

	walt_charge(&wd, 0, now, ST_WINDOW);

	bpf_for(i, 0, WALT_HIST_SIZE) {
		now += ST_WINDOW;
		walt_charge(&wd, ST_WINDOW, now, ST_WINDOW);
	}

	if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_MAX) != WALT_SCALE_MAX)
		return -EINVAL;

	now += 100000ULL * ST_WINDOW;
	walt_sync(&wd, now, ST_WINDOW);

	if (walt_read(&wd, now, ST_WINDOW, WALT_POLICY_MAX))
		return -EINVAL;
	if (wd.last_at != now)
		return -EINVAL;

	return 0;
}

/* The ravg-shaped entry point must produce a duty cycle. */
static
int scx_selftest_walt_level(void)
{
	struct walt_data wd = {};
	u32 recent, expect = WALT_SCALE_MAX / 2;

	walt_set_level(&wd, 0, ST_BASE, ST_WINDOW);
	walt_set_level(&wd, WALT_SCALE_MAX, ST_BASE, ST_WINDOW);
	walt_set_level(&wd, 0, ST_BASE + ST_WINDOW / 2, ST_WINDOW);
	walt_sync(&wd, ST_BASE + ST_WINDOW, ST_WINDOW);

	recent = walt_read(&wd, ST_BASE + ST_WINDOW, ST_WINDOW, WALT_POLICY_RECENT);
	if (recent < expect - 64 || recent > expect + 64)
		return -EINVAL;

	return 0;
}

/* A timestamp in the past must leave the state alone. */
static
int scx_selftest_walt_non_monotonic(void)
{
	struct walt_data wd = {};
	u64 last;
	u32 exec;

	walt_charge(&wd, 0, ST_BASE, ST_WINDOW);
	walt_charge(&wd, ST_WINDOW, ST_BASE + ST_WINDOW, ST_WINDOW);

	last = wd.last_at;
	exec = wd.curr_exec;

	walt_charge(&wd, ST_WINDOW, ST_BASE, ST_WINDOW);

	if (wd.last_at != last || wd.curr_exec != exec)
		return -EINVAL;

	return 0;
}

/* The arena flavor must behave identically. */
static
int scx_selftest_walt_arena(struct walt_data __arena *wd)
{
	u64 now = ST_BASE;
	int i;

	walt_reset_arena(wd);
	walt_charge_arena(wd, 0, now, ST_WINDOW);

	bpf_for(i, 0, WALT_HIST_SIZE) {
		now += ST_WINDOW;
		walt_charge_arena(wd, ST_WINDOW / 2, now, ST_WINDOW);
	}

	if (walt_read_arena(wd, now, ST_WINDOW, WALT_POLICY_MAX) < WALT_SCALE_MAX / 2 - 64)
		return -EINVAL;
	if (walt_read_arena(wd, now, ST_WINDOW, WALT_POLICY_MAX) > WALT_SCALE_MAX / 2 + 64)
		return -EINVAL;

	now += 100000ULL * ST_WINDOW;
	if (walt_read_arena(wd, now, ST_WINDOW, WALT_POLICY_MAX))
		return -EINVAL;

	return 0;
}

/*
 * The read must be current, so an entity that stopped is forgotten, and must
 * leave the state it reads alone, in both flavors. It is what another CPU
 * uses on an entity it does not own.
 */
static
int scx_selftest_walt_read(struct walt_data __arena *wd)
{
	struct walt_data nd = {};
	u64 now = ST_BASE, last;
	int i;

	walt_charge(&nd, 0, now, ST_WINDOW);
	walt_reset_arena(wd);
	walt_charge_arena(wd, 0, now, ST_WINDOW);

	bpf_for(i, 0, 2 * WALT_HIST_SIZE) {
		now += ST_WINDOW;
		walt_charge(&nd, ST_WINDOW, now, ST_WINDOW);
		walt_charge_arena(wd, ST_WINDOW, now, ST_WINDOW);
	}
	last = nd.last_at;

	if (walt_read(&nd, now + ST_WINDOW, ST_WINDOW, WALT_POLICY_MAX) != WALT_SCALE_MAX)
		return -EINVAL;
	if (walt_read_arena(wd, now + ST_WINDOW, ST_WINDOW, WALT_POLICY_MAX) != WALT_SCALE_MAX)
		return -EINVAL;

	/* idle for longer than the history: forgotten, though the state is not */
	now += (WALT_HIST_SIZE + 2) * (u64)ST_WINDOW;
	if (walt_read(&nd, now, ST_WINDOW, WALT_POLICY_MAX))
		return -EINVAL;
	if (walt_read_arena(wd, now, ST_WINDOW, WALT_POLICY_MAX))
		return -EINVAL;

	if (nd.last_at != last || wd->last_at != last)
		return -EINVAL;
	/* the state itself was not advanced: read at the old time, still busy */
	if (walt_read(&nd, last, ST_WINDOW, WALT_POLICY_MAX) != WALT_SCALE_MAX)
		return -EINVAL;
	if (walt_read_arena(wd, last, ST_WINDOW, WALT_POLICY_MAX) != WALT_SCALE_MAX)
		return -EINVAL;

	return 0;
}

__weak
int scx_selftest_walt(void)
{
	struct walt_data __arena *wd;

	SCX_SELFTEST(scx_selftest_walt_bootstrap);
	SCX_SELFTEST(scx_selftest_walt_full);
	SCX_SELFTEST(scx_selftest_walt_burst);
	SCX_SELFTEST(scx_selftest_walt_split);
	SCX_SELFTEST(scx_selftest_walt_long_sleep);
	SCX_SELFTEST(scx_selftest_walt_level);
	SCX_SELFTEST(scx_selftest_walt_non_monotonic);

	wd = scx_static_alloc(sizeof(*wd), 1);
	if (!wd)
		return -ENOMEM;

	SCX_SELFTEST(scx_selftest_walt_arena, wd);
	SCX_SELFTEST(scx_selftest_walt_read, wd);

	return 0;
}
