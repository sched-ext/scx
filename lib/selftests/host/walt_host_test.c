// SPDX-License-Identifier: GPL-2.0
/*
 * Host-side test for lib/walt_impl.bpf.h.
 *
 * The BPF selftest (lib/selftests/st_walt.bpf.c) proves the library loads,
 * verifies and behaves on a live kernel. This one proves the window
 * arithmetic is *right*, by running the identical source natively against a
 * reference model that tracks busy nanoseconds per absolute window the slow,
 * obvious way. Keeping walt_impl.bpf.h free of BPF-only constructs is what
 * makes that possible, and is worth preserving.
 *
 *   cc -O2 -Wall -I../../../scheds/include -o walt_host_test \
 *      walt_host_test.c && ./walt_host_test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#include <lib/walt.h>

#define __weak
#define WALT_AS
#define WALT_ARG
#define WALT_INIT()	do { } while (0)
#define WALT_FN(name)	name
#include "../../walt_impl.bpf.h"

#define WINDOW		((u32)WALT_WINDOW_DFL_NS)
#define BASE		(100ULL * WINDOW)
#define NR_REF_WIN	4096

static int failures;

#define CHECK(cond, fmt, ...)						\
	do {								\
		if (!(cond)) {						\
			printf("  FAIL %s:%d: " fmt "\n",		\
			       __func__, __LINE__, ##__VA_ARGS__);	\
			failures++;					\
		}							\
	} while (0)

/* Busy nanoseconds per absolute window, accumulated the literal way. */
struct ref {
	u64 busy[NR_REF_WIN];
	u64 last_at;
	int started;
};

static void ref_charge(struct ref *r, u64 delta_exec, u64 now)
{
	u64 begin, idx, ws, we, lo, hi;

	if (!r->started) {
		r->last_at = now;
		r->started = 1;
		return;
	}
	if (now <= r->last_at)
		return;

	begin = delta_exec < now ? now - delta_exec : 0;
	if (begin < r->last_at)
		begin = r->last_at;

	for (idx = begin / WINDOW; idx <= now / WINDOW; idx++) {
		if (idx >= NR_REF_WIN)
			break;
		ws = idx * WINDOW;
		we = ws + WINDOW;
		lo = begin > ws ? begin : ws;
		hi = now < we ? now : we;
		if (hi > lo)
			r->busy[idx] += hi - lo;
	}
	r->last_at = now;
}

static u32 ref_scaled(struct ref *r, u64 idx)
{
	u64 busy = idx < NR_REF_WIN ? r->busy[idx] : 0;
	u64 scaled;

	if (busy > WINDOW)
		busy = WINDOW;
	scaled = (busy << WALT_SCALE_SHIFT) / WINDOW;
	if (scaled > WALT_SCALE_MAX)
		scaled = WALT_SCALE_MAX;
	return (u32)scaled;
}

static void t_bootstrap(void)
{
	struct walt_data wd = {};

	walt_charge(&wd, 0, BASE + 1234, WINDOW);
	/* the window being filled is the one that contains ->last_at */
	CHECK(wd.last_at == BASE + 1234, "last_at %llu", (unsigned long long)wd.last_at);
	CHECK(wd.last_at - wd.last_at % WINDOW == BASE, "window start %llu",
	      (unsigned long long)(wd.last_at - wd.last_at % WINDOW));
	CHECK(wd.nr_hist == 0, "nr_hist %u", wd.nr_hist);
	CHECK(walt_read(&wd, BASE + 1234, WINDOW, WALT_POLICY_MAX) == 0,
	      "fresh state reads busy");
}

/*
 * The property that motivates the library: one busy window is visible
 * immediately under RECENT, is still visible under MAX for exactly
 * WALT_HIST_SIZE windows, then gone. A decayed average can do neither.
 */
static void t_burst_rise_and_forget(void)
{
	struct walt_data wd = {};
	u64 now = BASE;
	int i;

	walt_charge(&wd, 0, now, WINDOW);
	now += WINDOW;
	walt_charge(&wd, WINDOW, now, WINDOW);

	CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_RECENT) == WALT_SCALE_MAX,
	      "burst not visible immediately: %u", walt_read(&wd, now, WINDOW, WALT_POLICY_RECENT));

	for (i = 1; i < WALT_HIST_SIZE; i++) {
		now += WINDOW;
		walt_sync(&wd, now, WINDOW);
		CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_MAX) == WALT_SCALE_MAX,
		      "burst forgotten too early at window %d", i);
		CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_RECENT) == 0,
		      "recent should be idle at window %d", i);
	}

	now += WINDOW;
	walt_sync(&wd, now, WINDOW);
	CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_MAX) == 0,
	      "burst outlived the horizon: %u", walt_read(&wd, now, WINDOW, WALT_POLICY_MAX));
}

static void t_split_across_boundary(void)
{
	struct walt_data wd = {};
	u32 prev, expect = WALT_SCALE_MAX / 4;

	walt_charge(&wd, 0, BASE + WINDOW - WINDOW / 4, WINDOW);
	walt_charge(&wd, WINDOW / 2, BASE + WINDOW + WINDOW / 4, WINDOW);

	prev = wd.hist[(wd.head + WALT_HIST_SIZE - 1) & WALT_HIST_MASK];
	CHECK(prev > expect - 64 && prev < expect + 64,
	      "closed window %u, expected ~%u", prev, expect);
	CHECK(wd.curr_exec == WINDOW / 4, "current window %u ns, expected %u",
	      wd.curr_exec, WINDOW / 4);
}

static void t_long_sleep(void)
{
	struct walt_data wd = {};
	u64 now = BASE;
	int i;

	walt_charge(&wd, 0, now, WINDOW);
	for (i = 0; i < 8; i++) {
		now += WINDOW;
		walt_charge(&wd, WINDOW, now, WINDOW);
	}
	CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_MAX) == WALT_SCALE_MAX, "setup");

	now += 10000ULL * WINDOW;
	walt_sync(&wd, now, WINDOW);

	CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_MAX) == 0,
	      "stale history survived a long sleep: %u", walt_read(&wd, now, WINDOW, WALT_POLICY_MAX));
	CHECK(wd.last_at == now, "not resynced");
}

/*
 * A gap of exactly WALT_HIST_SIZE windows must keep what was already in
 * curr_exec. The window the entity was in when last observed is the oldest
 * of the WALT_HIST_SIZE windows still inside the horizon, so it has to be
 * committed to the ring, not recomputed from ->last_at and its busy time
 * dropped. One window less and one window more bracket it: the former must
 * keep the busy window, the latter must have forgotten it.
 */
static void t_gap_at_hist_size(void)
{
	static const int gaps[] = { WALT_HIST_SIZE - 1, WALT_HIST_SIZE,
				    WALT_HIST_SIZE + 1 };
	u32 want, got;
	size_t i;

	for (i = 0; i < sizeof(gaps) / sizeof(gaps[0]); i++) {
		struct walt_data wd = {};

		walt_charge(&wd, 0, BASE, WINDOW);
		walt_charge(&wd, WINDOW / 2, BASE + WINDOW / 2, WINDOW);
		walt_sync(&wd, BASE + (u64)gaps[i] * WINDOW + 1, WINDOW);

		want = gaps[i] <= WALT_HIST_SIZE ? (1U << WALT_SCALE_SHIFT) / 2 : 0;
		got = walt_read(&wd, BASE + (u64)gaps[i] * WINDOW + 1, WINDOW, WALT_POLICY_MAX);
		CHECK(got == want,
		      "gap of %d windows: MAX reads %u, want %u", gaps[i], got, want);
	}
}

static void t_long_continuous_run(void)
{
	struct walt_data wd = {};
	u64 now = BASE;

	walt_charge(&wd, 0, now, WINDOW);
	now += 50 * WINDOW;
	walt_charge(&wd, 50 * WINDOW, now, WINDOW);

	CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_MAX) == WALT_SCALE_MAX,
	      "long run did not saturate: %u", walt_read(&wd, now, WINDOW, WALT_POLICY_MAX));
	CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_AVG) == WALT_SCALE_MAX,
	      "long run average %u", walt_read(&wd, now, WINDOW, WALT_POLICY_AVG));
}

/* The ravg-shaped entry point must produce a duty cycle. */
static void t_level_api(void)
{
	struct walt_data wd = {};
	u32 recent, expect = WALT_SCALE_MAX / 2;

	walt_set_level(&wd, 0, BASE, WINDOW);
	walt_set_level(&wd, WALT_SCALE_MAX, BASE, WINDOW);
	walt_set_level(&wd, 0, BASE + WINDOW / 2, WINDOW);
	walt_sync(&wd, BASE + WINDOW, WINDOW);

	recent = walt_read(&wd, BASE + WINDOW, WINDOW, WALT_POLICY_RECENT);
	CHECK(recent > expect - 64 && recent < expect + 64,
	      "duty cycle %u, expected ~%u", recent, expect);
}

static void t_non_monotonic(void)
{
	struct walt_data wd = {}, before;

	walt_charge(&wd, 0, BASE, WINDOW);
	walt_charge(&wd, WINDOW, BASE + WINDOW, WINDOW);
	before = wd;
	walt_charge(&wd, WINDOW, BASE, WINDOW);

	CHECK(memcmp(&before, &wd, sizeof(wd)) == 0,
	      "a backwards timestamp mutated the state");
}

/*
 * Random charges at random times, with every committed window compared
 * against busy time accumulated the obvious way. This is the test that
 * actually earns its keep.
 */
static void t_fuzz_vs_reference(void)
{
	int iter, step, mismatches = 0;

	for (iter = 0; iter < 2000; iter++) {
		struct walt_data wd = {};
		struct ref r = {};
		u64 now = (u64)(rand() % 10) * WINDOW;
		u64 start_idx = now / WINDOW;
		int i;

		walt_charge(&wd, 0, now, WINDOW);
		ref_charge(&r, 0, now);

		for (step = 0; step < 60; step++) {
			u64 dt = 1 + (u64)(rand() % (3 * WINDOW));
			u64 busy = (u64)(rand() % (dt + 1));

			now += dt;
			if (now / WINDOW >= NR_REF_WIN - 2)
				break;
			walt_charge(&wd, busy, now, WINDOW);
			ref_charge(&r, busy, now);
		}

		for (i = 0; i < wd.nr_hist; i++) {
			u64 cur = wd.last_at / WINDOW;
			u64 idx = cur - 1 - i;
			u32 got, want;

			if (idx < start_idx)
				break;
			got = wd.hist[idx & WALT_HIST_MASK];
			want = ref_scaled(&r, idx);
			if (got != want && mismatches++ < 5)
				printf("  FAIL fuzz iter %d window %llu: got %u want %u\n",
				       iter, (unsigned long long)idx, got, want);
		}
	}

	CHECK(mismatches == 0, "%d window mismatches against the reference", mismatches);
}

/*
 * walt_read() is a sync on a copy followed by a read at the same instant: it
 * must give the same answer, and it must not write the state it reads. The
 * second half is the property that makes it safe on another CPU's data.
 */
static void t_read_is_pure(void)
{
	static const u64 dts[] = { 0, 1, WINDOW / 2, WINDOW, 3ULL * WINDOW,
				   7ULL * WINDOW, 8ULL * WINDOW, 9ULL * WINDOW,
				   100ULL * WINDOW };
	struct walt_data wd = {}, before;
	u64 now = BASE;
	size_t i;
	u32 pol;

	walt_charge(&wd, 0, now, WINDOW);
	now += WINDOW;
	walt_charge(&wd, WINDOW, now, WINDOW);
	now += WINDOW;
	walt_charge(&wd, WINDOW / 4, now, WINDOW);
	before = wd;

	for (i = 0; i < sizeof(dts) / sizeof(dts[0]); i++) {
		for (pol = 0; pol < WALT_POLICY_NR; pol++) {
			struct walt_data copy = wd;
			u32 want, got;

			walt_sync(&copy, now + dts[i], WINDOW);
			want = walt_read(&copy, now + dts[i], WINDOW, pol);
			got = walt_read(&wd, now + dts[i], WINDOW, pol);

			CHECK(got == want, "dt %llu policy %u: read %u, sync then read %u",
			      (unsigned long long)dts[i], pol, got, want);
			CHECK(memcmp(&before, &wd, sizeof(wd)) == 0,
			      "dt %llu policy %u: read wrote the state",
			      (unsigned long long)dts[i], pol);
		}
	}
}

/*
 * The read is current: after a busy window it reports it while it is inside
 * the horizon and forgets it once it is more than WALT_HIST_SIZE windows old,
 * though nothing ever updated the state. That is what a reader on another CPU
 * needs from an idle CPU or a sleeping task.
 */
static void t_read_decays_idle(void)
{
	struct walt_data wd = {};
	u64 now = BASE;

	walt_charge(&wd, 0, now, WINDOW);
	now += WINDOW;
	walt_charge(&wd, WINDOW, now, WINDOW);
	now += WINDOW;
	walt_sync(&wd, now, WINDOW);

	CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_MAX) == WALT_SCALE_MAX, "setup");
	CHECK(walt_read(&wd, now + 3ULL * WINDOW, WINDOW, WALT_POLICY_MAX) ==
	      WALT_SCALE_MAX, "forgotten too early");
	CHECK(walt_read(&wd, now + (WALT_HIST_SIZE + 2ULL) * WINDOW, WINDOW,
			WALT_POLICY_MAX) == 0, "busy window outlived the horizon");
	CHECK(walt_read(&wd, now, WINDOW, WALT_POLICY_MAX) == WALT_SCALE_MAX,
	      "reading at the old time changed, state was written");
}

static void t_read_fuzz(void)
{
	int iter, step, bad = 0, dirty = 0;
	u32 pol;

	for (iter = 0; iter < 2000; iter++) {
		struct walt_data wd = {};
		u64 now = (u64)(rand() % 10) * WINDOW;

		walt_charge(&wd, 0, now, WINDOW);

		for (step = 0; step < 40; step++) {
			struct walt_data before = wd, copy = wd;
			u64 dt = 1 + (u64)(rand() % (3 * WINDOW));
			u64 probe = now + (u64)(rand() % (12 * WINDOW));

			for (pol = 0; pol < WALT_POLICY_NR; pol++) {
				u32 want;

				walt_sync(&copy, probe, WINDOW);
				want = walt_read(&copy, probe, WINDOW, pol);

				if (walt_read(&wd, probe, WINDOW, pol) != want)
					bad++;
				copy = before;
			}
			if (memcmp(&before, &wd, sizeof(wd)))
				dirty++;

			now += dt;
			walt_charge(&wd, (u64)(rand() % (dt + 1)), now, WINDOW);
		}
	}
	CHECK(bad == 0, "%d reads differ from sync-then-read on a copy", bad);
	CHECK(dirty == 0, "%d reads wrote the state", dirty);
}

int main(void)
{
	struct { const char *name; void (*fn)(void); } tests[] = {
		{ "bootstrap",           t_bootstrap },
		{ "burst rise + forget", t_burst_rise_and_forget },
		{ "split across window", t_split_across_boundary },
		{ "long sleep",          t_long_sleep },
		{ "gap == HIST_SIZE",    t_gap_at_hist_size },
		{ "long continuous run", t_long_continuous_run },
		{ "level (ravg-shaped)", t_level_api },
		{ "non-monotonic now",   t_non_monotonic },
		{ "fuzz vs reference",   t_fuzz_vs_reference },
		{ "read is pure",        t_read_is_pure },
		{ "read decays idle",    t_read_decays_idle },
		{ "read fuzz",           t_read_fuzz },
	};
	size_t i;

	srand(1);
	printf("sizeof(struct walt_data) = %zu\n\n", sizeof(struct walt_data));

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int before = failures;

		printf("%-24s", tests[i].name);
		fflush(stdout);
		tests[i].fn();
		printf("%s\n", failures == before ? "ok" : "FAILED");
	}

	printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "all passed",
	       failures, failures == 1 ? "" : "s");
	return failures ? 1 : 0;
}
