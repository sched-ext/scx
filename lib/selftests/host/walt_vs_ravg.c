// SPDX-License-Identifier: GPL-2.0
/*
 * What the two backends of <lib/load.h> report for the same workload.
 *
 * This is not a test - it asserts nothing and cannot fail. It drives one
 * ravg-backed and one walt-backed struct load_tracker through an identical
 * stream of running/stopped transitions, reads both through the facade's own
 * __load_read(), and prints what each one says. The point of the series is
 * that these two answers differ in a particular, predictable way; this is
 * where that claim is turned into numbers instead of adjectives.
 *
 * Both estimators are the real library sources, compiled for the host the
 * same way lib/selftests/host/walt_host_test.c compiles walt_impl.bpf.h. The
 * kernel-side selftests (st_walt, st_load) prove the same code behaves the
 * same way under the verifier.
 *
 *   cc -O2 -Wall -I../../../scheds/include -o walt_vs_ravg walt_vs_ravg.c
 *   ./walt_vs_ravg
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

/*
 * lib/ravg.h keeps its struct and prototypes behind __BPF__, and uses the
 * arena qualifiers. Neutralise both; everything we touch is plain integer
 * arithmetic.
 */
#define __BPF__		1
#define __arena
#define __arg_arena
#define __weak

typedef int64_t  s64;
typedef int32_t  s32;
typedef u64 __attribute__((may_alias)) __u64_alias_t;

#include <lib/ravg.h>
#include <lib/walt.h>

/*
 * The two helpers lib/ravg_impl.bpf.h needs, copied verbatim from
 * lib/ravg.bpf.c, which cannot be included here because it pulls in
 * scx/common.bpf.h.
 */
static const u64 ravg_full_sum[] = {
	 524288,  786432,  917504,  983040,
	1015808, 1032192, 1040384, 1044480,
	1046528, 1047552, 1048064, 1048320,
	1048448, 1048512, 1048544, 1048560,
	1048568, 1048572, 1048574, 1048575,
};
static const int ravg_full_sum_len =
	sizeof(ravg_full_sum) / sizeof(ravg_full_sum[0]);

static inline u64 u64_x_u32_rshift(u64 a, u32 b, u32 rshift)
{
	const u64 mask32 = (u32)-1;
	u64 al = a & mask32;
	u64 ah = (a & (mask32 << 32)) >> 32;

	al *= b;
	ah *= b;

	al >>= rshift;
	if (rshift <= 32)
		ah <<= 32 - rshift;
	else
		ah >>= rshift - 32;

	return al + ah;
}

#define RAVG_AS
#define RAVG_ARG
#define RAVG_FN(name)	name
#include "../../ravg_impl.bpf.h"

#define WALT_AS
#define WALT_ARG
#define WALT_INIT()	do { } while (0)
#define WALT_FN(name)	name
#include "../../walt_impl.bpf.h"

#include <lib/load.h>

/*
 * scx_lavd's values by default: 128 ms half-life, and the window the series
 * derives from it. Override both to match another scheduler's tunables.
 */
#ifndef HALF_LIFE_NS
#define HALF_LIFE_NS	(128u * 1000000u)
#endif
#ifndef WINDOW_NS
#define WINDOW_NS	(HALF_LIFE_NS * 2 / WALT_HIST_SIZE)	/* 32 ms */
#endif

LOAD_DEFINE_GLOBALS(HALF_LIFE_NS, WINDOW_NS);

#define TICK_NS		(1000000ULL)		/* 1 ms resolution */
#define BASE_NS		(1000ULL * 1000000ULL)	/* start 1 s in */
#define MAX_TICKS	6000

/* ------------------------------------------------------------------ model */

static u8 busy_log[MAX_TICKS];

/* busy fraction of the trailing WINDOW_NS, on the 0..LOAD_SCALE range */
static u32 truth_at(int tick)
{
	int w = (int)(WINDOW_NS / TICK_NS), i, n = 0, busy = 0;

	for (i = tick - w + 1; i <= tick; i++) {
		if (i < 0)
			continue;
		n++;
		busy += busy_log[i];
	}
	return n ? (u32)((u64)busy * LOAD_SCALE / n) : 0;
}

struct run {
	struct load_tracker	ravg;
	struct load_tracker	walt;
	int			prev_busy;
};

static void run_init(struct run *r, u64 now)
{
	memset(r, 0, sizeof(*r));
	__load_reset(&r->ravg, now, false);
	__load_reset(&r->walt, now, true);
	r->prev_busy = -1;
}

/* feed one tick; call set_running only on a transition, as a scheduler does */
static void run_tick(struct run *r, int tick, int busy)
{
	u64 now = BASE_NS + (u64)tick * TICK_NS;

	busy_log[tick] = (u8)!!busy;

	if (busy != r->prev_busy) {
		__load_set_running(&r->ravg, !!busy, now, false);
		__load_set_running(&r->walt, !!busy, now, true);
		r->prev_busy = busy;
	}
}

static u32 read_ravg(struct run *r, int tick)
{
	return __load_read(&r->ravg, BASE_NS + (u64)tick * TICK_NS, false);
}

static u32 read_walt(struct run *r, int tick)
{
	return __load_read(&r->walt, BASE_NS + (u64)tick * TICK_NS, true);
}

/*
 * __load_read() reads the policy out of rodata, which is fixed for the
 * lifetime of a scheduler. To show what each policy does, call the same read
 * __load_read() calls, with the policy as an argument.
 */
static u32 read_walt_p(struct run *r, int tick, u32 policy)
{
	u64 now = BASE_NS + (u64)tick * TICK_NS;

	return walt_scale_to_cap(walt_read_now(&r->walt.walt, now,
					       WINDOW_NS, policy));
}

static const char *policy_name(u32 p)
{
	switch (p) {
	case WALT_POLICY_RECENT:	return "RECENT";
	case WALT_POLICY_MAX:		return "MAX";
	case WALT_POLICY_AVG:		return "AVG";
	default:			return "MAX_RECENT_AVG";
	}
}

/* ------------------------------------------------- scenario: step up/down */

static int ticks_to_cross(const u8 *pattern, int n, u32 target, int rising,
			  int walt, u32 policy, int from)
{
	struct run r;
	int t;

	run_init(&r, BASE_NS);
	for (t = 0; t < n; t++) {
		u32 v;

		run_tick(&r, t, pattern[t]);
		v = walt ? read_walt_p(&r, t, policy) : read_ravg(&r, t);
		if (t < from)
			continue;
		if (rising ? (v >= target) : (v <= target))
			return t - from;
	}
	return -1;
}

static void print_cross(const char *label, int ms)
{
	if (ms < 0)
		printf("| %s | never |\n", label);
	else
		printf("| %s | %d ms |\n", label, ms);
}

static void scenario_step(void)
{
	static u8 pat[MAX_TICKS];
	int settle = 200, n = 3000, t;
	u32 hi = LOAD_SCALE * 90 / 100, lo = LOAD_SCALE * 10 / 100;
	char lbl[64];

	/* rise: idle for @settle ms, then fully busy */
	for (t = 0; t < n; t++)
		pat[t] = t >= settle;

	printf("## 1. Step response\n\n");
	printf("Idle, then fully busy. Time for the reported utilization to\n");
	printf("reach 90%% of a busy CPU (921 of %d):\n\n", LOAD_SCALE);
	printf("| estimator | rise to 90%% |\n|---|---:|\n");
	snprintf(lbl, sizeof(lbl), "ravg, %u ms half-life",
		 HALF_LIFE_NS / 1000000);
	print_cross(lbl, ticks_to_cross(pat, n, hi, 1, 0, 0, settle));
	for (u32 p = 0; p < WALT_POLICY_NR; p++) {
		snprintf(lbl, sizeof(lbl), "walt, %u ms window, %s",
			 WINDOW_NS / 1000000, policy_name(p));
		print_cross(lbl, ticks_to_cross(pat, n, hi, 1, 1, p, settle));
	}

	/* fall: busy for 1 s, then idle */
	for (t = 0; t < n; t++)
		pat[t] = t < 1000;

	printf("\nFully busy for 1 s, then idle. Time for it to fall below\n");
	printf("10%% of a busy CPU (102 of %d):\n\n", LOAD_SCALE);
	printf("| estimator | decay to 10%% |\n|---|---:|\n");
	snprintf(lbl, sizeof(lbl), "ravg, %u ms half-life",
		 HALF_LIFE_NS / 1000000);
	print_cross(lbl, ticks_to_cross(pat, n, lo, 0, 0, 0, 1000));
	for (u32 p = 0; p < WALT_POLICY_NR; p++) {
		snprintf(lbl, sizeof(lbl), "walt, %u ms window, %s",
			 WINDOW_NS / 1000000, policy_name(p));
		print_cross(lbl, ticks_to_cross(pat, n, lo, 0, 1, p, 1000));
	}
	printf("\n");
}

/* ----------------------------------------------------- scenario: the burst */

static void scenario_burst(void)
{
	static u8 pat[MAX_TICKS];
	struct run r;
	int pre = 100, burst = 3 * (int)(WINDOW_NS / TICK_NS), n = 700, t;
	u32 peak_r = 0, peak_w = 0;

	for (t = 0; t < n; t++)
		pat[t] = (t >= pre && t < pre + burst);

	run_init(&r, BASE_NS);

	printf("## 2. A %d ms burst\n\n", burst);
	printf("Idle, one burst of %d ms (%d windows) at full speed, then idle.\n",
	       burst, burst / (int)(WINDOW_NS / TICK_NS));
	printf("Sampled every 16 ms; `truth` is the busy fraction of the\n");
	printf("trailing %u ms.\n\n", WINDOW_NS / 1000000);
	printf("| t (ms) | truth | ravg | walt |\n|---:|---:|---:|---:|\n");

	for (t = 0; t < n; t++) {
		u32 vr, vw;

		run_tick(&r, t, pat[t]);
		vr = read_ravg(&r, t);
		vw = read_walt(&r, t);
		if (vr > peak_r)
			peak_r = vr;
		if (vw > peak_w)
			peak_w = vw;
		if ((t - pre) % 16 == 0 && t >= pre - 16 && t <= pre + burst + 240)
			printf("| %d | %u | %u | %u |\n", t - pre,
			       truth_at(t), vr, vw);
	}
	printf("\nPeak reported during the burst: ravg **%u**, walt **%u**, "
	       "out of %d.\n", peak_r, peak_w, LOAD_SCALE);
	printf("The burst really is %d/%d of a CPU while it runs.\n\n",
	       LOAD_SCALE, LOAD_SCALE);
}

/* ---------------------------------------------- scenario: steady duty cycle */

static void scenario_duty(void)
{
	static u8 pat[MAX_TICKS];
	int period = 20, n = 4000, t;
	int duties[] = { 10, 25, 50, 75, 90 };
	size_t d;

	printf("## 3. Steady state is not where they differ\n\n");
	printf("A periodic task, %d ms period, held for %d s. Mean of the\n",
	       period, n / 1000);
	printf("reported value over the last second:\n\n");
	printf("| duty cycle | truth | ravg | walt AVG | walt MAX | walt default |\n");
	printf("|---:|---:|---:|---:|---:|---:|\n");

	for (d = 0; d < sizeof(duties) / sizeof(duties[0]); d++) {
		struct run r;
		u64 sum_r = 0, sum_w[WALT_POLICY_NR] = { 0 };
		int on = period * duties[d] / 100, cnt = 0;
		u32 p;

		for (t = 0; t < n; t++)
			pat[t] = (t % period) < on;

		run_init(&r, BASE_NS);
		for (t = 0; t < n; t++) {
			run_tick(&r, t, pat[t]);
			if (t < n - 1000)
				continue;
			sum_r += read_ravg(&r, t);
			for (p = 0; p < WALT_POLICY_NR; p++)
				sum_w[p] += read_walt_p(&r, t, p);
			cnt++;
		}
		printf("| %d%% | %d | %llu | %llu | %llu | %llu |\n", duties[d],
		       duties[d] * LOAD_SCALE / 100,
		       (unsigned long long)(sum_r / cnt),
		       (unsigned long long)(sum_w[WALT_POLICY_AVG] / cnt),
		       (unsigned long long)(sum_w[WALT_POLICY_MAX] / cnt),
		       (unsigned long long)(sum_w[WALT_POLICY_MAX_RECENT_AVG] / cnt));
	}
	printf("\n");
}

/* --------------------------------------------------- scenario: sleep & wake */

static void scenario_sleep(void)
{
	static u8 pat[MAX_TICKS];
	int busy = 400, n = 3000, t;
	int sleeps[] = { 50, 100, 200, 400, 800, 1600 };
	size_t s;

	printf("## 4. What a waking task looks like\n\n");
	printf("Fully busy for %d ms, then asleep. What each estimator still\n",
	       busy);
	printf("reports at the moment it wakes:\n\n");
	printf("| slept for | ravg | walt |\n|---:|---:|---:|\n");

	for (s = 0; s < sizeof(sleeps) / sizeof(sleeps[0]); s++) {
		struct run r;
		int wake = busy + sleeps[s];

		for (t = 0; t < n; t++)
			pat[t] = t < busy;

		run_init(&r, BASE_NS);
		for (t = 0; t <= wake && t < n; t++)
			run_tick(&r, t, pat[t]);

		printf("| %d ms | %u | %u |\n", sleeps[s],
		       read_ravg(&r, wake), read_walt(&r, wake));
	}
	printf("\nThe horizon is %d windows x %u ms = %u ms, and past it walt\n",
	       WALT_HIST_SIZE, WINDOW_NS / 1000000,
	       WALT_HIST_SIZE * WINDOW_NS / 1000000);
	printf("has nothing left to report. ravg has no horizon: it is still\n");
	printf("describing a task as busy long after it stopped being busy.\n\n");
}

/* ------------------------------------------------------- scenario: a spike */

static void scenario_spike(void)
{
	static u8 pat[MAX_TICKS];
	struct run r;
	int frame = 17, on_lo = 4, on_hi = 17, n = 3000, t;
	int spike = 2000, notice_r = -1, notice_w = -1;
	u32 thr;

	/* 60 Hz-ish: 4 ms of work per 17 ms frame, then a stall at t=spike */
	for (t = 0; t < n; t++)
		pat[t] = (t % frame) < (t < spike ? on_lo : on_hi);

	thr = LOAD_SCALE * 80 / 100;

	run_init(&r, BASE_NS);
	for (t = 0; t < n; t++) {
		u32 vr, vw;

		run_tick(&r, t, pat[t]);
		vr = read_ravg(&r, t);
		vw = read_walt(&r, t);
		if (t >= spike && notice_r < 0 && vr >= thr)
			notice_r = t - spike;
		if (t >= spike && notice_w < 0 && vw >= thr)
			notice_w = t - spike;
	}

	printf("## 5. A frame pipeline that falls behind\n\n");
	printf("%d ms of work per %d ms frame (~%d%% of a CPU), then the work\n",
	       on_lo, frame, on_lo * 100 / frame);
	printf("grows to fill the frame. Time until the reported utilization\n");
	printf("crosses 80%% of a CPU, the kind of threshold a scheduler uses\n");
	printf("to stop compacting cores or to raise frequency:\n\n");
	printf("| estimator | notices the stall after |\n|---|---:|\n");
	print_cross("ravg", notice_r);
	print_cross("walt", notice_w);
	printf("\n");
	(void)on_hi;
}

int main(void)
{
	printf("# lib/load: what each backend reports\n\n");
	printf("half-life %u ms, window %u ms, %d windows of history, "
	       "policy %s unless stated.\n\n",
	       HALF_LIFE_NS / 1000000, WINDOW_NS / 1000000, WALT_HIST_SIZE,
	       policy_name(WALT_POLICY_MAX_RECENT_AVG));

	scenario_step();
	scenario_burst();
	scenario_duty();
	scenario_sleep();
	scenario_spike();
	return 0;
}
