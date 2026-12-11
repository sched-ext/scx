/* SPDX-License-Identifier: GPL-2.0 */
/*
 * WALT - Window-Assisted Load Tracking.
 *
 * A windowed demand estimator for BPF schedulers, as an alternative to the
 * exponentially decayed average in <lib/ravg.h>.
 *
 * Where ravg (like PELT) decays geometrically and is therefore slow both to
 * rise and to forget, WALT divides time into fixed windows, records how busy
 * each of the last WALT_HIST_SIZE windows was, and lets the caller choose how
 * to reduce that history to a single demand figure. The practical difference:
 * a task that goes from idle to busy reaches full demand after one window
 * rather than several half-lives, and a task that stops is forgotten after at
 * most WALT_HIST_SIZE windows rather than decaying forever. That matters for
 * bursty, deadline-driven work - frame pipelines, audio, request handlers -
 * which is the workload sched_ext schedulers are most often tuned for.
 *
 * Window boundaries are aligned to absolute time (ts / window_ns), not to the
 * instant each walt_data was first touched. Two walt_data that have been
 * synced to the same @now therefore have the same ->head, and slot k covers
 * the same wall-clock interval in both. That is what makes it correct and
 * cheap for a caller to sum or compare demand across tasks, CPUs or domains
 * without any transfer-in/transfer-out bookkeeping of the kind ravg_transfer()
 * has to do.
 *
 * Assumes vmlinux.h has already been included.
 */
#ifndef __SCX_WALT_BPF_H__
#define __SCX_WALT_BPF_H__

/*
 * A u64 that may alias struct walt_data, used for word-wise clears and
 * copies. See walt_reset() for why the obvious field-by-field form is not
 * usable on arena-resident state.
 */
typedef u64 __attribute__((may_alias)) walt_word_t;

enum walt_consts {
	/*
	 * Number of completed windows kept. Must be a power of two: the slot
	 * index is a mask of the absolute window index.
	 */
	WALT_HIST_SIZE		= 8,
	WALT_HIST_MASK		= WALT_HIST_SIZE - 1,

	/*
	 * Scaling. WALT_SCALE is the arithmetic unit - pass it as a level to
	 * mean "fully busy" and the nanosecond maths stays exact. Stored and
	 * returned values saturate at WALT_SCALE_MAX because a window lives in
	 * a u16; the resulting 1-in-65536 shortfall is far below the noise in
	 * anything a scheduler does with it.
	 */
	WALT_SCALE_SHIFT	= 16,
	WALT_SCALE		= 1 << WALT_SCALE_SHIFT,
	WALT_SCALE_MAX		= WALT_SCALE - 1,

	/*
	 * Default window. 20ms matches the upstream WALT default and divides
	 * evenly into the 10ms stat intervals most scx schedulers already run.
	 * Callers pass the window on every call; it is not stored, so keeping
	 * it identical across calls on the same walt_data is the caller's job.
	 */
	WALT_WINDOW_DFL_NS	= 20000000ULL,
	WALT_WINDOW_MIN_NS	= 1000000ULL,	/* 1ms  */
	WALT_WINDOW_MAX_NS	= 100000000ULL,	/* 100ms */
};

/**
 * enum walt_policy - how to reduce the window history to one number
 * @WALT_POLICY_RECENT: the most recently completed window only. Most
 *	responsive, noisiest.
 * @WALT_POLICY_MAX: the busiest window in history. Never under-estimates a
 *	bursty task; slow to release capacity.
 * @WALT_POLICY_AVG: mean over the recorded windows. Closest in character to
 *	ravg, but with a hard forget horizon.
 * @WALT_POLICY_MAX_RECENT_AVG: max(recent, average). The upstream WALT
 *	default: tracks a rising task immediately, falls back to the average
 *	once the burst passes.
 */
enum walt_policy {
	WALT_POLICY_RECENT		= 0,
	WALT_POLICY_MAX			= 1,
	WALT_POLICY_AVG			= 2,
	WALT_POLICY_MAX_RECENT_AVG	= 3,
	WALT_POLICY_NR,
};

/**
 * struct walt_data - windowed demand state
 * @window_start: absolute, window-aligned start of the window being filled
 * @last_at: timestamp of the last observation; the level is held from here
 * @curr_exec: busy ns accumulated into the current window
 * @level: current busy level in [0, WALT_SCALE], integrated over time by
 *	walt_set_level()/walt_sync(). Ignored by walt_charge() callers, which
 *	supply busy time explicitly.
 * @head: slot the current window will be committed into
 * @nr_hist: committed windows, saturating at WALT_HIST_SIZE
 * @hist: completed windows, each scaled to [0, WALT_SCALE_MAX]
 *
 * Zeroing is enough for initialization: the first observation adopts @now as
 * the window start rather than charging from the epoch.
 */
struct walt_data {
	u64			window_start;
	u64			last_at;
	u32			curr_exec;
	u16			level;
	u8			head;
	u8			nr_hist;
	u16			hist[WALT_HIST_SIZE];
};

#define WALT_FN_ATTRS __attribute__((unused, always_inline))

#ifdef __BPF__

#ifndef __arena
#ifdef SCX_ARENA_SCALAR
#define __arena
#else
#define __arena __attribute__((address_space(1)))
#endif
#endif /* __arena */

#ifndef __arg_arena
#define __arg_arena __attribute((btf_decl_tag("arg:arena")))
#endif /* __arg_arena */

int walt_reset(struct walt_data *wd, u64 now);
int walt_sync(struct walt_data *wd, u64 now, u32 window_ns);
int walt_set_level(struct walt_data *wd, u32 level, u64 now, u32 window_ns);
int walt_charge(struct walt_data *wd, u64 delta_exec, u64 now, u32 window_ns);
u32 walt_read(struct walt_data *wd, u32 policy);
u32 walt_read_now(struct walt_data *wd, u64 now, u32 window_ns, u32 policy);

/* the same operations on state that lives in the arena */
int walt_reset_arena(struct walt_data __arena __arg_arena *wd, u64 now);
int walt_sync_arena(struct walt_data __arena __arg_arena *wd, u64 now, u32 window_ns);
int walt_set_level_arena(struct walt_data __arena __arg_arena *wd, u32 level, u64 now,
			 u32 window_ns);
int walt_charge_arena(struct walt_data __arena __arg_arena *wd, u64 delta_exec, u64 now,
		      u32 window_ns);
u32 walt_read_arena(struct walt_data __arena __arg_arena *wd, u32 policy);
u32 walt_read_now_arena(struct walt_data __arena __arg_arena *wd, u64 now, u32 window_ns,
			u32 policy);

/**
 * walt_scale_to_ns - convert a demand reading back to nanoseconds per window
 * @demand: value returned by walt_read(), in [0, WALT_SCALE_MAX]
 * @window_ns: the window the reading was taken with
 */
static WALT_FN_ATTRS u64 walt_scale_to_ns(u32 demand, u32 window_ns)
{
	return ((u64)demand * window_ns) >> WALT_SCALE_SHIFT;
}

/**
 * walt_scale_to_cap - convert a demand reading to a 0..1024 capacity figure
 * @demand: value returned by walt_read(), in [0, WALT_SCALE_MAX]
 *
 * Most scx schedulers express utilization on a 1024 scale (SCX_CPUPERF_ONE,
 * LAVD_SCALE). This is the bridge.
 */
static WALT_FN_ATTRS u32 walt_scale_to_cap(u32 demand)
{
	return demand >> (WALT_SCALE_SHIFT - 10);
}

/*
 * Keep this a sequence of naturally aligned u64s. A struct assignment through
 * an arena pointer becomes a memcpy that clang expands after the pass which
 * marks the pointer as arena-resident, so up to clang 19 the expansion can
 * lose the address-space cast and make the verifier see a scalar dereference.
 * Explicit, unrolled word accesses retain the cast while covering newly added
 * words without another field-by-field copy list. Same reasoning, and the same
 * shape, as struct ravg_data.
 */
_Static_assert(sizeof(struct walt_data) == 5 * sizeof(u64),
	       "update the walt_data word-layout assertion");
_Static_assert(_Alignof(struct walt_data) >= _Alignof(u64),
	       "walt_data must remain naturally aligned");

static WALT_FN_ATTRS int walt_to_arena(struct walt_data __arena *to, struct walt_data *from)
{
	#pragma unroll
	for (u32 i = 0; i < sizeof(*to) / sizeof(u64); i++)
		((__u64_alias_t __arena *)to)[i] = ((__u64_alias_t *)from)[i];

	return 0;
}

static WALT_FN_ATTRS int walt_from_arena(struct walt_data *to, struct walt_data __arena *from)
{
	#pragma unroll
	for (u32 i = 0; i < sizeof(*to) / sizeof(u64); i++)
		((__u64_alias_t *)to)[i] = ((__u64_alias_t __arena *)from)[i];

	return 0;
}

#endif /* __BPF__ */

#endif /* __SCX_WALT_BPF_H__ */
