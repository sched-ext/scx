/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The windowed demand operations, included by walt.bpf.c once per address
 * space: WALT_AS qualifies the walt_data pointer, WALT_ARG tags the parameter,
 * WALT_INIT() opens every global subprogram and WALT_FN() names the
 * function. The arena flavor carries the _arena suffix and shares the
 * documentation below. No include guard on purpose.
 *
 * Everything here is written against plain integer operations and loops with
 * compile-time bounds, so the same source builds for the host - see
 * lib/selftests/host/walt_host_test.c, which runs it against a reference
 * model.
 */


/**
 * walt_busy_in - busy nanoseconds inside [@seg_start, @seg_end)
 * @seg_start: start of the segment under consideration
 * @seg_end: end of the segment
 * @busy_begin: the level took effect at this timestamp; before it, idle
 * @level: busy level in [0, WALT_SCALE]
 *
 * One formula serves both entry points. walt_sync() integrates a level that
 * has been held since ->last_at, so it passes @busy_begin = ->last_at.
 * walt_charge() is told about busy time that occupied the tail of the
 * interval, so it passes @busy_begin = @now - @delta_exec and a full level.
 */
static WALT_FN_ATTRS
u32 WALT_FN(walt_busy_in)(u64 seg_start, u64 seg_end, u64 busy_begin, u32 level)
{
	u64 b0 = seg_start > busy_begin ? seg_start : busy_begin;

	if (b0 >= seg_end || !level)
		return 0;

	return (u32)(((seg_end - b0) * level) >> WALT_SCALE_SHIFT);
}

/**
 * walt_commit - close the window being filled and start the next one
 * @wd: walt_data to advance
 * @window_ns: window length
 */
static WALT_FN_ATTRS
void WALT_FN(walt_commit)(struct walt_data WALT_AS *wd, u32 window_ns)
{
	u64 scaled = ((u64)wd->curr_exec << WALT_SCALE_SHIFT) / window_ns;

	if (scaled > WALT_SCALE_MAX)
		scaled = WALT_SCALE_MAX;

	wd->hist[wd->head & WALT_HIST_MASK] = (u16)scaled;
	wd->head = (wd->head + 1) & WALT_HIST_MASK;
	if (wd->nr_hist < WALT_HIST_SIZE)
		wd->nr_hist++;

	wd->window_start += window_ns;
	wd->curr_exec = 0;
}

/**
 * walt_rebuild - recompute the whole history after a long gap
 * @wd: walt_data to rebuild
 * @now: current timestamp
 * @window_ns: window length
 * @busy_begin: see walt_busy_in()
 * @level: see walt_busy_in()
 *
 * Called when more than WALT_HIST_SIZE windows have elapsed since the last
 * observation. Everything we were holding is older than the forget horizon,
 * so walking window by window would only overwrite it. Recomputing the whole
 * ring directly keeps the work bounded at WALT_HIST_SIZE iterations no matter
 * how long the task slept - which is the property the verifier cares about,
 * and the reason a sleeping task cannot make this loop unbounded.
 */
static WALT_FN_ATTRS
void WALT_FN(walt_rebuild)(struct walt_data WALT_AS *wd, u64 now, u32 window_ns,
			   u64 busy_begin, u32 level)
{
	u64 cur_idx = now / window_ns;
	u64 base_idx = cur_idx - WALT_HIST_SIZE;
	u64 ws;
	u32 busy;
	u64 scaled;
	int i;

	#pragma unroll
	for (i = 0; i < WALT_HIST_SIZE; i++) {
		ws = (base_idx + i) * window_ns;
		busy = WALT_FN(walt_busy_in)(ws, ws + window_ns, busy_begin, level);
		scaled = ((u64)busy << WALT_SCALE_SHIFT) / window_ns;
		if (scaled > WALT_SCALE_MAX)
			scaled = WALT_SCALE_MAX;
		wd->hist[(base_idx + i) & WALT_HIST_MASK] = (u16)scaled;
	}

	wd->window_start = cur_idx * window_ns;
	wd->head = (u8)(cur_idx & WALT_HIST_MASK);
	wd->nr_hist = WALT_HIST_SIZE;
	wd->curr_exec = WALT_FN(walt_busy_in)(wd->window_start, now, busy_begin, level);
	wd->last_at = now;
}

/**
 * walt_advance - the engine: move time forward, attributing busy ns on the way
 * @wd: walt_data to advance
 * @now: current timestamp
 * @window_ns: window length, must be the same across calls
 * @busy_begin: see walt_busy_in()
 * @level: see walt_busy_in()
 */
static WALT_FN_ATTRS
int WALT_FN(walt_advance)(struct walt_data WALT_AS *wd, u64 now, u32 window_ns,
			  u64 busy_begin, u32 level)
{
	u64 seg_start, win_end, cur_idx, last_idx;
	int i;

	if (!wd || !window_ns)
		return 0;

	/*
	 * Bootstrap. Adopting @now means a freshly allocated task context does
	 * not report a long idle history it never actually had, which would
	 * otherwise suppress a new task for its first WALT_HIST_SIZE windows.
	 */
	if (!wd->last_at) {
		wd->window_start = now - (now % window_ns);
		wd->last_at = now;
		wd->head = (u8)((wd->window_start / window_ns) & WALT_HIST_MASK);
		wd->curr_exec = 0;
		wd->nr_hist = 0;
		return 0;
	}

	/*
	 * Several CPUs may observe the same walt_data, so @now is not
	 * guaranteed to move forward. Treat the past as nothing happening,
	 * matching ravg_accumulate().
	 */
	if (now <= wd->last_at)
		return 0;

	if (busy_begin < wd->last_at)
		busy_begin = wd->last_at;

	cur_idx = now / window_ns;
	last_idx = wd->window_start / window_ns;

	if (cur_idx - last_idx >= WALT_HIST_SIZE) {
		WALT_FN(walt_rebuild)(wd, now, window_ns, busy_begin, level);
		return 0;
	}

	seg_start = wd->last_at;

	#pragma unroll
	for (i = 0; i < WALT_HIST_SIZE; i++) {
		win_end = wd->window_start + window_ns;
		if (now < win_end)
			break;

		wd->curr_exec += WALT_FN(walt_busy_in)(seg_start, win_end, busy_begin, level);
		WALT_FN(walt_commit)(wd, window_ns);
		seg_start = win_end;
	}

	wd->curr_exec += WALT_FN(walt_busy_in)(seg_start, now, busy_begin, level);
	if (wd->curr_exec > window_ns)
		wd->curr_exec = window_ns;

	wd->last_at = now;
	return 0;
}

/**
 * walt_reset - clear all history
 * @wd: walt_data to clear
 * @now: current timestamp, adopted as the start of a fresh window
 */
__weak
int WALT_FN(walt_reset)(struct walt_data WALT_AS WALT_ARG *wd, u64 now)
{
	WALT_INIT();
	volatile walt_word_t WALT_AS *w;
	int i;

	if (!wd)
		return 0;

	/*
	 * Clear word by word through a volatile alias rather than field by
	 * field. Written the obvious way, clang coalesces the stores into a
	 * memset, and through an arena pointer a memset is lowered without
	 * the address-space cast (clang < 22), so the verifier sees a plain
	 * store through a scalar and rejects the program. volatile keeps the
	 * five stores separate and costs nothing that matters here.
	 */
	w = (volatile walt_word_t WALT_AS *)wd;

	#pragma unroll
	for (i = 0; i < (int)(sizeof(*wd) / sizeof(walt_word_t)); i++)
		w[i] = 0;

	(void)now;
	return 0;
}

/**
 * walt_sync - bring the windows up to @now at the current level
 * @wd: walt_data to advance
 * @now: current timestamp
 * @window_ns: window length, must be the same across calls
 *
 * Use this from a periodic timer, or immediately before reading, when the
 * level has not changed. A reader that skips it sees state as of the last
 * observation, which can be arbitrarily stale for a sleeping task.
 */
__weak
int WALT_FN(walt_sync)(struct walt_data WALT_AS WALT_ARG *wd, u64 now, u32 window_ns)
{
	WALT_INIT();
	if (!wd)
		return 0;

	return WALT_FN(walt_advance)(wd, now, window_ns, wd->last_at, wd->level);
}

/**
 * walt_set_level - integrate the old level up to @now, then adopt a new one
 * @wd: walt_data to update
 * @level: new busy level, clamped into [0, WALT_SCALE_MAX]
 * @now: current timestamp
 * @window_ns: window length, must be the same across calls
 *
 * This is the ravg_accumulate() shape: pass WALT_SCALE_MAX when the entity
 * becomes busy and 0 when it goes idle, and the windows fill with its duty
 * cycle. Swapping ravg for walt in an existing scheduler is a change of call,
 * not a change of call site.
 */
__weak
int WALT_FN(walt_set_level)(struct walt_data WALT_AS WALT_ARG *wd, u32 level, u64 now,
			    u32 window_ns)
{
	WALT_INIT();
	if (!wd)
		return 0;

	if (level > WALT_SCALE_MAX)
		level = WALT_SCALE_MAX;

	WALT_FN(walt_advance)(wd, now, window_ns, wd->last_at, wd->level);

	wd->level = (u16)level;
	if (!wd->last_at)
		wd->last_at = now;

	return 0;
}

/**
 * walt_charge - record @delta_exec ns of execution ending at @now
 * @wd: walt_data to update
 * @delta_exec: busy nanoseconds, taken to occupy [@now - @delta_exec, @now]
 * @now: current timestamp
 * @window_ns: window length, must be the same across calls
 *
 * The natural entry point for a scheduler that already computes runtime
 * deltas in ops.stopping()/ops.tick(). The busy time is apportioned across
 * window boundaries rather than dumped into whichever window happens to be
 * current, so a slice that straddles a boundary is accounted where it ran.
 */
__weak
int WALT_FN(walt_charge)(struct walt_data WALT_AS WALT_ARG *wd, u64 delta_exec, u64 now,
			 u32 window_ns)
{
	WALT_INIT();
	u64 busy_begin;

	if (!wd)
		return 0;

	busy_begin = delta_exec < now ? now - delta_exec : 0;

	return WALT_FN(walt_advance)(wd, now, window_ns, busy_begin, WALT_SCALE);
}

/**
 * walt_read - reduce the committed history to a single demand figure
 * @wd: walt_data to read
 * @policy: one of enum walt_policy
 *
 * Returns a value in [0, WALT_SCALE_MAX]. Does not mutate, so it is safe to
 * call on another CPU's or another task's state; in exchange the reading can
 * be up to one window stale. Use walt_read_now() where that matters.
 */
__weak
u32 WALT_FN(walt_read)(struct walt_data WALT_AS WALT_ARG *wd, u32 policy)
{
	WALT_INIT();
	u32 head, n, i, idx, v, recent = 0, max = 0, sum = 0, avg;

	if (!wd || !wd->nr_hist)
		return 0;

	head = wd->head;
	n = wd->nr_hist;
	recent = wd->hist[(head + WALT_HIST_SIZE - 1) & WALT_HIST_MASK];

	/*
	 * Every slot is swept, not just the ->nr_hist committed ones. Slots
	 * that have never been written are zero, so they change neither the
	 * sum nor the maximum, and dividing by ->nr_hist still gives the mean
	 * over real windows while the history is filling. Sweeping the whole
	 * ring keeps the trip count a compile-time constant, which is what
	 * lets this unroll and stay trivial for the verifier.
	 */
	#pragma unroll
	for (i = 0; i < WALT_HIST_SIZE; i++) {
		idx = (head + WALT_HIST_SIZE - 1 - i) & WALT_HIST_MASK;
		v = wd->hist[idx];
		if (v > max)
			max = v;
		sum += v;
	}

	avg = sum / n;

	switch (policy) {
	case WALT_POLICY_RECENT:
		return recent;
	case WALT_POLICY_MAX:
		return max;
	case WALT_POLICY_AVG:
		return avg;
	case WALT_POLICY_MAX_RECENT_AVG:
	default:
		return recent > avg ? recent : avg;
	}
}

/**
 * walt_read_now - sync to @now, then read
 * @wd: walt_data to read
 * @now: current timestamp
 * @window_ns: window length, must be the same across calls
 * @policy: one of enum walt_policy
 *
 * Mutates @wd. Use it for the entity you are currently scheduling; use
 * walt_read() for everybody else.
 */
__weak
u32 WALT_FN(walt_read_now)(struct walt_data WALT_AS WALT_ARG *wd, u64 now, u32 window_ns,
			   u32 policy)
{
	WALT_INIT();
	if (!wd)
		return 0;

	WALT_FN(walt_advance)(wd, now, window_ns, wd->last_at, wd->level);

	return WALT_FN(walt_read)(wd, policy);
}
