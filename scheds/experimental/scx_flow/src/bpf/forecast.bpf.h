// SPDX-License-Identifier: GPL-2.0
/*
 * Forecasts of the flow scheduler.
 *
 * Everything the scheduler averages lives here: the formulas, the state
 * they keep and the way to read the result. It is included by maps.bpf.h
 * after the tunables, so that the state can be embedded in the task
 * context, the system statistics and the state of a CPU, and it needs
 * nothing but those tunables and flow_min() and flow_max(). The other
 * files hand it samples and read what it makes of them, and never touch
 * the fields themselves.
 *
 * Every average moves 1/8 of the way toward each new sample, which is
 * cheap and smooth enough for what it feeds. The average burst of a task
 * and the rates at which it wakes others and goes to sleep belong to the
 * task, the latency criticality that the timer folds every period belongs
 * to the system, and the share of time a CPU was busy belongs to the CPU.
 *
 * Besides the average, a task keeps a forecast of its next burst, and how
 * far its bursts stray from the average. The forecast rises slowly and
 * falls fast, so one short burst halves it while one long burst barely
 * moves it. Overestimating would delay a task that is about to sleep,
 * and underestimating costs little, as the exact length of the burst
 * so far takes over once it is longer. The forecast is only trusted for
 * a task with enough bursts behind it and bursts that are steady, see
 * flow_fc_burst_steady(). The counters that tell are private to this file.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_FORECAST_BPF_H
#define __FLOW_FORECAST_BPF_H

/* How often something happens: when it last did, and its rate in Hz. */
struct flow_rate_fc {
	u64	clk;
	u64	hz;
};

enum flow_fc_consts {
	/* The forecast of the next burst rises by 1/8 and falls by 1/2. */
	FLOW_FC_RISE_SHIFT	= 3,
	FLOW_FC_FALL_SHIFT	= 1,

	/* The deviation moves 1/4 of the way toward each new one. */
	FLOW_FC_DEV_SHIFT	= 2,

	/* Bursts a task needs behind it before its forecast counts. */
	FLOW_FC_SAMPLES		= 4,
};

/* What a task runs between waking up and going to sleep. */
struct flow_burst_fc {
	u64	acc;			/* CPU time since the task woke up */
	u64	avg;			/* average length of a burst */
	u64	next;			/* forecast of the next burst, capped */
	u32	dev;			/* average distance from avg, capped */
	u8	seen;			/* bursts counted, capped */
};

struct flow_task_fc {
	struct flow_burst_fc	burst;
	struct flow_rate_fc	wake;	/* the task waking up others */
	struct flow_rate_fc	wait;	/* the task going to sleep */
};

/* The latency criticality of the tasks that started in each period. */
struct flow_lat_fc {
	u64	avg;			/* average over periods */
	u64	max;			/* average of the highest per period */
};

/* How much of the time a CPU had a task to run, FLOW_UTIL_ONE for all. */
struct flow_util_fc {
	u32	avg;
};

/* Moving average with a 1/8 gain. A zero sample leaves the average alone. */
static __always_inline u64 flow_fc_avg(u64 old, u64 sample)
{
	if (!sample)
		return old;
	if (!old)
		return sample;
	return old - (old >> 3) + (sample >> 3);
}

/* Fold the interval between two events into an event rate in Hz. */
static __always_inline u64 flow_fc_rate(u64 old_hz, u64 interval_ns)
{
	u64 hz;

	if (!interval_ns)
		return old_hz;
	hz = FLOW_NSEC_PER_SEC / interval_ns;
	if (!old_hz)
		return hz;
	return old_hz - (old_hz >> 3) + (hz >> 3);
}

/*
 * An event happened at @now. @r holds when the previous one did and the
 * rate so far, which now takes in the interval between the two. The first
 * event only starts the clock.
 */
static __always_inline void flow_rate_fc_note(struct flow_rate_fc *r, u64 now)
{
	if (r->clk && time_after(now, r->clk))
		r->hz = flow_fc_rate(r->hz, now - r->clk);
	r->clk = now;
}

static __always_inline u64 flow_rate_fc_hz(const struct flow_rate_fc *r)
{
	return r->hz;
}

/* What the task ran since it woke up, exact. */
static __always_inline u64 flow_fc_acc(const struct flow_task_fc *fc)
{
	return fc->burst.acc;
}

static __always_inline void flow_fc_add_run(struct flow_task_fc *fc, u64 ns)
{
	fc->burst.acc += ns;
}

/* A forecast with nothing known yet. The only way to reset one. */
static __always_inline void flow_fc_init(struct flow_task_fc *fc)
{
	__builtin_memset(fc, 0, sizeof(*fc));
}

/* The task woke up, so the burst it runs now starts from nothing. */
static __always_inline void flow_fc_restart(struct flow_task_fc *fc)
{
	fc->burst.acc = 0;
}

/* Forecast that goes up 1/8 of the way to a sample and down 1/2 of it. */
static __always_inline u64 flow_fc_track(u64 old, u64 sample)
{
	if (sample >= old)
		return old + ((sample - old) >> FLOW_FC_RISE_SHIFT);
	return old - ((old - sample) >> FLOW_FC_FALL_SHIFT);
}

/* Average distance with a 1/4 gain, the way a round trip time is tracked. */
static __always_inline u32 flow_fc_dev(u32 old, u64 dist)
{
	if (dist >= old)
		return old + ((dist - old) >> FLOW_FC_DEV_SHIFT);
	return old - ((old - dist) >> FLOW_FC_DEV_SHIFT);
}

/*
 * The burst that the task ran since it woke up is complete. A burst in
 * which it ran nothing says nothing. This is the only place that counts
 * bursts, and the count stops at FLOW_FC_SAMPLES. The first burst has
 * nothing to be measured against, so the first distance seeds the
 * deviation, as the first sample does for the average. It runs under the
 * runqueue lock of the task, so it never runs twice at once for the same
 * task.
 */
static __always_inline void flow_fc_note_burst(struct flow_task_fc *fc)
{
	struct flow_burst_fc *b = &fc->burst;
	u64 dist;

	if (!b->acc)
		return;
	if (b->seen) {
		dist = b->acc > b->avg ? b->acc - b->avg : b->avg - b->acc;
		dist = flow_min(dist, FLOW_BURST_MAX_NS);
		b->dev = b->seen == 1 ? dist : flow_fc_dev(b->dev, dist);
	}
	b->avg = flow_fc_avg(b->avg, b->acc);
	b->next = flow_fc_track(b->next, flow_min(b->acc, FLOW_BURST_MAX_NS));
	if (b->seen < FLOW_FC_SAMPLES)
		b->seen++;
}

/*
 * The task has enough bursts behind it, and they are steady: they stray
 * from their average by no more than half of it, which is as far as bursts
 * spread evenly from nothing to twice the average. The rule for enough data
 * and the one for steady bursts are only here.
 */
static __always_inline bool flow_fc_burst_steady(const struct flow_task_fc *fc)
{
	const struct flow_burst_fc *b = &fc->burst;

	return b->seen >= FLOW_FC_SAMPLES &&
	       b->dev <= flow_min(b->avg, FLOW_BURST_MAX_NS) >> 1;
}

/*
 * The length of the current burst to rank the task by, given that it ran
 * @acc since it woke up: the exact @acc, or the larger of @acc and the
 * forecast of the burst when the bursts of the task are steady. A task
 * that is not known well enough gets @acc alone, the same as with no
 * forecast at all, and so one with uneven bursts, such as a game thread
 * that now and then takes a long frame, is not ranked behind the others
 * for the one long frame. The result is never below @acc.
 */
static __always_inline u64 flow_fc_rank_burst(const struct flow_task_fc *fc, u64 acc)
{
	return flow_fc_burst_steady(fc) ? flow_max(acc, fc->burst.next) : acc;
}

/* Average length of the bursts that ended. */
static __always_inline u64 flow_fc_burst_avg(const struct flow_task_fc *fc)
{
	return fc->burst.avg;
}

/*
 * Expected length of the current burst: the average of completed bursts,
 * or what the task already ran since it woke up if that is longer.
 */
static __always_inline u64 flow_fc_burst(const struct flow_task_fc *fc)
{
	return flow_max(fc->burst.avg, fc->burst.acc);
}

/*
 * The burst of the task ended at @now. That happens once per sleep, so the
 * interval between two of them says how often the task sleeps.
 */
static __always_inline void flow_fc_end_burst(struct flow_task_fc *fc, u64 now)
{
	flow_fc_note_burst(fc);
	flow_rate_fc_note(&fc->wait, now);
}

/* The task woke up another one at @now. */
static __always_inline void flow_fc_note_wake(struct flow_task_fc *fc, u64 now)
{
	flow_rate_fc_note(&fc->wake, now);
}

static __always_inline u64 flow_fc_wake_hz(const struct flow_task_fc *fc)
{
	return flow_rate_fc_hz(&fc->wake);
}

static __always_inline u64 flow_fc_wait_hz(const struct flow_task_fc *fc)
{
	return flow_rate_fc_hz(&fc->wait);
}

/* Both numbers are written by the timer and read anywhere. */
static __always_inline void flow_lat_fc_set(struct flow_lat_fc *l, u64 avg, u64 max)
{
	WRITE_ONCE(l->avg, avg);
	WRITE_ONCE(l->max, max);
}

static __always_inline u64 flow_lat_fc_avg(const struct flow_lat_fc *l)
{
	return READ_ONCE(l->avg);
}

static __always_inline u64 flow_lat_fc_max(const struct flow_lat_fc *l)
{
	return READ_ONCE(l->max);
}

/*
 * A period ended in which the CPU was busy for @share, out of
 * FLOW_UTIL_ONE. Returns the new average.
 */
static __always_inline u32 flow_util_fc_note(struct flow_util_fc *u, u64 share)
{
	u32 util = u->avg - (u->avg >> 3) + (share >> 3);

	u->avg = util;
	return util;
}

#endif /* __FLOW_FORECAST_BPF_H */
