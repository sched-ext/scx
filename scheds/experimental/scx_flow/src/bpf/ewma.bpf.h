// SPDX-License-Identifier: GPL-2.0
/*
 * Moving averages of the flow scheduler.
 *
 * Every average the scheduler keeps lives here: the formula, the state it
 * keeps and the way to read the result. It is included by maps.bpf.h after
 * the tunables, so that the state can be embedded in the task context and
 * the system statistics, and it needs nothing but those
 * tunables and flow_min() and flow_max(). The other files hand it samples
 * and read the averages, and never touch the fields themselves.
 *
 * Every average moves 1/8 of the way toward each new sample, which is
 * cheap and smooth enough for what it feeds. The average burst of a task
 * and the rates at which it wakes others and goes to sleep belong to the
 * task, and the latency criticality that the timer folds every period
 * belongs to the system. The CPU time a task has run since it woke up is
 * kept exactly, next to the average of its bursts that it is folded into
 * once the burst ends, and a bounded part of it may be forgiven when the
 * task spins in sched_yield(), see flow_charge_yield().
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_EWMA_BPF_H
#define __FLOW_EWMA_BPF_H

/* How often something happens: when it last did, and its rate in Hz. */
struct flow_rate_ewma {
	u64	clk;
	u64	hz;
};

/* What a task runs between waking up and going to sleep. */
struct flow_burst_ewma {
	u64	acc;			/* CPU time since the task woke up */
	u64	avg;			/* average length of a burst */
};

struct flow_task_ewma {
	struct flow_burst_ewma	burst;
	struct flow_rate_ewma	wake;	/* the task waking up others */
	struct flow_rate_ewma	wait;	/* the task going to sleep */
};

/* The latency criticality of the tasks that started in each period. */
struct flow_lat_ewma {
	u64	avg;			/* average over periods */
	u64	max;			/* average of the highest per period */
};

/* Moving average with a 1/8 gain. A zero sample leaves the average alone. */
static __always_inline u64 flow_ewma_avg(u64 old, u64 sample)
{
	if (!sample)
		return old;
	if (!old)
		return sample;
	return old - (old >> 3) + (sample >> 3);
}

/* Fold the interval between two events into an event rate in Hz. */
static __always_inline u64 flow_ewma_rate(u64 old_hz, u64 interval_ns)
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
static __always_inline void flow_rate_ewma_note(struct flow_rate_ewma *r, u64 now)
{
	if (r->clk && time_after(now, r->clk))
		r->hz = flow_ewma_rate(r->hz, now - r->clk);
	r->clk = now;
}

static __always_inline u64 flow_rate_ewma_hz(const struct flow_rate_ewma *r)
{
	return r->hz;
}

/* What the task ran since it woke up, exact. */
static __always_inline u64 flow_ewma_acc(const struct flow_task_ewma *e)
{
	return e->burst.acc;
}

static __always_inline void flow_ewma_add_run(struct flow_task_ewma *e, u64 ns)
{
	e->burst.acc += ns;
}

/* Take @ns off what the task ran since it woke up. */
static __always_inline void flow_ewma_forgive(struct flow_task_ewma *e, u64 ns)
{
	e->burst.acc -= ns < e->burst.acc ? ns : e->burst.acc;
}

/* Averages of a task that has not run yet. The only way to reset them. */
static __always_inline void flow_ewma_init(struct flow_task_ewma *e)
{
	__builtin_memset(e, 0, sizeof(*e));
}

/* The task woke up, so the burst it runs now starts from nothing. */
static __always_inline void flow_ewma_restart(struct flow_task_ewma *e)
{
	e->burst.acc = 0;
}

/* The burst that the task ran since it woke up is complete. */
static __always_inline void flow_ewma_note_burst(struct flow_task_ewma *e)
{
	e->burst.avg = flow_ewma_avg(e->burst.avg, e->burst.acc);
}

/* Average length of the bursts that ended. */
static __always_inline u64 flow_ewma_burst_avg(const struct flow_task_ewma *e)
{
	return e->burst.avg;
}

/*
 * Expected length of the current burst: the average of completed bursts,
 * or what the task already ran since it woke up if that is longer.
 */
static __always_inline u64 flow_ewma_burst(const struct flow_task_ewma *e)
{
	return flow_max(e->burst.avg, e->burst.acc);
}

/*
 * The burst of the task ended at @now. That happens once per sleep, so the
 * interval between two of them says how often the task sleeps.
 */
static __always_inline void flow_ewma_end_burst(struct flow_task_ewma *e, u64 now)
{
	flow_ewma_note_burst(e);
	flow_rate_ewma_note(&e->wait, now);
}

/* The task woke up another one at @now. */
static __always_inline void flow_ewma_note_wake(struct flow_task_ewma *e, u64 now)
{
	flow_rate_ewma_note(&e->wake, now);
}

static __always_inline u64 flow_ewma_wake_hz(const struct flow_task_ewma *e)
{
	return flow_rate_ewma_hz(&e->wake);
}

static __always_inline u64 flow_ewma_wait_hz(const struct flow_task_ewma *e)
{
	return flow_rate_ewma_hz(&e->wait);
}

/* Both numbers are written by the timer and read anywhere. */
static __always_inline void flow_lat_ewma_set(struct flow_lat_ewma *l, u64 avg, u64 max)
{
	WRITE_ONCE(l->avg, avg);
	WRITE_ONCE(l->max, max);
}

static __always_inline u64 flow_lat_ewma_avg(const struct flow_lat_ewma *l)
{
	return READ_ONCE(l->avg);
}

static __always_inline u64 flow_lat_ewma_max(const struct flow_lat_ewma *l)
{
	return READ_ONCE(l->max);
}

#endif /* __FLOW_EWMA_BPF_H */
