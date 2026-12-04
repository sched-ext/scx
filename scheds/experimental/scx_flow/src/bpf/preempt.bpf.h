// SPDX-License-Identifier: GPL-2.0
/*
 * Preemption for the flow scheduler.
 *
 * After a task is queued, flow looks for an idle CPU to wake up. If there
 * is none and the task is urgent enough, it asks the running task with the
 * lowest latency criticality in the LLC to give up its CPU. The request
 * shortens the slice of that task instead of sending an IPI, so the CPU
 * switches at its next scheduling point. Each CPU publishes the latency
 * criticality of its task and when that task is expected to stop, and an
 * enqueue claims its victim by clearing that stamp, and the CPU of the
 * victim is interrupted as well, since a whole tick can pass before it
 * looks at its slice again. A task whose bursts are shorter than a maximum
 * slice and that wakes up while every CPU computes interrupts a CPU whose
 * task has been computing for a long time instead, right away.
 *
 * At every tick, a task that already had a minimum slice gives up the CPU
 * when a waiting task is due before it, so an urgent wakeup waits for at
 * most about one tick even when every CPU is busy. The same test decides
 * whether a task whose slice ran out may keep its CPU, see
 * flow_keep_prev().
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_PREEMPT_BPF_H
#define __FLOW_PREEMPT_BPF_H

#include "maps.bpf.h"
#include "slice.bpf.h"
#include "fair.bpf.h"
#include "placement.bpf.h"

struct flow_victim {
	s32	cpu;
	u32	lat_cri;
	u64	est_stop;
};

/*
 * When a task that has run for @acc since waking up and now gets @slice on
 * @cpu is expected to stop: at the end of a typical burst, or at the end of
 * the slice once it is past that. The burst is in work, and @cpu takes
 * longer for it when it is a slow one, so it is converted before it is
 * compared with the slice, which is time.
 */
static __always_inline u64 flow_est_stop(const struct flow_task_ctx *t, s32 cpu, u64 acc,
					 u64 slice, u64 now)
{
	u64 avg = flow_ewma_burst_avg(&t->ewma);

	return now + (avg > acc ? flow_min(flow_time_on(cpu, avg - acc), slice) : slice);
}

/*
 * Wake up an idle CPU that can run @p. A pinned task can only use @cpu.
 * When ops.select_cpu() already looked for an idle CPU and found none,
 * there is no point in searching again.
 */
static bool flow_kick_idle(struct task_struct *p, const struct flow_task_ctx *t, s32 cpu,
			   bool pinned, u64 enq_flags)
{
	s32 idle;

	if (pinned)
		idle = scx_bpf_test_and_clear_cpu_idle(cpu) ? cpu : -EBUSY;
	else if (!__COMPAT_is_enq_cpu_selected(enq_flags))
		idle = flow_pick_idle_cpu(p, t, cpu, 0);
	else
		return false;

	if (idle < 0)
		return false;
	scx_bpf_kick_cpu(idle, SCX_KICK_IDLE);
	flow_stat_inc(FLOW_STAT_KICK_IDLE);
	return true;
}

/*
 * A CPU is a victim candidate when its task is less latency critical than
 * the enqueued one and is expected to keep the CPU for longer than until
 * @est_stop. A CPU without a stop stamp is idle or was already claimed by
 * another enqueue.
 */
static bool flow_probe_victim(s32 cpu, u32 lat_cri, u64 est_stop, struct flow_victim *v)
{
	struct flow_cpu_state *cs;
	u32 victim_lat_cri;
	u64 stop;

	if (!flow_cpu_valid(cpu))
		return false;
	cs = flow_cpu_state(cpu);
	stop = flow_cs_est_stop(cs);
	victim_lat_cri = flow_cs_lat_cri(cs);
	if (!stop || victim_lat_cri >= lat_cri || !time_after(stop, est_stop))
		return false;

	v->cpu = cpu;
	v->lat_cri = victim_lat_cri;
	v->est_stop = stop;
	return true;
}

/*
 * Claim the victim by clearing its stop stamp, so that concurrent
 * enqueues pick someone else.
 */
static __always_inline bool flow_claim_victim(const struct flow_victim *v)
{
	return flow_cpu_valid(v->cpu) && flow_cs_claim(flow_cpu_state(v->cpu), v->est_stop);
}

/*
 * Claim the victim, then shorten the slice of its task. A slice of one
 * nanosecond, rather than zero, keeps the kernel from refilling it with the
 * default slice. The victim only notices the new slice at its next tick,
 * so its CPU is kicked to switch right away.
 */
static bool flow_ask_yield(const struct flow_victim *v)
{
	struct task_struct *curr;
	bool asked = false;

	if (!flow_claim_victim(v))
		return false;

	bpf_rcu_read_lock();
	curr = __COMPAT_scx_bpf_cpu_curr(v->cpu);
	if (curr && curr->pid)
		asked = scx_bpf_task_set_slice(curr, 1);
	bpf_rcu_read_unlock();
	if (asked)
		scx_bpf_kick_cpu(v->cpu, SCX_KICK_PREEMPT);
	return asked;
}

/* @t is latency critical enough to make another task give up its CPU. */
static __always_inline bool flow_is_urgent(const struct flow_task_ctx *t)
{
	u64 thr = READ_ONCE(flow_sys_stat.thr_lat_cri);

	return thr && flow_lat_cri(t) >= thr;
}

/*
 * @t starts on the CPU of @cs at @now. A task urgent enough to preempt
 * others counts as latency critical, and the CPU it runs on should leave
 * idle states quickly for a while, so that the next wakeup of the task
 * there is not held up, see flow_note_fast_wake(). The stamp is written at
 * most once per period, as it shares a cache line with hot fields.
 */
static __always_inline void flow_note_lat_crit(struct flow_cpu_state *cs,
					       const struct flow_task_ctx *t, u64 now)
{
	if (flow_is_urgent(t) && now - READ_ONCE(cs->lat_crit_clk) >= FLOW_STAT_INTERVAL_NS)
		WRITE_ONCE(cs->lat_crit_clk, now);
}

/*
 * Look for a victim for @p among the CPUs of the LLC that @p can use. @cpu
 * is checked first, then a few random CPUs, and the better of the first
 * two candidates goes to @v. Random probes keep enqueues on different CPUs
 * from all going after the same victim. A @pinned task only looks at @cpu:
 * the CPU mask of a task that disabled migration still spans other CPUs,
 * which it could not use.
 */
static bool flow_pick_victim(struct task_struct *p, struct flow_task_ctx *t, s32 cpu, u32 llc,
			     bool pinned, struct flow_victim *v)
{
	struct flow_victim cand[2];
	struct bpf_cpumask *llc_mask;
	u64 now, est_stop;
	u32 nr = 0, i;

	now = flow_now();
	est_stop = flow_est_stop(t, cpu, flow_acc(t), flow_calc_slice(t, cpu), now);
	if (flow_probe_victim(cpu, flow_lat_cri(t), est_stop, &cand[0]))
		nr = 1;

	llc_mask = flow_llc_mask(llc);
	if (llc_mask && !pinned) {
		bpf_for(i, 0, FLOW_VICTIM_PROBES) {
			s32 probe;

			if (nr >= 2)
				break;
			probe = bpf_cpumask_any_and_distribute(cast_mask(llc_mask), p->cpus_ptr);
			if (probe == cpu || (nr && probe == cand[0].cpu))
				continue;
			if (flow_probe_victim(probe, flow_lat_cri(t), est_stop,
					      nr ? &cand[1] : &cand[0]))
				nr++;
		}
	}

	if (!nr)
		return false;
	if (nr == 2 && (cand[1].lat_cri < cand[0].lat_cri ||
			(cand[1].lat_cri == cand[0].lat_cri &&
			 time_after(cand[1].est_stop, cand[0].est_stop))))
		cand[0] = cand[1];
	*v = cand[0];
	return true;
}

/* Ask the best victim for an urgent @p, if there is one, to give up its CPU. */
static void flow_try_preempt(struct task_struct *p, struct flow_task_ctx *t, s32 cpu, u32 llc,
			     bool pinned)
{
	struct flow_victim v;

	if (flow_is_urgent(t) && flow_pick_victim(p, t, cpu, llc, pinned, &v) &&
	    flow_ask_yield(&v))
		flow_stat_inc(FLOW_STAT_KICK_PREEMPT);
}

/*
 * The task on @cpu has been computing for longer than a boosted slice since
 * it last woke up and is less latency critical than @t.
 */
static bool flow_is_hog(const struct flow_task_ctx *t, s32 cpu, u64 now)
{
	return flow_cpu_valid(cpu) &&
	       now - flow_cs_burst_start(flow_cpu_state(cpu)) >= FLOW_SLICE_BOOST_MAX_NS &&
	       flow_cs_lat_cri(flow_cpu_state(cpu)) < flow_lat_cri(t);
}

/* Interrupt the task running on @cpu, so that it gives up its CPU at once. */
static __always_inline void flow_kick_preempt(s32 cpu)
{
	scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
	flow_stat_inc(FLOW_STAT_KICK_PREEMPT);
}

/*
 * A task that runs in short bursts and wakes up while every CPU computes
 * would wait up to a tick for a CPU. It would get that CPU time at the tick
 * anyway, so the first hog among @cpu and a few random CPUs of the LLC is
 * interrupted right away instead, which costs the hog no more than an IPI.
 * Bursts count as short below a maximum slice, which covers the threads of
 * a game that compute for a few milliseconds per frame. As in
 * flow_pick_victim(), a @pinned task only looks at @cpu. Returns whether a
 * CPU was interrupted, so that no other one is asked to give up its CPU as
 * well.
 */
static bool flow_preempt_hog(struct task_struct *p, const struct flow_task_ctx *t, s32 cpu,
			     u32 llc, bool pinned, u64 enq_flags)
{
	struct bpf_cpumask *llc_mask;
	u64 now;
	u32 i;

	if (!(enq_flags & SCX_ENQ_WAKEUP) ||
	    flow_ewma_burst_avg(&t->ewma) >= FLOW_SLICE_MAX_NS)
		return false;

	now = flow_now();
	if (flow_is_hog(t, cpu, now)) {
		flow_kick_preempt(cpu);
		return true;
	}

	llc_mask = flow_llc_mask(llc);
	if (!llc_mask || pinned)
		return false;
	bpf_for(i, 0, FLOW_VICTIM_PROBES) {
		s32 probe = bpf_cpumask_any_and_distribute(cast_mask(llc_mask), p->cpus_ptr);

		if (probe == cpu || !flow_is_hog(t, probe, now))
			continue;
		flow_kick_preempt(probe);
		return true;
	}
	return false;
}

/*
 * True when a task of @dsq_id that can run on @cpu is due before @deadline.
 * The first FLOW_AHEAD_DEPTH tasks are looked at, so that a head that may
 * only run on other CPUs does not hide the tasks behind it. The walk takes
 * the lock of the DSQ at every step, while the head can be read without
 * it, so the walk only starts when the head is due first but cannot run on
 * @cpu.
 */
static bool flow_queued_ahead(u64 dsq_id, u64 deadline, s32 cpu)
{
	struct task_struct *p = __COMPAT_scx_bpf_dsq_peek(dsq_id);
	u32 seen = 0;

	if (!p || !time_before(p->scx.dsq_vtime, deadline))
		return false;
	if (flow_task_fits(p, cpu))
		return true;
	bpf_for_each(scx_dsq, p, dsq_id, 0) {
		if (!time_before(p->scx.dsq_vtime, deadline) || seen++ >= FLOW_AHEAD_DEPTH)
			return false;
		if (flow_task_fits(p, cpu))
			return true;
	}
	return false;
}

/* A task of @cpu or @llc is due before @deadline, see flow_queued_ahead(). */
static bool flow_due_ahead(s32 cpu, u32 llc, u64 deadline)
{
	return flow_queued_ahead(flow_cpu_dsq(cpu), deadline, cpu) ||
	       flow_queued_ahead(flow_llc_dsq(llc), deadline, cpu);
}

/*
 * A task that can run on @cpu waits for it or for @llc, whatever its
 * deadline. The deadlines of queued tasks lie within a few seconds of
 * the system virtual time, so a deadline 2^62 ns past it is later than
 * all of them.
 */
static bool flow_others_wait(s32 cpu, u32 llc)
{
	return flow_due_ahead(cpu, llc, flow_vtime_now() + (1ULL << 62));
}

/*
 * Once the task @p of @t had a minimum slice on @cpu, give the CPU to a
 * waiting task with an earlier deadline. Comparing against the deadline
 * the task started with lets equally urgent tasks run their slices out.
 * Returns whether @p was asked to give up the CPU.
 */
static __always_inline bool flow_tick_preempt(struct task_struct *p,
					      const struct flow_task_ctx *t, s32 cpu)
{
	u64 deadline = p->scx.dsq_vtime;

	if (flow_ran(p, t) >= FLOW_SLICE_MIN_NS && flow_due_ahead(cpu, flow_llc_of(cpu), deadline)) {
		scx_bpf_task_set_slice(p, 0);
		return true;
	}
	return false;
}

/*
 * @p was just queued for @cpu of @llc. Wake up an idle CPU for it, or
 * failing that, interrupt a hog or ask a victim to give up its CPU.
 */
static __always_inline void flow_find_cpu_for(struct task_struct *p, struct flow_task_ctx *t,
					      s32 cpu, u32 llc, bool pinned, u64 enq_flags)
{
	if (flow_kick_idle(p, t, cpu, pinned, enq_flags))
		return;
	if (flow_preempt_hog(p, t, cpu, llc, pinned, enq_flags))
		return;
	flow_try_preempt(p, t, cpu, llc, pinned);
}

#endif /* __FLOW_PREEMPT_BPF_H */
