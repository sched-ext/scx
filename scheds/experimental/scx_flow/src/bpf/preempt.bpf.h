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
 * A queued task is due to run within the wait its deadline allows, see
 * flow_allowed_wait(), and it missed its deadline if it starts later. A
 * latency critical task should never miss. While one waits in the queue
 * of an LLC, the due timer of that LLC goes off shortly before the
 * earliest such task is due. If the task still waits then, a victim gives
 * up its CPU for it as above, and the task is handed to that CPU directly.
 * Nothing happens while tasks start in time, and nothing happens early,
 * when a CPU might still have freed up on its own. Other tasks may wait
 * longer than their deadline allows when the CPUs are overloaded, and the
 * clamp of their virtual time bounds how far they fall behind, see
 * flow_clamp_vtime().
 *
 * A latency critical task that starts late ends its slice by the time the
 * timer goes off again, so that it does not make the next one late too.
 * The queue of its LLC is then looked at once, and tasks that can no
 * longer be on time are moved back behind those that still can, see
 * flow_late_slice().
 *
 * At every tick, a task that already had a minimum slice gives up the CPU
 * when a waiting task is due before it, so an urgent wakeup waits for at
 * most about one tick even when every CPU is busy. The same test decides
 * whether a task whose slice ran out may keep its CPU, see
 * flow_keep_prev().
 *
 * A user thread bound to a single CPU owns that CPU, as it cannot run
 * anywhere else. When a latency critical owner waits, a task that could
 * run on another CPU leaves its CPU to it: right away when it wakes up
 * and another CPU of the LLC is idle, and otherwise at the next tick,
 * whatever their deadlines. Without that, a game thread under taskset
 * waits behind workers and background threads that any other CPU could
 * have run, see flow_owner_waits().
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
 * A CPU is a victim candidate when the latency criticality of its task is
 * below @lat_cri and the task is expected to keep the CPU for longer than
 * until @est_stop. A CPU without a stop stamp is idle or was already
 * claimed by another enqueue.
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
 * Shorten the slice of the task of a claimed victim. A slice of one
 * nanosecond, rather than zero, keeps the kernel from refilling it with the
 * default slice. The victim only notices the new slice at its next tick,
 * so its CPU is kicked to switch right away.
 */
static bool flow_yield_claimed(const struct flow_victim *v)
{
	struct task_struct *curr;
	bool asked = false;

	bpf_rcu_read_lock();
	curr = __COMPAT_scx_bpf_cpu_curr(v->cpu);
	if (curr && curr->pid)
		asked = scx_bpf_task_set_slice(curr, 1);
	bpf_rcu_read_unlock();
	if (asked)
		scx_bpf_kick_cpu(v->cpu, SCX_KICK_PREEMPT);
	return asked;
}

/*
 * The latency criticality a task needs to make another one give up its
 * CPU, zero until the timer worked it out.
 */
static __always_inline u32 flow_urgent_bar(void)
{
	return READ_ONCE(flow_sys_stat.thr_lat_cri);
}

/* @t is latency critical enough to make another task give up its CPU. */
static __always_inline bool flow_is_urgent(const struct flow_task_ctx *t)
{
	u32 thr = flow_urgent_bar();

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
 * Look for a victim for @p among the CPUs of the LLC that @p can use, one
 * whose task has a latency criticality below @below. @cpu is checked first,
 * then a few random CPUs, and the better of the first two candidates goes
 * to @v. Random probes keep enqueues on different CPUs from all going after
 * the same victim. A @pinned task only looks at @cpu: the CPU mask of a
 * task that disabled migration still spans other CPUs, which it could not
 * use.
 */
static __always_inline bool flow_pick_victim(struct task_struct *p, struct flow_task_ctx *t,
					     s32 cpu, u32 llc, bool pinned, u32 below,
					     struct flow_victim *v)
{
	struct flow_victim cand[2];
	struct bpf_cpumask *llc_mask;
	u64 now, est_stop;
	u32 nr = 0, i;

	now = flow_now();
	est_stop = flow_est_stop(t, cpu, flow_acc(t), flow_calc_slice(t, cpu), now);
	if (flow_probe_victim(cpu, below, est_stop, &cand[0]))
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
			if (flow_probe_victim(probe, below, est_stop,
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

/*
 * Pick and claim the best victim for an urgent @p, if there is one. The
 * victim is less latency critical than @below, see flow_pick_victim().
 * Returns whether @v was claimed.
 */
static __always_inline bool flow_claim_victim_for(struct task_struct *p,
						  struct flow_task_ctx *t, s32 cpu,
						  bool pinned, u32 below,
						  struct flow_victim *v)
{
	return flow_cpu_valid(cpu) && flow_is_urgent(t) &&
	       flow_pick_victim(p, t, cpu, flow_llc_of(cpu), pinned, below, v) &&
	       flow_claim_victim(v);
}

/* Ask the best victim for an urgent @p to give up its CPU. */
static void flow_try_preempt(struct task_struct *p, struct flow_task_ctx *t, s32 cpu, bool pinned,
			     u32 below)
{
	struct flow_victim v;

	if (flow_claim_victim_for(p, t, cpu, pinned, below, &v) && flow_yield_claimed(&v))
		flow_stat_inc(FLOW_STAT_KICK_PREEMPT);
}

/*
 * @t was just queued at @now, see flow_allowed_wait(). It is due to run by
 * then, and flow_check_due() checks when it starts.
 */
static __always_inline void flow_note_queued(struct flow_task_ctx *t, u64 now)
{
	flow_set_due(t, now + flow_allowed_wait(t));
}

/*
 * @t starts at @now. If it waited in a queue past its due time, it missed
 * its deadline, which is counted apart for latency critical tasks, as
 * those should never miss. Returns whether a latency critical task missed.
 */
static __always_inline bool flow_check_due(struct flow_task_ctx *t, u64 now)
{
	u64 due = flow_take_due(t);

	if (!due || !time_after(now, due))
		return false;
	if (!flow_is_urgent(t)) {
		flow_stat_inc(FLOW_STAT_MISSED_OTHER);
		return false;
	}
	flow_stat_inc(FLOW_STAT_MISSED_CRIT);
	return true;
}

/* The due timer of @llc, see the top of the file. */
static __always_inline struct flow_due_timer *flow_due_timer(u32 llc)
{
	return bpf_map_lookup_elem(&due_timer, &llc);
}

/*
 * Make the due timer of @llc go off FLOW_DUE_LEAD_NS before @due, so
 * that a victim has time to switch, unless it already goes off earlier. Of
 * two enqueues that race to set it, the one that loses leaves it to the
 * other, and the timer catches up with the later task when it goes off.
 * The time is absolute, as the kernel may start the timer a little later
 * when it is set with interrupts disabled, as in ops.enqueue().
 */
static void flow_arm_due(u32 llc, u64 due)
{
	struct flow_due_timer *dt = flow_due_timer(llc);
	u64 armed, at = due - FLOW_DUE_LEAD_NS;

	if (!dt)
		return;
	armed = READ_ONCE(dt->armed_clk);
	if (armed && !time_after(armed, at))
		return;
	if (__sync_val_compare_and_swap(&dt->armed_clk, armed, at) != armed)
		return;
	bpf_timer_start(&dt->timer, at, BPF_F_TIMER_ABS);
}

/*
 * When the due timer of @llc goes off next, FLOW_DUE_LEAD_NS before the
 * earliest latency critical task waiting there is due, zero if unset.
 */
static __always_inline u64 flow_due_check_clk(u32 llc)
{
	struct flow_due_timer *dt = flow_due_timer(llc);

	return dt ? READ_ONCE(dt->armed_clk) : 0;
}

/*
 * The slice of a latency critical task that starts on @cpu at @now after
 * it was due. It ends by the time the due timer of the LLC goes off, so
 * that it does not make the next latency critical task waiting there miss
 * as well, see flow_cap_slice(). The queue of the LLC is also looked at
 * for tasks that cannot be on time any more, see flow_move_back_late().
 */
static __always_inline u64 flow_late_slice(s32 cpu, u64 slice, u64 now)
{
	u32 llc = flow_llc_of(cpu);
	struct flow_due_timer *dt = flow_due_timer(llc);

	if (dt)
		WRITE_ONCE(dt->late, 1);
	return flow_cap_slice(slice, flow_due_check_clk(llc), now);
}

/* Whether a latency critical task started late in @llc since last asked. */
static __always_inline bool flow_take_late(u32 llc)
{
	struct flow_due_timer *dt = flow_due_timer(llc);

	return dt && READ_ONCE(dt->late) && __sync_val_compare_and_swap(&dt->late, 1, 0) == 1;
}

/*
 * A latency critical task of @llc started late, see flow_late_slice().
 * Tasks among the first FLOW_AHEAD_DEPTH of its queue that are past their
 * due time cannot be on time any more, and they would make the tasks
 * behind them late too. Each is moved back by the wait it is allowed,
 * behind the tasks that can still be on time, and is due again after that
 * wait. The due time it passed counts as a miss right away. A task is
 * moved back at most once before it runs, so it cannot starve.
 */
static void flow_move_back_late(u32 llc)
{
	struct task_struct *p;
	u32 seen = 0;
	u64 now;

	if (!flow_take_late(llc))
		return;
	now = flow_now();
	bpf_for_each(scx_dsq, p, flow_llc_dsq(llc), 0) {
		struct flow_task_ctx *t;
		u64 due;

		if (seen++ >= FLOW_AHEAD_DEPTH)
			break;
		t = flow_task_ctx(p);
		if (!t || flow_has_flag(t, FLOW_FLAG_MOVED_BACK))
			continue;
		due = flow_due(t);
		if (!due || !time_after(now, due))
			continue;
		flow_set_flag(t, FLOW_FLAG_MOVED_BACK);
		flow_check_due(t, now);
		flow_note_queued(t, now);
		scx_bpf_dsq_move_set_vtime(BPF_FOR_EACH_ITER,
					   p->scx.dsq_vtime + flow_allowed_wait(t));
		scx_bpf_dsq_move_vtime(BPF_FOR_EACH_ITER, p, flow_llc_dsq(llc), 0);
	}
}

/*
 * The due timer of an LLC went off. Every latency critical task among the
 * first FLOW_AHEAD_DEPTH that still wait in its queue and are due within
 * FLOW_DUE_LEAD_NS gets a victim to give up its CPU, and the timer is set
 * again for the earliest of the others. Only a task that is not latency
 * critical itself is a victim here, or the miss would just move to it. The
 * task is moved to the local queue of the victim CPU when it may run there,
 * so that the CPU does not take whatever heads the queue of the LLC when it
 * switches. A task that started in the meantime left the queue and is not
 * seen.
 */
static int flow_due_timer_fn(void *map, int *key, struct flow_due_timer *dt)
{
	u32 llc = *key, seen = 0;
	u64 now = flow_now(), next = 0;
	struct task_struct *p;
	struct flow_victim v;

	WRITE_ONCE(dt->armed_clk, 0);
	if (llc >= flow_nr_llcs)
		return 0;
	/* A timer callback runs outside the RCU section the iterator needs. */
	bpf_rcu_read_lock();
	bpf_for_each(scx_dsq, p, flow_llc_dsq(llc), 0) {
		struct flow_task_ctx *t;
		u64 due;

		if (seen++ >= FLOW_AHEAD_DEPTH)
			break;
		t = flow_task_ctx(p);
		if (!t || !flow_is_urgent(t))
			continue;
		due = flow_due(t);
		if (!due)
			continue;
		if (time_after(due, now + FLOW_DUE_LEAD_NS)) {
			if (!next || time_before(due, next))
				next = due;
			continue;
		}
		if (!flow_claim_victim_for(p, t, scx_bpf_task_cpu(p), false,
					   flow_urgent_bar(), &v))
			continue;
		/* The CPU runs @p next, not whatever heads the queue. */
		if (bpf_cpumask_test_cpu(v.cpu, p->cpus_ptr))
			scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, SCX_DSQ_LOCAL_ON | v.cpu, 0);
		if (flow_yield_claimed(&v))
			flow_stat_inc(FLOW_STAT_KICK_PREEMPT);
	}
	bpf_rcu_read_unlock();
	if (next)
		flow_arm_due(llc, next);
	return 0;
}

/* Set up the due timer of every LLC. Returns zero or a negative error. */
static s32 flow_init_due_timers(void)
{
	u32 llc;

	bpf_for(llc, 0, flow_nr_llcs) {
		struct flow_due_timer *dt = flow_due_timer(llc);
		s32 ret;

		if (!dt)
			return -ESRCH;
		ret = bpf_timer_init(&dt->timer, &due_timer, FLOW_CLOCK_MONOTONIC);
		if (ret)
			return ret;
		ret = bpf_timer_set_callback(&dt->timer, flow_due_timer_fn);
		if (ret)
			return ret;
	}
	return 0;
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
 * The task first in the DSQ of @cpu owns the CPU, see flow_owns_cpu(), and
 * is latency critical. A task that may run elsewhere then gives the CPU
 * back to it, as it is the only one the owner can use.
 */
static __always_inline bool flow_owner_waits(s32 cpu)
{
	struct task_struct *p;
	struct flow_task_ctx *t;

	if (!flow_nr_pinned(cpu))
		return false;
	p = __COMPAT_scx_bpf_dsq_peek(flow_cpu_dsq(cpu));
	if (!p || !flow_owns_cpu(p))
		return false;
	t = flow_task_ctx(p);
	return t && flow_is_urgent(t);
}

/*
 * The latency critical owner of @cpu of @llc woke up while another task
 * runs there. If that task may run elsewhere and a CPU of the LLC is
 * idle, it is interrupted right away and moves to the idle CPU when it is
 * queued again. When every CPU is busy, it gives way at the next tick
 * instead, see flow_tick_preempt(). Returns whether it was interrupted.
 */
static bool flow_evict_for_owner(s32 cpu, u32 llc)
{
	struct bpf_cpumask *llc_mask = flow_llc_mask(llc);
	struct task_struct *curr;
	bool asked = false;

	if (!llc_mask || !flow_idle_intersects(llc_mask, false))
		return false;
	bpf_rcu_read_lock();
	curr = __COMPAT_scx_bpf_cpu_curr(cpu);
	if (curr && curr->pid && !flow_is_pinned(curr))
		asked = scx_bpf_task_set_slice(curr, 1);
	bpf_rcu_read_unlock();
	if (asked)
		flow_kick_preempt(cpu);
	return asked;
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
 * Once the task @p of @t had a minimum slice on @cpu, give the CPU to a
 * waiting task with an earlier deadline. Comparing against the deadline
 * the task started with lets equally urgent tasks run their slices out.
 * A task that may run elsewhere gives the CPU back to a waiting owner
 * right away, whatever the deadlines, see flow_owner_waits(). Returns
 * whether @p was asked to give up the CPU.
 */
static __always_inline bool flow_tick_preempt(struct task_struct *p,
					      const struct flow_task_ctx *t, s32 cpu)
{
	u64 deadline = p->scx.dsq_vtime;

	if ((!flow_is_pinned(p) && flow_owner_waits(cpu)) ||
	    (flow_ran(p, t) >= FLOW_SLICE_MIN_NS &&
	     flow_due_ahead(cpu, flow_llc_of(cpu), deadline))) {
		scx_bpf_task_set_slice(p, 0);
		return true;
	}
	return false;
}

/*
 * @p was just queued for @cpu of @llc. Wake up an idle CPU for it, or
 * failing that, interrupt a hog or ask a victim to give up its CPU. A
 * latency critical owner that wakes up takes its CPU back from a task
 * that can go to an idle CPU, see flow_evict_for_owner(). A latency
 * critical task in the queue of the LLC is also watched by the due timer,
 * in case it still waits when it is due.
 */
static __always_inline void flow_find_cpu_for(struct task_struct *p, struct flow_task_ctx *t,
					      s32 cpu, u32 llc, bool pinned, u64 enq_flags)
{
	if (flow_kick_idle(p, t, cpu, pinned, enq_flags))
		return;
	if ((enq_flags & SCX_ENQ_WAKEUP) && flow_owns_cpu(p) && flow_is_urgent(t) &&
	    flow_evict_for_owner(cpu, llc))
		return;
	if (!pinned && flow_is_urgent(t))
		flow_arm_due(llc, flow_due(t));
	if (flow_preempt_hog(p, t, cpu, llc, pinned, enq_flags))
		return;
	flow_try_preempt(p, t, cpu, pinned, flow_lat_cri(t));
}

#endif /* __FLOW_PREEMPT_BPF_H */
