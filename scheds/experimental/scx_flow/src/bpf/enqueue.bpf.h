// SPDX-License-Identifier: GPL-2.0
/*
 * Queueing for the flow scheduler.
 *
 * Pinned tasks wait in the DSQ of their CPU and everything else waits in
 * the DSQ of the LLC of its CPU, both ordered by virtual deadline. The last
 * runnable task of a CPU goes back to the local DSQ of that CPU, or when
 * the CPUs differ in capacity, may move from one of the fastest CPUs to an
 * idle slower one if it computes for long, see flow_hog_move(). Every path
 * through ops.enqueue() queues the task exactly once.
 *
 * After the insert, flow looks for a CPU for the task. It wakes up an idle
 * one, or failing that, interrupts a hog or asks a less latency critical
 * task to give up its CPU, see preempt.bpf.h.
 *
 * When a realtime or deadline task takes a CPU, the tasks waiting in its
 * local DSQ are queued again from ops.cpu_release(), like any other task.
 * ops.runnable(), ops.quiescent() and ops.disable() keep track of wakers,
 * bursts and pinned tasks as tasks come and go.
 *
 * Copyright (c) 2026 Galih Tama <galpt@v.recipes>
 */
#ifndef __FLOW_ENQUEUE_BPF_H
#define __FLOW_ENQUEUE_BPF_H

#include "maps.bpf.h"
#include "fair.bpf.h"
#include "placement.bpf.h"
#include "preempt.bpf.h"

static __always_inline void flow_clear_pinned(struct flow_task_ctx *t)
{
	s32 cpu = t->pinned_cpu;

	if (cpu < 0)
		return;
	t->pinned_cpu = -1;
	if (flow_cpu_valid(cpu))
		flow_unpin_from(cpu);
}

/*
 * Count @t as waiting for @cpu. With --helicoprion, ops.quiescent() does
 * not clear the count of a pinned task whose CPU changes while it waits,
 * so the count moves with it here.
 */
static __always_inline void flow_mark_pinned(struct flow_task_ctx *t, s32 cpu)
{
	if (t->pinned_cpu == cpu)
		return;
	flow_clear_pinned(t);
	t->pinned_cpu = cpu;
	flow_pin_to(cpu);
}

/*
 * Every activation clears the flag that ops.select_cpu() set for it,
 * wakeup or not, so that the flag never carries over to a later wakeup.
 */
void BPF_STRUCT_OPS(flow_runnable, struct task_struct *p, u64 enq_flags)
{
	struct flow_task_ctx *t, *wt;
	struct task_struct *waker;
	bool noted;

	if (!(enq_flags & SCX_ENQ_WAKEUP) && !flow_queued_wakeup)
		return;
	t = flow_task_ctx(p);
	if (!t)
		return;
	noted = flow_take_flag(t, FLOW_FLAG_NOTED);
	if (!(enq_flags & SCX_ENQ_WAKEUP))
		return;
	flow_restart_burst(t);
	if (noted || !flow_waker_is_current(p))
		return;

	wt = flow_waker_ctx(&waker);
	if (wt)
		flow_note_wakeup(t, wt, flow_now());
}

/*
 * @p was preempted by the wakee it just handed its CPU to, see
 * flow_sync_handoff(). It waits for the reply of the wakee as if it slept,
 * so its burst ends here, and it resumes on the same CPU after the wakee.
 * Tasks waiting in the DSQ of the CPU get to run first if they are due
 * before it.
 */
static void flow_requeue_yielded(struct task_struct *p, struct flow_task_ctx *t, s32 cpu,
				 u64 enq_flags)
{
	u64 deadline;

	flow_clear_flag(t, FLOW_FLAG_YIELDED);
	flow_ewma_note_burst(&t->ewma);
	deadline = flow_handoff_deadline(p, t, flow_now());
	if (flow_cpu_dsq_busy(cpu)) {
		scx_bpf_dsq_insert_vtime(p, flow_cpu_dsq(cpu), FLOW_SYNC_SLICE_NS, deadline,
					 enq_flags);
		return;
	}
	flow_insert_local(p, FLOW_SYNC_SLICE_NS, deadline, enq_flags);
}

void BPF_STRUCT_OPS(flow_enqueue, struct task_struct *p, u64 enq_flags)
{
	struct flow_task_ctx *t = flow_task_ctx(p);
	s32 cpu = scx_bpf_task_cpu(p);
	u64 deadline, slice, dsq_id;
	bool pinned, fresh;
	u32 llc;

	/*
	 * An affinity change re-enqueues the task before it is migrated, so
	 * its current CPU can be outside of the new mask.
	 */
	if (!flow_may_run_on(p, cpu))
		cpu = bpf_cpumask_first(p->cpus_ptr);

	if (!t || !flow_cpu_valid(cpu)) {
		flow_enqueue_fallback(p, enq_flags);
		return;
	}

	/*
	 * With --helicoprion, the work of ops.runnable() and ops.stopping() is
	 * done here for tasks that did not go through ops.select_cpu(), see
	 * flow_wake_task(). The first time a task is queued, or when the kernel
	 * queues it again from ops.cpu_release(), it was not preempted.
	 */
	fresh = flow_take_flag(t, FLOW_FLAG_NEW);
	if (flow_helicoprion) {
		if (!(enq_flags & SCX_ENQ_WAKEUP)) {
			flow_charge_exec(p, t);
			if (!fresh && !(enq_flags & SCX_ENQ_REENQ))
				flow_stat_inc(FLOW_STAT_PREEMPTED);
			if (flow_has_flag(t, FLOW_FLAG_YIELDED) && !(enq_flags & SCX_ENQ_REENQ)) {
				flow_requeue_yielded(p, t, cpu, enq_flags);
				return;
			}
			flow_clear_flag(t, FLOW_FLAG_YIELDED);
		} else if (!__COMPAT_is_enq_cpu_selected(enq_flags)) {
			struct task_struct *waker;
			struct flow_task_ctx *wt = flow_waker_ctx(&waker);

			flow_wake_task(p, t, waker, wt, flow_now());
		}
	}

	pinned = flow_is_pinned(p);
	llc = flow_llc_of(cpu);
	deadline = flow_score_task(p, t);
	/* ops.running() cuts the slice to size, see slice.bpf.h. */
	slice = FLOW_SLICE_BOOST_MAX_NS;

	/*
	 * A task queued with SCX_ENQ_LAST is the last runnable task of a CPU
	 * that did not keep it, and that CPU goes idle unless the task is put
	 * on its local DSQ. A task that may still run on the CPU is put there,
	 * rather than wait for a dispatch that nothing triggers. When the CPUs
	 * differ in capacity, a hog may move to a slower CPU instead, see
	 * flow_hog_move().
	 */
	if (flow_hybrid && (enq_flags & SCX_ENQ_LAST) && !pinned &&
	    flow_hog_move(p, t, cpu, deadline, slice))
		return;
	if ((enq_flags & SCX_ENQ_LAST) &&
	    cpu == bpf_get_smp_processor_id()) {
		flow_insert_local(p, slice, deadline, enq_flags);
		return;
	}

	if (pinned) {
		flow_mark_pinned(t, cpu);
		dsq_id = flow_cpu_dsq(cpu);
	} else {
		flow_clear_pinned(t);
		dsq_id = flow_llc_dsq(llc);
	}
	scx_bpf_dsq_insert_vtime(p, dsq_id, slice, deadline, enq_flags);

	/*
	 * The last runnable task of a CPU whose slice ran out is left for that
	 * CPU to pick up at its next dispatch, as waking another one would
	 * only migrate it.
	 */
	if (enq_flags & SCX_ENQ_LAST)
		return;
	flow_find_cpu_for(p, t, cpu, llc, pinned, enq_flags);
}

void BPF_STRUCT_OPS(flow_quiescent, struct task_struct *p, u64 deq_flags)
{
	struct flow_task_ctx *t = flow_task_ctx(p);

	if (!t)
		return;

	/*
	 * A pinned task can leave its DSQ without running, e.g. on an affinity
	 * change.
	 */
	flow_clear_pinned(t);

	/* The burst ends here, so it can be folded in as a whole. */
	if (deq_flags & SCX_DEQ_SLEEP)
		flow_end_burst(t, flow_now());
}

/*
 * A pinned task that moves to another scheduling class while it is queued
 * never runs here again, so it stops counting as waiting for its CPU.
 * ops.quiescent() already does this, but --helicoprion leaves it out. What
 * the task learned about its partner no longer holds once it runs in
 * another class either, and neither does a waker noted for a wakeup that
 * the other class activated. A hand-off it was part of is over, too, and
 * so is the run in which it woke up others, or the task would come back
 * as the one that gave way or as a waker.
 */
void BPF_STRUCT_OPS(flow_disable, struct task_struct *p)
{
	struct flow_task_ctx *t = flow_task_ctx(p);

	if (!t)
		return;
	flow_clear_pinned(t);
	flow_forget_partner(t);
	flow_clear_flag(t, FLOW_FLAG_NOTED | FLOW_FLAG_WOKE | FLOW_FLAG_YIELDED);
}

/*
 * A realtime or deadline task took @cpu. The tasks waiting in its local
 * DSQ would wait behind it, so they are queued again, and the CPU no
 * longer counts as running a task of the scheduler, so it is not picked as
 * a victim or a hog.
 */
void BPF_STRUCT_OPS(flow_cpu_release, s32 cpu, struct scx_cpu_release_args *args)
{
	if (flow_cpu_valid(cpu)) {
		struct flow_cpu_state *cs = flow_cpu_state(cpu);

		flow_cs_clear_victim(cs);
		flow_cs_set_burst_start(cs, flow_now());
	}
	scx_bpf_reenqueue_local();
}

#endif /* __FLOW_ENQUEUE_BPF_H */
