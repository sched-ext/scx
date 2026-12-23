/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_lavd: Latency-criticality Aware Virtual Deadline (LAVD) scheduler
 * =====================================================================
 *
 * LAVD is a new scheduling algorithm which is still under development. It is
 * motivated by gaming workloads, which are latency-critical and
 * communication-heavy. It aims to minimize latency spikes while maintaining
 * overall good throughput and fair use of CPU time among tasks.
 *
 *
 * 1. Overall procedure of the LAVD scheduler
 * ------------------------------------------
 *
 * LAVD is a deadline-based scheduling algorithm, so its overall procedure is
 * similar to other deadline-based scheduling algorithms. Under LAVD, a
 * runnable task has its time slice and virtual deadline. The LAVD scheduler
 * picks a task with the closest virtual deadline and allows it to execute for
 * the given time slice.
 *
 *
 * 2. Latency criticality: how to determine how latency-critical a task is
 * -----------------------------------------------------------------------
 *
 * The LAVD scheduler leverages how much latency-critical a task is in making
 * various scheduling decisions. For example, if the execution of Task A is not
 * latency critical -- i.e., the scheduling delay of Task A does not affect the
 * end performance much, a scheduler would defer the scheduling of Task A to
 * serve more latency-critical urgent tasks first.
 *
 * Then, how do we know if a task is latency-critical or not? One can ask a
 * developer to annotate the process/thread's latency criticality, for example,
 * using a latency nice interface. Unfortunately, that is not always possible,
 * especially when running existing software without modification.
 *
 * We leverage a task's communication and behavioral properties to quantify its
 * latency criticality. Suppose there are three tasks: Task A, B, and C, and
 * they are in a producer-consumer relation; Task A's completion triggers the
 * execution of Task B, and Task B's completion triggers Task C. Many
 * event-driven systems can be represented as task graphs.
 *
 *        [Task A] --> [Task B] --> [Task C]
 *
 * We define Task B is more latency-critical in the following cases: a) as Task
 * B's runtime per schedule is shorter (runtime B) b) as Task B wakes Task C
 * more frequently (wake_freq B) c) as Task B waits for Task A more frequently
 * (wait_freq B)
 *
 * Intuitively, if Task B's runtime per schedule is long, a relatively short
 * scheduling delay won't affect a lot; if Task B frequently wakes up Task C,
 * the scheduling delay of Task B also delays the execution of Task C;
 * similarly, if Task B often waits for Task A, the scheduling delay of Task B
 * delays the completion of executing the task graph.
 *
 *
 * 3. Virtual deadline: when to execute a task
 * -------------------------------------------
 *
 * The latency criticality of a task is used to determine task's virtual
 * deadline. A more latency-critical task will have a tighter (shorter)
 * deadline, so the scheduler picks such a task more urgently among runnable
 * tasks.
 *
 *
 * 4. Time slice: how long execute a task
 * --------------------------------------
 *
 * We borrow the time slice calculation idea from the CFS and scx_rustland
 * schedulers. The LAVD scheduler tries to schedule all the runnable tasks at
 * least once within a predefined time window, which is called a targeted
 * latency. For example, if a targeted latency is 15 msec and 10 tasks are
 * runnable, the scheduler equally divides 15 msec of CPU time into 10 tasks.
 * Of course, the scheduler will consider the task's priority -- a task with
 * higher priority (lower nice value) will receive a longer time slice.
 *
 * The scheduler also considers the behavioral properties of a task in
 * determining the time slice. If a task is compute-intensive, so it consumes
 * the assigned time slice entirely, the scheduler boosts such task's time
 * slice and assigns a longer time slice. Next, if a task is freshly forked,
 * the scheduler assigns only half of a regular time slice so it can make a
 * more educated decision after collecting the behavior of a new task. This
 * helps to mitigate fork-bomb attacks.
 *
 *
 * 5. Fairness: how to enforce the fair use of CPU time
 * ----------------------------------------------------
 *
 * Assigning a task's time slice per its priority does not guarantee the fair
 * use of CPU time. That is because a task can be more (or less) frequently
 * executed than other tasks or yield CPU before entirely consuming its
 * assigned time slice.
 *
 * The scheduler treats the over-scheduled (or ineligible) tasks to enforce the
 * fair use of CPU time. It defers choosing over-scheduled tasks to reduce the
 * frequency of task execution. The deferring time- ineligible duration- is
 * proportional to how much time is over-spent and added to the task's
 * deadline.
 *
 * 6. Preemption
 * -------------
 *
 * A task can be preempted (de-scheduled) before exhausting its time slice. The
 * scheduler uses two preemption mechanisms: 1) yield-based preemption and
 * 2) kick-based preemption.
 *
 * In every scheduler tick interval (when ops.tick() is called), the running
 * task checks if a higher priority task awaits execution in the global run
 * queue. If so, the running task shrinks its time slice to zero to trigger
 * re-scheduling for another task as soon as possible. This is what we call
 * yield-based preemption. In addition to the tick interval, the scheduler
 * additionally performs yield-based preemption when there is no idle CPU on
 * ops.select_cpu() and ops.enqueue(). The yield-based preemption takes the
 * majority (70-90%) of preemption operations in the scheduler.
 *
 * The kick-based preemption is to _immediately_ schedule an urgent task, even
 * paying a higher preemption cost. When a task is enqueued to the global run
 * queue (because no idle CPU is available), the scheduler checks if the
 * currently enqueuing task is urgent enough. The urgent task should be very
 * latency-critical (e.g., top 25%), and its latency priority should be very
 * high (e.g., 15). If the task is urgent enough, the scheduler finds a victim
 * CPU, which runs a lower-priority task, and kicks the remote victim CPU by
 * sending IPI. Then, the remote CPU will preempt out its running task and
 * schedule the highest priority task in the global run queue. The scheduler
 * uses 'The Power of Two Random Choices' heuristic so all N CPUs can run the N
 * highest priority tasks.
 *
 *
 * 7. Performance criticality
 * --------------------------
 *
 * We define the performance criticality metric to express how sensitive a task
 * is to CPU frequency. The more performance-critical a task is, the higher the
 * CPU frequency will be assigned. A task is more performance-critical in the
 * following conditions: 1) the task's runtime in a second is longer (i.e.,
 * task runtime x frequency), 2) the task's waiting or waken-up frequencies are
 * higher (i.e., the task is in the middle of the task chain).
 *
 *
 * 8. CPU frequency scaling
 * ------------------------
 *
 * Two factors determine the clock frequency of a CPU: 1) the current CPU
 * utilization and 2) the current task's CPU criticality compared to the
 * system-wide average performance criticality. This effectively boosts the CPU
 * clock frequency of performance-critical tasks even when the CPU utilization
 * is low.
 *
 * When actually changing the CPU's performance target, we should be able to
 * quickly capture the demand for spiky workloads while providing steady clock
 * frequency to avoid unexpected performance fluctuations. To this end, we
 * quickly increase the clock frequency when a task gets running but gradually
 * decrease it upon every tick interval.
 *
 *
 * 9. Core compaction
 * ------------------
 *
 * When system-wide CPU utilization is low, it is very likely all the CPUs are
 * running with very low utilization. All CPUs run with low clock frequency due
 * to dynamic frequency scaling, frequently going in and out from/to C-state.
 * That results in low performance (i.e., low clock frequency) and high power
 * consumption (i.e., frequent P-/C-state transition).
 *
 * The idea of *core compaction* is using less number of CPUs when system-wide
 * CPU utilization is low (say < 50%). The chosen cores (called "active cores")
 * will run in higher utilization and higher clock frequency, and the rest of
 * the cores (called "idle cores") will be in a C-state for a much longer
 * duration. Thus, the core compaction can achieve higher performance with
 * lower power consumption.
 *
 * One potential problem of core compaction is latency spikes when all the
 * active cores are overloaded. A few techniques are incorporated to solve this
 * problem. 1) Limit the active CPU core's utilization below a certain limit
 * (say 50%). 2) Do not use the core compaction when the system-wide
 * utilization is moderate (say 50%). 3) Do not enforce the core compaction for
 * kernel and pinned user-space tasks since they are manually optimized for
 * performance.
 *
 *
 * Copyright (c) 2023, 2024 Valve Corporation.
 * Author: Changwoo Min <changwoo@igalia.com>
 */
#include <scx/common.bpf.h>
#include <bpf_arena_common.bpf.h>
#include <bpf_experimental.h>
#include "intf.h"
#include "lavd.bpf.h"
#include "util.bpf.h"
#include "power.bpf.h"
#include <errno.h>
#include <stdbool.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <lib/cgroup.h>

char _license[] SEC("license") = "GPL";

/*
 * Logical current clock
 */
u64		cur_logical_clk = LAVD_DL_COMPETE_WINDOW;

/*
 * Current service time (weighted invariant time)
 */
static u64		cur_svc_time_iwgt;


/*
 * The minimum and maximum of time slice
 */
const volatile u64	slice_min_ns = LAVD_SLICE_MIN_NS_DFL;
const volatile u64	slice_max_ns = LAVD_SLICE_MAX_NS_DFL;

/*
 * Migration delta threshold percentage (0-100)
 */
const volatile u8	mig_delta_pct = 0;

/* Disable batch-migration load balancer; set via --no-fast-lb. */
const volatile u8	no_fast_lb = 0;

/* Turn off the force-stealing limits; set via --no-force-steal-limit. */
const volatile u8	no_force_steal_limit = 0;

/* Disable the proactive overflow-set extension on wake-up;
 * set via --no-ovrflw-extend. */
const volatile u8	no_ovrflw_extend;

/*
 * Warm-CPU wait budget. When > 0, a waking latency-tolerant task waits up to
 * this many ns for its previous CPU to free up before migrating to an idle one,
 * queueing on that CPU's per-CPU DSQ meanwhile. Warm cache and TLB state on the
 * CPU extend the wait up to 2x. 0 disables. Set via --warm-cpu-us.
 */
const volatile u64	warm_cpu_ns = 0;

/* The compute domains of each NUMA node, listed at ops.init(). */
struct numa_ctx		numa_ctxs[LAVD_NUMA_ID_MAX];

/* Keep tasks on their NUMA home node; set when more than one node has CPUs. */
const volatile u8	numa_on = 0;
const volatile u32	numa_imb_nr = 1;

/*
 * Skip periodic load balancing when average system utilization is below this
 * threshold. The value is pre-scaled by userspace. 0 = disabled.
 * Default: p2s(25) = 256.
 */
const volatile u64	lb_low_util_wall = 0;

/*
 * Bypass deadline-based scheduling and dispatch directly to local DSQ
 * when average system utilization is below this threshold.
 * The value is pre-scaled by userspace. 0 = disabled.
 * Default: p2s(10) = 102.
 */
const volatile u64	lb_local_dsq_util_wall = 0;

/*
 * Least completion-time gain, in ns, that justifies a cross-cpdom migration
 * on big.LITTLE systems. When non-zero, a task whose sticky cpdom the load
 * balancer has marked overloaded migrates to a neighbor sharing its L3 only if
 * its estimated completion time there is shorter by more than this. 0 disables
 * the feature.
 */
const volatile u64	xmig_min_gain_ns = 0;

/*
 * Slice time for all tasks when pinned tasks are running on the CPU.
 * When this is set (non-zero), pinned tasks always use per-CPU DSQs and
 * the dispatch logic compares vtimes across DSQs.
 */
const volatile u64	pinned_slice_ns = 0;

static volatile u64	nr_cpus_big;

/*
 * Scheduler's PID
 */
static pid_t		lavd_pid;

static u64 calc_time_slice(task_ctx *taskc, struct cpu_ctx *cpuc, u64 now)
{
	/*
	 * Calculate the time slice of @taskc to run on @cpuc.
	 */
	if (!taskc || !cpuc)
		return LAVD_SLICE_MAX_NS_DFL;

	/*
	 * If pinned_slice_ns is enabled and there are pinned tasks waiting
	 * to run on this CPU, unconditionally reduce the time slice for
	 * all tasks to ensure pinned tasks can run promptly.
	 */
	if (pinned_slice_ns && cpuc->nr_pinned_tasks) {
		taskc->slice_wall = min(pinned_slice_ns, sys_stat.slice_wall);
		reset_task_flag(taskc, LAVD_FLAG_SLICE_BOOST);
		return taskc->slice_wall;
	}

	/*
	 * If the task's avg_runtime_wall is greater than the regular time
	 * slice (i.e., taskc->avg_runtime_wall > sys_stat.slice_wall),
	 * that means the task could be scheduled out due to a shorter time
	 * slice than required. In this case, let's consider boosting task's
	 * time slice. avg_runtime_wall (wall clock) is used here because time
	 * slices are wall-clock durations -- they represent how long the CPU
	 * is physically occupied, regardless of CPU frequency or capacity.
	 *
	 * However, if there are pinned tasks waiting to run on this CPU,
	 * we do not boost the task's time slice to avoid delaying the pinned
	 * task that cannot be run on another CPU.
	 */
	if (!no_slice_boost && !cpuc->nr_pinned_tasks &&
	    (taskc->avg_runtime_wall >= sys_stat.slice_wall)) {
		/*
		 * When the system is not heavily loaded, so it can serve all
		 * tasks within the targeted latency (slice_max_ns <=
		 * sys_stat.slice), we fully boost task's time slice.
		 *
		 * Let's set the task's time slice to its avg_runtime_wall
		 * (+ some bonus) to reduce unnecessary involuntary context
		 * switching.
		 *
		 * Even in this case, we want to limit the maximum time slice
		 * to LAVD_SLICE_BOOST_MAX (not infinite) because we want to
		 * revisit if the task is placed on the best CPU at least
		 * every LAVD_SLICE_BOOST_MAX interval.
		 *
		 * A full boost is not granted if it would delay a waiting
		 * task, since the system can look lightly loaded while a few
		 * CPUs are oversubscribed.
		 */
		if (can_boost_slice() && !boost_delays_waiter(cpuc, now)) {
			/*
			 * Add a bit of bonus so that a task, which takes a
			 * bit longer than average, can still finish the job.
			 */
			u64 s = taskc->avg_runtime_wall + LAVD_SLICE_BOOST_BONUS;
			taskc->slice_wall = clamp(s, slice_min_ns,
					     LAVD_SLICE_BOOST_MAX);
			set_task_flag(taskc, LAVD_FLAG_SLICE_BOOST);
			return taskc->slice_wall;
		}

		/*
		 * When the system is under high load, we will boost the time
		 * slice of only latency-critical tasks, which are likely in
		 * the middle of a task chain. Also, increase the time slice
		 * proportionally to the latency criticality up to 2x the
		 * regular time slice.
		 */
		if (taskc->lat_cri > sys_stat.avg_lat_cri) {
			u64 b = (sys_stat.slice_wall * taskc->lat_cri) /
				(sys_stat.avg_lat_cri + 1);
			u64 s = sys_stat.slice_wall + b;
			taskc->slice_wall = clamp(s, slice_min_ns,
					     min(taskc->avg_runtime_wall,
						 sys_stat.slice_wall * 2));

			set_task_flag(taskc, LAVD_FLAG_SLICE_BOOST);
			return taskc->slice_wall;
		}
	}

	/*
	 * If slice boost is either not possible, not necessary, or not
	 * eligible, assign the regular time slice.
	 */
	taskc->slice_wall = sys_stat.slice_wall;
	reset_task_flag(taskc, LAVD_FLAG_SLICE_BOOST);
	return taskc->slice_wall;
}

static void update_stat_for_running(struct task_struct *p,
				    task_ctx *taskc,
				    struct cpu_ctx *cpuc, u64 now)
{
	u64 wait_period, interval;
	u64 task_clk = 0, pelt_clk = 0;
	struct cpu_ctx *prev_cpuc;

	/* mark the task as running in the duty-cycle ravg */
	ravg_accumulate_arena(&taskc->avg_util_ravg, LAVD_SCALE, now, LAVD_RAVG_HALFLIFE_NS);

	/*
	 * Since this is the start of a new schedule for @p, we update run
	 * frequency in a second using an exponential weighted moving average.
	 *
	 * The scheduling interval is avg_runtime_invr + wait_period. Using
	 * avg_runtime_invr (invariant runtime) for the compute portion
	 * normalizes away CPU speed differences so that run_freq *
	 * avg_runtime_invr in calc_sum_runtime_factor correctly approximates
	 * total invariant compute demand per second. wait_period stays on
	 * wall clock since it is driven by external events.
	 */
	if (have_scheduled(taskc)) {
		wait_period = time_delta(now, taskc->last_quiescent_clk);
		interval = taskc->avg_runtime_invr + wait_period;
		if (interval > 0)
			taskc->run_freq = calc_avg_freq(taskc->run_freq, interval);
	}

	/*
	 * Collect additional information when the scheduler is monitored.
	 */
	if (is_monitored) {
		taskc->resched_interval_wall = time_delta(now,
						     taskc->last_running_clk);
	}
	taskc->prev_cpu_id = taskc->cpu_id;
	taskc->cpu_id = cpuc->cpu_id;

	/*
	 * Update task state when starts running.
	 */
	reset_task_flag(taskc, LAVD_FLAG_IS_WAKEUP);
	reset_task_flag(taskc, LAVD_FLAG_IS_SYNC_WAKEUP);
	taskc->last_running_clk = now;
	taskc->last_measured_wall_clk = now;
	taskc->last_measured_exec = p->se.sum_exec_runtime;

	/*
	 * ops.running() can fire while the BPF callback runs on a CPU other
	 * than the task's own rq. This happens in any sched_change path that
	 * dequeues and re-enqueues a task under its rq lock from a possibly
	 * remote CPU. Common examples:
	 *
	 *   - sched_setaffinity()       (taskset, kernel affinity adjusts)
	 *   - sched_setscheduler()      (chrt, sched_setattr(2))
	 *   - sched_move_task()         (cgroup task migration)
	 *   - scx_root_enable_workfn()  (scx attach worker iterating rqs)
	 *
	 * In that case scx_clock_task() reads a remote rq->clock_task --
	 * which the kernel does not refresh while the CPU is NO_HZ-idle, so
	 * it may be stale. The next account_task_runtime() reads a fresh
	 * post-jump clock and computes a delta containing the entire idle gap
	 * as phantom task runtime, poisoning runtime_total, and debt ->
	 * period_budget if the cpu bandwidth control is enabled.
	 *
	 * Hence, when we access remote clocks, we defer setting the baseline;
	 * account_task_runtime() will reseed it from a fresh local read and
	 * skip this measurement's accounting. This does not significantly
	 * affect accuracy: accessing a remote rq clock is rare, and the missed
	 * measurement is bounded to at most one tick (or the task's run length,
	 * whichever is shorter).
	 */
	if (bpf_get_smp_processor_id() == cpuc->cpu_id) {
		task_clk = scx_clock_task(cpuc->cpu_id);
		pelt_clk = scx_clock_pelt(cpuc->cpu_id);
	}
	taskc->last_measured_task_clk = task_clk;
	taskc->last_measured_pelt_clk = pelt_clk;

	/*
	 * Mark this CPU as busy in the duty-cycle ravg.
	 */
	ravg_accumulate(&cpuc->avg_util_ravg, LAVD_SCALE,
			now, LAVD_RAVG_HALFLIFE_NS);
	cpuc->util_est = (u32)(ravg_read(&cpuc->avg_util_ravg,
				now, LAVD_RAVG_HALFLIFE_NS) >>
				RAVG_FRAC_BITS);

	/*
	 * Reset task's lock and futex boost count
	 * for a lock holder to be boosted only once.
	 */
	reset_lock_futex_boost(taskc, cpuc);

	/*
	 * Update per-CPU latency criticality information
	 * for every-scheduled tasks.
	 */
	if (cpuc->max_lat_cri < taskc->lat_cri)
		cpuc->max_lat_cri = taskc->lat_cri;
	cpuc->sum_lat_cri += taskc->lat_cri;
	cpuc->nr_sched++;

	/*
	 * Update per-CPU performance criticality information
	 * for every-scheduled tasks.
	 */
	if (have_little_core) {
		if (cpuc->max_perf_cri < taskc->perf_cri)
			cpuc->max_perf_cri = taskc->perf_cri;
		if (cpuc->min_perf_cri > taskc->perf_cri)
			cpuc->min_perf_cri = taskc->perf_cri;
		cpuc->sum_perf_cri += taskc->perf_cri;
	}

	/*
	 * Update running task's information for preemption
	 */
	cpuc->flags = taskc->flags;
	cpuc->lat_cri = taskc->lat_cri;
	cpuc->running_clk = now;
	cpuc->est_stopping_clk = get_est_stopping_clk(taskc, now);

	/*
	 * Update statistics information.
	 */
	if (is_lat_cri(taskc))
		cpuc->nr_lat_cri++;

	if (is_perf_cri(taskc))
		cpuc->nr_perf_cri++;

	prev_cpuc = get_cpu_ctx_id(taskc->prev_cpu_id);
	if (prev_cpuc && prev_cpuc->cpdom_id != cpuc->cpdom_id)
		cpuc->nr_x_migration++;
}

static void account_task_runtime(struct task_struct *p,
				 task_ctx *taskc,
				 struct cpu_ctx *cpuc,
				 u64 now,
				 bool may_resolve)
{
	u64 task_time_wall, task_time_iwgt, task_time_invr, exec_now, exec_delta;
	u64 now_task, now_pelt;

	/*
	 * Since task execution can span one or more sys_stat intervals,
	 * we update task and CPU's statistics at every tick interval and
	 * update_stat_for_stopping(). It is essential to account for
	 * the load of long-running tasks properly. So, we add up only the
	 * execution duration since the last measured time.
	 */
	now_task = scx_clock_task(cpuc->cpu_id);
	now_pelt = scx_clock_pelt(cpuc->cpu_id);

	/*
	 * When last_measured_*_clk == 0, it means that ops.running() was
	 * called on a CPU other than the task's, so we could not reliably
	 * get task_clk and pelt_clk. In this case, let's ignore the
	 * accounting for this tick and reseed the baseline from the
	 * now-local fresh clock.
	 */
	task_time_wall = unlikely(!taskc->last_measured_task_clk) ? 0 :
		time_delta(now_task, taskc->last_measured_task_clk);
	task_time_invr = unlikely(!taskc->last_measured_pelt_clk) ? 0 :
		time_delta(now_pelt, taskc->last_measured_pelt_clk);

	/*
	 * Synchronizing clock_task for tasks for different CPUs is tricky
	 * business when our current CPU isn't the CPU that the task is running
	 * on. Let's use exec_delta where the kernel already does the correct
	 * accounting for us to bound clock jumps when comparing clock_task
	 * from different CPUs.
	 */
	exec_now = p->se.sum_exec_runtime;
	exec_delta = unlikely(!taskc->last_measured_exec) ? 0 :
		time_delta(exec_now, taskc->last_measured_exec);

	if (task_time_wall > exec_delta)
		task_time_wall = exec_delta;

	task_time_iwgt = task_time_invr / p->scx.weight;

	/*
	 * Under cpu.max, report the consumed time. A cache-only call (NULL @p,
	 * @may_resolve == false) bills only an already-resolved cgroup; the
	 * library carries any interval it cannot yet attribute and bills it once
	 * @p's billing cgroup resolves on a resolving call.
	 */
	if (enable_cpu_bw && (p->pid != lavd_pid))
		scx_cgroup_bw_consume(may_resolve ? p : NULL, (u64)taskc,
				      task_time_wall);

	WRITE_ONCE(cpuc->tot_task_time_wall, cpuc->tot_task_time_wall + task_time_wall);
	WRITE_ONCE(cpuc->tot_task_time_iwgt, cpuc->tot_task_time_iwgt + task_time_iwgt);
	WRITE_ONCE(cpuc->tot_task_time_invr, cpuc->tot_task_time_invr + task_time_invr);

	if (test_task_flag(taskc, LAVD_FLAG_DOMAIN_PINNED)) {
		WRITE_ONCE(cpuc->tot_dom_pinned_task_time_wall,
			   cpuc->tot_dom_pinned_task_time_wall + task_time_wall);
		WRITE_ONCE(cpuc->tot_dom_pinned_task_time_invr,
			   cpuc->tot_dom_pinned_task_time_invr + task_time_invr);
	}

	taskc->acc_runtime_wall += task_time_wall;
	taskc->acc_runtime_invr += task_time_invr;
	taskc->svc_time_iwgt += task_time_iwgt;
	taskc->last_measured_wall_clk = now;
	taskc->last_measured_task_clk = now_task;
	taskc->last_measured_pelt_clk = now_pelt;
	taskc->last_measured_exec = exec_now;
}

static void update_stat_for_stopping(struct task_struct *p,
				     task_ctx *taskc,
				     struct cpu_ctx *cpuc)
{
	u64 now = scx_bpf_now();

	/*
	 * Account task runtime statistics first.
	 */
	account_task_runtime(p, taskc, cpuc, now, true);

	taskc->avg_runtime_wall = calc_avg(taskc->avg_runtime_wall,
					   taskc->acc_runtime_wall);
	taskc->avg_runtime_invr = calc_avg(taskc->avg_runtime_invr,
					   taskc->acc_runtime_invr);

	/*
	 * Mark this CPU as idle in the duty-cycle ravg.
	 */
	ravg_accumulate(&cpuc->avg_util_ravg, 0, now,
			LAVD_RAVG_HALFLIFE_NS);
	cpuc->util_est = (u32)(ravg_read(&cpuc->avg_util_ravg, now,
				  LAVD_RAVG_HALFLIFE_NS) >> RAVG_FRAC_BITS);

	/*
	 * Account for how much of the slice was used for this instance.
	 */
	taskc->last_slice_used_wall = time_delta(now, taskc->last_running_clk);

	/* Add this slice to the per-CPU warmth that drives warm-CPU placement. */
	task_update_cpu_warmth(taskc, cpuc, taskc->last_slice_used_wall, now);

	/*
	 * Update the current service time if necessary.
	 */
	if (READ_ONCE(cur_svc_time_iwgt) < taskc->svc_time_iwgt)
		WRITE_ONCE(cur_svc_time_iwgt, taskc->svc_time_iwgt);

	/*
	 * Reset task's lock and futex boost count
	 * for a lock holder to be boosted only once.
	 */
	reset_lock_futex_boost(taskc, cpuc);
}

static void update_stat_for_refill(struct task_struct *p,
				   task_ctx *taskc,
				   struct cpu_ctx *cpuc)
{
	u64 now = scx_bpf_now();

	/*
	 * ops.dispatch() operates on the CPU, not on @p, so account cache-only
	 * (may_resolve = false): scx_bpf_task_cgroup() must not run on a
	 * non-subject task. When @p's billing cgroup is unresolved (cache cold,
	 * just after the managed set changed), the library carries the interval
	 * and bills it on @p's next subject op.
	 */
	account_task_runtime(p, taskc, cpuc, now, false);

	/*
	 * We update avg_runtime_wall/invr here
	 * since it is used to boost time slice.
	 */
	taskc->avg_runtime_wall = calc_avg(taskc->avg_runtime_wall,
					   taskc->acc_runtime_wall);
	taskc->avg_runtime_invr = calc_avg(taskc->avg_runtime_invr,
					   taskc->acc_runtime_invr);
}

static bool can_direct_dispatch(struct cpu_ctx *cpuc, bool is_cpu_idle)
{
	/*
	 * An idle CPU with nothing queued cannot be congested --
	 * queued_on_cpu() covers every DSQ that is_cpu_congested()
	 * counts. The claim is a hint that can be stale (bypass mode
	 * skips ops.update_idle()), so check the CPU is really idle
	 * before dispatching into a local DSQ only it drains.
	 */
	if (is_cpu_idle && !queued_on_cpu(cpuc) &&
	    is_cpu_idle_now(cpuc->cpu_id))
		return true;

	/*
	 * Bypass deadline ordering under low utilization, but never
	 * direct-dispatch into a congested CPU (tasks are already waiting
	 * across its DSQs, and inserting into the local DSQ would let the
	 * new task jump ahead of them) nor into a CPU an RT/DL task has
	 * taken (the task would be stranded in a non-stealable local DSQ
	 * until the higher class yields). Both walk/peek remote state, so
	 * evaluate them last, only after the cheap utilization checks pass.
	 */
	return lb_local_dsq_util_wall > 0 &&
	       cpuc->avg_util_wall < lb_local_dsq_util_wall &&
	       !is_cpu_congested(cpuc) &&
	       !is_rt_or_dl_task_running(cpuc->cpu_id);
}

/*
 * qload_invr is incremented/decremented atomically at every enqueue and
 * dequeue, unlike other cpdom stats that are aggregated from per-CPU
 * counters at the sys_stat interval. Migration decisions in
 * plan_x_cpdom_migration() and try_to_steal_task() need the fresh
 * per-domain queued-load value (sum of task sizes currently queued) at
 * steal time; a sys_stat snapshot would be up to one interval (10 ms)
 * stale and could misclassify a domain that just drained or absorbed
 * a burst.
 */
static __always_inline void account_queued_load(task_ctx *taskc,
						u8 cpdom_id)
{
	struct cpdom_ctx *cpdomc;

	if (cpdom_id >= LAVD_CPDOM_MAX_NR)
		return;

	/*
	 * Skip if already accounted: prevent double-add when a task
	 * walks through multiple enqueue paths before running.
	 */
	if (READ_ONCE(taskc->queued_in_cpdom_id) < LAVD_CPDOM_MAX_NR)
		return;

	/*
	 * Snapshot the load value at enqueue time. The unaccount path
	 * subtracts this exact snapshot, preventing drift when util_est
	 * changes between enqueue and dequeue.
	 */
	u32 load = task_load_metric(taskc);
	u64 svc = taskc->avg_runtime_invr;
	cpdomc = MEMBER_VPTR(cpdom_ctxs, [cpdom_id]);
	if (cpdomc) {
		__sync_fetch_and_add(&cpdomc->qload_invr, load);
		__sync_fetch_and_add(&cpdomc->qload_svc_invr, svc);
	}
	taskc->queued_load_snapshot = load;
	taskc->queued_svc_snapshot = svc;
	WRITE_ONCE(taskc->queued_in_cpdom_id, cpdom_id);
}

static __always_inline void unaccount_queued_load(task_ctx *taskc)
{
	struct cpdom_ctx *cpdomc;
	u8 cpdom_id = READ_ONCE(taskc->queued_in_cpdom_id);

	if (cpdom_id >= LAVD_CPDOM_MAX_NR)
		return;

	cpdomc = MEMBER_VPTR(cpdom_ctxs, [cpdom_id]);
	if (cpdomc) {
		__sync_fetch_and_sub(&cpdomc->qload_invr,
				     taskc->queued_load_snapshot);
		__sync_fetch_and_sub(&cpdomc->qload_svc_invr,
				     taskc->queued_svc_snapshot);
	}
	WRITE_ONCE(taskc->queued_in_cpdom_id, LAVD_CPDOM_MAX_NR);
}

static __always_inline void account_queued_load_pcpu(task_ctx *taskc,
						     s32 primary_cpu)
{
	struct cpu_ctx *cpuc;
	u32 load;
	u64 svc;

	if (primary_cpu < 0 || primary_cpu >= LAVD_CPU_ID_MAX)
		return;

	if (READ_ONCE(taskc->queued_on_cpu_id) >= 0)
		return;

	load = task_load_metric(taskc);
	svc = taskc->avg_runtime_invr;
	cpuc = get_cpu_ctx_id(primary_cpu);
	if (cpuc) {
		__sync_fetch_and_add(&cpuc->qload_invr, load);
		__sync_fetch_and_add(&cpuc->qload_svc_invr, svc);
	}
	taskc->queued_load_snapshot_cpu = load;
	taskc->queued_svc_snapshot_cpu = svc;
	WRITE_ONCE(taskc->queued_on_cpu_id, (s16)primary_cpu);
}

static __always_inline void unaccount_queued_load_pcpu(task_ctx *taskc)
{
	struct cpu_ctx *cpuc;
	s16 primary_cpu = READ_ONCE(taskc->queued_on_cpu_id);

	if (primary_cpu < 0)
		return;

	cpuc = get_cpu_ctx_id(primary_cpu);
	if (cpuc) {
		__sync_fetch_and_sub(&cpuc->qload_invr,
				     taskc->queued_load_snapshot_cpu);
		__sync_fetch_and_sub(&cpuc->qload_svc_invr,
				     taskc->queued_svc_snapshot_cpu);
	}
	WRITE_ONCE(taskc->queued_on_cpu_id, -1);
}

static int cgroup_throttled(struct task_struct *p, task_ctx *taskc, bool put_aside)
{
	int ret, ret2;

	/*
	 * Never throttle the scheduler process itself, so it can always
	 * make forward progress.
	 */
	if (p->pid == lavd_pid)
		return 0;

	/*
	 * Under CPU bandwidth control using cpu.max, we should first check
	 * if the cgroup is throttled or not. If not, we will go ahead.
	 * Otherwise, we should put the task aside for later execution.
	 */
	ret = scx_cgroup_bw_throttled(p, (u64)taskc);
	if ((ret == -EAGAIN) && put_aside &&
	    !scx_cgroup_bw_is_task_throttled((u64)taskc)) {
		ret2 = scx_cgroup_bw_put_aside(p, (u64)taskc, p->scx.dsq_vtime);
		if (ret2)
			return ret2;
	}
	return ret;
}

/*
 * Fields and policy modes that exist only with CONFIG_NUMA, CONFIG_CPUSETS
 * or CONFIG_NUMA_BALANCING, declared here so that a kernel built without
 * them still compiles and loads. The modes are those whose node mask the
 * kernel sets; MPOL_LOCAL leaves its mask uninitialized.
 */
struct mempolicy___numa {
	unsigned short mode;
	nodemask_t nodes;
} __attribute__((preserve_access_index));

struct task_struct___numa {
	/* int or u8 by kernel version; unsigned lets CO-RE resize the load. */
	u32 on_cpu;
	struct mempolicy___numa *mempolicy;
	nodemask_t mems_allowed;
	seqcount_spinlock_t mems_allowed_seq;
	int numa_preferred_nid;
	unsigned long total_numa_faults;
} __attribute__((preserve_access_index));

enum {
	LAVD_MPOL_PREFERRED		= 1,
	LAVD_MPOL_BIND			= 2,
	LAVD_MPOL_INTERLEAVE		= 3,
	LAVD_MPOL_PREFERRED_MANY	= 5,
	LAVD_MPOL_WEIGHTED_INTERLEAVE	= 6,
};

/* The node of the single set bit of @mask, or NUMA_NO_NODE. */
static s32 numa_single_node(u64 mask)
{
	if (!mask || (mask & (mask - 1)))
		return NUMA_NO_NODE;
	return __builtin_popcountll(mask - 1);
}

/*
 * A memory policy or a cpuset can name the node a task's memory is on: a
 * bound, preferred or interleaved single node, or a cpuset that allows
 * one node. Record it as the home when the node has CPUs. Node ids above
 * 63 are not looked at.
 */
static void numa_refresh_policy(struct task_struct *p, task_ctx *taskc, u64 now)
{
	const struct task_struct___numa *pn = (const void *)p;
	struct mempolicy___numa *pol = NULL;
	u64 mems = 0;
	s32 nid = NUMA_NO_NODE;
	u32 seq = 0;
	u16 mode;

	if (bpf_core_field_exists(pn->mems_allowed)) {
		seq = BPF_CORE_READ(pn, mems_allowed_seq.seqcount.sequence);
		mems = BPF_CORE_READ(pn, mems_allowed.bits[0]);
	}

	if (bpf_core_field_exists(pn->mempolicy))
		pol = BPF_CORE_READ(pn, mempolicy);
	if (pol) {
		mode = BPF_CORE_READ(pol, mode);
		if (mode == LAVD_MPOL_PREFERRED || mode == LAVD_MPOL_BIND ||
		    mode == LAVD_MPOL_INTERLEAVE ||
		    mode == LAVD_MPOL_PREFERRED_MANY ||
		    mode == LAVD_MPOL_WEIGHTED_INTERLEAVE)
			nid = numa_single_node(BPF_CORE_READ(pol, nodes.bits[0]));
	}
	/*
	 * A cpuset rewrites the allowed nodes and rebinds the policy under
	 * this sequence count, from another task. If it moved, read again
	 * at the next call.
	 */
	if (bpf_core_field_exists(pn->mems_allowed) &&
	    ((seq & 1) ||
	     seq != BPF_CORE_READ(pn, mems_allowed_seq.seqcount.sequence)))
		return;
	taskc->numa_pol_clk = now;

	if (nid < 0)
		nid = numa_single_node(mems);
	if (nid >= 0 && !numa_has_cpus(nid))
		nid = NUMA_NO_NODE;

	/* A lifted policy keeps the home: the memory stays where it is. */
	taskc->numa_policy = nid >= 0;
	if (nid >= 0)
		set_task_home_node(taskc, nid);
}

/*
 * The node the kernel's NUMA balancing prefers for @p, or NUMA_NO_NODE
 * unless that node has CPUs and was measured from hinting faults the
 * task took itself. A task that shares its creator's memory starts with
 * the creator's node and an exec keeps the old one, both without a fault
 * behind them.
 *
 * This is a snapshot, read once at attach. The kernel does not scan the
 * memory of a task under a BPF scheduler, so the node was measured
 * before the task came to this scheduler and is not kept up to date.
 */
static s32 get_numa_preferred_nid(const struct task_struct *p)
{
	const struct task_struct___numa *pn = (const void *)p;
	s32 nid;

	if (!bpf_core_field_exists(pn->numa_preferred_nid) ||
	    !bpf_core_field_exists(pn->total_numa_faults) ||
	    !BPF_CORE_READ(pn, total_numa_faults))
		return NUMA_NO_NODE;
	nid = BPF_CORE_READ(pn, numa_preferred_nid);
	return numa_has_cpus(nid) ? nid : NUMA_NO_NODE;
}

/*
 * Re-read the policy at most once a second. Only the task itself replaces
 * its policy, and it frees the old one at once, so the policy of a task
 * running on another CPU cannot be read. Call this under @p's pi_lock
 * (ops.select_cpu) or rq lock (ops.enqueue): there a task that is off its
 * CPU stays off. A task on a CPU is read only when it is the caller; with
 * proxy execution a lock owner can be enqueued while it runs elsewhere.
 */
static void numa_update_policy(struct task_struct *p, task_ctx *taskc)
{
	const struct task_struct___numa *pn = (const void *)p;
	u64 now;

	/* A kernel thread has no memory of its own to stay near. */
	if (!numa_on || is_kernel_task(p))
		return;
	now = scx_bpf_now();
	if (now - taskc->numa_pol_clk < LAVD_TIME_ONE_SEC)
		return;
	if (bpf_core_field_exists(pn->on_cpu) && pn->on_cpu &&
	    p != bpf_get_current_task_btf())
		return;
	numa_refresh_policy(p, taskc, now);
}

s32 BPF_STRUCT_OPS(lavd_select_cpu, struct task_struct *p, s32 prev_cpu,
		   u64 wake_flags)
{
	struct cpu_ctx *cpuc_cur = get_cpu_ctx();
	struct pick_ctx ictx = {
		.p = p,
		.taskc = get_task_ctx_curcpu(p, cpuc_cur),
		.prev_cpu = prev_cpu,
		.cpuc_cur = cpuc_cur,
		.wake_flags = wake_flags,
	};
	struct task_struct *waker;
	bool found_idle = false;
	s32 cpu_id;

	if (!ictx.taskc || !ictx.cpuc_cur)
		return prev_cpu;
	numa_update_policy(p, ictx.taskc);

	/*
	 * Check whether it is a synchronous wake-up to boost
	 * latency-criticality later.
	 */
	if (wake_flags & SCX_WAKE_SYNC)
		set_task_flag(ictx.taskc, LAVD_FLAG_IS_SYNC_WAKEUP);
	else
		reset_task_flag(ictx.taskc, LAVD_FLAG_IS_SYNC_WAKEUP);

	/*
	 * Check whether the task is woken by an interrupt handler (either the
	 * top or bottom half) to boost its latency-criticality later.
	 *
	 * WARNING: bpf_in_nmi/task/hardirq/serving_softirq() is supported only
	 * in x86 and arm64. On the unsupported architectures (e.g., s390x),
	 * it will always return 0. So, never use !bpf_in_xxx() and keep the
	 * logic below optional. See more details in below link:
	 *  - https://lore.kernel.org/bpf/20260124132706.183681-2-changwoo@igalia.com/T/#u
	 */
	if (unlikely((bpf_in_hardirq() || bpf_in_nmi()) &&
		     !bpf_in_serving_softirq())) {
		set_task_flag(ictx.taskc, LAVD_FLAG_WOKEN_BY_HARDIRQ);
		reset_task_flag(ictx.taskc, LAVD_FLAG_WOKEN_BY_SOFTIRQ);
	} else if (unlikely(bpf_in_serving_softirq() ||
			    ((waker = bpf_get_current_task_btf()) &&
			     is_ksoftirqd(waker)))) {
		set_task_flag(ictx.taskc, LAVD_FLAG_WOKEN_BY_SOFTIRQ);
		reset_task_flag(ictx.taskc, LAVD_FLAG_WOKEN_BY_HARDIRQ);
	}

	/*
	 * Find an idle cpu and reserve it since the task @p will run
	 * on the idle cpu. Even if there is no idle cpu, still respect
	 * the chosen cpu.
	 */
	cpu_id = pick_idle_cpu(&ictx, true, &found_idle);
	cpu_id = cpu_id >= 0 ? cpu_id : prev_cpu;
	ictx.taskc->suggested_cpu_id = cpu_id;

	if (found_idle) {
		struct cpu_ctx *cpuc;

		set_task_flag(ictx.taskc, LAVD_FLAG_IDLE_CPU_PICKED);

		/*
		 * If there is an idle cpu and its associated DSQs are empty,
		 * dispatch the task to the idle cpu right now.
		 */
		cpuc = get_cpu_ctx_id(cpu_id);
		if (!cpuc) {
			scx_bpf_error("Failed to lookup cpu_ctx: %d", cpu_id);
			goto out;
		}

		if (can_direct_dispatch(cpuc, true)) {
			/*
			 * The direct-dispatch path bypasses ops.enqueue(), so
			 * the throttle check there is never reached.  Skip the
			 * dispatch if the cgroup is throttled; the task will
			 * fall through to ops.enqueue() which puts it in the BTQ.
			 */
			if (enable_cpu_bw &&
			    (cgroup_throttled(p, ictx.taskc, false) == -EAGAIN))
				goto out;
			scx_bpf_task_set_dsq_vtime(p, calc_when_to_run(p, ictx.taskc));
			scx_bpf_task_set_slice(p, LAVD_SLICE_MAX_NS_DFL);
			account_queued_load(ictx.taskc, cpuc->cpdom_id);
			account_queued_load_pcpu(ictx.taskc,
						 get_primary_cpu(cpuc->cpu_id));
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, p->scx.slice, 0);
			goto out;
		}
	} else {
		reset_task_flag(ictx.taskc, LAVD_FLAG_IDLE_CPU_PICKED);
	}
out:
	return cpu_id;
}

void BPF_STRUCT_OPS(lavd_enqueue, struct task_struct *p, u64 enq_flags)
{
	struct cpu_ctx *cpuc, *cpuc_cur;
	s32 task_cpu, cpu = -ENOENT;
	bool is_idle = false;
	task_ctx *taskc;
	u64 dsq_id;

	cpuc_cur = get_cpu_ctx();
	taskc = get_task_ctx_curcpu(p, cpuc_cur);
	if (!taskc || !cpuc_cur) {
		scx_bpf_error("Failed to lookup cpu_ctx %d", cpu);
		return;
	}
	task_cpu = scx_bpf_task_cpu(p);
	numa_update_policy(p, taskc);

	/*
	 * A reenqueue (SCX_ENQ_REENQ) means the task was already placed once
	 * but bounced -- a higher-priority class (RT/DL) took the CPU and the
	 * local DSQ was drained via scx_bpf_reenqueue_local() (from the
	 * sched_switch hook, or ops.cpu_release on older kernels).
	 */
	if (unlikely(enq_flags & SCX_ENQ_REENQ)) {
		/*
		 * If the task’s cgroup is throttled, the task should be
		 * backlogged, and its accounted load should be reverted since
		 * it is no longer in a DSQ. Otherwise, we enqueue the task.
		 */
		if (enable_cpu_bw && (cgroup_throttled(p, taskc, true) == -EAGAIN)) {
			unaccount_queued_load(taskc);
			unaccount_queued_load_pcpu(taskc);

			debugln("Task %s[pid%d/cgid%llu] is throttled.",
				p->comm, p->pid, taskc->cgrp_id);
			return;
		}

		/*
		 * The task has not run since, so its slice, CPU choice, and
		 * queued-load accounting are still valid -- reuse the cached
		 * suggested_cpu_id and reinsert into the previously chosen
		 * cpdom DSQ, never the local DSQ it was just drained from.
		 */
		cpu = taskc->suggested_cpu_id;
		/*
		 * suggested_cpu_id may be stale. It was set by a previous
		 * ops.select_cpu()/ops.enqueue(), but a REENQ arrives at
		 * ops.enqueue() directly without going through select_task_rq(),
		 * so the cache is only refreshed by a later non-REENQ enqueue.
		 * Meanwhile, cpus_ptr can change underneath:
		 *   - migrate_disable() narrows cpus_ptr to the CPU the
		 *     task is currently running on, which may differ from
		 *     the cached one
		 *   - sched_setaffinity() or cgroup migration changes the
		 *     task's affinity mask; if task_cpu is still allowed,
		 *     the task is not re-enqueued, leaving the cache stale
		 *   - CPU hotplug removes an offline CPU from cpus_ptr
		 * Clamp to cpus_ptr to prevent routing the task to the
		 * per-CPU DSQ of a CPU that cannot run it.
		 */
		if (cpu < 0 || cpu >= nr_cpu_ids ||
		    !bpf_cpumask_test_cpu(cpu, p->cpus_ptr)) {
			cpu = bpf_cpumask_first(p->cpus_ptr);
			taskc->suggested_cpu_id = cpu;
		}
		cpuc = get_cpu_ctx_id(cpu);
		if (!cpuc) {
			scx_bpf_error("Failed to lookup cpu_ctx %d", cpu);
			return;
		}

		/*
		 * Recompute the deadline: the logical clock may have advanced
		 * while the task was bounced, so reusing the stale (smaller)
		 * deadline would over-prioritize it. Re-anchor to the current
		 * clock.
		 */
		scx_bpf_task_set_dsq_vtime(p, calc_when_to_run(p, taskc));

		dsq_id = get_target_dsq_id(p, cpuc, taskc);
		scx_bpf_dsq_insert_vtime(p, dsq_id, p->scx.slice,
					 p->scx.dsq_vtime, enq_flags);
		goto kick_cpu_out;
	} else {
		/*
		 * Record when @p starts waiting, for boost_delays_waiter(). A
		 * reenqueued task has been waiting since its first enqueue.
		 */
		taskc->last_enqueue_clk = scx_bpf_now();
	}


	/*
	 * Calculate when a task can be scheduled for how long.
	 */
	if (enq_flags & SCX_ENQ_WAKEUP)
		set_task_flag(taskc, LAVD_FLAG_IS_WAKEUP);
	else
		reset_task_flag(taskc, LAVD_FLAG_IS_WAKEUP);

	scx_bpf_task_set_dsq_vtime(p, calc_when_to_run(p, taskc));
	scx_bpf_task_set_slice(p, LAVD_SLICE_MIN_NS_DFL);

	/*
	 * Find a proper DSQ for the task, which is either the task's
	 * associated compute domain or its alternative domain, or the
	 * closest available domain from the previous domain.
	 *
	 * task_cpu is the placement hint used below; whether it lies within
	 * p->cpus_ptr depends on how we reached ops.enqueue():
	 *
	 * 1. Within this ops.enqueue(), task_cpu and p->cpus_ptr are stable:
	 *    enqueue and set_cpumask() are both serialized by the rq lock, so
	 *    neither changes between here and the dispatch below.
	 * 2. If ops.select_cpu() already chose the CPU (is_enq_cpu_selected),
	 *    the kernel validated it and pi_lock spans select_cpu()->enqueue(),
	 *    so task_cpu is guaranteed to be within p->cpus_ptr.
	 * 3. Otherwise (pure enqueue), task_cpu may lag a cpumask change --
	 *    e.g. set_cpus_allowed()'s DEQUEUE_SAVE/ENQUEUE_RESTORE updates the
	 *    mask and re-enqueues before affine_move_task() migrates -- so it
	 *    can be outside p->cpus_ptr and must be clamped before use.
	 */
	if (likely(!__COMPAT_is_enq_cpu_selected(enq_flags))) {
		struct pick_ctx ictx = {
			.p = p,
			.taskc = taskc,
			.prev_cpu = task_cpu,
			.cpuc_cur = cpuc_cur,
			.wake_flags = 0,
		};

		/* Case 3: task_cpu may be stale; clamp the pick input to cpus_ptr. */
		if (!bpf_cpumask_test_cpu(ictx.prev_cpu, p->cpus_ptr))
			ictx.prev_cpu = bpf_cpumask_first(p->cpus_ptr);

		cpu = pick_idle_cpu(&ictx, false, &is_idle);
	} else {
		cpu = task_cpu;
		is_idle = test_task_flag(taskc, LAVD_FLAG_IDLE_CPU_PICKED);
		reset_task_flag(taskc, LAVD_FLAG_IDLE_CPU_PICKED);
	}

	cpuc = get_cpu_ctx_id(cpu);
	if (!cpuc) {
		scx_bpf_error("Failed to lookup cpu_ctx %d", cpu);
		return;
	}
	taskc->suggested_cpu_id = cpu;
	taskc->cpdom_id = cpuc->cpdom_id;

	/*
	 * Clean up migration flags since the task placement decision was made.
	 */
	if (unlikely(test_task_flag_mask(taskc, LAVD_MASK_MIGRATION)))
		reset_task_flag(taskc, LAVD_MASK_MIGRATION);

	/*
	 * Under the CPU bandwidth control with cpu.max, check if the cgroup
	 * is throttled before executing the task.
	 *
	 * Note that we calculate the task's deadline before checking the
	 * cgroup, as we need the deadline to put aside the task when the
	 * cgroup is throttled.
	 */
	if (enable_cpu_bw && (cgroup_throttled(p, taskc, true) == -EAGAIN)) {
		debugln("Task %s[pid%d/cgid%llu] is throttled.",
			p->comm, p->pid, taskc->cgrp_id);
		return;
	}

	/*
	 * Track tasks that are effectively pinned (permanent pinning or
	 * migrate_disable) so nr_pinned_tasks drives slice shrinking for
	 * both cases. The matching decrement in lavd_quiescent() uses the
	 * same predicate.
	 *
	 * The task's demand also adds to @cpu's performance target, since it
	 * can run nowhere else. Send the rise now rather than when the task
	 * runs. The kernel holds the rq lock of task_cpu(@p) here, so the
	 * send is possible only when @cpu is that CPU.
	 */
	if (is_effectively_pinned(taskc) && (taskc->pinned_cpu_id == -ENOENT)) {
		taskc->pinned_cpu_id = cpu;
		taskc->pinned_demand = READ_ONCE(taskc->util_est);
		__sync_fetch_and_add(&cpuc->nr_pinned_tasks, 1);
		__sync_fetch_and_add(&cpuc->cpuperf_pinned,
				     taskc->pinned_demand);
		if (cpu == scx_bpf_task_cpu(p)) {
			send_cpuperf_target(cpuc, scx_bpf_now(),
					    LAVD_CPUPERF_RISE);
		}
	}

	/*
	 * Enqueue the task to a DSQ. If it is safe to directly dispatch
	 * to the local DSQ of the chosen CPU, do it. Otherwise, enqueue
	 * to the chosen DSQ of the chosen domain.
	 *
	 * When pinned_slice_ns is enabled, pinned tasks always use per-CPU DSQ
	 * to enable vtime comparison across DSQs during dispatch.
	 */
	if (can_direct_dispatch(cpuc, is_idle)) {
		reset_task_flag(taskc, LAVD_FLAG_WARM_CPU);
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu, p->scx.slice,
				   enq_flags);
		account_queued_load_pcpu(taskc, get_primary_cpu(cpu));
	} else if (test_task_flag(taskc, LAVD_FLAG_WARM_CPU)) {
		/*
		 * Only queue on per core DSQ to ensure task doesn't
		 * migrate away.
		 */
		reset_task_flag(taskc, LAVD_FLAG_WARM_CPU);
		scx_bpf_dsq_insert_vtime(p, cpu_to_dsq(cpu), p->scx.slice,
					 p->scx.dsq_vtime, enq_flags);
		account_queued_load_pcpu(taskc, get_primary_cpu(cpu));
	} else {
		dsq_id = get_target_dsq_id(p, cpuc, taskc);
		scx_bpf_dsq_insert_vtime(p, dsq_id, p->scx.slice,
					 p->scx.dsq_vtime, enq_flags);
		if (dsq_type(dsq_id) == LAVD_DSQ_TYPE_CPU)
			account_queued_load_pcpu(taskc, dsq_to_cpu(dsq_id));
	}
	account_queued_load(taskc, cpuc->cpdom_id);

kick_cpu_out:
	/*
	 * Kick @cpu if it was claimed idle or is marked idle; a hint
	 * missed in bypass mode is repaired by the sys_stat resync.
	 */
	if (is_idle || is_cpu_hinted_idle(cpuc)) {
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
		return;
	}

	/*
	 * If there is no idle CPU, try to preempt a task. Find and kick a
	 * victim CPU, which runs a less urgent task.
	 */
	if (!no_preemption) {
		try_find_and_kick_victim_cpu(p, taskc, cpu, cpuc->cpdom_id);
	}
}

static
int enqueue_cb(struct task_struct __arg_trusted *p, task_ctx *taskc)
{
	struct cpu_ctx *cpuc;
	u64 dsq_id;
	s32 cpu;

	if (!taskc) {
		scx_bpf_error("Failed to lookup a task context: %d", p->pid);
		return 0;
	}

	/*
	 * Validate the cached CPU choice before dispatch.
	 *
	 * sched_setaffinity() on a runnable SCX task runs a four-step
	 * sched_change sequence under the task's rq lock:
	 *   1. ops.dequeue (lavd_dequeue) -- for a put-aside task, our
	 *      scx_cgroup_bw_cancel clears taskc->atq.
	 *   2. set_cpus_allowed_common() writes p->cpus_mask, so the
	 *      contents of *p->cpus_ptr now reflect the new affinity.
	 *   3. ops.set_cpumask (lavd_set_cpumask) fires, but any refresh
	 *      path would gate on atq != NULL, which is now false after
	 *      step 1.
	 *   4. ops.enqueue (lavd_enqueue) recomputes
	 *      taskc->suggested_cpu_id against the new mask and put_aside
	 *      the task back into the BTQ.
	 *
	 * enqueue_cb() runs from the BTQ drain (cbw_drain_btq_batch ->
	 * scx_cgroup_bw_enqueue_cb) holding only the atq spinlock, NOT
	 * the task's rq lock. If the drain has already popped this taskc
	 * (clearing atq) and a sched_setaffinity() on another CPU
	 * interleaves, p->cpus_ptr (updated at step 2) may already be
	 * the new mask while taskc->suggested_cpu_id (only refreshed at
	 * step 4) is still the stale pre-change pick.
	 *
	 * Fall back to the first CPU of p->cpus_ptr when the cached pick
	 * is no longer valid. A full pick_idle_cpu() refresh would be more
	 * accurate but extends the call chain (lavd_dispatch ->
	 * scx_cgroup_bw_reenqueue -> cbw_reenqueue_cgroup ->
	 * cbw_drain_btq_batch -> enqueue_cb -> pick_idle_cpu) past the
	 * BPF verifier's combined-stack budget.
	 */
	cpu = taskc->suggested_cpu_id;
	if (cpu < 0 || cpu >= nr_cpu_ids ||
	    !bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
		cpu = bpf_cpumask_first(p->cpus_ptr);

	cpuc = get_cpu_ctx_id(cpu);
	if (!cpuc) {
		scx_bpf_error("Failed to lookup cpu_ctx %d", cpu);
		return 0;
	}
	taskc->suggested_cpu_id = cpu;
	taskc->cpdom_id = cpuc->cpdom_id;

	/*
	 * Account effectively pinned tasks (permanent pinning or
	 * migrate_disable) so nr_pinned_tasks drives slice shrinking.
	 *
	 * For tasks that hit the BTQ, this is the first increment:
	 * lavd_enqueue() returns early at its cgroup_throttled() check
	 * before reaching its own pinned-accounting block, so the
	 * throttled path skips the increment there. enqueue_cb() (which
	 * runs when the BTQ drains) is where it actually gets counted.
	 *
	 * pinned_cpu_id is the single marker for "this task currently
	 * holds +1 in cpuc[pinned_cpu_id].nr_pinned_tasks", paired with
	 * the matching decrement in lavd_quiescent(). The
	 * pinned_cpu_id == -ENOENT guard ensures one increment per
	 * accounting cycle and defends against the rare sequence where
	 * a prior non-throttled lavd_enqueue() already set the marker.
	 *
	 * The rise of @cpu's performance target is not sent here, since this
	 * does not run under @cpu's rq lock. It is sent when the task runs.
	 */
	if (is_effectively_pinned(taskc) && (taskc->pinned_cpu_id == -ENOENT)) {
		taskc->pinned_cpu_id = cpu;
		taskc->pinned_demand = READ_ONCE(taskc->util_est);
		__sync_fetch_and_add(&cpuc->nr_pinned_tasks, 1);
		__sync_fetch_and_add(&cpuc->cpuperf_pinned,
				     taskc->pinned_demand);
	}

	/*
	 * Enqueue the task to a DSQ.
	 *
	 * Note that we don't need to calculate p->scx.dsq_vtime again. It is
	 * safe to trust the value, since lavd set it before the task was put
	 * aside: ops.enqueue() computes it with calc_when_to_run() before
	 * checking the throttle, and the REENQ path puts the task aside with
	 * the vtime of its last enqueue, or the one lavd_enable() set if lavd
	 * has not enqueued it yet. While the task is put aside, nothing else
	 * writes it: the kernel lets only the scheduler that owns the task
	 * change its vtime, and moving the task to another cgroup keeps it.
	 */
	dsq_id = get_target_dsq_id(p, cpuc, taskc);
	scx_bpf_dsq_insert_vtime(p, dsq_id, p->scx.slice, p->scx.dsq_vtime, 0);
	account_queued_load(taskc, cpuc->cpdom_id);
	if (dsq_type(dsq_id) == LAVD_DSQ_TYPE_CPU)
		account_queued_load_pcpu(taskc, dsq_to_cpu(dsq_id));

	/*
	 * Claim @cpu and kick it if it was idle.
	 */
	if (clear_cpu_idle_state(cpuc, cpu))
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
	return 0;
}

void BPF_STRUCT_OPS(lavd_dequeue, struct task_struct *p, u64 deq_flags)
{
	task_ctx *taskc;
	int ret;

	taskc = get_task_ctx(p);
	if (!taskc) {
		debugln("Failed to lookup task_ctx for task %d", p->pid);
		return;
	}

	/*
	 * If the task is currently running, it was already unaccounted
	 * in lavd_running(). Skip for non-running dequeues only
	 * (SCX_DEQ_CORE_SCHED_EXEC, migration, etc.).
	 */
	if (p != __COMPAT_scx_bpf_cpu_curr(scx_bpf_task_cpu(p))) {
		unaccount_queued_load(taskc);
		unaccount_queued_load_pcpu(taskc);
	}

	if (!enable_cpu_bw)
		return;

	if (!scx_cgroup_bw_is_task_throttled((u64)taskc))
		return;

	if ((ret = scx_cgroup_bw_cancel((u64)taskc, SCX_CGROUP_BW_CANCEL_UNLINK)))
		debugln("Failed to cancel task %d with %d", p->pid, ret);
}


__hidden __attribute__ ((noinline))
void consume_prev(struct task_struct *prev, task_ctx *taskc_prev, struct cpu_ctx *cpuc)
{
	if (!prev || !(prev->scx.flags & SCX_TASK_QUEUED))
		return;

	taskc_prev = taskc_prev ?: get_task_ctx(prev);
	if (!taskc_prev)
		return;

	/*
	 * A task that has just exec'ed is not kept: with its slice left at
	 * zero the kernel enqueues it again, and the pick may start it on
	 * another NUMA node.
	 */
	if (unlikely(test_task_flag(taskc_prev, LAVD_FLAG_MIGRATION_NUMA)) &&
	    !is_migration_disabled(prev))
		return;

	/*
	 * Update stats, then recheck the cpu.max throttle before recalculating
	 * the time slice. Both run cache-only: ops.dispatch() operates on the
	 * CPU, not on @prev, so scx_bpf_task_cgroup() must not run here. A cold
	 * billing cache resolves to "not throttled" here; @prev's billing is
	 * resolved on its next subject op.
	 */
	update_stat_for_refill(prev, taskc_prev, cpuc);
	if (enable_cpu_bw &&
	    scx_cgroup_bw_throttled(NULL, (u64)taskc_prev) == -EAGAIN)
		return;

	/*
	 * Refill the time slice.
	 */
	scx_bpf_task_set_slice(prev, calc_time_slice(taskc_prev, cpuc,
						     scx_bpf_now()));

	/*
	 * Reset prev task's lock and futex boost count
	 * for a lock holder to be boosted only once.
	 */
	if (is_lock_holder_running(cpuc))
		reset_lock_futex_boost(taskc_prev, cpuc);

	/*
	 * Task flags can be updated when calculating the time
	 * slice (LAVD_FLAG_SLICE_BOOST), so let's update the
	 * CPU's copy of the flag as well.
	 */
	cpuc->flags = taskc_prev->flags;
}

__hidden __attribute__ ((noinline))
bool scan_dsq_for_ovflw_ext(u64 dsq_id, s32 cpu,
			    struct cpu_ctx *cpuc,
			    struct bpf_cpumask *active,
			    struct bpf_cpumask *ovrflw)
{
	struct task_struct *p;
	s32 new_cpu;

	/*
	 * Scan @dsq_id for a task that needs this CPU (permanently
	 * pinned, migrate_disabled, or affinitized only to CPUs outside
	 * the active+overflow set) and, as a side effect, extend the
	 * overflow set so such a task can be serviced.
	 *
	 *   - When the task's target CPU is @cpu, add @cpu to the
	 *     overflow set and return true so the caller drains a task
	 *     locally via consume_task().
	 *   - When the target is remote, extend the overflow set on
	 *     that CPU (when not already a member) and kick it.
	 *
	 * Returns true if a locally-runnable match was found; false if
	 * the scan completed without one. Callers may invoke this
	 * against more than one DSQ to cover both the non-turbulent
	 * and the turbulent cpdom DSQs (see get_target_dsq_id()).
	 *
	 * Must be called with bpf_rcu_read_lock() held; @active and
	 * @ovrflw are borrowed under that critical section.
	 */
	bpf_for_each(scx_dsq, p, dsq_id, 0) {
		/*
		 * note that this is a hack to bypass the restriction of the
		 * current bpf not trusting the pointer p. once the bpf
		 * verifier gets smarter, we can remove bpf_task_from_pid().
		 */
		p = bpf_task_from_pid(p->pid);
		if (!p)
			continue; /* ignore the lookup error */

		/*
		 * If the task is permanently pinned to its CPU, extend the
		 * overflow set (and kick if it's a remote CPU). Same
		 * rationale as the prev-task branch in lavd_dispatch():
		 * migrate_disable is transient, so its handling is split
		 * into the else-if below.
		 */
		if (is_permanently_pinned(p)) {
			new_cpu = scx_bpf_task_cpu(p);
			if (new_cpu == cpu) {
				ovrflw_test_and_set(ovrflw, new_cpu);
				bpf_task_release(p);
				return true;
			}
			if (!ovrflw_test_and_set(ovrflw, new_cpu))
				scx_bpf_kick_cpu(new_cpu, SCX_KICK_IDLE);
			bpf_task_release(p);
			continue;
		} else if (is_migration_disabled(p)) {
			new_cpu = scx_bpf_task_cpu(p);
			if (new_cpu == cpu) {
				bpf_task_release(p);
				return true;
			}
			scx_bpf_kick_cpu(new_cpu, SCX_KICK_IDLE);
			bpf_task_release(p);
			continue;
		}

		/*
		 * if the task can run on either active or overflow set,
		 * try another task.
		 */
		if (!is_affinitized(p) ||
		    bpf_cpumask_intersects(cast_mask(active), p->cpus_ptr) ||
		    bpf_cpumask_intersects(cast_mask(ovrflw), p->cpus_ptr)) {
			bpf_task_release(p);
			continue;
		}

		/*
		 * now, we know that the task cannot run on either active
		 * or overflow set. then, let's consider to extend the
		 * overflow set.
		 */
		new_cpu = find_cpu_in(p->cpus_ptr, cpuc);
		if (new_cpu >= 0) {
			if (new_cpu == cpu) {
				ovrflw_test_and_set(ovrflw, new_cpu);
				bpf_task_release(p);
				return true;
			}
			else if (!ovrflw_test_and_set(ovrflw, new_cpu))
				scx_bpf_kick_cpu(new_cpu, SCX_KICK_IDLE);
		}
		bpf_task_release(p);
	}

	return false;
}

void BPF_STRUCT_OPS(lavd_dispatch, s32 cpu, struct task_struct *prev)
{
	struct bpf_cpumask *active, *ovrflw;
	task_ctx *taskc_prev = NULL;
	bool try_consume = false;
	struct cpdom_ctx *cpdomc;
	struct cpu_ctx *cpuc;
	int ret;

	cpuc = get_cpu_ctx_id(cpu);
	if (!cpuc) {
		scx_bpf_error("Failed to lookup cpu_ctx %d", cpu);
		return;
	}

	/*
	 * When the CPU bandwidth control is enabled, check if there are
	 * tasks backlogged when their cgroups are throttled, and requeue
	 * those tasks to the proper DSQs.
	 */
	if (enable_cpu_bw && (ret = scx_cgroup_bw_reenqueue())) {
		scx_bpf_error("Failed to reenqueue backlogged tasks: %d", ret);
	}

	/*
	 * If a task is holding a new lock, continue to execute it
	 * to make system-wide forward progress.
	 */
	if (prev && (prev->scx.flags & SCX_TASK_QUEUED) &&
	    is_lock_holder_running(cpuc)) {
		consume_prev(prev, NULL, cpuc);
		return;
	}


	/*
	 * If all CPUs are using, directly consume without checking CPU masks.
	 */
	if (use_full_cpus())
		goto consume_out;

	/*
	 * Prepare cpumasks.
	 */
	bpf_rcu_read_lock();

	active = active_cpumask;
	ovrflw = ovrflw_cpumask;
	if (!active || !ovrflw) {
		scx_bpf_error("Failed to prepare cpumasks.");
		bpf_rcu_read_unlock();
		return;
	}

	/*
	 * If the current CPU belonges to either active or overflow set,
	 * dispatch a task and go.
	 */
	if (bpf_cpumask_test_cpu(cpu, cast_mask(active)) ||
	    bpf_cpumask_test_cpu(cpu, cast_mask(ovrflw))) {
		bpf_rcu_read_unlock();
		goto consume_out;
	}
	/* NOTE: This CPU belongs to neither active nor overflow set. */

	/*
	 * Fast path when using per-CPU DSQ.
	 *
	 * If there is something to run on a per-CPU DSQ,
	 * directly consume without checking CPU masks.
	 *
	 * Since this CPU is neither active nor overflow set,
	 * add this CPU to the overflow set.
	 */
	if (use_per_cpu_dsq() && scx_bpf_dsq_nr_queued(cpu_to_dsq(cpu))) {
		ovrflw_test_and_set(ovrflw, cpu);
		bpf_rcu_read_unlock();
		goto consume_out;
	}

	if (prev) {
		/*
		 * If the previous task is permanently pinned to this CPU,
		 * extend the overflow set so future picks keep it serviced.
		 * Use permanent pinning here: migrate_disable is transient
		 * and handled in the else-if branch without overflow churn.
		 */
		if (is_permanently_pinned(prev)) {
			ovrflw_test_and_set(ovrflw, cpu);
			bpf_rcu_read_unlock();
			goto consume_out;
		} else if (is_migration_disabled(prev)) {
			bpf_rcu_read_unlock();
			goto consume_out;
		}

		/*
		 * If the previous task can run on this CPU but not on either
		 * active or overflow set, extend the overflow set and go.
		 */
		taskc_prev = get_task_ctx(prev);
		if (taskc_prev &&
		    is_affinitized(prev) &&
		    bpf_cpumask_test_cpu(cpu, prev->cpus_ptr) &&
		    !bpf_cpumask_intersects(cast_mask(active), prev->cpus_ptr) &&
		    !bpf_cpumask_intersects(cast_mask(ovrflw), prev->cpus_ptr)) {
			ovrflw_test_and_set(ovrflw, cpu);
			bpf_rcu_read_unlock();
			goto consume_out;
		}
	}

	/*
	 * If there is nothing to run on per-CPU DSQ and we do not use
	 * per-domain DSQ, there is nothing to do. So, stop here.
	 */
	if (!use_cpdom_dsq()) {
		bpf_rcu_read_unlock();
		goto reassert_idle;
	}

	/* NOTE: We use per-domain DSQ. */

	/*
	 * If this CPU is neither in active nor overflow CPUs, try to
	 * find a task affinitized on this CPU from the per-domain DSQs.
	 *
	 * Scan both the non-turbulent and the turbulent cpdom DSQs:
	 * get_target_dsq_id() routes pinned / affinitized tasks to
	 * either one depending on their preemption_vulnerability, so
	 * the turbulent DSQ can hold tasks that only this CPU can run.
	 * Skipping it would leave them stalled when this CPU is the
	 * only legal target and the regular cpdom DSQ happens to be
	 * empty.
	 *
	 * We don't need to traverse the per-CPU DSQ; it is already
	 * handled by the fast path above.
	 */
	try_consume = scan_dsq_for_ovflw_ext(cpdom_to_dsq(cpuc->cpdom_id),
					     cpu, cpuc, active, ovrflw);
	if (!try_consume) {
		try_consume = scan_dsq_for_ovflw_ext(
				cpdom_to_turb_dsq(cpuc->cpdom_id),
				cpu, cpuc, active, ovrflw);
	}

	/*
	 * Only the domain's own CPUs consume its turbulent queue, and other
	 * domains steal from its steady queue only while one of their CPUs
	 * dispatches. So when none of this domain's CPUs is in either set,
	 * tasks queued in it wait for nobody. Extend the overflow set with
	 * this CPU to drain them.
	 *
	 * A single domain needs no check: core compaction keeps the active
	 * set non-empty, and all of it lies in that domain.
	 */
	if (!try_consume && nr_cpdoms > 1 &&
	    (cpdomc = MEMBER_VPTR(cpdom_ctxs, [cpuc->cpdom_id])) &&
	    !READ_ONCE(cpdomc->nr_active_cpus) &&
	    !READ_ONCE(cpdomc->nr_overflow_cpus) &&
	    (scx_bpf_dsq_nr_queued(cpdom_to_dsq(cpuc->cpdom_id)) ||
	     scx_bpf_dsq_nr_queued(cpdom_to_turb_dsq(cpuc->cpdom_id)))) {
		ovrflw_test_and_set(ovrflw, cpu);
		try_consume = true;
	}

	bpf_rcu_read_unlock();

	/*
	 * If this CPU should go idle, do nothing.
	 */
	if (!try_consume)
		goto reassert_idle;

consume_out:
	/*
	 * Otherwise, consume a task.
	 */
	if (consume_task(cpuc->cpdom_id))
		return;

	/*
	 * If nothing to run, continue running the previous task.
	 */
	consume_prev(prev, taskc_prev, cpuc);

reassert_idle:
	/*
	 * An idle-to-idle repick skips ops.update_idle(): restore the hint.
	 * rq->curr is exact here since this CPU's rq lock is held.
	 */
	if (!prev && is_cpu_idle_now(cpu))
		set_cpu_idle_state(cpuc, cpu);
}

void BPF_STRUCT_OPS(lavd_runnable, struct task_struct *p, u64 enq_flags)
{
	struct task_struct *waker;
	task_ctx *p_taskc, *waker_taskc;
	u64 now, interval;
	int i;

	/*
	 * Clear the accumulated runtime.
	 */
	p_taskc = get_task_ctx(p);
	if (!p_taskc) {
		scx_bpf_error("Failed to lookup task_ctx for task %d", p->pid);
		return;
	}
	WRITE_ONCE(p_taskc->acc_runtime_wall, 0);
	WRITE_ONCE(p_taskc->acc_runtime_invr, 0);

	/*
	 * When a task @p is wakened up, the wake frequency of its waker task
	 * is updated. The @current task is a waker and @p is a waiter, which
	 * is being wakened up now. This is true only when
	 * SCX_OPS_ALLOW_QUEUED_WAKEUP is not set. The wake-up operations are
	 * batch processed with SCX_OPS_ALLOW_QUEUED_WAKEUP, so @current task
	 * is no longer a waker task.
	 */
	if (!(enq_flags & SCX_ENQ_WAKEUP))
		return;

	/*
	 * Filter out unrelated tasks. We keep track of tasks under the same
	 * parent process to confine the waker-wakee relationship within
	 * closely related tasks.
	 *
	 * WARNING: bpf_in_nmi/task/hardirq/serving_softirq() is supported only
	 * in x86 and arm64. On the unsupported architectures (e.g., s390x),
	 * it will always return 0. So, never use !bpf_in_xxx() and keep the
	 * logic below optional. See more details in below link:
	 *  - https://lore.kernel.org/bpf/20260124132706.183681-2-changwoo@igalia.com/T/#u
	 */
	if (enq_flags & (SCX_ENQ_PREEMPT | SCX_ENQ_REENQ | SCX_ENQ_LAST))
		return;

	if (bpf_in_hardirq() || bpf_in_serving_softirq() || bpf_in_nmi())
		return;

	waker = bpf_get_current_task_btf();
	if (is_ksoftirqd(waker))
		return;

	if ((p->real_parent != waker->real_parent))
		return;

	if (is_kernel_task(p) != is_kernel_task(waker))
		return;

	/*
	 * If the waker is an RT or DL task, set the flag to increase the
	 * wakee’s latency-criticality. We don’t track the latency-criticality
	 * of RT/DL tasks, so we can not inherit their latency criticality.
	 * Instead, we increase wakee’s latency-criticality by a fixed amount.
	 */
	if (rt_or_dl_task(waker))
		set_task_flag(p_taskc, LAVD_FLAG_WOKEN_BY_RT_DL);
	else
		reset_task_flag(p_taskc, LAVD_FLAG_WOKEN_BY_RT_DL);

	waker_taskc = find_task_ctx(waker);
	if (!waker_taskc) {
		/*
		 * In this case, the waker could be an idle task
		 * (swapper/_[_]), so we just ignore.
		 */
		return;
	}

	/*
	 * Update wake frequency using wall clock time. wake_freq measures how
	 * often this task wakes up other tasks -- an event-driven, external-world
	 * phenomenon. The interval between wakeup events is inherently a
	 * wall-clock quantity, unaffected by CPU capacity or frequency changes.
	 */
	now = scx_bpf_now();
	interval = time_delta(now, READ_ONCE(waker_taskc->last_runnable_clk));
	if (interval >= LAVD_LC_WAKE_INTERVAL_MIN) {
		WRITE_ONCE(waker_taskc->wake_freq,
			   calc_avg_freq(waker_taskc->wake_freq, interval));
		WRITE_ONCE(waker_taskc->last_runnable_clk, now);
	}

	/*
	 * Forward propagate waker’s latency criticality to wakee and
	 * backward propagate wakee’s latency criticality to waker.
	 *
	 * Forward propagation is to keep the waker’s momentum forward to the
	 * wakee, and backward propagation is to boost the low-priority waker
	 * (i.e., priority inversion) for the next time. Propagation decays
	 * geometrically and is capped to a limit to prevent unlimited cyclic
	 * inflation of latency-criticality.
	 *
	 * Note that task @p’s latency criticality (p_taskc->lat_cri) is
	 * not up-to-date, but such a small imprecision is okay.
	 */
	p_taskc->lat_cri_waker = waker_taskc->lat_cri;
	if (waker_taskc->lat_cri_wakee < p_taskc->lat_cri)
		waker_taskc->lat_cri_wakee = p_taskc->lat_cri;

	/*
	 * Collect additional information when the scheduler is monitored.
	 */
	if (is_monitored) {
		p_taskc->waker_pid = waker->pid;
		for (i = 0; i < TASK_COMM_LEN && can_loop; i++)
			p_taskc->waker_comm[i] = waker->comm[i];
	}
}

/*
 * Extra performance target for @taskc while it runs, on top of its demand
 * @util. On a big.LITTLE machine, a task more performance-critical than
 * average gets up to its demand again at the system's maximum, so that it
 * finishes its burst sooner. Other tasks get none.
 *
 * Tasks just above the average are left out, and so are tasks whose runs
 * end before a raised target reaches the clock.
 */
static __always_inline
u32 calc_cpuperf_boost(task_ctx *taskc, u32 util)
{
	u32 avg, max, pc;

	if (!have_little_core ||
	    taskc->avg_runtime_wall < LAVD_CPUPERF_BOOST_MIN_RUN_NS) {
		return 0;
	}

	avg = sys_stat.avg_perf_cri;
	max = sys_stat.max_perf_cri;
	pc = taskc->perf_cri;
	if (max <= avg ||
	    pc <= avg + ((max - avg) >> LAVD_CPUPERF_BOOST_BAR_SHIFT)) {
		return 0;
	}
	return (u64)util * (min(pc, max) - avg) / (max - avg);
}

void BPF_STRUCT_OPS(lavd_running, struct task_struct *p)
{
	struct cpu_ctx *cpuc;
	task_ctx *taskc;
	u64 now = scx_bpf_now();
	u32 util;

	/*
	 * lavd_running() may run on a CPU other than @p's: the kernel
	 * invokes this op with @p's rq lock held, but the calling CPU
	 * isn't necessarily @p's CPU. For example, scx_enable_workfn()
	 * iterates over every rq from a worker thread, locks each in
	 * turn, and triggers set_next_task_scx() on it -- so the op
	 * fires for tasks on remote rqs.
	 */
	cpuc = get_cpu_ctx_task(p);
	taskc = get_task_ctx(p);
	if (!cpuc || !taskc) {
		scx_bpf_error("Failed to lookup context for task %d", p->pid);
		return;
	}

	/*
	 * A new task makes its home where it first runs. A kernel thread
	 * has no memory of its own to stay near.
	 */
	if (numa_on && get_task_home_node(taskc) < 0 && !is_kernel_task(p))
		set_task_home_node(taskc, cpu_to_numa_id(cpuc->cpu_id));

	unaccount_queued_load(taskc);
	unaccount_queued_load_pcpu(taskc);

	/*
	 * Calculate the task's time slice here,
	 * as it depends on the system load.
	 */
	scx_bpf_task_set_slice(p, calc_time_slice(taskc, cpuc, now));

	/*
	 * Update the current logical clock.
	 */
	advance_cur_logical_clk(p, cpuc);

	/*
	 * Update task statistics
	 */
	update_stat_for_running(p, taskc, cpuc, now);

	/*
	 * Repair an idle exit missed in bypass mode.
	 */
	clear_cpu_idle_state(cpuc, cpuc->cpu_id);

	/*
	 * Send this CPU's performance target if it rose above the last one
	 * sent: @p brought its own demand, or the sys_stat timer computed a
	 * new one.
	 *
	 * The target normally follows this CPU's utilization history. If @p's
	 * duty cycle is higher, use it instead, since the CPU's utilization
	 * takes time to catch up with @p's demand. A pinned @p counted here
	 * is left out of the pinned tasks' average, since its demand is
	 * already in the floor.
	 *
	 * A drop is not sent here, so lowering the frequency lags. While the
	 * CPU stays busy, ops.tick() sends the drop at the first tick past
	 * the rate limit. Once the CPU goes idle, no tick runs, so the drop
	 * waits for the sys_stat timer, up to one interval (10 ms).
	 *
	 * A performance-critical @p gets a boost on top of its demand. A
	 * pinned @p is left out of the pinned average unboosted, so its boost
	 * applies only while it runs.
	 */
	util = READ_ONCE(taskc->util_est);
	WRITE_ONCE(cpuc->cpuperf_floor,
		   min(util + calc_cpuperf_boost(taskc, util), LAVD_SCALE));
	WRITE_ONCE(cpuc->cpuperf_floor_pinned,
		   (taskc->pinned_cpu_id == cpuc->cpu_id) ?
		   taskc->pinned_demand : 0);
	send_cpuperf_target(cpuc, now, LAVD_CPUPERF_RISE);

	/*
	 * If there is a relevant introspection command with @p, process it.
	 */
	try_proc_introspec_cmd(p, taskc);
}

void BPF_STRUCT_OPS(lavd_tick, struct task_struct *p)
{
	struct cpu_ctx *cpuc;
	task_ctx *taskc;
	u64 now;

	/*
	 * Update task statistics.
	 *
	 * lavd_tick() may run on a CPU other than @p's: the kernel
	 * invokes this op with @p's rq lock held, but the calling CPU
	 * isn't necessarily @p's CPU. In NOHZ_FULL mode,
	 * sched_tick_remote() runs as a delayed_work on a worker
	 * thread, locks the remote rq, and calls task_tick_scx() on
	 * its curr task -- so the op fires for tasks on remote rqs.
	 */
	cpuc = get_cpu_ctx_task(p);
	taskc = get_task_ctx(p);
	if (!cpuc || !taskc) {
		scx_bpf_error("Failed to lookup context for task %d", p->pid);
		return;
	}

	now = scx_bpf_now();

	/*
	 * Resend the performance target once per schedutil rate limit, even
	 * if it did not change. schedutil silently ignores a request that
	 * arrives inside its rate limit, and the RT/DL/IRQ utilization it
	 * adds to the target keeps changing, so a single send is not enough.
	 * Do it before any early return below. @cpuc is @p's CPU, whose rq
	 * the kernel holds here.
	 *
	 * The resend includes the pinned tasks waiting here, so it also
	 * delivers a rise that ops.enqueue() could not send.
	 */
	send_cpuperf_target(cpuc, now, LAVD_CPUPERF_REFRESH);

	account_task_runtime(p, taskc, cpuc, now, true);

	/*
	 * Under the CPU bandwidth control with cpu.max, check if the cgroup
	 * is throttled before executing the task.
	 */
	if (enable_cpu_bw && (cgroup_throttled(p, taskc, false) == -EAGAIN)) {
		preempt_at_tick(p, cpuc);
		return;
	}

	/*
	 * Shrink the time slice if there is a pinned task on this CPU, or if
	 * a slice boost delays a waiting task while the system is lightly
	 * loaded. Under high load, a boost is the bounded one for
	 * latency-critical tasks, so leave it alone.
	 */
	if (cpuc->nr_pinned_tasks ||
	    (test_cpu_flag(cpuc, LAVD_FLAG_SLICE_BOOST) &&
	     can_boost_slice() && boost_delays_waiter(cpuc, now))) {
		shrink_slice_at_tick(p, cpuc, now);
	}
}

void BPF_STRUCT_OPS(lavd_stopping, struct task_struct *p, bool runnable)
{
	struct cpu_ctx *cpuc;
	task_ctx *taskc;

	/*
	 * Update task statistics.
	 *
	 * lavd_stopping() may run on a CPU other than @p's: the kernel
	 * invokes this op with @p's rq lock held, but the calling CPU
	 * isn't necessarily @p's CPU. The kernel calls it from both
	 * put_prev_task_scx() (always on @p's CPU) and
	 * dequeue_task_scx() (which can run on a different CPU during
	 * migration paths).
	 */
	cpuc = get_cpu_ctx_task(p);
	taskc = get_task_ctx(p);
	if (!cpuc || !taskc) {
		scx_bpf_error("Failed to lookup context for task %d", p->pid);
		return;
	}

	update_stat_for_stopping(p, taskc, cpuc);

	/* @p's demand no longer holds up its CPU's target. */
	if (READ_ONCE(cpuc->cpuperf_floor)) {
		WRITE_ONCE(cpuc->cpuperf_floor, 0);
	}
	if (READ_ONCE(cpuc->cpuperf_floor_pinned)) {
		WRITE_ONCE(cpuc->cpuperf_floor_pinned, 0);
	}
}

void BPF_STRUCT_OPS(lavd_quiescent, struct task_struct *p, u64 deq_flags)
{
	struct cpu_ctx *cpuc;
	task_ctx *taskc;
	u64 now, interval;

	/*
	 * lavd_quiescent() may run on a CPU other than @p's: the kernel
	 * invokes this op with @p's rq lock held, but the calling CPU
	 * isn't necessarily @p's CPU. dequeue_task_scx() can be called
	 * from migration paths on a different CPU than where @p was
	 * running.
	 */
	cpuc = get_cpu_ctx_task(p);
	taskc = get_task_ctx(p);
	if (!cpuc || !taskc) {
		scx_bpf_error("Failed to lookup context for task %d", p->pid);
		return;
	}
	cpuc->flags = 0;

	/*
	 * Mirror the lavd_enqueue() / enqueue_cb() increment. Decrement
	 * on cpuc[pinned_cpu_id] -- the CPU recorded when the increment
	 * happened -- not on the current task_cpu. The two can briefly
	 * disagree when an enqueue_cb() pick differs from the kernel's
	 * eventual task_cpu (e.g., the BTQ-drain race with
	 * sched_setaffinity). Pairing the decrement with the recorded
	 * pinned_cpu_id keeps the per-CPU nr_pinned_tasks exact.
	 */
	if (is_effectively_pinned(taskc) && (taskc->pinned_cpu_id != -ENOENT)) {
		struct cpu_ctx *cpuc_pinned =
			get_cpu_ctx_id(taskc->pinned_cpu_id);

		if (cpuc_pinned) {
			__sync_fetch_and_sub(&cpuc_pinned->nr_pinned_tasks, 1);
			__sync_fetch_and_sub(&cpuc_pinned->cpuperf_pinned,
					     taskc->pinned_demand);
		}
		taskc->pinned_cpu_id = -ENOENT;
		taskc->pinned_demand = 0;
	}

	/*
	 * If a task @p is dequeued from a run queue for some other reason
	 * other than going to sleep, it is an implementation-level side
	 * effect. Hence, we don't care this spurious dequeue.
	 */
	if (!(deq_flags & SCX_DEQ_SLEEP))
		return;

	/* mark the task as sleeping in the duty-cycle ravg */
	now = scx_bpf_now();
	ravg_accumulate_arena(&taskc->avg_util_ravg, 0, now, LAVD_RAVG_HALFLIFE_NS);
	taskc->util_est = (u32)(ravg_read_arena(&taskc->avg_util_ravg, now,
						LAVD_RAVG_HALFLIFE_NS) >> RAVG_FRAC_BITS);

	/*
	 * When a task @p goes to sleep, its associated wait_freq is updated.
	 * wait_freq measures how often a task sleeps waiting for external
	 * events (I/O completion, timers, network packets, user input). These
	 * events arrive at a rate fixed by the external world, not by CPU
	 * speed, so wall clock time is the correct basis.
	 */
	now = scx_bpf_now();
	interval = time_delta(now, taskc->last_quiescent_clk);
	if (interval > 0) {
		taskc->wait_freq = calc_avg_freq(taskc->wait_freq, interval);
		taskc->last_quiescent_clk = now;
	}
}

static void cpu_ctx_init_online(struct cpu_ctx *cpuc, u32 cpu_id)
{
	struct bpf_cpumask *cd_cpumask;

	bpf_rcu_read_lock();
	cd_cpumask = MEMBER_VPTR(cpdom_cpumask, [cpuc->cpdom_id]);
	if (!cd_cpumask)
		goto unlock_out;
	bpf_cpumask_set_cpu(cpu_id, cd_cpumask);

	set_cpu_idle_state(cpuc, cpu_id);
unlock_out:
	bpf_rcu_read_unlock();

	cpuc->flags = 0;
	cpuc->idle_start_clk = 0;
	cpuc->lat_cri = 0;
	cpuc->running_clk = 0;
	cpuc->est_stopping_clk = SCX_SLICE_INF;
	cpuc->prev_task_clk = scx_clock_task(cpu_id);
	cpuc->prev_pelt_clk = scx_clock_pelt(cpu_id);
	cpuc->avg_perf_factor = LAVD_SCALE;
	cpuc->cpuperf_cur = LAVD_CPUPERF_UNSET;
	cpuc->cpuperf_commit_clk = 0;
	barrier();

	cpuc->is_online = true;
}

static void cpu_ctx_init_offline(struct cpu_ctx *cpuc, u32 cpu_id)
{
	struct bpf_cpumask *cd_cpumask, *idle_mask;
	struct cpu_ctx *sib_cpuc;
	u32 sib;

	bpf_rcu_read_lock();
	cd_cpumask = MEMBER_VPTR(cpdom_cpumask, [cpuc->cpdom_id]);
	if (!cd_cpumask)
		goto unlock_out;
	bpf_cpumask_clear_cpu(cpu_id, cd_cpumask);

	clear_cpu_idle_state(cpuc, cpu_id);

	/*
	 * Mark the surviving idle sibling as fully idle unless claimed.
	 */
	if (is_smt_active && cpu_id < LAVD_CPU_ID_MAX) {
		sib = cpu_sibling[cpu_id];
		idle_mask = MEMBER_VPTR(cpdom_idle_cpumask, [cpuc->cpdom_id]);
		if (sib < nr_cpu_ids && idle_mask &&
		    bpf_cpumask_test_cpu(sib, cast_mask(cd_cpumask)) &&
		    bpf_cpumask_test_cpu(sib, cast_mask(idle_mask)) &&
		    (sib_cpuc = get_cpu_ctx_id(sib)))
			set_cpu_idle_state(sib_cpuc, sib);
	}
unlock_out:
	bpf_rcu_read_unlock();

	cpuc->flags = 0;
	cpuc->idle_start_clk = 0;
	cpuc->is_online = false;
	barrier();

	cpuc->lat_cri = 0;
	cpuc->running_clk = 0;
	cpuc->est_stopping_clk = SCX_SLICE_INF;
}

void BPF_STRUCT_OPS(lavd_cpu_online, s32 cpu)
{
	/*
	 * When a cpu becomes online, reset its cpu context and trigger the
	 * recalculation of the global cpu load.
	 */
	struct cpu_ctx *cpuc;

	cpuc = get_cpu_ctx_id(cpu);
	if (!cpuc) {
		scx_bpf_error("Failed to lookup cpu_ctx %d", cpu);
		return;
	}

	/*
	 * When an initially offline CPU becomes online, we should restart the
	 * scheduler to properly reload its topology information. Offline CPUs
	 * lack the /sys/devices/system/cpu/cpuN/topology directory, so they
	 * lack proper topology information and report capacity values of 0.
	 */
	if (cpuc->max_capacity == 0) {
		scx_bpf_exit(SCX_ECODE_ACT_RESTART,
			"RESTART: cpu %d becomes online. Restart the scheduler.",
			cpu);
		return;
	}

	cpu_ctx_init_online(cpuc, cpu);

	__sync_fetch_and_add(&nr_cpus_onln, 1);
	__sync_fetch_and_add(&total_max_capacity, cpuc->max_capacity);
	update_autopilot_high_cap();
	update_sys_stat();
}

void BPF_STRUCT_OPS(lavd_cpu_offline, s32 cpu)
{
	/*
	 * When a cpu becomes offline, trigger the recalculation of the global
	 * cpu load.
	 */
	struct cpu_ctx *cpuc;

	cpuc = get_cpu_ctx_id(cpu);
	if (!cpuc) {
		scx_bpf_error("Failed to lookup cpu_ctx %d", cpu);
		return;
	}

	cpu_ctx_init_offline(cpuc, cpu);

	__sync_fetch_and_sub(&nr_cpus_onln, 1);
	__sync_fetch_and_sub(&total_max_capacity, cpuc->max_capacity);
	update_autopilot_high_cap();
	update_sys_stat();
}

void BPF_STRUCT_OPS(lavd_update_idle, s32 cpu, bool idle)
{
	/*
	 * Track idle masks and time; dispatch and resync repair missed updates.
	 */

	struct cpu_ctx *cpuc;
	u64 now;

	cpuc = get_cpu_ctx_id(cpu);
	if (!cpuc) {
		scx_bpf_error("Failed to lookup cpu_ctx %d", cpu);
		return;
	}

	now = scx_bpf_now();

	/*
	 * The CPU is entering into the idle state.
	 */
	if (idle) {
		cpuc->idle_start_clk = now;

		/*
		 * As an idle task cannot be preempted,
		 * per-CPU preemption information should be cleared.
		 */
		reset_cpu_preemption_info(cpuc);

		/*
		 * A dying CPU can enter idle after ops.cpu_offline().
		 */
		if (READ_ONCE(cpuc->is_online)) {
			set_cpu_idle_state(cpuc, cpu);

			/*
			 * Enqueues that saw the hint off did not kick;
			 * re-kick if work is queued.
			 */
			if (queued_on_cpu(cpuc))
				scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
		}
	}
	/*
	 * The CPU is exiting from the idle state.
	 */
	else {
		/*
		 * The waker's claim may already have cleared the idle bit.
		 */
		clear_cpu_idle_state(cpuc, cpu);

		for (int i = 0; i < LAVD_MAX_RETRY; i++) {
			/*
			 * If idle_start_clk is zero, that means entering into
			 * the idle is not captured by the scx (i.e., the scx
			 * scheduler is loaded when this CPU is in an idle
			 * state).
			 */
			u64 old_clk = cpuc->idle_start_clk;

			if (old_clk == 0)
				break;

			/*
			 * The CAS failure happens when idle_start_clk is
			 * updated by the update timer. That means the update
			 * timer already took the idle_time duration. However,
			 * instead of dropping out, the logic here still needs
			 * to retry to ensure the cpuc->idle_start_clk is
			 * updated to 0 or the timer will continue accumulating
			 * the idle_time for an already activated CPU.
			 */
			bool ret = __sync_bool_compare_and_swap(
					&cpuc->idle_start_clk, old_clk, 0);
			if (ret) {
				if (time_after(old_clk, now))
					break;

				u64 duration_wall = time_delta(now, old_clk);

				__sync_fetch_and_add(&cpuc->idle_total_wall,
						     duration_wall);
				break;
			}
		}
	}
}

void BPF_STRUCT_OPS(lavd_set_cpumask, struct task_struct *p,
		    const struct cpumask *cpumask)
{
	task_ctx *taskc;

	taskc = get_task_ctx(p);
	if (!taskc) {
		scx_bpf_error("task_ctx_stor first lookup failed");
		return;
	}

	set_affinity_flags(taskc, cpumask);
}

void BPF_STRUCT_OPS(lavd_cpu_release, s32 cpu,
		    struct scx_cpu_release_args *args)
{
	/*
	 * Requeue tasks stranded on the local DSQ when a higher-priority
	 * scheduling class takes the CPU, so the BPF scheduler can
	 * redispatch them. Registered only on kernels where the
	 * scx_bpf_reenqueue_local() kfunc is restricted to ops.cpu_release
	 * context and cannot be called from a tracepoint hook. Rust nulls
	 * this slot out on newer kernels (>= 6.19) where the v2 kfunc lifts
	 * the restriction and the sched_switch hook takes over.
	 */
	scx_bpf_reenqueue_local();
}

SEC("?tp_btf/sched_switch")
int BPF_PROG(lavd_sched_switch, bool preempt,
	     struct task_struct *prev, struct task_struct *next,
	     unsigned int prev_state)
{
	/*
	 * Fire only on fair -> RT/DL transitions. Tasks with
	 * prio < MAX_RT_PRIO are DL (prio = -1) or RT (prio 0..99);
	 * fair / idle / SCX tasks have prio >= MAX_RT_PRIO.
	 *
	 * Short-circuit evaluation makes next->prio the dominant gate:
	 * one load + compare rejects ~all context switches (most have
	 * a fair next). Marked unlikely so the early-return is the hot
	 * path.
	 */
	if (unlikely(next->prio < MAX_RT_PRIO &&
		     prev->prio >= MAX_RT_PRIO)) {
		/* Reenqueue any SCX tasks stranded on the local DSQ. */
		scx_bpf_reenqueue_local_from_anywhere();
	}
	return 0;
}

void BPF_STRUCT_OPS(lavd_enable, struct task_struct *p)
{
	task_ctx *taskc;

	/*
	 * Set task's service time to the current, minimum service time.
	 */
	taskc = get_task_ctx(p);
	if (!taskc) {
		scx_bpf_error("task_ctx_stor first lookup failed");
		return;
	}

	taskc->svc_time_iwgt = READ_ONCE(cur_svc_time_iwgt);

	/* Start @p's wait clock when it enters this scheduler. */
	taskc->last_enqueue_clk = scx_bpf_now();

	/*
	 * Overwrite the task's vtime with the current logical clock, so that
	 * a garbage vtime cannot creep into lavd.
	 *
	 * A task can run before lavd enqueues it. While lavd attaches, the
	 * kernel is in bypass mode and queues runnable tasks by itself
	 * without calling ops.enqueue(), and a task already on a CPU is
	 * switched over and reaches ops.running() with no enqueue at all.
	 * Such a task still holds whatever vtime it had before.
	 *
	 * Before v7.2, the kernel keeps dsq_vtime when a task leaves a
	 * scheduler, so that value comes from the previous scheduler and can
	 * be close to U64_MAX. advance_cur_logical_clk() then moves the clock
	 * up to it, where the clock freezes. From v7.2, the kernel resets
	 * dsq_vtime to 0 instead. That cannot move the clock, but a task
	 * ordered by it before lavd computes a deadline (e.g., put aside on
	 * the cpu.max REENQ path and later inserted by enqueue_cb()) would
	 * run ahead of every queued task.
	 *
	 * Note that this cannot be done in ops.init_task(): from v7.1, the
	 * task is not yet attached to this scheduler there, and
	 * scx_bpf_task_set_dsq_vtime() does nothing.
	 *
	 * This is fine for a task that is not queued by the kernel in bypass
	 * mode. It goes through ops.enqueue() or a direct dispatch from
	 * ops.select_cpu(), and both still overwrite its vtime with
	 * calc_when_to_run(). A task that runs before that cannot move the
	 * clock with this value, since the clock never goes backward.
	 */
	scx_bpf_task_set_dsq_vtime(p, READ_ONCE(cur_logical_clk));
}


s32 BPF_STRUCT_OPS_SLEEPABLE(lavd_init_task, struct task_struct *p,
			     struct scx_init_task_args *args)
{
	task_ctx *taskc, *taskc_parent;
	struct task_struct *parent;
	int i;
	u64 now;

	/*
	 * When @p becomes under the SCX control (e.g., being forked), @p's
	 * context data is initialized. We can sleep in this function and the
	 * following will automatically use GFP_KERNEL.
	 *
	 * Return 0 on success.
	 * Return -ESRCH if @p is invalid.
	 * Return -ENOMEM if context allocation fails.
	 */
	if (!p) {
		scx_bpf_error("NULL task_struct pointer received");
		return -ESRCH;
	}

	taskc = scx_task_alloc(p);
	if (!taskc) {
		scx_bpf_error("task_ctx_stor first lookup failed");
		return -ENOMEM;
	}

	/*
	 * Initialize @p's context.
	 *
	 * Inherit its parent properties, if possible, to maintain the same
	 * latency and performance-criticality initially. Otherwise (i.e.,
	 * its parent is an RT/DL task), set its properties to the average
	 * fair task as a best guess.
	 *
	 * Note that this is a hack to bypass the restriction of the
	 * current bpf not trusting the pointer p->real_parent.
	 *
	 * Note that we might need to consider the semantics of
	 * SCHED_RESET_ON_FORK. At this point, it is unclear (may not?),
	 * so let’s revisit this when it becomes necessary.
	 * See the details here:
	 *   https://man7.org/linux/man-pages/man2/sched_setscheduler.2.html
	 */
	parent = bpf_task_from_pid(p->real_parent->pid);
	bpf_rcu_read_lock();
	if (parent && (taskc_parent = find_task_ctx(parent))) {
		/* Do not inherit cgroup status. */
		for (i = 0; i < sizeof(taskc->atq) && can_loop; i++)
			((char __arena *)taskc)[i] = 0;

		for (i = sizeof(taskc->atq); i < sizeof(*taskc) && can_loop; i++)
			((char __arena *)taskc)[i] = ((char __arena *)taskc_parent)[i];
	} else {
		for (i = 0; i < sizeof(*taskc) && can_loop; i++)
			((char __arena *)taskc)[i] = 0;
	
		now = scx_bpf_now();
		taskc->last_runnable_clk = now;
		taskc->last_running_clk = now;
		taskc->last_quiescent_clk = now;
		taskc->avg_runtime_wall = sys_stat.slice_wall;
		taskc->avg_runtime_invr = sys_stat.slice_wall;
		taskc->svc_time_iwgt = sys_stat.avg_svc_time_iwgt;
	}

	bpf_rcu_read_unlock();

	taskc->suggested_cpu_id = scx_bpf_task_cpu(p);
	taskc->pinned_cpu_id = -ENOENT;
	taskc->pinned_demand = 0;
	WRITE_ONCE(taskc->queued_in_cpdom_id, LAVD_CPDOM_MAX_NR);
	WRITE_ONCE(taskc->queued_on_cpu_id, -1);
	taskc->pid = p->pid;
	taskc->cgrp_id = args->cgroup->kn->id;

	/* Per-CPU warmth is task+CPU private -- never inherit it. */
	taskc->cpu_heat = 0;
	taskc->last_stopping_clk = scx_bpf_now();
	set_task_home_node(taskc, NUMA_NO_NODE);
	taskc->numa_policy = 0;
	taskc->numa_pol_clk = 0;
	/*
	 * At attach the memory is on the node the kernel's NUMA balancing
	 * measured for the task, or else where the task is.
	 */
	if (numa_on && !args->fork && !is_kernel_task(p)) {
		s32 nid = get_numa_preferred_nid(p);

		if (nid < 0)
			nid = cpu_to_numa_id(scx_bpf_task_cpu(p));
		set_task_home_node(taskc, nid);
	}

	bpf_rcu_read_lock();
	set_affinity_flags(taskc, p->cpus_ptr);
	bpf_rcu_read_unlock();

	if (is_ksoftirqd(p))
		set_task_flag(taskc, LAVD_FLAG_KSOFTIRQD);

	if (parent)
		bpf_task_release(parent);
	return 0;
}

s32 BPF_STRUCT_OPS(lavd_exit_task, struct task_struct *p,
		   struct scx_exit_task_args *args)
{
	struct cpu_ctx *cpuc = get_cpu_ctx();
	task_ctx *taskc = get_task_ctx(p);

	/*
	 * Drop the local CPU's task_ctx cache entry if it points at @p.
	 * Remote CPUs that may have cached @p rely on natural eviction by
	 * subsequent lookups -- by design, no cross-CPU sweep here.
	 */
	if (cpuc && (cpuc->cached_task == (u64)p ||
		     cpuc->cached_pid == p->pid))
		cpuc->cached_pid = 0;

	/*
	 * If the task is not the current task on its CPU, it may
	 * still be queued. Unaccount its load. If running,
	 * lavd_running() already unaccounted it.
	 */
	if (taskc && p != __COMPAT_scx_bpf_cpu_curr(scx_bpf_task_cpu(p))) {
		unaccount_queued_load(taskc);
		unaccount_queued_load_pcpu(taskc);
	}

	/*
	 * Mark the task dead in the bandwidth-throttle queues before freeing
	 * taskc. Concurrent drains or cgroup moves that already hold the task
	 * must finish before the arena storage can be reclaimed.
	 */
	if (enable_cpu_bw && taskc)
		scx_cgroup_bw_cancel((u64)taskc, SCX_CGROUP_BW_CANCEL_DROP);

	scx_task_free_rcu(p);
	return 0;
}

void BPF_STRUCT_OPS(lavd_dump, struct scx_dump_ctx *dctx)
{
	/*
	 * Dump the cpu.max status of the entire cgroup hierarchy.
	 */
	if (enable_cpu_bw) {
		scx_cgroup_bw_dump(0, true, true, true);
	}
}

void BPF_STRUCT_OPS(lavd_dump_task, struct scx_dump_ctx *dctx,
		    struct task_struct *p)
{
	int cgroup_throttled = 0, task_throttled = 0;
	char cgrp_name[64] = "unknown";
	struct kernfs_node *kn;
	struct cgroup *cgrp;
	task_ctx *taskc;

	taskc = get_task_ctx(p);
	if (!taskc)
		return;

	if (enable_cpu_bw)
		task_throttled = scx_cgroup_bw_is_task_throttled((u64)taskc);

	cgrp = bpf_cgroup_from_id(taskc->cgrp_id);
	if (cgrp) {
		if (enable_cpu_bw)
			cgroup_throttled = scx_cgroup_bw_is_cgroup_throttled(cgrp);
		kn = BPF_CORE_READ(cgrp, kn);
		bpf_probe_read_kernel_str(cgrp_name, sizeof(cgrp_name), BPF_CORE_READ(kn, name));
		bpf_cgroup_release(cgrp);
	}

	scx_bpf_dump("  \\_ slice: %llu   vtime: %llu/%llu   lat_cri: %d/%d   perf_cri: %d/%d\n",
		     taskc->slice_wall,
		     p->scx.dsq_vtime, READ_ONCE(cur_logical_clk),
		     taskc->lat_cri, sys_stat.avg_lat_cri,
		     taskc->perf_cri, sys_stat.avg_perf_cri);

	scx_bpf_dump("  \\_ cpdom_id: %d   scpu: %d   cgroup: %s[%llu] (%s)   task_status: %s\n",
		     taskc->cpdom_id, taskc->suggested_cpu_id,
		     cgrp_name, taskc->cgrp_id,
		     (cgroup_throttled) ? "throttled" : "not throttled",
		     (task_throttled) ? "throttled" : "not throttled");

	/*
	 * Dump the pending direct-dispatch verdict. A non-zero ddsp_dsq_id on a
	 * stalled task indicates a stale verdict was reused on the do_enqueue_task()
	 * goto-direct path, bypassing ops.enqueue().
	 */
	scx_bpf_dump("  \\_ ddsp_dsq_id: 0x%llx   ddsp_enq_flags: 0x%llx\n",
		     p->scx.ddsp_dsq_id, p->scx.ddsp_enq_flags);
}

static s32 init_cpdoms(u64 now)
{
	struct cpdom_ctx *cpdomc;
	struct numa_ctx *numac;
	u32 nr;
	int err;

	for (int i = 0; i < LAVD_CPDOM_MAX_NR; i++) {
		/*
		 * Fetch a cpdom context.
		 */
		cpdomc = MEMBER_VPTR(cpdom_ctxs, [i]);
		if (!cpdomc) {
			scx_bpf_error("Failed to lookup cpdom_ctx for %d", i);
			return -ESRCH;
		}
		if (!cpdomc->is_valid)
			continue;

		cpdomc->vuln_thresh = LAVD_VULN_THRESH_INIT;

		/*
		 * List the domain under its NUMA node.
		 */
		numac = MEMBER_VPTR(numa_ctxs, [cpdomc->numa_id]);
		if (numac && (nr = numac->nr_cpdoms) < LAVD_CPDOM_MAX_NR) {
			numac->cpdom_ids[nr] = i;
			numac->nr_cpdoms = nr + 1;
		}

		/*
		 * Create an associated DSQ on its associated NUMA domain.
		 */
		if (use_cpdom_dsq()) {
			err = scx_bpf_create_dsq(cpdom_to_dsq(cpdomc->id),
						 cpdomc->numa_id);
			if (err) {
				scx_bpf_error("Failed to create a DSQ for cpdom %llu on NUMA node %d",
					      cpdomc->id, cpdomc->numa_id);
				return err;
			}

			/*
			 * Create a turbulent DSQ for tasks that
			 * turbulent CPUs will primarily
			 * consume from.
			 */
			err = scx_bpf_create_dsq(cpdom_to_turb_dsq(cpdomc->id),
						 cpdomc->numa_id);
			if (err) {
				scx_bpf_error("Failed to create a turb DSQ for cpdom %llu on NUMA node %d",
					      cpdomc->id, cpdomc->numa_id);
				return err;
			}
		}

		/*
		 * Update the number of compute domains.
		 */
		nr_cpdoms = i + 1;
	}

	return 0;
}

static int calloc_cpumask(struct bpf_cpumask **p_cpumask)
{
	struct bpf_cpumask *cpumask;
	cpumask = bpf_cpumask_create();
	if (!cpumask)
		return -ENOMEM;

	cpumask = bpf_kptr_xchg(p_cpumask, cpumask);
	if (cpumask)
		bpf_cpumask_release(cpumask);

	return 0;
}

static int init_cpumasks(void)
{
	const struct cpumask *online_cpumask;
	struct bpf_cpumask *active;
	int err = 0;

	bpf_rcu_read_lock();
	/*
	 * Allocate active cpumask and initialize it with all online CPUs.
	 */
	err = calloc_cpumask(&active_cpumask);
	active = active_cpumask;
	if (err || !active)
		goto out;

	online_cpumask = scx_bpf_get_online_cpumask();
	nr_cpus_onln = bpf_cpumask_weight(online_cpumask);
	bpf_cpumask_copy(active, online_cpumask);
	scx_bpf_put_cpumask(online_cpumask);

	/*
	 * Allocate the other cpumasks.
	 */
	err = calloc_cpumask(&ovrflw_cpumask);
	if (err)
		goto out;

	err = calloc_cpumask(&turbo_cpumask);
	if (err)
		goto out;

	err = calloc_cpumask(&big_cpumask);
	if (err)
		goto out;

	err = calloc_cpumask(&steady_cpumask);
	if (err)
		goto out;
out:
	bpf_rcu_read_unlock();
	return err;
}

static s32 init_per_cpu_ctx(u64 now)
{
	struct cpu_ctx *cpuc;
	struct bpf_cpumask *turbo, *big, *active, *ovrflw, *cd_cpumask;
	const struct cpumask *online_cpumask;
	struct cpdom_ctx *cpdomc;
	int cpu, i, j, k, err = 0;
	u64 cpdom_id;
	u32 sum_capacity = 0, big_capacity = 0;

	bpf_rcu_read_lock();
	online_cpumask = scx_bpf_get_online_cpumask();

	/*
	 * Prepare cpumasks.
	 */
	turbo = turbo_cpumask;
	big = big_cpumask;
	active  = active_cpumask;
	ovrflw  = ovrflw_cpumask;
	if (!turbo || !big || !active || !ovrflw) {
		scx_bpf_error("Failed to prepare cpumasks.");
		err = -ENOMEM;
		goto unlock_out;
	}

	/*
	 * Initialize CPU info
	 */
	one_little_max_capacity = LAVD_SCALE;
	bpf_for(cpu, 0, nr_cpu_ids) {
		if (cpu >= LAVD_CPU_ID_MAX)
			break;

		cpuc = get_cpu_ctx_id(cpu);
		if (!cpuc) {
			scx_bpf_error("Failed to lookup cpu_ctx: %d", cpu);
			err = -ESRCH;
			goto unlock_out;
		}

		err = calloc_cpumask(&cpuc->a_mask);
		if (err)
			goto unlock_out;

		err = calloc_cpumask(&cpuc->o_mask);
		if (err)
			goto unlock_out;

		err = calloc_cpumask(&cpuc->temp_mask);
		if (err)
			goto unlock_out;

		cpuc->cpu_id = cpu;
		cpuc->idle_start_clk = 0;
		cpuc->lat_cri = 0;
		cpuc->running_clk = 0;
		cpuc->qload_invr = 0;
		cpuc->qload_svc_invr = 0;
		cpuc->est_stopping_clk = SCX_SLICE_INF;
		cpuc->is_online = bpf_cpumask_test_cpu(cpu, online_cpumask);
		cpuc->max_capacity = cpu_capacity[cpu];
		cpuc->effective_capacity = cpuc->max_capacity;
		cpuc->big_core = cpu_big[cpu];
		cpuc->turbo_core = cpu_turbo[cpu];
		cpuc->min_perf_cri = LAVD_SCALE;
		cpuc->max_freq = LAVD_SCALE;
		cpuc->futex_op = LAVD_FUTEX_OP_INVALID;
		/*
		 * Sample initial clock baselines. This runs at scheduler
		 * load time (lavd_init), not from a scheduling callback, so
		 * the rq lock for @cpu is not held. Accessing rq->clock_task
		 * and rq->clock_pelt without the lock is a benign data race:
		 * the values are only used as baselines for the first
		 * collect_sys_stat() interval, and any slight staleness is
		 * harmless.
		 */
		cpuc->prev_task_clk = scx_clock_task(cpu);
		cpuc->prev_pelt_clk = scx_clock_pelt(cpu);
		cpuc->avg_perf_factor = LAVD_SCALE;
		cpuc->cpuperf_cur = LAVD_CPUPERF_UNSET;
		update_cpufreq_rate_limit(cpuc);

		sum_capacity += cpuc->max_capacity;

		if (cpuc->big_core) {
			nr_cpus_big++;
			big_capacity += cpuc->max_capacity;
			bpf_cpumask_set_cpu(cpu, big);
		}
		else {
			have_little_core = true;
		}

		if (cpuc->turbo_core) {
			bpf_cpumask_set_cpu(cpu, turbo);
			have_turbo_core = true;
		}

		if (cpuc->max_capacity < one_little_max_capacity)
			one_little_max_capacity = cpuc->max_capacity;
	}
	default_big_core_scale = (big_capacity << LAVD_SHIFT) / sum_capacity;
	total_max_capacity = sum_capacity;

	/*
	 * Initialize compute domain id.
	 */
	bpf_for(cpdom_id, 0, nr_cpdoms) {
		struct bpf_cpumask *cd_idle_cpumask, *cd_idle_smtmask;

		if (cpdom_id >= LAVD_CPDOM_MAX_NR)
			break;

		cpdomc = MEMBER_VPTR(cpdom_ctxs, [cpdom_id]);
		cd_cpumask = MEMBER_VPTR(cpdom_cpumask, [cpdom_id]);
		cd_idle_cpumask = MEMBER_VPTR(cpdom_idle_cpumask, [cpdom_id]);
		cd_idle_smtmask = MEMBER_VPTR(cpdom_idle_smtmask, [cpdom_id]);
		if (!cpdomc || !cd_cpumask || !cd_idle_cpumask || !cd_idle_smtmask) {
			scx_bpf_error("Failed to lookup cpdom_ctx for %llu", cpdom_id);
			err = -ESRCH;
			goto unlock_out;
		}
		if (!cpdomc->is_valid)
			continue;

		bpf_for(i, 0, LAVD_CPU_ID_MAX/64) {
			u64 cpumask;
			if ((u32)i * 64 >= nr_cpu_ids)
				break;
			cpumask = cpdomc->__cpumask[i];
			bpf_for(k, 0, 64) {
				j = cpumask_next_set_bit(&cpumask);
				if (j < 0)
					break;
				cpu = (i * 64) + j;
				cpuc = get_cpu_ctx_id(cpu);
				if (!cpuc) {
					scx_bpf_error("Failed to lookup cpu_ctx: %d", cpu);
					err = -ESRCH;
					goto unlock_out;
				}
				cpuc->llc_id = cpdomc->llc_id;
				cpuc->cpdom_id = cpdomc->id;
				cpuc->cpdom_alt_id = cpdomc->alt_id;

				if (bpf_cpumask_test_cpu(cpu, online_cpumask)) {
					bpf_cpumask_set_cpu(cpu, cd_cpumask);
					cpdomc->nr_active_cpus++;
					cpdomc->cap_sum_active_cpus += cpuc->effective_capacity;
				}
			}
		}

		/*
		 * Seed online CPUs as idle; the first resync corrects it.
		 */
		bpf_cpumask_copy(cd_idle_cpumask, cast_mask(cd_cpumask));
		if (is_smt_active)
			bpf_cpumask_copy(cd_idle_smtmask, cast_mask(cd_cpumask));
	}

	/*
	 * Print some useful information for debugging.
	 */
	bpf_for(cpu, 0, nr_cpu_ids) {
		cpuc = get_cpu_ctx_id(cpu);
		if (!cpuc) {
			scx_bpf_error("Failed to lookup cpu_ctx: %d", cpu);
			err = -ESRCH;
			goto unlock_out;
		}
		debugln("cpu[%d] max_capacity: %d, big_core: %d, turbo_core: %d, "
			"cpdom_id: %llu, alt_id: %llu",
			cpu, cpuc->max_capacity, cpuc->big_core, cpuc->turbo_core,
			cpuc->cpdom_id, cpuc->cpdom_alt_id);
	}

unlock_out:
	scx_bpf_put_cpumask(online_cpumask);
	bpf_rcu_read_unlock();
	return err;
}


static int init_per_cpu_dsqs(void)
{
	struct cpdom_ctx *cpdomc;
	struct cpu_ctx *cpuc;
	int cpu, err = 0;

	bpf_for(cpu, 0, nr_cpu_ids) {
		/*
		 * Create Per-CPU DSQs on its associated NUMA domain.
		 */
		cpuc = get_cpu_ctx_id(cpu);
		if (!cpuc) {
			scx_bpf_error("Failed to lookup cpu_ctx: %d", cpu);
			return -ESRCH;
		}

		cpdomc = MEMBER_VPTR(cpdom_ctxs, [cpuc->cpdom_id]);
		if (!cpdomc) {
			scx_bpf_error("Failed to lookup cpdom_ctx for %hhu", cpuc->cpdom_id);
			return -ESRCH;
		}

		if (is_smt_active && (cpu != get_primary_cpu(cpu)))
			continue;

		err = scx_bpf_create_dsq(cpu_to_dsq(cpu), cpdomc->numa_id);
		if (err) {
			scx_bpf_error("Failed to create a DSQ for cpu %d on NUMA node %d",
				      cpu, cpdomc->numa_id);
			return err;
		}
	}

	return 0;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(lavd_cgroup_init, struct cgroup *cgrp,
			     struct scx_cgroup_init_args *args)
{
	int ret;

	if (!enable_cpu_bw)
		return 0;

	ret = scx_cgroup_bw_init(cgrp, args);
	if (ret)
	       scx_bpf_error("Failed to init a cgroup: %d", ret);
	return ret;
}

void BPF_STRUCT_OPS(lavd_cgroup_exit, struct cgroup *cgrp)
{
	int ret;

	if (!enable_cpu_bw)
		return;

	ret = scx_cgroup_bw_exit(cgrp);
	if (ret)
	       scx_bpf_error("Failed to exit a cgroup: %d", ret);
}

void BPF_STRUCT_OPS(lavd_cgroup_move, struct task_struct *p,
		    struct cgroup *from, struct cgroup *to)
{
	task_ctx *taskc;
	int ret;

	taskc = get_task_ctx(p);
	if (!taskc) {
		scx_bpf_error("Failed to get a task context: %d", p->pid);
		return;
	}
	taskc->cgrp_id = to->kn->id;

	if (enable_cpu_bw &&
	    (ret = scx_cgroup_bw_move(p, (u64)taskc, from, to))) {
	       scx_bpf_error("Failed to move a task (%s:%d) from cgid%llu to cgid%llu: %d",
			     p->comm, p->pid, from->kn->id, to->kn->id, ret);
	}
}

void BPF_STRUCT_OPS(lavd_cgroup_set_bandwidth, struct cgroup *cgrp,
		    u64 period_us, u64 quota_us, u64 burst_us)
{
	int ret;

	if (!enable_cpu_bw)
		return;

	ret = scx_cgroup_bw_set(cgrp, period_us, quota_us, burst_us);
	if (ret)
	       scx_bpf_error("Failed to set bandwidth of a cgroup: %d", ret);
}

int lavd_enqueue_cb(struct task_struct *p __arg_trusted, u64 ctx)
{
	task_ctx *taskc = (task_ctx *)ctx;

	if (!enable_cpu_bw)
		return 0;

	/*
	 * Enqueue a task @p. As long as the task is under scx,
	 * it must be enqueued regardless of whether its cgroup is throttled
	 * or not.
	 */
	enqueue_cb(p, taskc);
	return 0;
}
REGISTER_SCX_CGROUP_BW_ENQUEUE_CB(lavd_enqueue_cb);

s32 BPF_STRUCT_OPS_SLEEPABLE(lavd_init)
{
	u64 now = scx_bpf_now();
	int err;

	/*
	 * Create compute domains.
	 */
	err = init_cpdoms(now);
	if (err)
		return err;

	/*
	 * Allocate cpumask for core compaction.
	 *  - active CPUs: a group of CPUs will be used for now.
	 *  - overflow CPUs: a pair of hyper-twin which will be used when there
	 *    is no idle active CPUs.
	 */
	err = init_cpumasks();
	if (err)
		return err;

	/*
	 * Initialize per-CPU context.
	 */
	err = init_per_cpu_ctx(now);
	if (err)
		return err;
	warn_cpufreq_rate_limit_err();

	/*
	 * Initialize per-CPU DSQs.
	 * Per-CPU DSQs are created when per_cpu_dsq is enabled OR when
	 * pinned_slice_ns is enabled (for pinned task handling).
	 */
	if (use_per_cpu_dsq()) {
		err = init_per_cpu_dsqs();
		if (err)
			return err;
	}

	/*
	 * Initialize the last update clock and the update timer to track
	 * system-wide CPU load.
	 */
	err = init_sys_stat(now);
	if (err)
		return err;

	/*
	 * Initialize the low & high cpu capacity watermarks for autopilot mode.
	 */
	init_autopilot_caps();

	/*
	 * Initialize the current logical clock and service time.
	 */
	WRITE_ONCE(cur_logical_clk, LAVD_DL_COMPETE_WINDOW);
	WRITE_ONCE(cur_svc_time_iwgt, 0);

	/*
	 * Initialize cpu.max library if enabled.
	 */
	if (enable_cpu_bw) {
		struct scx_cgroup_bw_config bw_config = {
			.verbose = verbose > 2,
		};
		err = scx_cgroup_bw_lib_init(&bw_config);
	}

	/*
	 * Keep track of scheduler process's PID.
	 */
	lavd_pid = (u32)bpf_get_current_pid_tgid();

	return err;
}

void BPF_STRUCT_OPS(lavd_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

static
int set_aggressive_migration(void)
{
	struct task_struct *curr;
	struct cpdom_ctx *cpdc;
	struct cpu_ctx *cpuc;
	task_ctx *taskc;
	bool kick = false;
	u32 cpu;

	/*
	 * When a task has called execv() and the current CPU is
	 * overloaded (is_stealee), set the LAVD_FLAG_MIGRATION_AGGRESSIVE
	 * flag and preempt itself to trigger aggressive migration right
	 * now.
	 *
	 * The exec has also dropped the task's address space, so the task
	 * may start over on another NUMA node as a new process may: set the
	 * LAVD_FLAG_MIGRATION_NUMA flag and preempt itself, so that the pick
	 * weighs the nodes, see pick_idle_cpu_at_fork().
	 *
	 * Self-preemption is not cheap because it issues a self-IPI.
	 * We assume calling execve() is rare, so it should be okay.
	 */
	if (nr_cpdoms == 1)
		return 0;

	cpu = bpf_get_smp_processor_id();
	cpuc = get_cpu_ctx();
	if (cpuc &&
	    (curr = bpf_get_current_task_btf()) &&
	    (taskc = find_task_ctx(curr)) &&
	    (cpdc = MEMBER_VPTR(cpdom_ctxs, [cpuc->cpdom_id]))) {
		if (READ_ONCE(cpdc->is_stealee)) {
			set_task_flag(taskc, LAVD_FLAG_MIGRATION_AGGRESSIVE);
			kick = true;
		}
		if (numa_on && !taskc->numa_policy) {
			set_task_flag(taskc, LAVD_FLAG_MIGRATION_NUMA);
			kick = true;
		}
		if (kick)
			scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
	}
	return 0;
}

/*
 * An exec drops the old address space. The new one is first touched on
 * the CPU the exec runs on, so that becomes the home, unless a memory
 * policy or a cpuset names one. Runs as the task that has exec'ed.
 *
 * This is a perf-style tracepoint program: the kernel runs it with
 * preemption disabled, so the self-kick of set_aggressive_migration() is
 * taken once it has returned. It returns 1, or perf would no longer see
 * the tracepoint.
 */
SEC("?tracepoint/sched/sched_process_exec")
int BPF_PROG(lavd_sched_process_exec)
{
	struct task_struct *p = bpf_get_current_task_btf();
	task_ctx *taskc;

	if (!p || !(taskc = find_task_ctx(p)))
		return 1;

	if (numa_on) {
		/* @p is the current task here, so its policy can be read. */
		numa_refresh_policy(p, taskc, scx_bpf_now());
		if (!taskc->numa_policy)
			set_task_home_node(taskc, cpu_to_numa_id(bpf_get_smp_processor_id()));
	}
	set_aggressive_migration();
	return 1;
}

SCX_OPS_DEFINE(lavd_ops,
	       .select_cpu		= (void *)lavd_select_cpu,
	       .enqueue			= (void *)lavd_enqueue,
	       .dequeue			= (void *)lavd_dequeue,
	       .dispatch		= (void *)lavd_dispatch,
	       .runnable		= (void *)lavd_runnable,
	       .running			= (void *)lavd_running,
	       .tick			= (void *)lavd_tick,
	       .stopping		= (void *)lavd_stopping,
	       .quiescent		= (void *)lavd_quiescent,
	       .cpu_online		= (void *)lavd_cpu_online,
	       .cpu_offline		= (void *)lavd_cpu_offline,
	       .update_idle		= (void *)lavd_update_idle,
	       .set_cpumask		= (void *)lavd_set_cpumask,
	       .cpu_release		= (void *)lavd_cpu_release,
	       .enable			= (void *)lavd_enable,
	       .init_task		= (void *)lavd_init_task,
	       .exit_task		= (void *)lavd_exit_task,
	       .dump			= (void *)lavd_dump,
	       .dump_task		= (void *)lavd_dump_task,
	       .cgroup_init		= (void *)lavd_cgroup_init,
	       .cgroup_exit		= (void *)lavd_cgroup_exit,
	       .cgroup_move		= (void *)lavd_cgroup_move,
	       .cgroup_set_bandwidth	= (void *)lavd_cgroup_set_bandwidth,
	       .init			= (void *)lavd_init,
	       .exit			= (void *)lavd_exit,
	       .timeout_ms		= 30000U,
	       .name			= "lavd");
