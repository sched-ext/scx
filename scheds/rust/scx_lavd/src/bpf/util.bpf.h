/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __UTIL_H
#define __UTIL_H

extern const volatile u64	nr_llcs;	/* number of LLC domains */
extern volatile u64		nr_cpus_onln;	/* current number of online CPUs */

extern const volatile u32	cpu_sibling[LAVD_CPU_ID_MAX]; /* siblings for CPUs when SMT is active */

/*
 * Scheduler parameters
 */
extern volatile bool		reinit_cpumask_for_performance;
extern volatile bool		no_preemption;
extern volatile bool		no_core_compaction;
extern volatile bool		no_freq_scaling;

extern const volatile bool	no_wake_sync;
extern const volatile bool	no_slice_boost;
extern const volatile bool	per_cpu_dsq;
extern const volatile u64	warm_cpu_ns;	/* enables per-CPU DSQ consume */
extern const volatile bool	enable_cpu_bw;
extern const volatile bool	is_autopilot_on;
extern const volatile bool	no_core_compaction_forced;
extern const volatile u8	verbose;

/*
 * Exit information (from UEI_DEFINE)
 */
extern struct user_exit_info uei;
extern char uei_dump[];
extern const volatile u32 uei_dump_len;

u64 calc_avg_freq(u64 old_freq, u64 interval);
u32 calc_avg32(u32 old_val, u32 new_val);
bool is_kernel_task(struct task_struct *p);
bool is_kernel_worker(struct task_struct *p);
bool is_ksoftirqd(struct task_struct *p);
bool is_permanently_pinned(const struct task_struct *p);
bool is_effectively_pinned(task_ctx __arg_arena *taskc);
bool use_full_cpus(void);
void set_affinity_flags(task_ctx __arg_arena *taskc,
			const struct cpumask *cpumask);
bool prob_x_out_of_y(u32 x, u32 y);
u32 get_primary_cpu(u32 cpu);
u32 get_sibling_cpu(u32 cpu);

/*
 * Check if @p is restricted to a subset of CPUs. Read the kernel's own
 * fields rather than caching the answer, so that it is never stale.
 *
 * - nr_cpus_allowed covers p->cpus_mask, the configured affinity.
 * - p->cpus_ptr points away from p->cpus_mask only while the kernel
 *   narrows the effective mask to one CPU for a migration-disabled task.
 * - is_migration_disabled() catches such a task before it is narrowed.
 */
static __always_inline bool is_affinitized(const struct task_struct *p)
{
	return p->nr_cpus_allowed != nr_cpu_ids ||
	       p->cpus_ptr != &p->cpus_mask ||
	       is_migration_disabled(p);
}

static inline bool rt_or_dl_task(struct task_struct *p)
{
	return unlikely(p->prio < MAX_RT_PRIO);
}

static __always_inline bool is_rt_or_dl_task_running(s32 cpu)
{
	struct task_struct *curr = __COMPAT_scx_bpf_cpu_curr(cpu);
	return curr && rt_or_dl_task(curr);
}

static __always_inline bool is_cpu_idle_now(s32 cpu)
{
	struct task_struct *curr = __COMPAT_scx_bpf_cpu_curr(cpu);
	return curr && curr->pid == 0;
}

/*
 * Two lookups, chosen by which task a program is asking about.
 *
 * get_task_ctx() is for the task a scheduler callback was invoked for. The
 * kernel keeps that task alive across the callback, its context must exist, and
 * the callback runs with preemption disabled, so the lookup may cache the
 * result in this CPU's cpu_ctx and treats a miss as an error.
 * get_task_ctx_curcpu() is the same with the current CPU's cpu_ctx the caller
 * already holds.
 *
 * find_task_ctx() is for every other task: wakers, DSQ candidates, the parent
 * in init_task() and the current task in tracing hooks. Those may have no
 * context or may exit concurrently, so it returns NULL instead of reporting the
 * miss on the error stream, and it never touches the cache, because a
 * preemptible or sleepable caller can tear a cache entry or write another
 * CPU's. Keep the returned pointer inside one RCU read-side critical section.
 */
struct cpu_ctx;
u64 __find_task_ctx(struct task_struct *p, struct cpu_ctx *cpuc, bool quiet);

static __always_inline u64
__get_task_ctx_curcpu(struct task_struct *p, struct cpu_ctx *cpuc)
{
	if (cpuc) {
#ifdef LAVD_DEBUG
		if (cpuc->cpu_id != bpf_get_smp_processor_id())
			scx_bpf_error("get_task_ctx_curcpu: non-local cpuc "
				      "(cpu_id=%u, cur=%d)",
				      cpuc->cpu_id,
				      bpf_get_smp_processor_id());
#endif
		if (cpuc->cached_task == (u64)p &&
		    cpuc->cached_pid == p->pid)
			return cpuc->cached_taskc_raw;
	}
	return __find_task_ctx(p, cpuc, false);
}

#define get_task_ctx_curcpu(p, cpuc) \
	((task_ctx *)__get_task_ctx_curcpu((p), (cpuc)))
#define get_task_ctx(p)	get_task_ctx_curcpu((p), get_cpu_ctx())

static __always_inline task_ctx *find_task_ctx(struct task_struct *p)
{
	return (task_ctx *)__find_task_ctx(p, NULL, true);
}

#endif /* __UTIL_H */
