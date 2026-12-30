/* Copyright (c) Meta Platforms, Inc. and affiliates. */
/*
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 *
 * scx_mitosis is a dynamic affinity scheduler. Cgroups (and their tasks) are
 * assigned to Cells which are affinitized to discrete sets of CPUs. The number
 * of cells is dynamic, as is cgroup to cell assignment and cell to CPU
 * assignment (all are determined by userspace).
 *
 * Each subcell has one or more DSQs for vtime scheduling. With LLC-awareness
 * enabled, each subcell has a DSQ per LLC; otherwise a single flat DSQ.
 */

#ifdef LSP
#define __bpf__
#include "../../../../include/scx/common.bpf.h"
#else
#include <scx/common.bpf.h>
#endif

/*
 * When LLC awareness is disabled, we use a single "fake" LLC index to flatten
 * the subcell's topology into one scheduling queue. All CPUs in the subcell
 * share the same DSQ and vtime, ignoring actual LLC cache boundaries.
 */
#define FAKE_FLAT_SUBCELL_LLC 0

#include "mitosis.bpf.h"
#include "dsq.bpf.h"
#include "slice_shrinking.bpf.h"
#include "llc_aware.bpf.h"
#include "cgroup_bw.bpf.h"

#include <lib/cgroup.h>

char _license[] SEC("license") = "GPL";

/*
 * Variables populated by userspace
 */
const volatile u32 nr_possible_cpus = 1;
const volatile bool smt_enabled = true;
const volatile unsigned char all_cpus[MAX_CPUS_U8];

const volatile u64 slice_ns;
/* Debt a task may carry over its domain clock at enqueue, in slices. */
#define VTIME_DEBT_CAP_SLICES 16
/* Longest the per-CPU DSQ may go unserved while non-empty, in slices. */
#define PINNED_MAX_WAIT_SLICES 8
const volatile u64 root_cgid = 1;
const volatile bool exiting_task_workaround_enabled = true;
const volatile bool reject_multicpu_pinning = false;
const volatile bool enable_borrowing = false;
const volatile bool use_lockless_peek = false;
const volatile bool dynamic_affinity_cpu_selection = false;
const volatile bool enable_cgroup_bw = false;

/*
 * Global arrays for LLC topology, populated by userspace before load.
 * Declared in llc_aware.bpf.h as extern.
 */
u32 cpu_to_llc[MAX_CPUS];
struct llc_cpumask llc_to_cpus[MAX_LLCS];

/* applied_configuration_seq is bumped when a userspace-pushed config finishes applying. */
u32 applied_configuration_seq;
u32 cpuset_seq;
u32 applied_cpuset_seq;

/* Configuration struct for apply_cell_config, populated by userspace */
struct cell_config cell_config;

private(root_cgrp) struct cgroup __kptr *root_cgrp;
u32 mitosis_root_tgid;

UEI_DEFINE(uei);

struct cell_map cells SEC(".maps");

/* Forward declaration for init_cgrp_ctx_with_ancestors (defined later) */
static int init_cgrp_ctx_with_ancestors(struct cgroup *cgrp);

/*
 * We store per-cpu values along with per-cell values. Helper functions to
 * translate.
 */

static inline struct cgroup *lookup_cgrp_ancestor(struct cgroup *cgrp, u32 ancestor)
{
	struct cgroup *cg;

	if (!(cg = bpf_cgroup_ancestor(cgrp, ancestor))) {
		scx_bpf_error("Failed to get ancestor level %d for cgid %llu", ancestor, cgrp->kn->id);
		return NULL;
	}

	return cg;
}

struct {
	__uint(type, BPF_MAP_TYPE_CGRP_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct cgrp_ctx);
} cgrp_ctxs SEC(".maps");

static inline struct cgrp_ctx *lookup_cgrp_ctx_fallible(struct cgroup *cgrp)
{
	struct cgrp_ctx *cgc;

	if (!(cgc = bpf_cgrp_storage_get(&cgrp_ctxs, cgrp, 0, 0))) {
		return NULL;
	}

	return cgc;
}

/*
 * Get the cgrp_ctx of @cgrp, creating it if it does not exist. When another
 * context creates it at the same time, the helper fails for the one that
 * loses instead of returning the storage that now exists, so look it up
 * again.
 */
static inline struct cgrp_ctx *get_or_create_cgrp_ctx(struct cgroup *cgrp)
{
	struct cgrp_ctx *cgc;

	cgc = bpf_cgrp_storage_get(&cgrp_ctxs, cgrp, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!cgc)
		cgc = bpf_cgrp_storage_get(&cgrp_ctxs, cgrp, 0, 0);

	return cgc;
}

static inline struct cgrp_ctx *lookup_cgrp_ctx(struct cgroup *cgrp)
{
	struct cgrp_ctx *cgc = lookup_cgrp_ctx_fallible(cgrp);

	if (!cgc)
		scx_bpf_error("cgrp_ctx lookup failed for cgid %llu", cgrp->kn->id);

	return cgc;
}

static inline struct cgroup *task_cgroup(struct task_struct *p)
{
	struct cgroup *cgrp;

	/*
	 * scx_bpf_task_cgroup() returns the root cgroup when the CPU controller is
	 * disabled. Cell management instead tracks the task's actual cgroup in the
	 * default (unified) hierarchy directly through p->cgroups->dfl_cgrp.
	 *
	 * p->cgroups is RCU-protected, so we need RCU lock.
	 */
	scoped_guard(rcu)
	{
		cgrp = bpf_cgroup_acquire(p->cgroups->dfl_cgrp);
	}

	if (!cgrp)
		scx_bpf_error("Failed to get cgroup for task %d", p->pid);

	return cgrp;
}

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctxs SEC(".maps");

static inline struct task_ctx *lookup_task_ctx(struct task_struct *p)
{
	struct task_ctx *tctx;

	if ((tctx = bpf_task_storage_get(&task_ctxs, p, 0, 0))) {
		return tctx;
	}

	scx_bpf_error("task_ctx lookup failed");
	return NULL;
}

static __always_inline bool is_scheduler_task(struct task_struct *p)
{
	return (u32)p->tgid == mitosis_root_tgid;
}

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct cpu_ctx);
	__uint(max_entries, 1);
} cpu_ctxs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct subcell_account);
	__uint(max_entries, MAX_CELLS * MAX_SUBCELLS_PER_CELL);
} subcell_accounts SEC(".maps");

static inline struct cpu_ctx *lookup_cpu_ctx(int cpu)
{
	struct cpu_ctx *cctx;
	u32 zero = 0;

	if (cpu < 0)
		cctx = bpf_map_lookup_elem(&cpu_ctxs, &zero);
	else
		cctx = bpf_map_lookup_percpu_elem(&cpu_ctxs, &zero, cpu);

	if (!cctx) {
		scx_bpf_error("no cpu_ctx for cpu %d", cpu);
		return NULL;
	}

	return cctx;
}

/* DSQs must be created from struct_ops init, which has scheduler context. */
static __always_inline int create_subcell_dsqs(u32 cell_id, u32 subcell_id)
{
	int ret;

	if (enable_llc_awareness) {
		u32 llc;

		bpf_for(llc, 0, MAX_LLCS)
		{
			dsq_id_t dsq_id;

			if (llc >= nr_llc)
				break;

			dsq_id = get_subcell_llc_dsq_id(cell_id, subcell_id, llc);
			if (dsq_is_invalid(dsq_id))
				return -EINVAL;

			ret = scx_bpf_create_dsq(dsq_id.raw, ANY_NUMA);
			if (ret < 0)
				return ret;
		}
	} else {
		dsq_id_t dsq_id = get_subcell_llc_dsq_id(cell_id, subcell_id, FAKE_FLAT_SUBCELL_LLC);

		if (dsq_is_invalid(dsq_id))
			return -EINVAL;

		ret = scx_bpf_create_dsq(dsq_id.raw, ANY_NUMA);
		if (ret < 0)
			return ret;
	}

	return 0;
}

struct cell_cpumask_map cell_cpumasks SEC(".maps");
struct subcell_cpumask_map subcell_cpumasks SEC(".maps");

static inline int update_task_cpumask(struct task_struct *p, struct task_ctx *tctx)
{
	const struct cpumask *cell_cpumask;
	const struct cpumask *subcell_cpumask;
	struct cpu_ctx *cpu_ctx;
	bool all_cell_cpus_allowed;
	u32 cpu;
	int ret;

	if (!(cell_cpumask = lookup_cell_cpumask(tctx->cell)))
		return -ENOENT;
	if (!(subcell_cpumask = lookup_subcell_cpumask(tctx->cell, tctx->subcell)))
		return -ENOENT;

	if (!tctx->cpumask)
		return -EINVAL;

	bpf_cpumask_and(tctx->cpumask, subcell_cpumask, p->cpus_ptr);
	if (enable_llc_awareness)
		invalidate_task_llc_cpumask(tctx);

	/*
	 * Set only after tctx->dsq matches it:
	 * false => CPU DSQ, true => cell DSQ.
	 */
	all_cell_cpus_allowed = bpf_cpumask_subset(cell_cpumask, p->cpus_ptr);

	if (all_cell_cpus_allowed && enable_borrowing) {
		const struct cpumask *borrowable = lookup_cell_borrowable_cpumask(tctx->cell);
		if (!borrowable)
			return -ENOENT;
		if (!bpf_cpumask_subset(borrowable, p->cpus_ptr))
			all_cell_cpus_allowed = false;
	}

	/*
	 * Single-CPU pinning is fine (even if outside this cell).
	 * However, multi-CPU pinning that doesn't cover the entire
	 * cell is not supported - the scheduler can't efficiently
	 * handle partial affinity restrictions.
	 *
	 * When a new cell is created, or any cpuset change occurs,
	 * there's a window where many tasks don't have the same
	 * cpumask as their cell (since cell cpumasks are updated
	 * later via apply_cell_config). We don't abort on these
	 * tasks by checking cpuset_seq vs applied_cpuset_seq.
	 */
	if (tctx->cell != 0 && reject_multicpu_pinning && !all_cell_cpus_allowed &&
	    bpf_cpumask_weight(p->cpus_ptr) > 1) {
		if (READ_ONCE(cpuset_seq) != READ_ONCE(applied_cpuset_seq)) {
			struct cpu_ctx *cctx = lookup_cpu_ctx(-1);
			if (cctx)
				cstat_inc(CSTAT_PIN_SKIP, tctx->cell, cctx);
		} else {
			scx_bpf_error("multi-CPU pinning within cell %d not supported", tctx->cell);
			return -EINVAL;
		}
	}

	/*
	 * XXX - To be correct, we'd need to calculate the vtime
	 * delta in the previous dsq, scale it by the load
	 * fraction difference and then offset from the new
	 * dsq's vtime_now. For now, just do the simple thing
	 * and assume the offset to be zero.
	 *
	 * Revisit if high frequency dynamic cell switching
	 * needs to be supported.
	 */

	/* Per-CPU pinned path */
	if (!all_cell_cpus_allowed) {
		if (enable_llc_awareness) {
			tctx->llc = LLC_INVALID;
		}

		cpu = bpf_cpumask_any_distribute(p->cpus_ptr);
		if (cpu >= nr_possible_cpus || cpu >= MAX_CPUS)
			return -EINVAL;

		if (!(cpu_ctx = lookup_cpu_ctx(cpu)))
			return -ENOENT;

		dsq_id_t cpu_dsq = get_cpu_dsq_id(cpu);

		if (dsq_is_invalid(cpu_dsq))
			return -EINVAL;

		/* Only re-base when the task actually changes domain. */
		if (cpu_dsq.raw != tctx->dsq.raw || tctx->all_cell_cpus_allowed)
			scx_bpf_task_set_dsq_vtime(p, READ_ONCE(cpu_ctx->vtime_now));
		tctx->dsq = cpu_dsq;
		tctx->all_cell_cpus_allowed = false;
		return 0;
	}

	if (enable_llc_awareness) {
		ret = update_task_llc_assignment(p, tctx, scx_bpf_task_cpu(p));
		if (ret)
			return ret;
		tctx->all_cell_cpus_allowed = true;
		return 0;
	}

	/* Non-LLC aware version */
	dsq_id_t subcell_dsq = get_subcell_llc_dsq_id(tctx->cell, tctx->subcell, FAKE_FLAT_SUBCELL_LLC);
	if (dsq_is_invalid(subcell_dsq))
		return -EINVAL;

	struct subcell *subcell;
	if (!(subcell = lookup_subcell(tctx->cell, tctx->subcell)))
		return -ENOENT;

	/* Only re-base when the task actually changes domain. */
	if (subcell_dsq.raw != tctx->dsq.raw || !tctx->all_cell_cpus_allowed)
		scx_bpf_task_set_dsq_vtime(p, READ_ONCE(subcell->llcs[FAKE_FLAT_SUBCELL_LLC].vtime_now));
	tctx->dsq = subcell_dsq;
	tctx->all_cell_cpus_allowed = true;

	return 0;
}

/*
 * A pinned task is placed on a per-CPU DSQ and takes its basis from that CPU's
 * clock, which belongs to whichever subcell owns the CPU. Charge that subcell
 * rather than the task's own, so stopping() advances the clocks the task is
 * compared against. Otherwise a task pinned outside its subcell never advances
 * them and its vtime ratchets ahead until it loses every comparison.
 */
static __always_inline int set_pinned_vtime_charge_cpu(struct task_ctx *tctx, struct cpu_ctx *cpu_ctx)
{
	s32 packed_subcell = pack_subcell_id(cpu_ctx->cell, cpu_ctx->subcell);

	if (packed_subcell < 0)
		return -EINVAL;

	tctx->vtime_charge_subcell = packed_subcell;
	return 0;
}

static __always_inline int set_vtime_charge_subcell(struct task_ctx *tctx)
{
	s32 packed_subcell = pack_subcell_id(tctx->cell, tctx->subcell);

	if (packed_subcell < 0)
		return -EINVAL;

	tctx->vtime_charge_subcell = packed_subcell;
	return 0;
}

static __always_inline bool match_comm_prefix(const char *prefix, const char *comm)
{
	u32 i;

	bpf_for(i, 0, MAX_COMM)
	{
		if (prefix[i] == '\0')
			return true;
		if (comm[i] != prefix[i])
			return false;
	}

	return true;
}

static __always_inline bool match_subcell_match(struct subcell_match *match, const char *comm)
{
	switch (match->kind) {
	case SUBCELL_MATCH_COMM_PREFIX:
		return match_comm_prefix(match->value, comm);
	default:
		return false;
	}
}

static __always_inline bool task_matches_subcell(struct subcell *subcell, const char *comm)
{
	u32 or_idx;

	bpf_for(or_idx, 0, MAX_SUBCELL_MATCH_ORS)
	{
		struct subcell_match_and_group *and_group;
		bool matches = true;
		u32 and_idx;

		if (or_idx >= subcell->nr_match_ors)
			break;

		and_group = MEMBER_VPTR(subcell->matches, [or_idx]);
		/* bpf_for() keeps or_idx within this array, so NULL is unreachable. */
		if (!and_group)
			return false;

		if (and_group->nr_matches == 0)
			return true;

		bpf_for(and_idx, 0, MAX_SUBCELL_MATCH_ANDS)
		{
			struct subcell_match *match;

			if (and_idx >= and_group->nr_matches)
				break;

			match = MEMBER_VPTR(and_group->matches, [and_idx]);
			/* Likewise, and_idx is bounded by the size of this array. */
			if (!match || !match_subcell_match(match, comm)) {
				matches = false;
				break;
			}
		}

		if (matches)
			return true;
	}

	return false;
}

static __always_inline s32 pick_task_subcell(struct task_struct *p, u32 cell_id)
{
	char comm[MAX_COMM];
	u32 subcell_id;

	__builtin_memcpy(comm, p->comm, MAX_COMM);

	bpf_for(subcell_id, 1, MAX_SUBCELLS_PER_CELL)
	{
		struct subcell *subcell = lookup_subcell(cell_id, subcell_id);

		if (!subcell)
			return -ENOENT;
		if (!subcell->in_use)
			continue;
		if (task_matches_subcell(subcell, comm))
			return subcell_id;
	}

	return 0;
}

/*
 * Figure out the task's cell, dsq and store the corresponding cpumask in the
 * task_ctx.
 */
static inline int update_task_cell(struct task_struct *p, struct task_ctx *tctx, struct cgroup *cg)
{
	struct cgrp_ctx *cgc;
	s32 subcell;

	cgc = lookup_cgrp_ctx_fallible(cg);

	if (!cgc) {
		/*
		 * Cgroup lookup failed - this can happen during scheduler load
		 * for tasks that were forked before the scheduler was loaded,
		 * whose cgroups went offline before scx_cgroup_init() ran.
		 * Only fall back to root cgroup if the workaround is enabled
		 * and the task is exiting.
		 */
		if (exiting_task_workaround_enabled && (p->flags & PF_EXITING)) {
			/*
			 * We may be invoked from sleepable context (init_task),
			 * thus require RCU protection to ensure that kptr
			 * loaded for the root cgroup remains valid while
			 * performing cgroup context lookup.
			 */
			scoped_guard(rcu)
			{
				struct cgroup *rootcg = READ_ONCE(root_cgrp);
				if (!rootcg) {
					scx_bpf_error("Unexpected uninitialized rootcg");
					return -ENOENT;
				}
				cgc = lookup_cgrp_ctx(rootcg);
			}
		}

		if (!cgc) {
			scx_bpf_error("cgrp_ctx lookup failed for cgid %llu (task %d, flags 0x%x, tctx->cgid %llu)",
				      cg->kn->id, p->pid, p->flags, tctx->cgid);
			return -ENOENT;
		}
	}

	/*
	 * This ordering is pretty important, we read applied_configuration_seq
	 * before reading everything else expecting that the updater will update
	 * everything and then bump applied_configuration_seq last. This ensures
	 * that we cannot miss an update.
	 */
	tctx->configuration_seq = READ_ONCE(applied_configuration_seq);
	barrier();
	tctx->cell = cgc->cell;
	subcell = pick_task_subcell(p, tctx->cell);
	if (subcell < 0)
		return subcell;
	tctx->subcell = subcell;
	tctx->cgid = cg->kn->id;

	/*
	 * We may be called from sleepable context (init_task), provide RCU
	 * protection for cpumask update to ensure kptrs are well formed.
	 */
	guard(rcu)();
	return update_task_cpumask(p, tctx);
}

/*
 * Get task's cgroup, update its cell, and release the cgroup.
 */
static __always_inline int refresh_task_cell(struct task_struct *p, struct task_ctx *tctx)
{
	struct cgroup *cgrp __free(cgroup) = task_cgroup(p);
	if (!cgrp)
		return -1;
	return update_task_cell(p, tctx, cgrp);
}

/* Helper function for picking an idle cpu out of a candidate set */
static s32 pick_idle_cpu_from(struct task_struct *p, const struct cpumask *cand_cpumask, s32 prev_cpu,
			      const struct cpumask *idle_smtmask)
{
	bool prev_in_cand = bpf_cpumask_test_cpu(prev_cpu, cand_cpumask);
	s32 cpu;

	/*
	 * If CPU has SMT, any wholly idle CPU is likely a better pick than
	 * partially idle @prev_cpu.
	 */
	if (smt_enabled) {
		if (prev_in_cand && bpf_cpumask_test_cpu(prev_cpu, idle_smtmask) &&
		    scx_bpf_test_and_clear_cpu_idle(prev_cpu))
			return prev_cpu;

		cpu = scx_bpf_pick_idle_cpu(cand_cpumask, SCX_PICK_IDLE_CORE);
		if (cpu >= 0)
			return cpu;
	}

	if (prev_in_cand && scx_bpf_test_and_clear_cpu_idle(prev_cpu))
		return prev_cpu;

	return scx_bpf_pick_idle_cpu(cand_cpumask, 0);
}

/* Check if we need to update the cell/cpumask mapping */
/* True when the task's cell/cpumask mapping is stale, read-only */
static __always_inline bool task_needs_refresh(struct task_struct *p, struct task_ctx *tctx)
{
	u64 current_cgid;

	if (tctx->configuration_seq != READ_ONCE(applied_configuration_seq))
		return true;

	/*
	 * Check if task's cgroup changed. The cgroup is already initialized by
	 * tp_cgroup_mkdir which fires before the task can be scheduled in the
	 * new cgroup.
	 */
	scoped_guard(rcu)
	{
		current_cgid = p->cgroups->dfl_cgrp->kn->id;
	}

	if (current_cgid != tctx->cgid)
		return true;

	return false;
}

/* Check if we need to update the cell/cpumask mapping */
static __always_inline int maybe_refresh_cell(struct task_struct *p, struct task_ctx *tctx)
{
	if (task_needs_refresh(p, tctx))
		return refresh_task_cell(p, tctx);

	return 0;
}

static __always_inline s32 pick_idle_cpu(struct task_struct *p, s32 prev_cpu, struct cpu_ctx *cctx,
					 struct task_ctx *tctx)
{
	struct cpumask *task_cpumask;
	s32 cpu;

	if (!(task_cpumask = (struct cpumask *)tctx->cpumask)) {
		scx_bpf_error("Failed to get task cpumask");
		return -1;
	}

	const struct cpumask *idle_smtmask __free(idle_cpumask) = scx_bpf_get_idle_smtmask();
	if (!idle_smtmask) {
		scx_bpf_error("Failed to get idle smtmask");
		return -1;
	}

	/* No overlap between cell cpus and task cpus, just find some idle cpu */
	if (bpf_cpumask_empty(task_cpumask)) {
		cstat_inc(CSTAT_AFFN_VIOL, tctx->cell, cctx);
		return pick_idle_cpu_from(p, p->cpus_ptr, prev_cpu, idle_smtmask);
	}

	if (enable_llc_awareness && tctx->all_cell_cpus_allowed) {
		struct bpf_cpumask *llc_cpumask;
		const struct cpumask *llc_mask;
		s32 llc = choose_task_llc(tctx, prev_cpu);

		if (llc_is_valid(llc) && !refresh_task_llc_cpumask(tctx, (u32)llc)) {
			llc_cpumask = tctx->llc_cpumask;
			llc_mask = cast_mask(llc_cpumask);
			if (!llc_mask)
				return -1;

			cpu = pick_idle_cpu_from(p, llc_mask, prev_cpu, idle_smtmask);
			if (cpu >= 0)
				return cpu;
		}
	}

	return pick_idle_cpu_from(p, task_cpumask, prev_cpu, idle_smtmask);
}

/*
 * Try to find an idle CPU for a task. Search its subcell first, then sibling
 * subcells, and finally CPUs borrowable from other cells.
 *
 * On success, bumps CSTAT_LOCAL or CSTAT_BORROWED as appropriate and
 * dispatches the task to SCX_DSQ_LOCAL. If @kick is true, the idle CPU
 * is also kicked.
 *
 * Returns: CPU number >= 0 on success, -1 on error, -EBUSY if no idle CPU found.
 */
static __always_inline s32 try_pick_idle_cpu(struct task_struct *p, s32 prev_cpu, struct cpu_ctx *cctx,
					     struct task_ctx *tctx, bool kick)
{
	s32 cpu;

	cpu = pick_idle_cpu(p, prev_cpu, cctx, tctx);
	if (cpu >= 0) {
		cstat_inc(CSTAT_LOCAL, tctx->cell, cctx);
		/*
		 * Use SCX_DSQ_LOCAL_ON to explicitly target the idle CPU
		 * we found. In the select_cpu path this is redundant
		 * (SCX_DSQ_LOCAL already resolves to the selected CPU),
		 * but from the enqueue path (put_prev_task_scx ->
		 * enqueue), SCX_DSQ_LOCAL resolves to task_rq(p) -- not
		 * the idle CPU we picked.
		 */
		if (set_vtime_charge_subcell(tctx))
			return -1;
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu, slice_ns, 0);
		if (kick)
			scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
		return cpu;
	}
	if (cpu == -1)
		return -1; /* error from pick_idle_cpu, propagate */

	/* No idle CPU in the subcell: try sibling subcells, then other cells. */
	{
		const struct cpumask *idle_smtmask __free(idle_cpumask) = NULL;
		const struct cpumask *subcell_borrowable;

		subcell_borrowable = lookup_subcell_borrowable_cpumask(tctx->cell, tctx->subcell);
		if (!subcell_borrowable)
			return -1;
		idle_smtmask = scx_bpf_get_idle_smtmask();
		if (!idle_smtmask) {
			scx_bpf_error("Failed to get idle smtmask");
			return -1;
		}
		cpu = pick_idle_cpu_from(p, subcell_borrowable, prev_cpu, idle_smtmask);
		if (cpu < 0 && enable_borrowing) {
			const struct cpumask *cell_borrowable;

			cell_borrowable = lookup_cell_borrowable_cpumask(tctx->cell);
			if (!cell_borrowable)
				return -1;
			cpu = pick_idle_cpu_from(p, cell_borrowable, prev_cpu, idle_smtmask);
		}
		if (cpu >= 0) {
			if (set_vtime_charge_subcell(tctx))
				return -1;
			tctx->borrowed = true;
			cstat_inc(CSTAT_BORROWED, tctx->cell, cctx);
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu, slice_ns, 0);
			if (kick)
				scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
			return cpu;
		}
	}

	return -EBUSY;
}

/*
 * Switch task to a new CPU's per-CPU DSQ with vtime reset.
 * Returns new_cpu on success, -1 on failure (tctx unchanged).
 */
static __always_inline s32 update_pinned_dsq(struct task_struct *p, struct task_ctx *tctx, s32 new_cpu)
{
	s32 current_cpu = get_cpu_from_dsq(tctx->dsq);
	if (current_cpu < 0)
		return -1;

	if (current_cpu == new_cpu)
		return new_cpu; /* already on this DSQ */

	struct cpu_ctx *new_cctx = lookup_cpu_ctx(new_cpu);
	if (!new_cctx)
		return -1;

	tctx->dsq = get_cpu_dsq_id(new_cpu);
	scx_bpf_task_set_dsq_vtime(p, READ_ONCE(new_cctx->vtime_now));
	return new_cpu;
}

static __always_inline s32 select_pinned_cpu(struct task_struct *p, s32 prev_cpu, struct task_ctx *tctx,
					     bool *idle_cpu_cleared)
{
	s32 cpu;

	/*
	 * Dynamic affinity balancing: use pick_idle_cpu_from
	 * for SMT-aware idle CPU selection. If no idle CPU,
	 * return prev_cpu and let enqueue() handle placement.
	 */
	const struct cpumask *idle_smtmask __free(idle_cpumask) = scx_bpf_get_idle_smtmask();
	if (!idle_smtmask) {
		scx_bpf_error("Failed to get idle smtmask");
		return -1;
	}

	cpu = pick_idle_cpu_from(p, p->cpus_ptr, prev_cpu, idle_smtmask);

	if (cpu < 0)
		return prev_cpu;

	*idle_cpu_cleared = true;

	if (update_pinned_dsq(p, tctx, cpu) < 0) {
		return -1;
	}
	return cpu;
}

/*
 * select_cpu updates each task's placement and then tries to dispatch to an
 * idle core in the assigned subcell.
 */
s32 BPF_STRUCT_OPS(mitosis_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	s32 cpu;
	struct cpu_ctx *cctx;
	struct task_ctx *tctx;
	struct bpf_cpumask *task_cpumask;
	struct mitosis_bw_task_ctx *bw_tctx;
	int throttled;

	if (!(cctx = lookup_cpu_ctx(-1)) || !(tctx = lookup_task_ctx(p)))
		return prev_cpu;

	if (maybe_refresh_cell(p, tctx) < 0)
		return prev_cpu;

	if (!tctx->all_cell_cpus_allowed) {
		cstat_inc(CSTAT_AFFN_VIOL, tctx->cell, cctx);
	}

	task_cpumask = tctx->cpumask;
	if (!task_cpumask) {
		scx_bpf_error("tctx->cpumask should never be NULL");
		return prev_cpu;
	}

	if (enable_cgroup_bw && !is_scheduler_task(p)) {
		if (!(bw_tctx = mitosis_bw_task_ctx_lookup(p))) {
			scx_bpf_error("mitosis_bw_task_ctx_lookup failed for pid %d", p->pid);
			return prev_cpu;
		}

		throttled = scx_cgroup_bw_throttled(p, (u64)bw_tctx);
		if (throttled == -EAGAIN) {
			/*
			 * A throttled task is put aside in enqueue, so don't claim an
			 * idle CPU for it here. Keep it on a CPU it may run on.
			 */
			if (bpf_cpumask_test_cpu(prev_cpu, cast_mask(task_cpumask)))
				return prev_cpu;
			cpu = bpf_cpumask_any_distribute(cast_mask(task_cpumask));
			return cpu < nr_possible_cpus ? cpu : prev_cpu;
		}
		if (throttled) {
			scx_bpf_error("scx_cgroup_bw_throttled failed for pid %d: %d", p->pid, throttled);
			return prev_cpu;
		}
	}

	if (!tctx->all_cell_cpus_allowed) {
		bool idle_cpu_cleared = false;

		if (bpf_cpumask_weight(p->cpus_ptr) == 1) {
			/* If we're pinned to a single CPU, just use that */
			cpu = get_cpu_from_dsq(tctx->dsq);
		} else if (dynamic_affinity_cpu_selection) {
			/* Multicpu pinning, try to find an idle CPU */
			cpu = select_pinned_cpu(p, prev_cpu, tctx, &idle_cpu_cleared);
		} else {
			/* Legacy pinned CPU, stay on DSQ you were initialized to */
			cpu = get_cpu_from_dsq(tctx->dsq);
		}

		if (cpu < 0)
			return prev_cpu;

		if (idle_cpu_cleared || scx_bpf_test_and_clear_cpu_idle(cpu)) {
			struct cpu_ctx *target_cctx;

			if (!(target_cctx = lookup_cpu_ctx(cpu)))
				return prev_cpu;
			if (set_pinned_vtime_charge_cpu(tctx, target_cctx))
				return prev_cpu;
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, slice_ns, 0);
		}
		return cpu;
	}

	if ((cpu = try_pick_idle_cpu(p, prev_cpu, cctx, tctx, false)) >= 0)
		return cpu;

	/*
	 * All else failed, send it to the prev cpu (if that's valid), otherwise any
	 * valid cpu.
	 */
	if (!bpf_cpumask_test_cpu(prev_cpu, cast_mask(task_cpumask)))
		cpu = bpf_cpumask_any_distribute(cast_mask(task_cpumask));
	else
		cpu = prev_cpu;

	return cpu;
}

static __always_inline s32 enqueue_pinned_cpu(struct task_struct *p, struct task_ctx *tctx)
{
	/*
	 * Dynamic affinity balancing: if current assigned CPU
	 * has tasks queued, randomly pick from allowed CPUs to
	 * balance load across compatible CPUs over time.
	 */
	s32 cpu;
	cpu = get_cpu_from_dsq(tctx->dsq);
	if (cpu < 0)
		return -1;

	/* Simple heuristic, consider checking runnable time */
	if (scx_bpf_dsq_nr_queued(tctx->dsq.raw) > 0) {
		s32 new_cpu;

		new_cpu = bpf_cpumask_any_distribute(p->cpus_ptr);
		if (new_cpu >= nr_possible_cpus) {
			scx_bpf_error("Invalid CPU: %d", new_cpu);
			return -1;
		}
		if (update_pinned_dsq(p, tctx, new_cpu) < 0)
			return -1;
		cpu = new_cpu;
	}
	return cpu;
}

static __always_inline u64 cap_vtime_debt(u64 vtime, u64 basis_vtime)
{
	/*
	 * A task can legitimately owe at most one weighted slice over the clock
	 * it competes against; anything beyond that is an accounting gap (a
	 * clock that did not follow the task) and would only starve the task.
	 * Cap the debt instead of carrying or aborting on it.
	 */
	if (time_after(vtime, basis_vtime + VTIME_DEBT_CAP_SLICES * slice_ns))
		vtime = basis_vtime + VTIME_DEBT_CAP_SLICES * slice_ns;
	return vtime;
}

static __always_inline void mitosis_enqueue_impl(struct task_struct *p, u64 enq_flags, bool maybe_throttle)
{
	struct cpu_ctx *cctx;
	struct task_ctx *tctx;
	struct subcell *subcell;
	s32 task_cpu = scx_bpf_task_cpu(p);
	u64 vtime;
	s32 cpu = -1;
	u64 basis_vtime;
	struct mitosis_bw_task_ctx *bw_tctx;
	int throttled;

	if (!(tctx = lookup_task_ctx(p)) || !(cctx = lookup_cpu_ctx(-1)))
		return;

	if (maybe_refresh_cell(p, tctx) < 0)
		return;

	/*
	 * enqueue() starts a new placement. A borrowed one that never ran still
	 * carries the flag, since only stopping() clears it.
	 */
	tctx->borrowed = false;

	/*
	 * Tasks re-enqueued by the bandwidth library after replenishment skip the
	 * throttle check; checking again from that callback exceeds the BPF stack.
	 */
	if (enable_cgroup_bw && maybe_throttle && !is_scheduler_task(p)) {
		if (!(bw_tctx = mitosis_bw_task_ctx_lookup(p))) {
			scx_bpf_error("mitosis_bw_task_ctx_lookup failed for pid %d", p->pid);
			return;
		}

		throttled = scx_cgroup_bw_throttled(p, (u64)bw_tctx);
		if (throttled == -EAGAIN) {
			if (!scx_cgroup_bw_is_task_throttled((u64)bw_tctx)) {
				/* A non-leader execve() changes the pid; requeue looks the task up by it. */
				bw_tctx->pid = p->pid;
				throttled = scx_cgroup_bw_put_aside(p, (u64)bw_tctx, p->scx.dsq_vtime);
				if (throttled)
					scx_bpf_error("scx_cgroup_bw_put_aside failed for pid %d: %d", p->pid,
						      throttled);
			}
			return;
		}
		if (throttled) {
			scx_bpf_error("scx_cgroup_bw_throttled failed for pid %d: %d", p->pid, throttled);
			return;
		}
	}

	/*
	 * CPU -> subcell mappings can change between enqueue() and stopping().
	 * If that happens, the task's dsq_vtime may no longer belong to the
	 * CPU-local or shared subcell vtime visible at stopping(), and
	 * advancing either one would charge the wrong subcell.
	 * Direct local insert paths snapshot the same state before inserting.
	 *
	 * Snapshot the subcell whose vtime this placement expects to charge.
	 * stopping() only advances local and shared vtime if the task is not
	 * borrowed and the CPU it stops on is still in this same subcell.
	 */
	if (set_vtime_charge_subcell(tctx))
		return;

	if (!tctx->all_cell_cpus_allowed) {
		if (dynamic_affinity_cpu_selection) {
			cpu = enqueue_pinned_cpu(p, tctx);
			/* Kick target CPU — select_cpu may have returned a different one */
			if (cpu >= 0)
				scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
		} else {
			cpu = get_cpu_from_dsq(tctx->dsq);
		}

		if (cpu < 0)
			return;

	} else if (!__COMPAT_is_enq_cpu_selected(enq_flags) || (enq_flags & SCX_ENQ_LAST)) {
		/*
		 * If we haven't selected a cpu, then we haven't looked for and kicked an
		 * idle CPU. Let's do the lookup now. SCX_ENQ_LAST enqueues skip
		 * select_cpu() and this cpu is going idle, tested explicitly as
		 * they must end in a kick to guarantee a follow-up scheduling
		 * event.
		 */
		if (!(cctx = lookup_cpu_ctx(-1)))
			return;
		cpu = try_pick_idle_cpu(p, task_cpu, cctx, tctx, true);
		if (cpu >= 0)
			return;
		if (cpu == -1)
			return;
		if (cpu == -EBUSY) {
			/*
			 * Verifier gets unhappy claiming two different pointer types for
			 * the same instruction here. This fixes it
			 */
			barrier_var(tctx);
			if (tctx->cpumask)
				cpu = bpf_cpumask_any_distribute((const struct cpumask *)tctx->cpumask);
		}
	}

	if (tctx->all_cell_cpus_allowed) {
		cstat_inc(CSTAT_CELL_DSQ, tctx->cell, cctx);
		/* Cell-wide affinity tasks use their assigned subcell DSQ. */
		if (!(subcell = lookup_subcell(tctx->cell, tctx->subcell)))
			return;

		if (enable_llc_awareness) {
			struct subcell_llc *llc_state;
			s32 llc;

			if (maybe_update_task_llc(p, tctx, task_cpu))
				return;

			llc = tctx->llc;
			if (llc < 0 || (u32)llc >= nr_llc || llc >= MAX_LLCS) {
				scx_bpf_error("Invalid LLC ID: %d", tctx->llc);
				return;
			}

			llc_state = lookup_subcell_llc(subcell, (u32)llc);
			if (!llc_state)
				return;
			basis_vtime = READ_ONCE(llc_state->vtime_now);
		} else {
			basis_vtime = READ_ONCE(subcell->llcs[FAKE_FLAT_SUBCELL_LLC].vtime_now);
		}
	} else {
		cstat_inc(CSTAT_CPU_DSQ, tctx->cell, cctx);

		/*
		 * cctx is the local core cpu (where enqueue is running), not the core
		 * the task belongs to. Fetch the right cctx
		 */
		if (!(cctx = lookup_cpu_ctx(cpu)))
			return;
		/* Task is pinned to specific CPUs, use per-CPU DSQ */
		if (set_pinned_vtime_charge_cpu(tctx, cctx))
			return;
		basis_vtime = READ_ONCE(cctx->vtime_now);
	}

	/*
	 * Ensure this is done *AFTER* refreshing cell and enqueue_pinned_cpu()
	 * or maybe_update_task_llc(), which might manipulate vtime.
	 */
	vtime = p->scx.dsq_vtime;
	tctx->basis_vtime = basis_vtime;

	vtime = cap_vtime_debt(vtime, basis_vtime);
	/*
	 * Limit the amount of budget that an idling task can accumulate
	 * to one slice.
	 */
	if (time_before(vtime, basis_vtime - slice_ns))
		vtime = basis_vtime - slice_ns;

	scx_bpf_dsq_insert_vtime(p, tctx->dsq.raw, slice_ns, vtime, enq_flags);
	if (!tctx->all_cell_cpus_allowed && !READ_ONCE(cctx->pinned_waiting_since))
		WRITE_ONCE(cctx->pinned_waiting_since, scx_bpf_now());

	/*
	 * Account after insertion: subcell reconfiguration can orphan the selected
	 * LLC between LLC selection and enqueue, so this is where we interlock
	 * with refresh_subcell_llc_draining() and enable draining if needed.
	 */
	if (enable_llc_awareness && tctx->all_cell_cpus_allowed) {
		if (account_subcell_llc_enqueue(tctx->cell, tctx->subcell, (u32)tctx->llc))
			return;
	}

	/* Shrink the running task's slice for this pinned waiter.
	 * We know this task is pinned (!all_cell_cpus_allowed). */
	if (!tctx->all_cell_cpus_allowed && enable_slice_shrinking) {
		struct task_struct *curr = __COMPAT_scx_bpf_cpu_curr(cpu);
		/* Likely overly defensive bc no other should read */
		if (curr && !(curr->flags & PF_IDLE))
			slice_shrink_on_enqueue(curr, tctx, tctx->cell, cctx);
	}

	/* Kick the CPU if needed */
	if ((!__COMPAT_is_enq_cpu_selected(enq_flags) || (enq_flags & SCX_ENQ_LAST)) && cpu >= 0)
		scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
}

void BPF_STRUCT_OPS(mitosis_enqueue, struct task_struct *p, u64 enq_flags)
{
	mitosis_enqueue_impl(p, enq_flags, true);
}

/*
 * REGISTER_SCX_CGROUP_BW_ENQUEUE_CB() assumes the scheduler's arena task type is
 * named task_ctx, which Mitosis already uses for its task storage, so the
 * replenishment callback is defined by hand.
 */
__hidden int scx_cgroup_bw_enqueue_cb(u64 ctx)
{
	mitosis_bw_task_ctx *bw = (mitosis_bw_task_ctx *)ctx;
	struct task_struct *p = bpf_task_from_pid(bw->pid);

	if (p) {
		mitosis_enqueue_impl(p, 0, false);
		bpf_task_release(p);
	}

	return 0;
}

static __always_inline bool pinned_dsq_overdue(struct cpu_ctx *cctx)
{
	u64 since = READ_ONCE(cctx->pinned_waiting_since);

	return since && time_delta(scx_bpf_now(), since) > PINNED_MAX_WAIT_SLICES * slice_ns;
}

/* Time constant of the per-task demand estimate. */
#define DEMAND_TAU_NS (100ULL * 1000 * 1000)
/* Bound on one measurement window, keeps the fixed-point products in range. */
#define DEMAND_MAX_WINDOW_NS (1ULL << 40)

/*
 * A task's demand is the share of its non-waiting time that it spends
 * running: run / (run + sleep) over the window since the last measurement.
 * Waiting for a CPU is left out of the denominator, so contention does not
 * inflate the estimate. Windows close in stopping and when dispatch extends
 * a solo task's slice, never on wakeup, so a window spans whole cycles of
 * sleep, wait, and run.
 *
 * The estimate is blended with a time constant: a window much longer than
 * DEMAND_TAU_NS mostly replaces the old value, a short one nudges it. The
 * blended value times the window is charged to the subcell, so a task that
 * stops cycling stops contributing on its own.
 *
 * A tick or slice extension only closes a window that has grown past the
 * time constant. Closing on every extension would split a run across two
 * windows and leave the one holding the sleep with only part of the run,
 * biasing the ratio low; that path exists for long runs that never stop.
 */
static __always_inline void update_task_demand(struct task_ctx *tctx, struct subcell_account *account, u64 now,
					       bool stopping)
{
	u64 window, active;

	if (!tctx->demand_window_at) {
		tctx->demand_window_at = now;
		tctx->window_run_ns = 0;
		tctx->window_sleep_ns = 0;
		return;
	}

	window = time_delta(now, tctx->demand_window_at);
	if (!window || (!stopping && window < DEMAND_TAU_NS))
		return;
	if (window > DEMAND_MAX_WINDOW_NS)
		window = DEMAND_MAX_WINDOW_NS;

	active = tctx->window_run_ns + tctx->window_sleep_ns;
	if (active) {
		u64 sample = (tctx->window_run_ns << DEMAND_SHIFT) / active;
		u64 demand = tctx->demand;

		/* BPF has no signed division; move toward the sample by hand. */
		if (sample >= demand)
			demand += (sample - demand) * window / (window + DEMAND_TAU_NS);
		else
			demand -= (demand - sample) * window / (window + DEMAND_TAU_NS);
		tctx->demand = demand;
	}

	account->demand_sum += (u64)tctx->demand * window;
	tctx->demand_window_at = now;
	tctx->window_run_ns = 0;
	tctx->window_sleep_ns = 0;
}

/*
 * Charge the running time of the task described by @tctx since it was last
 * accounted to its cell and subcell demand counters on the target CPU.
 */
static __always_inline int account_task_running(s32 cpu, struct cpu_ctx *cctx, struct task_ctx *tctx, u64 now,
						bool stopping)
{
	u64 *running = MEMBER_VPTR(cctx->running_ns, [tctx->cell]);
	struct subcell_account *account;
	s32 packed;
	u32 key;
	u64 used;

	if (!running) {
		scx_bpf_error("Task cell index too large: %d", tctx->cell);
		return -EINVAL;
	}
	packed = pack_subcell_id(tctx->cell, tctx->subcell);
	if (packed < 0)
		return packed;
	key = packed;
	account = bpf_map_lookup_percpu_elem(&subcell_accounts, &key, cpu);
	if (!account) {
		scx_bpf_error("Task cell or subcell index too large: %d, %d", tctx->cell, tctx->subcell);
		return -ENOENT;
	}
	used = time_delta(now, tctx->running_accounted_at);
	tctx->running_accounted_at = now;
	*running += used;
	account->running_ns += used;
	tctx->window_run_ns += used;
	/* Keep demand windows on the scheduler wall clock. */
	update_task_demand(tctx, account, scx_bpf_now(), stopping);
	return 0;
}

/*
 * Kept out of line so that the cpu.max reenqueue in mitosis_dispatch() does not
 * push the combined BPF stack frame over the verifier's limit.
 */
static __noinline void mitosis_dispatch_impl(s32 cpu, struct task_struct *prev)
{
	struct cpu_ctx *cctx;
	u32 cell;
	u32 subcell_id;

	if (!(cctx = lookup_cpu_ctx(cpu)))
		return;

	cell = READ_ONCE(cctx->cell);
	subcell_id = READ_ONCE(cctx->subcell);

	bool found = false;
	dsq_id_t min_vtime_dsq = DSQ_INVALID;
	u64 min_vtime = 0;

	struct task_struct *p;

	/* Check the CPU's subcell-LLC DSQ. */
	u32 llc = enable_llc_awareness ? cctx->llc : FAKE_FLAT_SUBCELL_LLC;
	dsq_id_t subcell_dsq = get_subcell_llc_dsq_id(cell, subcell_id, llc);
	dsq_id_t cpu_dsq = get_cpu_dsq_id(cpu);

	if (dsq_is_invalid(subcell_dsq) || dsq_is_invalid(cpu_dsq))
		return;

	if (enable_llc_awareness) {
		struct subcell *subcell = lookup_subcell(cell, subcell_id);

		if (!subcell)
			return;

		if (READ_ONCE(subcell->llcs_to_drain)) {
			s32 ret = try_draining_work(cell, subcell_id, llc, cctx);

			if (!ret) {
				cstat_inc(CSTAT_DRAIN_CNT, cell, cctx);
				return;
			}
		}
	}

	/* Peek at the subcell-LLC DSQ head. */
	p = dsq_peek(subcell_dsq.raw);
	if (p) {
		min_vtime = p->scx.dsq_vtime;
		min_vtime_dsq = subcell_dsq;
		found = true;
	}

	/*
	 * Peek at CPU DSQ head, prefer if lower vtime. Under a deep subcell
	 * backlog the pinned head can lose every comparison for a full round
	 * of the queue, so also bound how long the per-CPU DSQ goes unserved.
	 */
	p = dsq_peek(cpu_dsq.raw);
	if (p) {
		bool overdue = pinned_dsq_overdue(cctx);

		if (!found || overdue || time_before(p->scx.dsq_vtime, min_vtime)) {
			min_vtime = p->scx.dsq_vtime;
			min_vtime_dsq = cpu_dsq;
			found = true;
		}
	} else {
		WRITE_ONCE(cctx->pinned_waiting_since, 0);
	}

	/* If we failed to find an eligible task, try the sibling LLC DSQs. */
	if (!found) {
		if (enable_llc_awareness && !try_stealing_work(cell, subcell_id, llc)) {
			cstat_inc(CSTAT_STEAL, cell, cctx);
			return;
		}

		/*
		 * Nothing to run. Extend the slice of a still-runnable prev
		 * whose placement is current and still names this cpu.
		 * Otherwise let the SCX_ENQ_LAST enqueue re-place the task, its
		 * kicks provide the follow-up scheduling event while this cpu
		 * goes idle.
		 */
		if (prev && (prev->scx.flags & SCX_TASK_QUEUED)) {
			struct task_ctx *tctx;
			bool stay = false;

			if (!(tctx = lookup_task_ctx(prev)))
				return;

			if (!task_needs_refresh(prev, tctx)) {
				if (tctx->all_cell_cpus_allowed)
					stay = tctx->cell == cell && tctx->subcell == subcell_id;
				else
					stay = tctx->dsq.raw == cpu_dsq.raw;
			}

			if (stay) {
				/*
				 * This is an accounting hook as well as a refill.
				 * Once prev's slice is extended the core picks it
				 * again, and put_prev_set_next_task() returns early
				 * for next == prev, so neither stopping() nor
				 * running() fires for as long as prev stays alone on
				 * this cpu. Charge any runtime accumulated since the
				 * last tick or slice extension, and let stopping()
				 * charge the remainder.
				 */
				if (account_task_running(cpu, cctx, tctx, scx_clock_task(cpu), false) < 0)
					return;

				/*
				 * stopping() does not run while prev keeps the cpu, so
				 * bill cpu.max here too. A throttled prev is not
				 * extended; the SCX_ENQ_LAST enqueue then puts it aside.
				 */
				if (enable_cgroup_bw && !is_scheduler_task(prev)) {
					struct mitosis_bw_task_ctx *bw_tctx;

					if (!(bw_tctx = mitosis_bw_task_ctx_lookup(prev))) {
						scx_bpf_error("mitosis_bw_task_ctx_lookup failed for pid %d",
							      prev->pid);
						return;
					}
					if (mitosis_bw_charge(NULL, bw_tctx, scx_bpf_now())) {
						scx_bpf_error("cpu.max charge failed for pid %d", prev->pid);
						return;
					}
					if (scx_cgroup_bw_throttled(NULL, (u64)bw_tctx) == -EAGAIN)
						return;
				}
				scx_bpf_task_set_slice(prev, slice_ns);
			}
		}
		return;
	}

	/*
	 * A head can leave between the peek and the move, consumed by another
	 * CPU in the subcell or dequeued. Fall back to the other DSQ instead of
	 * idling with its head queued.
	 */
	if (!scx_bpf_dsq_move_to_local(min_vtime_dsq.raw, 0)) {
		min_vtime_dsq = min_vtime_dsq.raw == subcell_dsq.raw ? cpu_dsq : subcell_dsq;
		if (!scx_bpf_dsq_move_to_local(min_vtime_dsq.raw, 0))
			return;
	}

	/*
	 * Served the per-CPU DSQ: restart its wait clock. If it is now empty
	 * the next dispatch's peek clears it.
	 */
	if (min_vtime_dsq.raw == cpu_dsq.raw) {
		WRITE_ONCE(cctx->pinned_waiting_since, scx_bpf_now());
	} else if (enable_llc_awareness) {
		struct subcell *subcell = lookup_subcell(cell, subcell_id);

		if (subcell)
			subcell_llc_nr_queued_dec(subcell, llc);
	}
}

void BPF_STRUCT_OPS(mitosis_dispatch, s32 cpu, struct task_struct *prev)
{
	int bw_err;

	if (enable_cgroup_bw) {
		if ((bw_err = scx_cgroup_bw_reenqueue())) {
			scx_bpf_error("scx_cgroup_bw_reenqueue failed: %d", bw_err);
			return;
		}
	}

	mitosis_dispatch_impl(cpu, prev);
}

/*
 * This array keeps track of the cgroup ancestor's cell as we iterate over the
 * cgroup hierarchy.
 */
u32 level_cells[MAX_CG_DEPTH];
static inline void advance_subcell_llc_vtime(struct subcell *subcell, u32 llc_idx, u64 task_vtime)
{
	struct subcell_llc *llc_state = lookup_subcell_llc(subcell, llc_idx);

	if (llc_state && time_before(READ_ONCE(llc_state->vtime_now), task_vtime))
		WRITE_ONCE(llc_state->vtime_now, task_vtime);
}

/*
 * Charge the time @tctx's task spent runnable but off-CPU since it was last
 * marked runnable to its subcell, on the current CPU's accounting slot.
 */
static __always_inline int account_task_queued(struct task_ctx *tctx, u64 now)
{
	struct subcell_account *account;
	s32 packed;
	u32 key;

	if (!tctx->runnable_at)
		return 0;

	packed = pack_subcell_id(tctx->cell, tctx->subcell);
	if (packed < 0)
		return packed;
	key = packed;
	account = bpf_map_lookup_elem(&subcell_accounts, &key);
	if (!account) {
		scx_bpf_error("Task cell or subcell index too large: %d, %d", tctx->cell, tctx->subcell);
		return -ENOENT;
	}
	account->queued_ns += time_delta(now, tctx->runnable_at);
	tctx->runnable_at = 0;
	return 0;
}

void BPF_STRUCT_OPS(mitosis_runnable, struct task_struct *p, u64 enq_flags)
{
	struct task_ctx *tctx;
	u64 now;

	if (!(tctx = lookup_task_ctx(p)))
		return;

	now = scx_bpf_now();
	if (tctx->quiescent_at) {
		tctx->window_sleep_ns += time_delta(now, tctx->quiescent_at);
		tctx->quiescent_at = 0;
	}
	tctx->runnable_at = now;
}

void BPF_STRUCT_OPS(mitosis_quiescent, struct task_struct *p, u64 deq_flags)
{
	struct task_ctx *tctx;

	if (!(tctx = lookup_task_ctx(p)))
		return;

	u64 now = scx_bpf_now();

	/* Dequeued without running again: close the wait it was in, if any. */
	if (account_task_queued(tctx, now) < 0)
		return;
	tctx->quiescent_at = now;
}

void BPF_STRUCT_OPS(mitosis_running, struct task_struct *p)
{
	struct cpu_ctx *cctx;
	struct task_ctx *tctx;
	struct subcell *subcell;
	u64 now;

	if (!(cctx = lookup_cpu_ctx(scx_bpf_task_cpu(p))) || !(tctx = lookup_task_ctx(p)))
		return;

	if (enable_llc_awareness && tctx->all_cell_cpus_allowed) {
		/*
		 * The actual running CPU is known once the task starts running
		 * after dispatch or sibling LLC stealing. Refresh the task's LLC
		 * here so its assignment and vtime domain follow where it really
		 * ran.
		 */
		if (maybe_update_task_llc(p, tctx, scx_bpf_task_cpu(p)) < 0)
			return;

		s32 llc = tctx->llc;
		if (llc >= 0 && llc < MAX_LLCS && (subcell = lookup_subcell(tctx->cell, tctx->subcell)))
			advance_subcell_llc_vtime(subcell, (u32)llc, p->scx.dsq_vtime);
	}

	now = scx_bpf_now();
	/* The task waited from its last runnable mark until now. */
	if (account_task_queued(tctx, now) < 0)
		return;
	/* Record the running slice start time. */
	tctx->started_running_at = now;

	if (enable_cgroup_bw && !is_scheduler_task(p)) {
		struct mitosis_bw_task_ctx *bw_tctx;

		if (!(bw_tctx = mitosis_bw_task_ctx_lookup(p))) {
			scx_bpf_error("mitosis_bw_task_ctx_lookup failed for pid %d", p->pid);
			return;
		}
		bw_tctx->charged_at = now;
	}
	tctx->running_accounted_at = scx_clock_task(scx_bpf_task_cpu(p));

	/* Shrink our slice if a pinned task is queued on this CPU's DSQ. */
	if (enable_slice_shrinking) {
		int ret = slice_shrink_on_running(p, tctx->cell, cctx);
		if (ret < 0)
			return;
	}
}

/*
 * Smoothed average of a task's per-wake runtime (EWMA, alpha=1/8). Updated in
 * stopping() after each run. Starts at 0 and converges over ~8 runs. Used by
 * features like slice shrinking to estimate how long a task typically runs.
 */
static inline void update_task_runtime_ewma(struct task_ctx *tctx, u64 used)
{
	if (unlikely(!tctx->avg_runtime_ns))
		/* Init */
		tctx->avg_runtime_ns = used;
	else
		tctx->avg_runtime_ns = (tctx->avg_runtime_ns * 7 + used) / 8;
}

void BPF_STRUCT_OPS(mitosis_tick, struct task_struct *p)
{
	struct cpu_ctx *cctx;
	struct task_ctx *tctx;

	if (!(cctx = lookup_cpu_ctx(scx_bpf_task_cpu(p))) || !(tctx = lookup_task_ctx(p)))
		return;
	if (account_task_running(scx_bpf_task_cpu(p), cctx, tctx, scx_clock_task(scx_bpf_task_cpu(p)), false) < 0)
		return;

	if (enable_cgroup_bw && !is_scheduler_task(p)) {
		struct mitosis_bw_task_ctx *bw_tctx;
		int ret;

		if (!(bw_tctx = mitosis_bw_task_ctx_lookup(p))) {
			scx_bpf_error("mitosis_bw_task_ctx_lookup failed for pid %d", p->pid);
			return;
		}

		/* Bill on tick as well, so a throttled task does not run out its slice. */
		ret = mitosis_bw_charge(p, bw_tctx, scx_bpf_now());
		if (ret) {
			scx_bpf_error("scx_cgroup_bw_consume failed for pid %d: %d", p->pid, ret);
			return;
		}

		ret = scx_cgroup_bw_throttled(p, (u64)bw_tctx);
		if (ret == -EAGAIN)
			scx_bpf_task_set_slice(p, 0);
		else if (ret)
			scx_bpf_error("scx_cgroup_bw_throttled failed for pid %d: %d", p->pid, ret);
	}
}

void BPF_STRUCT_OPS(mitosis_stopping, struct task_struct *p, bool runnable)
{
	struct cpu_ctx *cctx;
	struct task_ctx *tctx;
	struct subcell *subcell;
	u64 now, used;
	u32 cidx;
	u32 subcell_idx;
	s32 packed_subcell;
	struct mitosis_bw_task_ctx *bw_tctx;
	int bw_err;

	if (!(cctx = lookup_cpu_ctx(scx_bpf_task_cpu(p))) || !(tctx = lookup_task_ctx(p)))
		return;

	/*
	 * Use CPU's cell (not task's cell) to match dispatch() logic.
	 * Prevents starvation when a task is pinned outside its cell.
	 * E.g. a cell 0 kworker pinned to a cell 1 CPU.
	 */
	cidx = cctx->cell;
	subcell_idx = cctx->subcell;
	if (!(subcell = lookup_subcell(cidx, subcell_idx)))
		return;
	packed_subcell = pack_subcell_id(cidx, subcell_idx);
	if (packed_subcell < 0)
		return;

	now = scx_bpf_now();
	/*
	 * scx_bpf_now() is per-CPU (uses this_rq()) and not monotonic
	 * across CPUs. Clamp negative deltas to zero to prevent
	 * unsigned underflow from corrupting vtime.
	 */
	if (now < tctx->started_running_at)
		cstat_inc(CSTAT_CLAMP_USED, cidx, cctx);
	used = time_delta(now, tctx->started_running_at);
	tctx->started_running_at = now;

	update_task_runtime_ewma(tctx, used);

	if (enable_cgroup_bw && !is_scheduler_task(p)) {
		if (!(bw_tctx = mitosis_bw_task_ctx_lookup(p))) {
			scx_bpf_error("mitosis_bw_task_ctx_lookup failed for pid %d", p->pid);
			return;
		}

		/* Bill wall-clock runtime, not weighted vtime, against cpu.max. */
		bw_err = mitosis_bw_charge(p, bw_tctx, now);
		if (bw_err) {
			scx_bpf_error("scx_cgroup_bw_consume failed for pid %d: %d", p->pid, bw_err);
			return;
		}
	}

	/* scale the execution time by the inverse of the weight and charge */
	if (p->scx.weight == 0) {
		scx_bpf_error("Task %d has zero weight", p->pid);
		return;
	}
	scx_bpf_task_set_dsq_vtime(p, p->scx.dsq_vtime + (used * 100 / p->scx.weight));

	/*
	 * Only advance this CPU's local vtime when the slice ends on a CPU
	 * whose subcell matches this task's vtime charge subcell and the task
	 * was not borrowed. If execution ends in some other subcell, drop the
	 * local charge rather than risk charging an unexpected subcell.
	 */
	if (!tctx->borrowed && tctx->vtime_charge_subcell == packed_subcell) {
		if (time_before(READ_ONCE(cctx->vtime_now), p->scx.dsq_vtime))
			WRITE_ONCE(cctx->vtime_now, p->scx.dsq_vtime);
	}

	/*
	 * Only advance subcell vtime when the task stops on a CPU whose subcell
	 * still matches this task's vtime charge subcell and the task was not
	 * borrowed. If the CPU was retagged into a different subcell after the
	 * task was placed, drop the charge rather than advance the wrong domain.
	 */
	if (!tctx->borrowed && tctx->vtime_charge_subcell == packed_subcell) {
		u32 llc_idx = FAKE_FLAT_SUBCELL_LLC;

		if (enable_llc_awareness) {
			if (!llc_is_valid(cctx->llc) || cctx->llc >= nr_llc) {
				scx_bpf_error("invalid CPU LLC in stopping: %u", cctx->llc);
				return;
			}
			llc_idx = cctx->llc;
		}
		advance_subcell_llc_vtime(subcell, llc_idx, p->scx.dsq_vtime);
	}

	/* Clear the borrowed flag — it is one-shot, consumed above */
	tctx->borrowed = false;

	/* Charge whatever the slice extensions since the last flush left over. */
	if (account_task_running(scx_bpf_task_cpu(p), cctx, tctx, scx_clock_task(scx_bpf_task_cpu(p)), true) < 0)
		return;

	/* A preempted task is still runnable; its next wait starts now. */
	tctx->runnable_at = runnable ? now : 0;
}

SEC("fentry/cpuset_write_resmask")
int BPF_PROG(fentry_cpuset_write_resmask, struct kernfs_open_file *of, char *buf, size_t nbytes, loff_t off,
	     ssize_t retval)
{
	/*
	 * On a write to cpuset.cpus, userspace must re-read cpusets and push a
	 * fresh cell configuration.
	 */
	__atomic_add_fetch(&cpuset_seq, 1, __ATOMIC_RELEASE);
	return 0;
}

/* From linux/percpu-refcount.h */
#define __PERCPU_REF_DEAD (1LU << 1)

/*
 * Check if a cgroup is dying (being destroyed).
 */
static bool cgrp_is_dying(struct cgroup *cgrp)
{
	unsigned long refcnt_ptr;
	bpf_core_read(&refcnt_ptr, sizeof(refcnt_ptr), &cgrp->self.refcnt.percpu_count_ptr);
	return refcnt_ptr & __PERCPU_REF_DEAD;
}

/*
 * Cgroup initialization - creates cgrp_ctx. Root cgroup is assigned cell 0.
 * Other cgroups inherit their parent's cell until userspace assigns them
 * explicitly via apply_cell_config().
 */
static int init_cgrp_ctx(struct cgroup *cgrp)
{
	struct cgrp_ctx *cgc;

	if (!(cgc = get_or_create_cgrp_ctx(cgrp))) {
		scx_bpf_error("cgrp_ctx creation failed for cgid %llu", cgrp->kn->id);
		return -ENOENT;
	}

	if (cgrp->kn->id == root_cgid) {
		WRITE_ONCE(cgc->cell, 0);
		return 0;
	}

	/* Initialize to parent's cell */
	struct cgroup *parent_cg __free(cgroup) = lookup_cgrp_ancestor(cgrp, cgrp->level - 1);
	if (!parent_cg)
		return -ENOENT;

	struct cgrp_ctx *parent_cgc;
	if (!(parent_cgc = lookup_cgrp_ctx(parent_cg)))
		return -ENOENT;

	cgc->cell = parent_cgc->cell;
	return 0;
}

/*
 * Initialize cgroup and all its ancestors. Handles dying cgroups gracefully.
 */
static int init_cgrp_ctx_with_ancestors(struct cgroup *cgrp)
{
	u32 target_level = cgrp->level;
	u32 level;
	int ret;

	/* Skip dying cgroups */
	if (cgrp_is_dying(cgrp))
		return 0;

	/*
	 * Initialize ancestors first (replicates SCX cgroup_init order). The
	 * walk starts at the root: tp_cgroup_mkdir is attached before
	 * mitosis_init() runs, so the root's cgrp_ctx may not exist yet.
	 */
	bpf_for(level, 0, target_level)
	{
		struct cgroup *ancestor __free(cgroup) = lookup_cgrp_ancestor(cgrp, level);
		if (!ancestor)
			return -ENOENT;

		/* Skip if dying or already initialized */
		if (!cgrp_is_dying(ancestor) && !lookup_cgrp_ctx_fallible(ancestor)) {
			ret = init_cgrp_ctx(ancestor);
			if (ret)
				return ret;
		}
	}

	/* Skip if already initialized */
	if (lookup_cgrp_ctx_fallible(cgrp))
		return 0;

	return init_cgrp_ctx(cgrp);
}

/*
 * Cell management tracks cgroups through tracepoints. The SCX cgroup callbacks
 * only feed cpu.max enforcement.
 */
s32 BPF_STRUCT_OPS_SLEEPABLE(mitosis_cgroup_init, struct cgroup *cgrp, struct scx_cgroup_init_args *args)
{
	int ret;

	if (!enable_cgroup_bw)
		return 0;

	ret = scx_cgroup_bw_init(cgrp, args);
	/* Past the library's limits the cgroup is left unmanaged, not fatal. */
	if (ret == -ENOSPC || ret == -E2BIG)
		return 0;
	if (ret)
		scx_bpf_error("scx_cgroup_bw_init failed for cgid %llu: %d", cgrp->kn->id, ret);
	return ret;
}

void BPF_STRUCT_OPS(mitosis_cgroup_exit, struct cgroup *cgrp)
{
	int ret;

	if (!enable_cgroup_bw)
		return;

	ret = scx_cgroup_bw_exit(cgrp);
	if (ret)
		scx_bpf_error("scx_cgroup_bw_exit failed for cgid %llu: %d", cgrp->kn->id, ret);
}

void BPF_STRUCT_OPS(mitosis_cgroup_move, struct task_struct *p, struct cgroup *from, struct cgroup *to)
{
	struct mitosis_bw_task_ctx *bw_tctx;
	int ret;

	if (!enable_cgroup_bw)
		return;

	if (!(bw_tctx = mitosis_bw_task_ctx_lookup(p))) {
		scx_bpf_error("mitosis_bw_task_ctx_lookup failed for pid %d", p->pid);
		return;
	}

	ret = scx_cgroup_bw_move(p, (u64)bw_tctx, from, to);
	if (ret)
		scx_bpf_error("scx_cgroup_bw_move failed for pid %d: %d", p->pid, ret);
}

void BPF_STRUCT_OPS(mitosis_cgroup_set_bandwidth, struct cgroup *cgrp, u64 period_us, u64 quota_us, u64 burst_us)
{
	int ret;

	if (!enable_cgroup_bw)
		return;

	ret = scx_cgroup_bw_set(cgrp, period_us, quota_us, burst_us);
	if (ret && ret != -ENOSPC && ret != -E2BIG)
		scx_bpf_error("scx_cgroup_bw_set failed for cgid %llu: %d", cgrp->kn->id, ret);
}

/* Tracepoints provide cgroup lifecycle tracking for cell management. */
SEC("tp_btf/cgroup_mkdir")
int BPF_PROG(tp_cgroup_mkdir, struct cgroup *cgrp, const char *cgrp_path)
{
	int ret;

	ret = init_cgrp_ctx_with_ancestors(cgrp);
	if (ret) {
		scx_bpf_error("tp_cgroup_mkdir: init_cgrp_ctx_with_ancestors failed for cgid %llu: %d", cgrp->kn->id,
			      ret);
	}
	return 0;
}

SEC("tp_btf/cgroup_rmdir")
int BPF_PROG(tp_cgroup_rmdir, struct cgroup *cgrp, const char *cgrp_path)
{
	return 0;
}

void BPF_STRUCT_OPS(mitosis_set_cpumask, struct task_struct *p, const struct cpumask *cpumask)
{
	struct task_ctx *tctx;

	if (!(tctx = lookup_task_ctx(p)))
		return;

	update_task_cpumask(p, tctx);
}

s32 validate_flags()
{
	/* Need valid llc */
	if (enable_llc_awareness && (nr_llc < 1 || nr_llc > MAX_LLCS)) {
		scx_bpf_error("LLC-aware mode requires nr_llc between 1 and %d inclusive, got %d", MAX_LLCS, nr_llc);
		return -EINVAL;
	}

	return 0;
}

s32 validate_userspace_data()
{
	if (nr_possible_cpus > MAX_CPUS) {
		scx_bpf_error("nr_possible_cpus %d exceeds MAX_CPUS %d", nr_possible_cpus, MAX_CPUS);
		return -EINVAL;
	}
	return 0;
}

static int init_task_impl(struct task_struct *p, struct cgroup *cgrp)
{
	struct task_ctx *tctx;
	struct bpf_cpumask *cpumask;
	struct bpf_cpumask *llc_cpumask;

	tctx = bpf_task_storage_get(&task_ctxs, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!tctx) {
		scx_bpf_error("task_ctx allocation failure");
		return -ENOMEM;
	}

	cpumask = bpf_cpumask_create();
	if (!cpumask)
		return -ENOMEM;

	cpumask = bpf_kptr_xchg(&tctx->cpumask, cpumask);
	if (cpumask) {
		/* Should never happen as we just inserted it above. */
		bpf_cpumask_release(cpumask);
		scx_bpf_error("tctx cpumask is unexpectedly populated on init");
		return -EINVAL;
	}

	/* Initialize LLC assignment fields */
	if (enable_llc_awareness) {
		init_task_llc(tctx);

		llc_cpumask = bpf_cpumask_create();
		if (!llc_cpumask) {
			scx_bpf_error("failed to allocate task LLC cpumask");
			return -ENOMEM;
		}

		llc_cpumask = bpf_kptr_xchg(&tctx->llc_cpumask, llc_cpumask);
		if (llc_cpumask) {
			bpf_cpumask_release(llc_cpumask);
			scx_bpf_error("tctx llc_cpumask is unexpectedly populated on init");
			return -EINVAL;
		}
	}

	return update_task_cell(p, tctx, cgrp);
}

s32 BPF_STRUCT_OPS_SLEEPABLE(mitosis_init_task, struct task_struct *p, struct scx_init_task_args *args)
{
	struct cgroup *cgrp __free(cgroup) = NULL;
	int ret;

	if (enable_cgroup_bw) {
		if (!mitosis_bw_task_ctx_create(p)) {
			scx_bpf_error("mitosis_bw_task_ctx_create");
			return -ENOMEM;
		}
	}

	/*
	 * Get the task's actual default-hierarchy cgroup and ensure its hierarchy
	 * has storage before assigning the task to a cell.
	 */
	cgrp = task_cgroup(p);
	if (!cgrp) {
		scx_bpf_error("task_cgroup() failed");
		return -ENOENT;
	}

	/* Ensure cgroup hierarchy is initialized (handles ancestors + this cgroup) */
	ret = init_cgrp_ctx_with_ancestors(cgrp);
	if (ret) {
		scx_bpf_error("init_cgrp_ctx_with_ancestors() failed");
		return ret;
	}

	ret = init_task_impl(p, cgrp);
	if (ret) {
		scx_bpf_error("init_task_impl failed");
		return ret;
	}

	return 0;
}

/*
 * A task put aside by cpu.max can still be dequeued, e.g. by an affinity
 * change. Unlink it so the following enqueue starts from a clean state.
 */
void BPF_STRUCT_OPS(mitosis_dequeue, struct task_struct *p, u64 deq_flags)
{
	struct mitosis_bw_task_ctx *bw_tctx;

	if (!enable_cgroup_bw || is_scheduler_task(p))
		return;

	if (!(bw_tctx = mitosis_bw_task_ctx_lookup(p)))
		return;

	if (scx_cgroup_bw_is_task_throttled((u64)bw_tctx))
		scx_cgroup_bw_cancel((u64)bw_tctx, SCX_CGROUP_BW_CANCEL_UNLINK);
}

void BPF_STRUCT_OPS(mitosis_exit_task, struct task_struct *p, struct scx_exit_task_args *args)
{
	struct mitosis_bw_task_ctx *bw_tctx;
	int ret;

	if (!enable_cgroup_bw)
		return;

	if (!(bw_tctx = mitosis_bw_task_ctx_lookup(p))) {
		scx_bpf_error("mitosis_bw_task_ctx_lookup failed for pid %d", p->pid);
		return;
	}

	ret = scx_cgroup_bw_cancel((u64)bw_tctx, SCX_CGROUP_BW_CANCEL_DROP);
	if (ret) {
		scx_bpf_error("scx_cgroup_bw_cancel failed for pid %d: %d", p->pid, ret);
		return;
	}

	mitosis_bw_task_ctx_free(p);
}

__hidden void dump_cpumask_word(s32 word, const struct cpumask *cpumask)
{
	u32 u, v = 0;

	bpf_for(u, 0, 32)
	{
		s32 cpu = 32 * word + u;
		if (cpu < nr_possible_cpus && bpf_cpumask_test_cpu(cpu, cpumask))
			v |= 1 << u;
	}
	scx_bpf_dump("%08x", v);
}

static void dump_cpumask(const struct cpumask *cpumask)
{
	u32 word, nr_words = (nr_possible_cpus + 31) / 32;

	bpf_for(word, 0, nr_words)
	{
		if (word)
			scx_bpf_dump(",");
		dump_cpumask_word(nr_words - word - 1, cpumask);
	}
}

static void dump_cell_cpumask(int id)
{
	const struct cpumask *cell_cpumask;

	if (!(cell_cpumask = lookup_cell_cpumask(id)))
		return;

	dump_cpumask(cell_cpumask);
}

void BPF_STRUCT_OPS(mitosis_dump, struct scx_dump_ctx *dctx)
{
	dsq_id_t dsq_id;
	int i;
	u32 llc;
	struct cell *cell;
	struct cpu_ctx *cpu_ctx;

	scx_bpf_dump_header();

	bpf_for(i, 0, MAX_CELLS)
	{
		struct subcell *subcell;

		if (!(cell = lookup_cell(i)))
			return;

		if (!cell->in_use)
			continue;

		scx_bpf_dump("CELL[%d] CPUS=", i);
		dump_cell_cpumask(i);
		scx_bpf_dump("\n");
		if (!(subcell = lookup_subcell(i, 0)))
			return;

		if (enable_llc_awareness) {
			u64 drain_mask = READ_ONCE(subcell->llcs_to_drain);
			u64 llcs_with_cpus = READ_ONCE(subcell->llcs_with_cpus);

			scx_bpf_dump("SUBCELL[%d:%d] llcs_to_drain=%llx llcs_with_cpus=%llx\n", i, 0, drain_mask,
				     llcs_with_cpus);

			bpf_for(llc, 0, nr_llc)
			{
				struct subcell_llc *llc_state;
				u64 bit;
				s32 nr_queued;
				u32 tracked_nr_queued;

				if (llc >= MAX_LLCS)
					break;
				llc_state = lookup_subcell_llc(subcell, llc);
				if (!llc_state)
					return;

				dsq_id = get_subcell_llc_dsq_id(i, 0, llc);
				if (dsq_is_invalid(dsq_id))
					return;

				bit = 1LLU << llc;
				nr_queued = scx_bpf_dsq_nr_queued(dsq_id.raw);
				tracked_nr_queued = READ_ONCE(llc_state->nr_queued);
				if (!nr_queued && !tracked_nr_queued && !(drain_mask & bit) && !(llcs_with_cpus & bit))
					continue;

				scx_bpf_dump(
					"SUBCELL[%d:%d] LLC[%d] vtime=%llu nr_queued=%d drain=%d has_cpus=%d tracked_nr_queued=%u\n",
					i, 0, llc, READ_ONCE(llc_state->vtime_now), nr_queued, !!(drain_mask & bit),
					!!(llcs_with_cpus & bit), tracked_nr_queued);
			}
		} else {
			dsq_id = get_subcell_llc_dsq_id(i, 0, FAKE_FLAT_SUBCELL_LLC);
			if (dsq_is_invalid(dsq_id))
				return;

			scx_bpf_dump("SUBCELL[%d:%d] vtime=%llu nr_queued=%d\n", i, 0,
				     READ_ONCE(subcell->llcs[FAKE_FLAT_SUBCELL_LLC].vtime_now),
				     scx_bpf_dsq_nr_queued(dsq_id.raw));
		}
	}

	bpf_for(i, 0, nr_possible_cpus)
	{
		if (!(cpu_ctx = lookup_cpu_ctx(i)))
			return;

		dsq_id = get_cpu_dsq_id(i);
		if (dsq_is_invalid(dsq_id))
			return;
		if (enable_llc_awareness) {
			scx_bpf_dump("CPU[%d] cell=%d subcell=%d llc=%d vtime=%llu nr_queued=%d\n", i, cpu_ctx->cell,
				     cpu_ctx->subcell, cpu_ctx->llc, READ_ONCE(cpu_ctx->vtime_now),
				     scx_bpf_dsq_nr_queued(dsq_id.raw));
		} else {
			scx_bpf_dump("CPU[%d] cell=%d subcell=%d vtime=%llu nr_queued=%d\n", i, cpu_ctx->cell,
				     cpu_ctx->subcell, READ_ONCE(cpu_ctx->vtime_now),
				     scx_bpf_dsq_nr_queued(dsq_id.raw));
		}
	}
}

void BPF_STRUCT_OPS(mitosis_dump_task, struct scx_dump_ctx *dctx, struct task_struct *p)
{
	struct task_ctx *tctx;

	if (!(tctx = lookup_task_ctx(p)))
		return;

	scx_bpf_dump(
		"Task[%d] vtime=%llu basis_vtime=%llu cell=%u subcell=%u llc=%d dsq=%llx all_cell_cpus_allowed=%d\n",
		p->pid, p->scx.dsq_vtime, tctx->basis_vtime, tctx->cell, tctx->subcell, tctx->llc, tctx->dsq.raw,
		tctx->all_cell_cpus_allowed);
	scx_bpf_dump("Task[%d] CPUS=", p->pid);
	dump_cpumask(p->cpus_ptr);
	scx_bpf_dump("\n");
}

s32 BPF_STRUCT_OPS_SLEEPABLE(mitosis_init)
{
	u32 i;
	s32 ret;

	/* Sanity check the flags we get from userspace. */
	if ((ret = validate_flags()))
		return ret;

	/* Check data from userspace. */
	if ((ret = validate_userspace_data()))
		return ret;

	struct cgroup *rootcg __free(cgroup) = bpf_cgroup_from_id(root_cgid);
	if (!rootcg)
		return -ENOENT;

	/* Initialize root cgroup storage so tasks can always fall back to cell 0. */
	if (!get_or_create_cgrp_ctx(rootcg)) {
		scx_bpf_error("cgrp_ctx creation failed for rootcg");
		return -ENOENT;
	}

	struct cgroup *old __free(cgroup) = bpf_kptr_xchg(&root_cgrp, no_free_ptr(rootcg));

	bpf_for(i, 0, nr_possible_cpus)
	{
		const volatile u8 *u8_ptr;

		if ((u8_ptr = MEMBER_VPTR(all_cpus, [i / 8]))) {
			if (*u8_ptr & (1 << (i % 8))) {
				dsq_id_t dsq_id = get_cpu_dsq_id(i);
				if (dsq_is_invalid(dsq_id)) {
					scx_bpf_error("Invalid dsq_id for cpu %d, dsq_id: %llx", i, dsq_id.raw);
					return -EINVAL;
				}
				ret = scx_bpf_create_dsq(dsq_id.raw, ANY_NUMA);
				if (ret < 0) {
					scx_bpf_error("Failed to create dsq for cpu %d, dsq_id: %llx, ret: %d", i,
						      dsq_id.raw, ret);
					return ret;
				}
			}
		} else {
			return -EINVAL;
		}

		/* Store the LLC that each cpu belongs to. Used in Dispatch. */
		struct cpu_ctx *cpu_ctx = lookup_cpu_ctx(i);
		if (!cpu_ctx)
			return -EINVAL;

		if (enable_llc_awareness) {
			if (i < MAX_CPUS) // explicit bounds check for verifier
				cpu_ctx->llc = cpu_to_llc[i];
		} else {
			cpu_ctx->llc = FAKE_FLAT_SUBCELL_LLC;
		}
		cpu_ctx->subcell = 0;
	}

	/*
	 * Initialize cgrp_ctx for all existing cgroups. This replicates SCX
	 * cgroup_init callback behavior - all cgroups get initialized in
	 * hierarchical order during scheduler attach. The tracepoint handles new
	 * cgroups created after attach.
	 */
	{
		struct cgroup *iter_root __free(cgroup) = NULL;

		scoped_guard(rcu)
		{
			if (root_cgrp)
				iter_root = bpf_cgroup_acquire(root_cgrp);
		}

		if (!iter_root) {
			scx_bpf_error("Failed to acquire root cgroup for initialization");
			return -ENOENT;
		}

		struct cgroup_subsys_state *root_css = &iter_root->self;
		struct cgroup_subsys_state *pos;

		scoped_guard(rcu)
		{
			bpf_for_each(css, pos, root_css, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
				/*
				 * pos->cgroup dereference loses RCU tracking in verifier,
				 * so we can't use it directly with bpf_cgroup_acquire or
				 * pass it to functions that call bpf_cgroup_ancestor.
				 * Instead, read the cgroup ID and use bpf_cgroup_from_id
				 * to get a trusted, acquired reference.
				 */
				u64 cgid = pos->cgroup->kn->id;
				struct cgroup *cgrp __free(cgroup) = bpf_cgroup_from_id(cgid);
				if (cgrp)
					init_cgrp_ctx(cgrp);
			}
		}
	}

	bpf_for(i, 0, MAX_CELLS)
	{
		struct cell_cpumask_wrapper *cpumaskw;
		u32 subcell_id;
		struct cell *cell;

		bpf_for(subcell_id, 0, MAX_SUBCELLS_PER_CELL)
		{
			ret = create_subcell_dsqs(i, subcell_id);
			if (ret) {
				scx_bpf_error("failed to create DSQs for cell=%u subcell=%u: %d", i, subcell_id, ret);
				return ret;
			}
		}

		if (!(cpumaskw = lookup_cell_cpumask_wrapper(i)))
			return -ENOENT;

		cell = lookup_cell(i);
		if (!cell)
			return -ENOENT;

		bpf_for(subcell_id, 0, MAX_SUBCELLS_PER_CELL)
		{
			cell->subcells[subcell_id].id = subcell_id;
			cell->subcells[subcell_id].in_use = 0;
			cell->subcells[subcell_id].llcs_to_drain = 0;
			cell->subcells[subcell_id].llcs_with_cpus = 0;
			cell->subcells[subcell_id].nr_match_ors = 0;
		}

		/*
		 * Start with full cpumasks until userspace pushes the first
		 * explicit cell configuration immediately after attach.
		 */
		ret = init_cpumask_slot(&cpumaskw->primary, true);
		if (ret) {
			scx_bpf_error("failed to init primary cpumask slot for cell %d: %d", i, ret);
			return ret;
		}

		if (enable_borrowing) {
			/* Start with empty borrowable masks */
			ret = init_cpumask_slot(&cpumaskw->borrowable, false);
			if (ret) {
				scx_bpf_error("failed to init borrowable cpumask slot for cell %d: %d", i, ret);
				return ret;
			}
		}

		bpf_for(subcell_id, 0, MAX_SUBCELLS_PER_CELL)
		{
			struct cell_cpumask_wrapper *subcell_cpumaskw;

			subcell_cpumaskw = lookup_subcell_cpumask_wrapper(i, subcell_id);
			if (!subcell_cpumaskw)
				return -ENOENT;

			ret = init_cpumask_slot(&subcell_cpumaskw->primary, true);
			if (ret) {
				scx_bpf_error("failed to init primary cpumask slot for cell=%u subcell=%u: %d", i,
					      subcell_id, ret);
				return ret;
			}

			ret = init_cpumask_slot(&subcell_cpumaskw->borrowable, false);
			if (ret) {
				scx_bpf_error("failed to init borrowable cpumask slot for cell=%u subcell=%u: %d", i,
					      subcell_id, ret);
				return ret;
			}
		}
	}

	{
		struct cell *cell = lookup_cell(0);
		if (!cell)
			return -ENOENT;

		cell->in_use = true;
		cell->subcells[0].in_use = 1;
	}

	if (enable_cgroup_bw) {
		struct scx_cgroup_bw_config config = {};
		return scx_cgroup_bw_lib_init(&config);
	}

	return 0;
}

void BPF_STRUCT_OPS(mitosis_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

int reset_configured_cells(void)
{
	u32 cell_id;

	bpf_for(cell_id, 1, MAX_CELLS)
	{
		struct cell *cell = lookup_cell(cell_id);
		if (!cell)
			return -EINVAL;

		WRITE_ONCE(cell->in_use, 0);
		cell->owner_cgid = 0;
	}

	return 0;
}

int apply_configured_cell_cpumask(u32 cell_id, struct cell_config *config)
{
	struct cell_cpumask_data *cpumask_data;
	struct cell_cpumask_wrapper *cpumaskw;
	struct subcell *subcell;
	u32 cpu;

	if (!config || cell_id >= MAX_CELLS)
		return -EINVAL;

	cpumaskw = lookup_cell_cpumask_wrapper(cell_id);
	if (!cpumaskw)
		return -EINVAL;

	cpumask_data = MEMBER_VPTR(config->cpumasks, [cell_id]);
	if (!cpumask_data) {
		scx_bpf_error("cell_id %d out of bounds", cell_id);
		return -EINVAL;
	}

	/* Get the tmp_cpumask to build the new mask */
	struct bpf_cpumask *new_cpumask __free(bpf_cpumask) = get_tmp_cpumask(&cpumaskw->primary);
	if (!new_cpumask) {
		scx_bpf_error("tmp cpumask is NULL for cell_id %d", cell_id);
		return -EINVAL;
	}

	bpf_cpumask_clear(new_cpumask);

	/* Build the mask and update CPU-to-cell mappings in one pass. */
	bpf_for(cpu, 0, nr_possible_cpus)
	{
		struct cpu_ctx *cctx;
		bool cpu_in_cell;

		if (cell_cpumask_data_test_cpu(cpumask_data, cpu, &cpu_in_cell)) {
			scx_bpf_error("failed to decode cpumask for cell_id %d", cell_id);
			return -EINVAL;
		}

		if (!cpu_in_cell)
			continue;

		bpf_cpumask_set_cpu(cpu, new_cpumask);

		cctx = bpf_map_lookup_percpu_elem(&cpu_ctxs, &(u32){ 0 }, cpu);
		if (!cctx)
			return -ENOENT;
		/*
		 * If the CPU is changing subcells, advance the new subcell's vtime to
		 * at least match this CPU's per-CPU vtime. Otherwise the per-CPU
		 * DSQ and subcell DSQ are in different vtimes and dispatch
		 * will starve the per-CPU DSQ tasks.
		 */
		if (cctx->cell != cell_id || cctx->subcell != 0) {
			struct subcell_llc *llc_state;
			u32 llc_idx;

			subcell = lookup_subcell(cell_id, 0);
			if (!subcell)
				return -ENOENT;
			llc_idx = enable_llc_awareness && llc_is_valid(cctx->llc) ? cctx->llc : FAKE_FLAT_SUBCELL_LLC;
			llc_state = lookup_subcell_llc(subcell, llc_idx);
			if (!llc_state)
				return -EINVAL;
			if (time_before(READ_ONCE(llc_state->vtime_now), cctx->vtime_now))
				WRITE_ONCE(llc_state->vtime_now, cctx->vtime_now);
		}
		cctx->cell = cell_id;
		cctx->subcell = 0;
	}

	/* Swap the new cpumask into place */
	if (publish_prepared_cpumask(&cpumaskw->primary, &new_cpumask)) {
		scx_bpf_error("failed to publish cpumask for cell_id %d", cell_id);
		return -EINVAL;
	}
	/* Apply borrowable cpumask for this cell */
	if (enable_borrowing) {
		struct cell_cpumask_data *borrowable_data;

		borrowable_data = MEMBER_VPTR(config->borrowable_cpumasks, [cell_id]);
		if (!borrowable_data) {
			scx_bpf_error("cell_id %d out of bounds for borrowable", cell_id);
			return -EINVAL;
		}

		if (set_cpumask_from_data(&cpumaskw->borrowable, borrowable_data)) {
			scx_bpf_error("failed to set borrowable cpumask for cell_id %d", cell_id);
			return -EINVAL;
		}
	}

	return 0;
}

int apply_configured_cell_subcells(u32 cell_id, struct cell_config *config)
{
	struct subcell_config(*subcell_configs)[MAX_SUBCELLS_PER_CELL];
	struct cell *cell;
	u32 subcell_id;
	u32 cpu;

	if (!config || cell_id >= MAX_CELLS)
		return -EINVAL;

	cell = lookup_cell(cell_id);
	if (!cell)
		return -EINVAL;

	subcell_configs = MEMBER_VPTR(config->subcells, [cell_id]);
	if (!subcell_configs) {
		scx_bpf_error("cell_id %d out of bounds for subcells", cell_id);
		return -EINVAL;
	}

	bpf_for(subcell_id, 0, MAX_SUBCELLS_PER_CELL)
	{
		struct cell_cpumask_wrapper *subcell_cpumaskw;
		struct subcell_config *subcell_config;
		struct subcell *subcell;

		subcell_cpumaskw = lookup_subcell_cpumask_wrapper(cell_id, subcell_id);
		if (!subcell_cpumaskw)
			return -EINVAL;

		subcell_config = MEMBER_VPTR(*subcell_configs, [subcell_id]);
		if (!subcell_config) {
			scx_bpf_error("subcell_id %d out of bounds for cell_id %d", subcell_id, cell_id);
			return -EINVAL;
		}

		if (set_cpumask_from_data(&subcell_cpumaskw->primary, &subcell_config->primary)) {
			scx_bpf_error("failed to set primary subcell cpumask for cell=%u subcell=%u", cell_id,
				      subcell_id);
			return -EINVAL;
		}
		scoped_guard(rcu)
		{
			if (refresh_subcell_llc_draining(cell_id, subcell_id)) {
				scx_bpf_error("failed to refresh LLC draining for cell=%u subcell=%u", cell_id,
					      subcell_id);
				return -EINVAL;
			}
		}

		if (set_cpumask_from_data(&subcell_cpumaskw->borrowable, &subcell_config->borrowable)) {
			scx_bpf_error("failed to set borrowable subcell cpumask for cell=%u subcell=%u", cell_id,
				      subcell_id);
			return -EINVAL;
		}

		subcell = MEMBER_VPTR(cell->subcells, [subcell_id]);
		if (!subcell) {
			scx_bpf_error("subcell_id %d out of bounds for cell_id %d", subcell_id, cell_id);
			return -EINVAL;
		}
		subcell->id = subcell_config->id;
		subcell->in_use = subcell_config->in_use;
		subcell->nr_match_ors = subcell_config->nr_match_ors;
		__builtin_memcpy(subcell->matches, subcell_config->matches, sizeof(subcell->matches));
		subcell->primary = subcell_config->primary;
		subcell->borrowable = subcell_config->borrowable;

		if (!subcell_config->in_use)
			continue;

		bpf_for(cpu, 0, nr_possible_cpus)
		{
			struct cpu_ctx *cctx;
			bool cpu_in_subcell;

			if (cell_cpumask_data_test_cpu(&subcell_config->primary, cpu, &cpu_in_subcell)) {
				scx_bpf_error("failed to decode subcell cpumask for cell=%u subcell=%u", cell_id,
					      subcell_id);
				return -EINVAL;
			}

			if (!cpu_in_subcell)
				continue;

			cctx = bpf_map_lookup_percpu_elem(&cpu_ctxs, &(u32){ 0 }, cpu);
			if (!cctx)
				return -ENOENT;

			if (cctx->cell != cell_id || cctx->subcell != subcell_id) {
				struct subcell_llc *llc_state;
				u32 llc_idx;

				llc_idx = enable_llc_awareness && llc_is_valid(cctx->llc) ? cctx->llc :
											    FAKE_FLAT_SUBCELL_LLC;
				llc_state = lookup_subcell_llc(subcell, llc_idx);
				if (!llc_state)
					return -EINVAL;
				if (time_before(READ_ONCE(llc_state->vtime_now), cctx->vtime_now))
					WRITE_ONCE(llc_state->vtime_now, cctx->vtime_now);
			}

			cctx->cell = cell_id;
			cctx->subcell = subcell_id;
		}
	}

	return 0;
}

/*
 * Record the scheduler's tgid from its own context; ops.init() may run in a
 * kernel worker thread. Run by userspace after load and before attach.
 */
SEC("syscall")
int mitosis_set_root_tgid(void *ctx)
{
	mitosis_root_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
	return 0;
}

/*
 * Apply a complete cell configuration.
 *
 * Configuration data is read from the cell_config global struct,
 * which is populated by userspace before invoking this program.
 *
 * The function operates in five phases:
 * 1. Mark all cells (except cell 0) as not in use
 * 2. Apply cell cpumasks, CPU mappings, and subcell state
 * 3. Apply cell assignments for owner cgroups
 * 4. Walk cgroup hierarchy to propagate cells to children
 * 5. Bump applied_configuration_seq to signal completion
 *
 * Note: This is not atomic - tasks may observe intermediate states during
 * execution. On error, the scheduler may be left in a partially-configured
 * state. This is acceptable because userspace treats errors as fatal and
 * exits, causing the scheduler to be unloaded.
 */
SEC("syscall")
int apply_cell_config(void *ctx)
{
	struct cgrp_ctx *cgc;
	struct cell *cell;
	struct cgroup_subsys_state *root_css, *pos;
	struct cgroup *cur_cgrp;
	u32 i, cell_id;

	/* Read configuration from global struct (populated by userspace) */
	struct cell_config *config = &cell_config;

	/*
	 * Phase 1: Mark all cells (except cell 0) as not in use.
	 * This handles cell destruction - cells not in the new config
	 * will remain marked as not in use.
	 */
	if (reset_configured_cells())
		return -EINVAL;

	/*
	 * Phase 2: Apply cell cpumasks, derive CPU-to-cell mappings, and store
	 * subcell cpumasks for each cell.
	 * For each cell, we update the cell's cpumask and set each CPU's
	 * cell assignment based on which cell's cpumask contains it.
	 *
	 * This is done before cgroup assignments so that any task
	 * initialized mid-operation that reads a new cell ID will find
	 * correct cpumasks already in place.
	 */
	if (config->num_cells > MAX_CELLS)
		return -EINVAL;

	bpf_for(cell_id, 0, MAX_CELLS)
	{
		int ret;

		if (cell_id >= config->num_cells)
			break;

		ret = apply_configured_cell_cpumask(cell_id, config);
		if (ret)
			return ret;

		ret = apply_configured_cell_subcells(cell_id, config);
		if (ret)
			return ret;
	}

	/* Phase 3: Apply cell-to-cgroup assignments for owner cgroups */
	if (config->num_cell_assignments > MAX_CELLS)
		return -EINVAL;

	bpf_for(i, 0, MAX_CELLS)
	{
		struct cell_assignment *assignment;

		if (i >= config->num_cell_assignments)
			break;

		assignment = &config->assignments[i];

		u64 cgid = assignment->cgid;
		cell_id = assignment->cell_id;

		if (cell_id >= MAX_CELLS)
			return -EINVAL;

		struct cgroup *cg __free(cgroup) = bpf_cgroup_from_id(cgid);
		if (!cg)
			/*
			 * The cgroup may have been deleted between when
			 * userspace populated the config and now. Skip it;
			 * userspace will discover the deletion via inotify
			 * and remove it from the next config.
			 */
			continue;

		cgc = lookup_cgrp_ctx(cg);
		if (!cgc)
			return -ENOENT;

		cell = lookup_cell(cell_id);
		if (!cell)
			return -EINVAL;

		cell->in_use = 1;
		cell->owner_cgid = cgid;

		cgc->cell = cell_id;
		cgc->cell_owner = true;
	}

	/*
	 * Phase 4: Walk the cgroup hierarchy to propagate cell assignments
	 * to children. Non-owner cgroups inherit their parent's cell.
	 */
	scoped_guard(rcu)
	{
		if (!root_cgrp) {
			scx_bpf_error("root_cgrp should not be null");
			return -EINVAL;
		}

		struct cgroup *root_cgrp_ref __free(cgroup) = bpf_cgroup_acquire(root_cgrp);
		if (!root_cgrp_ref) {
			scx_bpf_error("Failed to acquire reference to root_cgrp");
			return -EINVAL;
		}
		root_css = &root_cgrp_ref->self;

		/* Initialize level_cells[0] to cell 0 (root cell) */
		level_cells[0] = 0;

		/*
		 * Walk all cgroups in pre-order traversal. For each cgroup:
		 * - If it's a cell owner, record its cell in level_cells
		 * - If not, inherit the parent's cell from level_cells[level-1]
		 */
		bpf_for_each(css, pos, root_css, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
			cur_cgrp = pos->cgroup;

			/*
			 * Look up cgrp_ctx for this cgroup. For dying cgroups
			 * or those without storage, this may fail - that's OK
			 * since they can't have tasks anyway.
			 */
			struct cgrp_ctx *cgrp_ctx;
			cgrp_ctx = lookup_cgrp_ctx_fallible(cur_cgrp);
			if (!cgrp_ctx)
				continue;

			u32 level = cur_cgrp->level;
			if (level >= MAX_CG_DEPTH) {
				scx_bpf_error("Cgroup hierarchy too deep: %d", level);
				return -EINVAL;
			}

			if (cgrp_ctx->cell_owner) {
				/*
				 * Check if this cell is still in use and owned
				 * by this cgroup. If not, this cgroup was a
				 * former owner but is no longer in the new
				 * config (or the cell ID was reused for a
				 * different cgroup). Clear cell_owner and
				 * inherit from parent.
				 */
				cell = lookup_cell(cgrp_ctx->cell);
				if (!cell)
					return -EINVAL;
				if (cell->in_use && cell->owner_cgid == cur_cgrp->kn->id) {
					/* Cell owner with active cell - record in level_cells */
					level_cells[level] = cgrp_ctx->cell;
					continue;
				}
				/* Former owner, cell no longer in use - clear flag and fall through */
				cgrp_ctx->cell_owner = false;
			}

			/* Not a cell owner (or was, but cell no longer active) - inherit from parent */
			u32 parent_cell;
			if (level > 0)
				parent_cell = level_cells[level - 1];
			else
				parent_cell = 0;

			WRITE_ONCE(cgrp_ctx->cell, parent_cell);
			level_cells[level] = parent_cell;
		}
	}

	/* Phase 5: Bump configuration sequence to make changes visible */
	__atomic_add_fetch(&applied_configuration_seq, 1, __ATOMIC_RELEASE);

	return 0;
}

// clang-format off
SCX_OPS_DEFINE(mitosis,
	       /*
		* Placement refresh is enqueue-driven: without ENQ_LAST the core
		* keeps a solo task running with no enqueue, so it never notices
		* a configuration change. dispatch() extends the slice of a solo
		* task whose placement remains valid, so the enqueue only fires
		* when the task must leave the cpu.
		*
		* ENQ_EXITING: without it the core skips ops.enqueue() for an
		* exiting ENQ_LAST task and leaves it on the local DSQ while the
		* cpu idles, stalling it until the watchdog. Remove once the
		* kernel fix "sched_ext: Fix stall when a task enqueued with
		* SCX_ENQ_LAST lands back on its CPU's local DSQ" is deployed.
		*/
	       .flags			= SCX_OPS_ENQ_LAST | SCX_OPS_ENQ_EXITING,
	       .select_cpu		= (void *)mitosis_select_cpu,
	       .enqueue			= (void *)mitosis_enqueue,
	       .dispatch		= (void *)mitosis_dispatch,
	       .runnable		= (void *)mitosis_runnable,
	       .running			= (void *)mitosis_running,
	       .tick			= (void *)mitosis_tick,
	       .stopping		= (void *)mitosis_stopping,
	       .quiescent		= (void *)mitosis_quiescent,
	       .set_cpumask		= (void *)mitosis_set_cpumask,
	       .init_task		= (void *)mitosis_init_task,
	       .dequeue		= (void *)mitosis_dequeue,
	       .exit_task		= (void *)mitosis_exit_task,
	       .cgroup_init		= (void *)mitosis_cgroup_init,
	       .cgroup_exit		= (void *)mitosis_cgroup_exit,
	       .cgroup_move		= (void *)mitosis_cgroup_move,
	       .cgroup_set_bandwidth	= (void *)mitosis_cgroup_set_bandwidth,
	       .dump 			= (void *)mitosis_dump,
	       .dump_task		= (void *)mitosis_dump_task,
	       .init			= (void *)mitosis_init,
	       .exit			= (void *)mitosis_exit,
	       .name			= "mitosis");
// clang-format on
