// SPDX-License-Identifier: GPL-2.0-only
/* Dual-CCD X3D placement and service policy for scx_x3d_vcache. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char _license[] SEC("license") = "GPL";

#define MAX_CPUS 64
#define SLICE_NS 4000000ULL       /* 4 ms base slice */
#define DSQ_CCD0 0ULL
#define DSQ_CCD1_NORM 1ULL
#define DSQ_CCD1_QUAR 2ULL

#define CLS_UNKNOWN      0U
#define CLS_FREQ         1U
#define CLS_VCACHE_PROBE 2U
#define CLS_VCACHE       3U
#define CLS_POLLUTER     4U

#define TRIAL_LEASE_NS         250000000ULL  /* 250 ms coherent probe lease (>115 ms dwell) */
#define FAST_POLLUTE_DWELL_NS  16000000ULL   /* 16 ms fast-evict for >=30k DRAM fills/ms */
#define WARMUP_DWELL_NS        80000000ULL   /* 80 ms cold-fill grace for 48-80 MiB V-Cache */
#define PROBE_STEADY_NS        35000000ULL   /* 35 ms measured post-warmup steady-state window */
#define QUARANTINE_COOLDOWN_NS 2000000000ULL /* 2.0 s cooldown for sustained moderate polluters */
#define PHASE_STALE_NS         100000000ULL  /* 100 ms inactivity breaks phase/probe chain */
#define ROUTE_STALE_NS         500000000ULL  /* 500 ms inactivity expires stale routing class */
#define VCACHE_ACTIVE_TTL_NS   45000000ULL   /* 45 ms recency for active V-Cache owner */
#define TICK_MIG_BACKOFF_NS    20000000ULL   /* 20 ms backoff prevents repeated tick thrash */
#define TRIAL_RETRY_BACKOFF_NS 15000000ULL   /* 15 ms per-task backoff on busy global trial lease */
#define PROBE_MIN_SLICE_NS     250000ULL     /* >=250 us sustained slice required to claim global probe lease */
#define PROBE_MIN_DRAM_PER_MS  400ULL        /* >=400 DRAM fills/ms (~25 MB/s) required to claim probe lease */
#define PMU_SKIP_BURST_NS      30000ULL      /* <30 us micro-bursters skip switch-time PMU reads (tick still samples) */
#define VCACHE_TS_REFRESH_NS   2000000ULL    /* 2 ms debounce on shared vcache_active_last_ns write */
#define WAKE_HINT_TTL_NS       250000ULL     /* 250 us single-use wakeup CCD hint lifetime */
#define PF_KTHREAD_FLAG        0x00200000U
#define SHORT_INTERACTIVE_NS   500000ULL     /* <500 us EWMA slice = sync/interactive waiter */
#define FREQ_MIN_SLICE_NS      800000ULL     /* >=800 us sustained slice required for CLS_FREQ */
#define ESCAPE_WAIT_NS         12000000ULL   /* 12 ms bounded rescue age */
#define DSQ_SCAN_LIMIT         16            /* bounded eligible-waiter scan depth */
#define MAX_CCD_PHYS           16

/* Runtime configuration written by userspace loader via skeleton .rodata before load */
const volatile u32 cfg_pmu_off   = 0;
const volatile u32 cfg_nr_cpus   = 0; /* highest possible ID + 1, including holes */
const volatile u64 cfg_ccd0_mask = 0;
const volatile u64 cfg_ccd1_mask = 0;
const volatile u64 cfg_phys_mask = 0;
const volatile u32 cfg_ccd0_phys_cnt = 0;
const volatile u32 cfg_ccd1_phys_cnt = 0;
const volatile u8  cfg_ccd0_phys_order[MAX_CCD_PHYS] = {};
const volatile u8  cfg_ccd1_phys_order[MAX_CCD_PHYS] = {};

static __always_inline u64 read_u64_once(const volatile u64 *ptr)
{
	return *ptr;
}

static __always_inline bool is_ccd0(s32 cpu)
{
	if (cpu < 0 || cpu >= MAX_CPUS)
		return false;
	return (cfg_ccd0_mask & (1ULL << (u32)cpu)) != 0;
}

/* Numeric iterators let the verifier merge loop states. The constant bound
 * guards every shift, even if the loader passes an invalid CPU limit.
 */
static __always_inline bool cpumask_allows_ccd(const struct cpumask *mask, u32 ccd)
{
	if (!mask)
		return false;
	s32 c;
	u64 m = (ccd == 0) ? cfg_ccd0_mask : cfg_ccd1_mask;
	bpf_for(c, 0, MAX_CPUS) {
		if ((u32)c >= cfg_nr_cpus)
			break;
		if ((m & (1ULL << c)) && bpf_cpumask_test_cpu(c, mask))
			return true;
	}
	return false;
}

static __always_inline bool mask_allows_ccd(struct task_struct *p, u32 ccd)
{
	return cpumask_allows_ccd(p->cpus_ptr, ccd);
}

/* 3 core Zen 4/5 hardware PMU arrays */
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
	__uint(max_entries, MAX_CPUS);
} pmu_l3 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
	__uint(max_entries, MAX_CPUS);
} pmu_dram SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
	__uint(max_entries, MAX_CPUS);
} pmu_inst SEC(".maps");

/* Per-CPU differential PMU snapshot + local RR dispatch counter */
struct cpu_snap {
	u64 l3;
	u64 l3_en;
	u64 l3_run;
	u64 dram;
	u64 dram_en;
	u64 dram_run;
	u64 inst;
	u64 inst_en;
	u64 inst_run;
	u64 ts_ns;
	u32 pid;
	u32 valid;
	u32 ccd1_rr;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct cpu_snap));
	__uint(max_entries, 1);
} cpu_snaps SEC(".maps");

/* Zero-contention per-CPU telemetry counters (summed by userspace) */
struct pcpu_stats {
	u64 pmu_samples;
	u64 pmu_tick_samples;
	u64 pmu_errors;
	u64 cls_freq;
	u64 cls_probe;
	u64 cls_vcache;
	u64 cls_polluter;
	u64 fast_unlocks;
	u64 trial_busy_skips;
	u64 trial_revokes;
	u64 route_expiries;
	u64 sync_wake_local;
	u64 tick_mig_reqs;
	u64 actual_ccd_moves;
	u64 direct_dispatches;
	u64 dsq0_enq;
	u64 dsq1n_enq;
	u64 dsq1q_enq;
	u64 quar_fair_dispatches;
	u64 age_escapes;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct pcpu_stats);
	__uint(max_entries, 1);
} pstats_map SEC(".maps");

/* Coherent spinlock-protected serialized CCD0 trial lease */
struct trial_box {
	struct bpf_spin_lock lock;
	u32 pid;
	u32 gen;
	u64 start_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, u32);
	__type(value, struct trial_box);
	__uint(max_entries, 1);
} trial_map SEC(".maps");

/* Shared low-write control/exit status with cache-line-isolated vtime_now */
struct ctrl_state {
	u64 vcache_active_last_ns;
	u64 _pad0[7];
	u64 vtime_now;
	u64 _pad1[7];
	u32 exit_fired;
	s32 exit_kind;
	s64 exit_code;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, u32);
	__type(value, struct ctrl_state);
	__uint(max_entries, 1);
} ctrl_map SEC(".maps");

/* Per-task state: classification/phase fields cleanly segregated from service accounting */
struct task_ctx {
	/* --- Classification / PMU phase state (reset together by reset_classification_state) --- */
	u64 ewma_l3;
	u64 ewma_dram;
	u64 ewma_inst;
	u64 ewma_ns;
	u64 base_ccd1_dram_pct;
	u64 base_ccd1_inst;
	u64 base_ccd1_ns;
	u64 probe_l3;
	u64 probe_dram;
	u64 probe_inst;
	u64 probe_ns;
	u64 ccd0_dwell_ns;
	u64 last_quarantine_ns;
	u64 low_rate_ccd1_ns;
	u64 last_sample_ts_ns;
	u32 cls;
	u32 total_samples;
	u32 ewma_init;
	u32 has_ccd1_base;
	u32 warmed;
	u32 fast_polluter;
	u32 my_trial_gen;

	/* --- Independent service accounting state (NEVER cleared by classification reset) --- */
	u64 enq_ts_ns;
	u64 slice_start_ns;
	u64 last_tick_mig_ns;
	u64 burst_ewma_ns;
	u64 trial_backoff_until_ns;
	u64 wake_hint_ts_ns;
	u32 wake_hint_ccd;
	u32 burst_init;
	u32 was_queued;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctxs SEC(".maps");

static __always_inline struct pcpu_stats *get_pstats(void)
{
	u32 zero = 0;
	return bpf_map_lookup_elem(&pstats_map, &zero);
}

static __always_inline struct ctrl_state *get_ctrl(void)
{
	u32 zero = 0;
	return bpf_map_lookup_elem(&ctrl_map, &zero);
}

static __always_inline bool read_pmu_full(void *map, struct bpf_perf_event_value *v)
{
	long err = bpf_perf_event_read_value(map, BPF_F_CURRENT_CPU, v, sizeof(*v));
	return (err == 0 && v->enabled > 0);
}

static __always_inline u64 ewma_upd(u64 old, u64 sample, bool initialized)
{
	if (!initialized)
		return sample;
	return (old * 3 + sample) >> 2;
}

static __always_inline void touch_vcache_active(struct ctrl_state *ctrl, u64 now)
{
	if (!ctrl)
		return;
	u64 prev = read_u64_once(&ctrl->vcache_active_last_ns);
	if (prev == 0 || (now > prev && (now - prev) >= VCACHE_TS_REFRESH_NS))
		ctrl->vcache_active_last_ns = now;
}

static __always_inline bool is_task_short_burst(const struct task_ctx *tctx)
{
	if (!tctx)
		return true;
	if (tctx->burst_init)
		return tctx->burst_ewma_ns < SHORT_INTERACTIVE_NS;
	return !tctx->ewma_init || tctx->ewma_ns < SHORT_INTERACTIVE_NS;
}

static __always_inline bool is_user_waker_ctx(void)
{
	if ((bpf_get_current_pid_tgid() >> 32) == 0)
		return false;
	struct task_struct *cur = bpf_get_current_task_btf();
	if (!cur || (cur->flags & PF_KTHREAD_FLAG))
		return false;
	return true;
}
static __always_inline void clear_probe_state(struct task_ctx *tctx)
{
	tctx->ccd0_dwell_ns = 0;
	tctx->probe_l3 = 0;
	tctx->probe_dram = 0;
	tctx->probe_inst = 0;
	tctx->probe_ns = 0;
	tctx->warmed = 0;
	tctx->my_trial_gen = 0;
	tctx->has_ccd1_base = 0;
	tctx->base_ccd1_dram_pct = 0;
	tctx->base_ccd1_inst = 0;
	tctx->base_ccd1_ns = 0;
}

/* Full atomic reset of classification/phase state without touching service state */
static __always_inline void reset_classification_state(struct task_ctx *tctx)
{
	tctx->ewma_l3 = 0;
	tctx->ewma_dram = 0;
	tctx->ewma_inst = 0;
	tctx->ewma_ns = 0;
	tctx->ewma_init = 0;
	tctx->last_quarantine_ns = 0;
	tctx->low_rate_ccd1_ns = 0;
	tctx->last_sample_ts_ns = 0;
	tctx->cls = CLS_UNKNOWN;
	tctx->total_samples = 0;
	tctx->fast_polluter = 0;
	clear_probe_state(tctx);
}

/* Acquire lease ONLY when empty or expired; never bypass expiry for same PID! */
static __always_inline bool trial_acquire(u32 pid, u64 now, u32 *out_gen)
{
	u32 zero = 0;
	struct trial_box *box = bpf_map_lookup_elem(&trial_map, &zero);
	if (!box)
		return false;

	bool ok = false;
	u32 gen = 0;
	bpf_spin_lock(&box->lock);
	if (box->pid == 0 || (now > box->start_ns && (now - box->start_ns) > TRIAL_LEASE_NS)) {
		box->pid = pid;
		box->gen++;
		if (box->gen == 0)
			box->gen = 1;
		box->start_ns = now;
		gen = box->gen;
		ok = true;
	}
	bpf_spin_unlock(&box->lock);

	if (ok) {
		*out_gen = gen;
	} else {
		struct pcpu_stats *ps = get_pstats();
		if (ps)
			ps->trial_busy_skips++;
	}
	return ok;
}

/* Release strictly requires matching nonzero generation (no wildcard 0!) */
static __always_inline void trial_release(u32 pid, u32 my_gen)
{
	if (my_gen == 0)
		return;
	u32 zero = 0;
	struct trial_box *box = bpf_map_lookup_elem(&trial_map, &zero);
	if (!box)
		return;

	bpf_spin_lock(&box->lock);
	if (box->pid == pid && box->gen == my_gen) {
		box->pid = 0;
		box->start_ns = 0;
	}
	bpf_spin_unlock(&box->lock);
}

/* Atomically verify unexpired (pid, gen) ownership and consume/release the lease! */
static __always_inline bool trial_commit_release(u32 pid, u32 my_gen, u64 now)
{
	if (my_gen == 0)
		return false;
	u32 zero = 0;
	struct trial_box *box = bpf_map_lookup_elem(&trial_map, &zero);
	if (!box)
		return false;

	bool committed = false;
	bpf_spin_lock(&box->lock);
	if (box->pid == pid && box->gen == my_gen) {
		bool expired = (now > box->start_ns && (now - box->start_ns) > TRIAL_LEASE_NS);
		box->pid = 0;
		box->start_ns = 0;
		if (!expired)
			committed = true;
	}
	bpf_spin_unlock(&box->lock);
	return committed;
}

/* Check whether another task currently holds an active probe lease, and whether we still own ours */
static __always_inline void trial_inspect(u32 pid, u32 my_gen, u64 now,
					  bool *still_mine, bool *other_probing)
{
	u32 zero = 0;
	struct trial_box *box = bpf_map_lookup_elem(&trial_map, &zero);
	*still_mine = false;
	*other_probing = false;
	if (!box)
		return;

	bpf_spin_lock(&box->lock);
	if (box->pid != 0) {
		bool expired = (now > box->start_ns && (now - box->start_ns) > TRIAL_LEASE_NS);
		if (expired) {
			box->pid = 0;
			box->start_ns = 0;
		} else if (my_gen != 0 && box->pid == pid && box->gen == my_gen) {
			*still_mine = true;
		} else if (box->pid != pid) {
			*other_probing = true;
		}
	}
	bpf_spin_unlock(&box->lock);
}

/* Fast lease validity check used at routing time */
static __always_inline bool trial_is_valid(u32 pid, u32 my_gen, u64 now)
{
	bool mine = false, other = false;
	trial_inspect(pid, my_gen, now, &mine, &other);
	return mine;
}

/*
 * Unified differential PMU sampler called from BOTH tp_btf/sched_switch AND fentry/scx_tick.
 */
static __always_inline void sample_pmu_for_task(struct task_struct *tsk, struct task_struct *next,
						u32 next_pid, bool from_tick)
{
	u32 zero = 0;
	struct cpu_snap *snap = bpf_map_lookup_elem(&cpu_snaps, &zero);
	struct pcpu_stats *ps = get_pstats();
	struct ctrl_state *ctrl = get_ctrl();
	if (!snap || !ps || !ctrl)
		return;

	u64 now = bpf_ktime_get_ns();
	bool need_prev = snap->valid && tsk && tsk->pid != 0 &&
			 snap->pid == (u32)tsk->pid &&
			 now > snap->ts_ns && (now - snap->ts_ns) > 40000ULL;
	bool need_next = (next_pid != 0);
	if (need_next && !from_tick && next) {
		struct task_ctx *ntctx = bpf_task_storage_get(&task_ctxs, next, NULL, 0);
		if (ntctx && ntctx->burst_init && ntctx->burst_ewma_ns < PMU_SKIP_BURST_NS)
			need_next = false;
	}
	if (!need_prev && !need_next) {
		snap->valid = 0;
		return;
	}

	struct bpf_perf_event_value vl3 = {}, vd = {}, vi = {};
	if (!read_pmu_full(&pmu_l3, &vl3) ||
	    !read_pmu_full(&pmu_dram, &vd) ||
	    !read_pmu_full(&pmu_inst, &vi)) {
		ps->pmu_errors++;
		snap->valid = 0;
		return;
	}

	if (need_prev) {
		bool l3_ok   = (vl3.enabled >= snap->l3_en) && (vl3.running >= snap->l3_run) &&
			       ((vl3.enabled - snap->l3_en) == (vl3.running - snap->l3_run)) &&
			       (vl3.counter >= snap->l3);
		bool dram_ok = (vd.enabled >= snap->dram_en) && (vd.running >= snap->dram_run) &&
			       ((vd.enabled - snap->dram_en) == (vd.running - snap->dram_run)) &&
			       (vd.counter >= snap->dram);
		bool inst_ok = (vi.enabled >= snap->inst_en) && (vi.running >= snap->inst_run) &&
			       ((vi.enabled - snap->inst_en) == (vi.running - snap->inst_run)) &&
			       (vi.counter >= snap->inst);

		if (l3_ok && dram_ok && inst_ok && now > snap->ts_ns) {
			u64 d_l3   = vl3.counter - snap->l3;
			u64 d_dram = vd.counter - snap->dram;
			u64 d_inst = vi.counter - snap->inst;
			u64 d_ns   = now - snap->ts_ns;

			if (d_inst > 40000ULL && d_ns > 40000ULL) {
				struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, tsk, NULL,
									     BPF_LOCAL_STORAGE_GET_F_CREATE);
				if (tctx) {
					ps->pmu_samples++;
					if (from_tick)
						ps->pmu_tick_samples++;

					u32 pid = (u32)tsk->pid;

					/* Full phase/route staleness enforcement */
					if (tctx->last_sample_ts_ns != 0 && now > tctx->last_sample_ts_ns) {
						u64 gap = now - tctx->last_sample_ts_ns;
						if (gap > ROUTE_STALE_NS) {
							if (tctx->cls == CLS_VCACHE_PROBE) {
								trial_release(pid, tctx->my_trial_gen);
								ps->trial_revokes++;
							}
							if (tctx->cls != CLS_UNKNOWN)
								ps->route_expiries++;
							reset_classification_state(tctx);
						} else if (gap > PHASE_STALE_NS) {
							tctx->low_rate_ccd1_ns = 0;
							if (tctx->cls == CLS_VCACHE_PROBE) {
								trial_release(pid, tctx->my_trial_gen);
								clear_probe_state(tctx);
								tctx->cls = CLS_UNKNOWN;
								ps->trial_revokes++;
							} else {
								tctx->has_ccd1_base = 0;
								tctx->base_ccd1_dram_pct = 0;
								tctx->base_ccd1_inst = 0;
								tctx->base_ccd1_ns = 0;
							}
						}
					}
					tctx->last_sample_ts_ns = now;

					bool init = (tctx->ewma_init != 0);
					tctx->ewma_l3   = ewma_upd(tctx->ewma_l3, d_l3, init);
					tctx->ewma_dram = ewma_upd(tctx->ewma_dram, d_dram, init);
					tctx->ewma_inst = ewma_upd(tctx->ewma_inst, d_inst, init);
					tctx->ewma_ns   = ewma_upd(tctx->ewma_ns, d_ns, init);
					tctx->ewma_init = 1;
					tctx->total_samples++;

					s32 cpu = bpf_get_smp_processor_id();
					bool on_ccd0 = is_ccd0(cpu);

					if (tctx->cls == CLS_VCACHE && on_ccd0)
						touch_vcache_active(ctrl, now);

					if (tctx->ewma_inst >= 2000000ULL || tctx->total_samples >= 4) {
						u64 tot_mem = tctx->ewma_l3 + tctx->ewma_dram;

						if (tot_mem * 1000ULL < tctx->ewma_inst * 2ULL) {
							tctx->low_rate_ccd1_ns = 0;
							if (tctx->ewma_ns >= FREQ_MIN_SLICE_NS && tctx->cls != CLS_FREQ) {
								if (tctx->cls == CLS_VCACHE_PROBE)
									trial_release(pid, tctx->my_trial_gen);
								clear_probe_state(tctx);
								tctx->fast_polluter = 0;
								tctx->cls = CLS_FREQ;
								ps->cls_freq++;
							}
						} else if (!on_ccd0) {
							/* Running on 32 MiB CCD1 with high L3+DRAM demand */
							/* If we were probing but lost lease or CCD0 eligibility, revoke now */
							if (tctx->cls == CLS_VCACHE_PROBE &&
							    (!mask_allows_ccd(tsk, 0) || !trial_is_valid(pid, tctx->my_trial_gen, now))) {
								trial_release(pid, tctx->my_trial_gen);
								clear_probe_state(tctx);
								tctx->cls = CLS_UNKNOWN;
								ps->trial_revokes++;
							}

							u64 dram_pct = (tctx->ewma_dram * 100ULL) / tot_mem;
							bool cooldown_expired = (tctx->cls == CLS_POLLUTER) &&
								(now > tctx->last_quarantine_ns &&
								 (now - tctx->last_quarantine_ns) > QUARANTINE_COOLDOWN_NS);

							/* Fast unlock for extreme polluters whose DRAM fill rate dropped */
							bool phase_unlocked = false;
							if (tctx->cls == CLS_POLLUTER && tctx->fast_polluter && tctx->ewma_ns > 0) {
								if (dram_pct >= 45ULL &&
								    tctx->ewma_dram * 1000000ULL < 20000ULL * tctx->ewma_ns) {
									tctx->low_rate_ccd1_ns += d_ns;
									if (tctx->low_rate_ccd1_ns >= 20000000ULL) {
										phase_unlocked = true;
										ps->fast_unlocks++;
									}
								} else {
									tctx->low_rate_ccd1_ns = 0;
								}
							}

							if (dram_pct >= 45ULL) {
								bool cooldown_ok = (tctx->cls != CLS_POLLUTER) || phase_unlocked || cooldown_expired;
								bool probe_worthy = (tctx->ewma_ns >= PROBE_MIN_SLICE_NS) &&
									(tctx->ewma_dram * 1000000ULL >= PROBE_MIN_DRAM_PER_MS * tctx->ewma_ns);
								/* Require sustained DRAM demand & CCD0 eligibility BEFORE acquiring a probe trial! */
								if (cooldown_ok && probe_worthy && tctx->cls != CLS_VCACHE_PROBE &&
								    tctx->cls != CLS_VCACHE && mask_allows_ccd(tsk, 0) &&
								    now >= tctx->trial_backoff_until_ns) {
									u32 new_gen = 0;
									if (trial_acquire(pid, now, &new_gen)) {
										clear_probe_state(tctx);
										tctx->base_ccd1_dram_pct = dram_pct;
										tctx->base_ccd1_inst = tctx->ewma_inst;
										tctx->base_ccd1_ns   = tctx->ewma_ns;
										tctx->has_ccd1_base  = 1;
										tctx->low_rate_ccd1_ns = 0;
										tctx->fast_polluter = 0;
										tctx->my_trial_gen  = new_gen;
										tctx->trial_backoff_until_ns = 0;
										tctx->cls = CLS_VCACHE_PROBE;
										ps->cls_probe++;
									} else {
										tctx->trial_backoff_until_ns = now + TRIAL_RETRY_BACKOFF_NS;
									}
								}
							} else if (cooldown_expired) {
								/* Former polluter past cooldown with low DRAM share clears cleanly */
								tctx->cls = CLS_UNKNOWN;
								tctx->fast_polluter = 0;
								tctx->low_rate_ccd1_ns = 0;
							}
						} else {
							/* Running on 96 MiB CCD0 with high L3+DRAM demand */
							/* CCD0 excursion breaks any partial CCD1 low-rate accumulation */
							tctx->low_rate_ccd1_ns = 0;

							bool still_mine = false, other_probing = false;
							trial_inspect(pid, tctx->my_trial_gen, now, &still_mine, &other_probing);

							if (tctx->cls == CLS_VCACHE_PROBE && (!still_mine || !mask_allows_ccd(tsk, 0))) {
								trial_release(pid, tctx->my_trial_gen);
								clear_probe_state(tctx);
								tctx->cls = CLS_UNKNOWN;
								ps->trial_revokes++;
							} else if (tctx->cls == CLS_VCACHE && other_probing) {
								/* Protect confirmed V-Cache incumbent from incoming probe noise */
							} else {
								u64 prev_dwell = tctx->ccd0_dwell_ns;
								tctx->ccd0_dwell_ns += d_ns;

								if (prev_dwell < WARMUP_DWELL_NS && tctx->ccd0_dwell_ns >= WARMUP_DWELL_NS) {
									tctx->probe_l3   = d_l3;
									tctx->probe_dram = d_dram;
									tctx->probe_inst = d_inst;
									tctx->probe_ns   = d_ns;
									tctx->warmed     = 1;
								} else {
									tctx->probe_l3   += d_l3;
									tctx->probe_dram += d_dram;
									tctx->probe_inst += d_inst;
									tctx->probe_ns   += d_ns;
								}

								/* Fast-evict extreme streaming polluters (>=30k DRAM/ms, >=75% DRAM) */
								if (!tctx->warmed && tctx->ccd0_dwell_ns >= FAST_POLLUTE_DWELL_NS &&
								    tctx->probe_ns > 0) {
									u64 w_tot = tctx->probe_l3 + tctx->probe_dram;
									if (w_tot > 4000ULL) {
										bool is_fast_poll = (tctx->probe_dram * 100ULL >= w_tot * 75ULL &&
												     tctx->probe_dram * 1000000ULL >= 30000ULL * tctx->probe_ns);
										bool is_fast_vc   = (!is_fast_poll && tctx->probe_l3 * 100ULL >= w_tot * 55ULL);

										if (is_fast_poll || is_fast_vc) {
											bool commit_ok = true;
											if (tctx->cls == CLS_VCACHE_PROBE) {
												commit_ok = trial_commit_release(pid, tctx->my_trial_gen, now);
												if (!commit_ok) {
													clear_probe_state(tctx);
													tctx->cls = CLS_UNKNOWN;
													ps->trial_revokes++;
												}
											}
											if (commit_ok) {
												if (is_fast_poll) {
													if (tctx->cls != CLS_POLLUTER) {
														tctx->cls = CLS_POLLUTER;
														tctx->fast_polluter = 1;
														tctx->low_rate_ccd1_ns = 0;
														tctx->last_quarantine_ns = now;
														ps->cls_polluter++;
													}
												} else {
													if (tctx->cls != CLS_VCACHE) {
														tctx->cls = CLS_VCACHE;
														ps->cls_vcache++;
													}
													touch_vcache_active(ctrl, now);
												}
												clear_probe_state(tctx);
											}
										}
									}
								}

								/* Post-warmup steady-state comparative evaluation */
								if (tctx->warmed && tctx->probe_ns >= PROBE_STEADY_NS) {
									u64 p_tot = tctx->probe_l3 + tctx->probe_dram;
									if (p_tot > 4000ULL) {
										u64 dram_pct_0 = (tctx->probe_dram * 100ULL) / p_tot;
										u64 l3_pct_0   = (tctx->probe_l3 * 100ULL) / p_tot;
										bool is_poll = (dram_pct_0 >= 62ULL &&
												tctx->probe_dram * 1000000ULL >= 1500ULL * tctx->probe_ns);
										bool is_cand = (!is_poll && l3_pct_0 >= 40ULL);

										if (is_poll || is_cand) {
											bool commit_ok = true;
											if (tctx->cls == CLS_VCACHE_PROBE) {
												commit_ok = trial_commit_release(pid, tctx->my_trial_gen, now);
												if (!commit_ok) {
													clear_probe_state(tctx);
													tctx->cls = CLS_UNKNOWN;
													ps->trial_revokes++;
												}
											}
											if (commit_ok) {
												if (is_poll) {
													if (tctx->cls != CLS_POLLUTER) {
														tctx->cls = CLS_POLLUTER;
														tctx->fast_polluter = 0;
														tctx->low_rate_ccd1_ns = 0;
														tctx->last_quarantine_ns = now;
														ps->cls_polluter++;
													}
													clear_probe_state(tctx);
												} else {
													/* Higher-precision 64-ns scaled comparative rate check */
													u64 p_inst_u = (tctx->probe_inst + 32ULL) >> 6;
													u64 b_ns_u   = (tctx->base_ccd1_ns + 32ULL) >> 6;
													u64 b_inst_u = (tctx->base_ccd1_inst + 32ULL) >> 6;
													u64 p_ns_u   = (tctx->probe_ns + 32ULL) >> 6;
													bool gained = !tctx->has_ccd1_base ||
														(tctx->base_ccd1_dram_pct >= dram_pct_0 + 15ULL) ||
														(b_ns_u > 0 && p_ns_u > 0 &&
														 p_inst_u * b_ns_u * 100ULL >= b_inst_u * p_ns_u * 115ULL);
													if (gained) {
														if (tctx->cls != CLS_VCACHE) {
															tctx->cls = CLS_VCACHE;
															ps->cls_vcache++;
														}
														ctrl->vcache_active_last_ns = now;
													} else {
														tctx->cls = CLS_UNKNOWN;
													}
													clear_probe_state(tctx);
													/* Keep warmed steady window for confirmed V-Cache */
													if (tctx->cls == CLS_VCACHE) {
														tctx->warmed = 1;
														tctx->ccd0_dwell_ns = WARMUP_DWELL_NS;
													}
												}
											}
										} else {
											/* Slide warmed window cleanly when inconclusive */
											tctx->ccd0_dwell_ns = WARMUP_DWELL_NS;
											tctx->probe_l3   = 0;
											tctx->probe_dram = 0;
											tctx->probe_inst = 0;
											tctx->probe_ns   = 0;
										}
									} else {
										tctx->ccd0_dwell_ns = WARMUP_DWELL_NS;
										tctx->probe_l3   = 0;
										tctx->probe_dram = 0;
										tctx->probe_inst = 0;
										tctx->probe_ns   = 0;
									}
								}
							}
						}
					}
				}
			}
		} else {
			ps->pmu_errors++;
		}
	}

	if (need_next) {
		snap->l3       = vl3.counter;
		snap->l3_en    = vl3.enabled;
		snap->l3_run   = vl3.running;
		snap->dram     = vd.counter;
		snap->dram_en  = vd.enabled;
		snap->dram_run = vd.running;
		snap->inst     = vi.counter;
		snap->inst_en  = vi.enabled;
		snap->inst_run = vi.running;
		snap->ts_ns    = now;
		snap->pid      = next_pid;
		snap->valid    = 1;
	} else {
		snap->valid    = 0;
	}
}

SEC("tp_btf/sched_switch")
int BPF_PROG(on_sched_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next, unsigned int prev_state)
{
	u32 next_pid = next ? (u32)next->pid : 0;
	sample_pmu_for_task(prev, next, next_pid, false);
	return 0;
}

SEC("fentry/scx_tick")
int BPF_PROG(on_scx_tick)
{
	struct task_struct *cur = bpf_get_current_task_btf();
	if (!cur || cur->pid == 0)
		return 0;
	sample_pmu_for_task(cur, cur, (u32)cur->pid, true);
	return 0;
}

static __always_inline bool is_ccd0_active_vcache(struct ctrl_state *ctrl, u64 now)
{
	if (!ctrl)
		return false;
	u64 last = read_u64_once(&ctrl->vcache_active_last_ns);
	return last != 0 && now > last && (now - last) < VCACHE_ACTIVE_TTL_NS;
}

/* Expire stale routing & invalid probes AT USE before selecting target CCD */
static __always_inline u32 pick_target_ccd(struct task_struct *p, s32 prev_cpu,
					   u64 wake_flags, bool is_wakeup, u64 now,
					   bool *is_quarantined)
{
	*is_quarantined = false;
	if (cfg_pmu_off)
		return is_ccd0(prev_cpu) ? 0 : 1;

	struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL, 0);
	u32 prev_ccd = is_ccd0(prev_cpu) ? 0 : 1;
	bool user_waker = is_wakeup && is_user_waker_ctx();

	if (tctx && tctx->cls != CLS_UNKNOWN) {
		/* Expire stale routing label after ROUTE_STALE_NS without valid PMU samples */
		if (tctx->last_sample_ts_ns == 0 ||
		    (now > tctx->last_sample_ts_ns && (now - tctx->last_sample_ts_ns) > ROUTE_STALE_NS)) {
			struct pcpu_stats *ps = get_pstats();
			if (tctx->cls == CLS_VCACHE_PROBE) {
				trial_release((u32)p->pid, tctx->my_trial_gen);
				if (ps) ps->trial_revokes++;
			}
			reset_classification_state(tctx);
			if (ps) ps->route_expiries++;
		} else if (tctx->cls == CLS_VCACHE_PROBE) {
			/* Validate live lease + CCD0 eligibility BEFORE routing as probe! */
			if (!mask_allows_ccd(p, 0) || !trial_is_valid((u32)p->pid, tctx->my_trial_gen, now)) {
				trial_release((u32)p->pid, tctx->my_trial_gen);
				clear_probe_state(tctx);
				tctx->cls = CLS_UNKNOWN;
				struct pcpu_stats *ps = get_pstats();
				if (ps) ps->trial_revokes++;
			}
		}
	}

	if (!tctx || tctx->cls == CLS_UNKNOWN) {
		if (user_waker || (is_wakeup && (wake_flags & SCX_WAKE_SYNC))) {
			s32 wcpu = bpf_get_smp_processor_id();
			u32 wccd = is_ccd0(wcpu) ? 0 : 1;
			struct pcpu_stats *ps = get_pstats();
			if (ps)
				ps->sync_wake_local++;
			return wccd;
		}
		if (!is_wakeup && tctx && tctx->wake_hint_ts_ns != 0 &&
		    now >= tctx->wake_hint_ts_ns && (now - tctx->wake_hint_ts_ns) <= WAKE_HINT_TTL_NS) {
			u32 hccd = tctx->wake_hint_ccd;
			tctx->wake_hint_ts_ns = 0;
			return hccd;
		}
		return prev_ccd;
	}

	if (tctx->cls == CLS_POLLUTER) {
		*is_quarantined = true;
		return 1;
	}
	if (tctx->cls == CLS_VCACHE || tctx->cls == CLS_VCACHE_PROBE)
		return 0;
	if (tctx->cls == CLS_FREQ) {
		if ((user_waker && is_task_short_burst(tctx)) ||
		    (is_wakeup && (wake_flags & SCX_WAKE_SYNC))) {
			s32 wcpu = bpf_get_smp_processor_id();
			struct pcpu_stats *ps = get_pstats();
			if (ps)
				ps->sync_wake_local++;
			return is_ccd0(wcpu) ? 0 : 1;
		}
		return 1;
	}

	return prev_ccd;
}

/* Try physical cores in CPPC golden-core preference order for a CCD */
static __always_inline s32 find_idle_phys_ordered(struct task_struct *p, u32 ccd,
						  const struct cpumask *smt_mask)
{
	u32 cnt = (ccd == 0) ? cfg_ccd0_phys_cnt : cfg_ccd1_phys_cnt;
	if (cnt > 0) {
		u32 i;
		bpf_for(i, 0, MAX_CCD_PHYS) {
			if (i >= cnt)
				break;
			u32 c = (ccd == 0) ? (u32)cfg_ccd0_phys_order[i] : (u32)cfg_ccd1_phys_order[i];
			if (c < MAX_CPUS && c < cfg_nr_cpus &&
			    bpf_cpumask_test_cpu((s32)c, p->cpus_ptr) &&
			    bpf_cpumask_test_cpu((s32)c, smt_mask) &&
			    scx_bpf_test_and_clear_cpu_idle((s32)c))
				return (s32)c;
		}
		return -1;
	}
	u64 m = (ccd == 0) ? cfg_ccd0_mask : cfg_ccd1_mask;
	s32 c;
	bpf_for(c, 0, MAX_CPUS) {
		if ((u32)c >= cfg_nr_cpus)
			break;
		if ((m & cfg_phys_mask & (1ULL << c)) &&
		    bpf_cpumask_test_cpu(c, p->cpus_ptr) &&
		    bpf_cpumask_test_cpu(c, smt_mask) &&
		    scx_bpf_test_and_clear_cpu_idle(c))
			return c;
	}
	return -1;
}

/* Whole-physical-cores-first across BOTH CCDs before SMT (short sync wakes stay same-LLC!) */
static __always_inline s32 find_idle_cpu(struct task_struct *p, u32 target_ccd, s32 pref_cpu,
					    bool block_spill_to_ccd0, bool prefer_same_llc)
{
	const struct cpumask *smt_mask  = scx_bpf_get_idle_smtmask();
	const struct cpumask *idle_mask = scx_bpf_get_idle_cpumask();
	s32 c, chosen = -1;
	u64 tmask = (target_ccd == 0) ? cfg_ccd0_mask : cfg_ccd1_mask;
	u64 omask = (target_ccd == 0) ? cfg_ccd1_mask : cfg_ccd0_mask;
	u32 other_ccd = (target_ccd == 0) ? 1 : 0;
	bool can_spill = !(block_spill_to_ccd0 && target_ccd == 1);

	/* 1. Preferred CPU if on target CCD & whole physical core idle */
	if (pref_cpu >= 0 && pref_cpu < MAX_CPUS &&
	    ((tmask & (1ULL << (u32)pref_cpu)) != 0) &&
	    bpf_cpumask_test_cpu(pref_cpu, p->cpus_ptr) &&
	    bpf_cpumask_test_cpu(pref_cpu, smt_mask) &&
	    scx_bpf_test_and_clear_cpu_idle(pref_cpu)) {
		chosen = pref_cpu;
		goto out;
	}

	/* 2. Whole idle physical core on target CCD (CPPC golden-core order!) */
	chosen = find_idle_phys_ordered(p, target_ccd, smt_mask);
	if (chosen >= 0)
		goto out;

	/* 2b. Short task-to-task wakes try same-LLC SMT before crossing Infinity Fabric */
	if (prefer_same_llc) {
		bpf_for(c, 0, MAX_CPUS) {
			if ((u32)c >= cfg_nr_cpus)
				break;
			if ((tmask & (1ULL << c)) &&
			    bpf_cpumask_test_cpu(c, p->cpus_ptr) &&
			    bpf_cpumask_test_cpu(c, idle_mask) &&
			    scx_bpf_test_and_clear_cpu_idle((s32)c)) {
				chosen = (s32)c;
				goto out;
			}
		}
	}

	/* 3. Whole idle physical core on OTHER CCD before SMT (CPPC order!) */
	if (can_spill) {
		chosen = find_idle_phys_ordered(p, other_ccd, smt_mask);
		if (chosen >= 0)
			goto out;
	}

	/* 4. Any idle logical CPU on target CCD */
	if (!prefer_same_llc) {
		bpf_for(c, 0, MAX_CPUS) {
			if ((u32)c >= cfg_nr_cpus)
				break;
			if ((tmask & (1ULL << c)) &&
			    bpf_cpumask_test_cpu(c, p->cpus_ptr) &&
			    bpf_cpumask_test_cpu(c, idle_mask) &&
			    scx_bpf_test_and_clear_cpu_idle((s32)c)) {
				chosen = (s32)c;
				goto out;
			}
		}
	}

	/* 5. Any idle logical CPU on other CCD if spill allowed */
	if (can_spill) {
		bpf_for(c, 0, MAX_CPUS) {
			if ((u32)c >= cfg_nr_cpus)
				break;
			if ((omask & (1ULL << c)) &&
			    bpf_cpumask_test_cpu(c, p->cpus_ptr) &&
			    bpf_cpumask_test_cpu(c, idle_mask) &&
			    scx_bpf_test_and_clear_cpu_idle((s32)c)) {
				chosen = (s32)c;
				goto out;
			}
		}
	}

out:
	scx_bpf_put_idle_cpumask(idle_mask);
	scx_bpf_put_idle_cpumask(smt_mask);
	return chosen;
}

/* Unified monotonic vtime computation (lockless READ_ONCE snapshot, zero cross-CCD RMW!) */
static __always_inline u64 compute_vtime(struct task_struct *p, u64 enq_flags, bool is_short_wake)
{
	struct ctrl_state *ctrl = get_ctrl();
	u64 vnow = ctrl ? read_u64_once(&ctrl->vtime_now) : 0;
	u64 vtime = p->scx.dsq_vtime;

	if (is_short_wake) {
		/* Interactive short sleeper gets 2-slice wakeup credit so it beats CPU hogs immediately */
		u64 floor = (vnow > 2ULL * SLICE_NS) ? (vnow - 2ULL * SLICE_NS) : 0;
		return floor;
	}

	if (vtime == 0 || (enq_flags & SCX_ENQ_WAKEUP)) {
		u64 floor = (vnow > SLICE_NS) ? (vnow - SLICE_NS) : 0;
		if (vtime == 0 || vtime < floor)
			vtime = floor;
	}

	/* Cap runaway future lead so cross-CCD migration never stalls behind local work */
	if (vtime > vnow + 4ULL * SLICE_NS)
		vtime = vnow + 4ULL * SLICE_NS;
	return vtime;
}

static __always_inline void advance_vtime_monotonic(struct ctrl_state *ctrl, u64 vt)
{
	if (!ctrl)
		return;
	#pragma unroll
	for (int i = 0; i < 4; i++) {
		u64 cur = read_u64_once(&ctrl->vtime_now);
		if (vt <= cur)
			return;
		if (__sync_val_compare_and_swap(&ctrl->vtime_now, cur, vt) == cur)
			return;
	}
}

SEC("struct_ops/x3d_select_cpu")
s32 BPF_PROG(x3d_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	struct pcpu_stats *ps = get_pstats();
	struct ctrl_state *ctrl = get_ctrl();
	u64 now = bpf_ktime_get_ns();
	bool quar = false;
	u32 target_ccd = pick_target_ccd(p, prev_cpu, wake_flags, true, now, &quar);
	bool block_spill = (!cfg_pmu_off) && quar && is_ccd0_active_vcache(ctrl, now);
	bool prefer_same_llc = false;
	struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL, 0);

	/* L1d-hot zero-IPI same-core handoff when two short-burst user tasks sync-wake on target CCD */
	if (!cfg_pmu_off && !quar && (wake_flags & SCX_WAKE_SYNC) && is_user_waker_ctx()) {
		s32 wcpu = bpf_get_smp_processor_id();
		u32 wccd = is_ccd0(wcpu) ? 0 : 1;
		if (wccd == target_ccd &&
		    bpf_cpumask_test_cpu(wcpu, p->cpus_ptr) &&
		    scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL) == 0 &&
		    is_task_short_burst(tctx)) {
			struct task_struct *cur = bpf_get_current_task_btf();
			struct task_ctx *ctctx = cur ? bpf_task_storage_get(&task_ctxs, cur, NULL, 0) : NULL;
			if (ctctx && ctctx->burst_init && is_task_short_burst(ctctx)) {
				if (tctx)
					tctx->wake_hint_ts_ns = 0;
				scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SLICE_NS, 0);
				if (ps) ps->direct_dispatches++;
				return wcpu;
			}
		}
	}

	if (!cfg_pmu_off && !quar && (is_user_waker_ctx() || (wake_flags & SCX_WAKE_SYNC))) {
		if (!tctx || tctx->cls == CLS_UNKNOWN || is_task_short_burst(tctx))
			prefer_same_llc = true;
	}

	s32 cpu = find_idle_cpu(p, target_ccd, prev_cpu, block_spill, prefer_same_llc);
	if (cpu >= 0) {
		if (tctx)
			tctx->wake_hint_ts_ns = 0;
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SLICE_NS, 0);
		if (ps) ps->direct_dispatches++;
		return cpu;
	}

	/* Preserve wakeup target CCD hint across fallback into x3d_enqueue() */
	if (tctx) {
		tctx->wake_hint_ccd = target_ccd;
		tctx->wake_hint_ts_ns = now;
	}

	if (bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr))
		return prev_cpu;

	bool is_idle = false;
	return scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
}

SEC("struct_ops/x3d_enqueue")
void BPF_PROG(x3d_enqueue, struct task_struct *p, u64 enq_flags)
{
	struct pcpu_stats *ps = get_pstats();
	struct ctrl_state *ctrl = get_ctrl();
	u64 now = bpf_ktime_get_ns();
	s32 prev_cpu = scx_bpf_task_cpu(p);
	u32 cur_ccd = is_ccd0(prev_cpu) ? 0 : 1;

	bool allow0 = mask_allows_ccd(p, 0);
	bool allow1 = mask_allows_ccd(p, 1);

	bool quar = false;
	u32 target_ccd = pick_target_ccd(p, prev_cpu, 0, false, now, &quar);
	if (!allow0 && allow1) {
		target_ccd = 1;
	} else if (allow0 && !allow1) {
		target_ccd = 0;
		quar = false;
	}

	/* SCX_OPS_ENQ_LAST fast-stay when already on target CCD */
	if ((enq_flags & SCX_ENQ_LAST) && target_ccd == cur_ccd &&
	    bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)(u32)prev_cpu, SLICE_NS, enq_flags);
		if (ps) ps->direct_dispatches++;
		return;
	}

	bool block_spill = (!cfg_pmu_off) && quar && is_ccd0_active_vcache(ctrl, now);
	s32 idle_cpu = find_idle_cpu(p, target_ccd, prev_cpu, block_spill, false);
	if (idle_cpu >= 0) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)(u32)idle_cpu, SLICE_NS, enq_flags);
		scx_bpf_kick_cpu(idle_cpu, SCX_KICK_IDLE);
		if (ps) {
			ps->direct_dispatches++;
			if ((is_ccd0(idle_cpu) ? 0U : 1U) != cur_ccd)
				ps->actual_ccd_moves++;
		}
		return;
	}

	/* Unconditional queue-age timestamp independent of PMU sampling! */
	struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL,
						     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (tctx) {
		tctx->enq_ts_ns = now;
		tctx->was_queued = 1;
	}

	bool is_short_wake = (enq_flags & SCX_ENQ_WAKEUP) && !quar && is_task_short_burst(tctx);
	u64 vtime = compute_vtime(p, enq_flags, is_short_wake);
	if (target_ccd == 0) {
		scx_bpf_dsq_insert_vtime(p, DSQ_CCD0, SLICE_NS, vtime, enq_flags);
		if (ps) ps->dsq0_enq++;
	} else if (!cfg_pmu_off && quar) {
		scx_bpf_dsq_insert_vtime(p, DSQ_CCD1_QUAR, SLICE_NS, vtime, enq_flags);
		if (ps) ps->dsq1q_enq++;
	} else {
		scx_bpf_dsq_insert_vtime(p, DSQ_CCD1_NORM, SLICE_NS, vtime, enq_flags);
		if (ps) ps->dsq1n_enq++;
	}

	/* Preempt a running hog on target CCD when a short interactive sleeper wakes under contention */
	if (is_short_wake) {
		s32 kick_cpu = -1;
		if (cur_ccd == target_ccd && bpf_cpumask_test_cpu(prev_cpu, p->cpus_ptr)) {
			kick_cpu = prev_cpu;
		} else {
			u32 cnt = (target_ccd == 0) ? cfg_ccd0_phys_cnt : cfg_ccd1_phys_cnt;
			if (cnt > 0) {
				u32 cand = (target_ccd == 0) ? (u32)cfg_ccd0_phys_order[0] : (u32)cfg_ccd1_phys_order[0];
				if (cand < MAX_CPUS && bpf_cpumask_test_cpu((s32)cand, p->cpus_ptr))
					kick_cpu = (s32)cand;
			}
		}
		if (kick_cpu >= 0)
			scx_bpf_kick_cpu(kick_cpu, SCX_KICK_PREEMPT);
	}
}

/*
 * Scan DSQ via bpf_iter_scx_dsq to move the first CPU-eligible task
 * (optionally requiring wait age > min_age_ns). Eliminates head-of-line blocking
 * by disallowed heads AND eliminates peek-vs-move races!
 */
static __always_inline bool move_first_eligible(u64 dsq_id, s32 cpu, u64 now,
						u64 min_age_ns, bool count_escape,
						struct pcpu_stats *ps)
{
	if (min_age_ns == 0 && scx_bpf_dsq_move_to_local(dsq_id))
		return true;

	struct bpf_iter_scx_dsq it;
	struct task_struct *p;
	bool moved = false;

	if (bpf_iter_scx_dsq_new(&it, dsq_id, 0) == 0) {
		for (int i = 0; i < DSQ_SCAN_LIMIT; i++) {
			p = bpf_iter_scx_dsq_next(&it);
			if (!p)
				break;
			if (!bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
				continue;
			if (min_age_ns > 0) {
				struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL, 0);
				if (!tctx || tctx->enq_ts_ns == 0 || now <= tctx->enq_ts_ns ||
				    (now - tctx->enq_ts_ns) <= min_age_ns)
					continue;
			}
			if (scx_bpf_dsq_move(&it, p, SCX_DSQ_LOCAL, 0)) {
				if (count_escape && ps)
					ps->age_escapes++;
				moved = true;
				break;
			}
		}
	}

	bpf_iter_scx_dsq_destroy(&it);
	return moved;
}

SEC("struct_ops/x3d_dispatch")
void BPF_PROG(x3d_dispatch, s32 cpu, struct task_struct *prev)
{
	struct pcpu_stats *ps = get_pstats();
	struct ctrl_state *ctrl = get_ctrl();
	bool on_ccd0 = is_ccd0(cpu);
	u64 now = bpf_ktime_get_ns();

	if (on_ccd0) {
		if (move_first_eligible(DSQ_CCD0, cpu, now, 0, false, ps))
			return;
		if (cfg_pmu_off) {
			move_first_eligible(DSQ_CCD1_NORM, cpu, now, 0, false, ps);
			return;
		}
		if (!is_ccd0_active_vcache(ctrl, now)) {
			if (move_first_eligible(DSQ_CCD1_NORM, cpu, now, 0, false, ps))
				return;
			move_first_eligible(DSQ_CCD1_QUAR, cpu, now, 0, false, ps);
		} else {
			/* Eligible-waiter bounded 12 ms rescue (immune to HOL blocking!) */
			if (move_first_eligible(DSQ_CCD1_NORM, cpu, now, ESCAPE_WAIT_NS, true, ps))
				return;
			move_first_eligible(DSQ_CCD1_QUAR, cpu, now, ESCAPE_WAIT_NS, true, ps);
		}
	} else {
		/*
		 * Fair CCD1 service — only advance RR counter when BOTH queues have
		 * waiters, and scan past any CPU-disallowed head so eligible waiters always run!
		 */
		s32 n_norm = scx_bpf_dsq_nr_queued(DSQ_CCD1_NORM);
		s32 n_quar = scx_bpf_dsq_nr_queued(DSQ_CCD1_QUAR);
		bool quar_turn = false;

		if (n_norm > 0 && n_quar > 0) {
			u32 zero = 0;
			struct cpu_snap *snap = bpf_map_lookup_elem(&cpu_snaps, &zero);
			if (snap) {
				snap->ccd1_rr++;
				if ((snap->ccd1_rr % 3U) == 0U)
					quar_turn = true;
			}
		} else if (n_quar > 0) {
			quar_turn = true;
		}

		if (quar_turn) {
			if (move_first_eligible(DSQ_CCD1_QUAR, cpu, now, 0, false, ps)) {
				if (ps) ps->quar_fair_dispatches++;
				return;
			}
			if (move_first_eligible(DSQ_CCD1_NORM, cpu, now, 0, false, ps))
				return;
		} else {
			if (move_first_eligible(DSQ_CCD1_NORM, cpu, now, 0, false, ps))
				return;
			if (move_first_eligible(DSQ_CCD1_QUAR, cpu, now, 0, false, ps)) {
				if (ps) ps->quar_fair_dispatches++;
				return;
			}
		}
		move_first_eligible(DSQ_CCD0, cpu, now, 0, false, ps);
	}
}

SEC("struct_ops/x3d_running")
void BPF_PROG(x3d_running, struct task_struct *p)
{
	/* Unconditional service timestamp (100% decoupled from PMU sampling!) */
	struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL,
						     BPF_LOCAL_STORAGE_GET_F_CREATE);
	u64 now = bpf_ktime_get_ns();
	bool from_dsq = false;
	if (tctx) {
		from_dsq = (tctx->was_queued != 0);
		tctx->slice_start_ns = now;
		tctx->enq_ts_ns = 0;
	}

	/* Advance unified DSQ clock ONLY from queued dispatches so idle-CPU hogs cannot skew contended CPUs */
	if (from_dsq) {
		struct ctrl_state *ctrl = get_ctrl();
		advance_vtime_monotonic(ctrl, p->scx.dsq_vtime);
	}
}

SEC("struct_ops/x3d_stopping")
void BPF_PROG(x3d_stopping, struct task_struct *p, bool runnable)
{
	struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL, 0);
	u64 now = bpf_ktime_get_ns();
	u64 used = 0;
	bool from_dsq = false;
	if (tctx) {
		from_dsq = (tctx->was_queued != 0);
		tctx->was_queued = 0;
		if (tctx->slice_start_ns != 0) {
			if (now > tctx->slice_start_ns) {
				used = now - tctx->slice_start_ns;
				if (used > 4ULL * SLICE_NS)
					used = 4ULL * SLICE_NS;
				/* Unconditional burst EWMA decoupled from PMU 40k-inst filter */
				tctx->burst_ewma_ns = ewma_upd(tctx->burst_ewma_ns, used, tctx->burst_init != 0);
				tctx->burst_init = 1;
			}
			tctx->slice_start_ns = 0;
		}
	}

	u32 weight = p->scx.weight;
	if (weight == 0)
		weight = 100;
	u64 delta = (used * 100ULL) / weight;

	if (from_dsq) {
		p->scx.dsq_vtime += delta;
	} else {
		/* Lockless snapshot read: eliminates cross-CCD LOCK RMW on every direct-dispatch switch! */
		struct ctrl_state *ctrl = get_ctrl();
		u64 vnow = ctrl ? read_u64_once(&ctrl->vtime_now) : 0;
		p->scx.dsq_vtime = vnow + delta;
	}
}

SEC("struct_ops/x3d_tick")
void BPF_PROG(x3d_tick, struct task_struct *p)
{
	if (cfg_pmu_off || p->nr_cpus_allowed <= 1)
		return;

	s32 cpu = bpf_get_smp_processor_id();
	u32 cur_ccd = is_ccd0(cpu) ? 0 : 1;
	u64 now = bpf_ktime_get_ns();
	bool quar = false;
	u32 target_ccd = pick_target_ccd(p, cpu, 0, false, now, &quar);

	if (target_ccd != cur_ccd && mask_allows_ccd(p, target_ccd)) {
		struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL, 0);
		if (tctx) {
			if (tctx->last_tick_mig_ns != 0 && now > tctx->last_tick_mig_ns &&
			    (now - tctx->last_tick_mig_ns) < TICK_MIG_BACKOFF_NS)
				return;
			tctx->last_tick_mig_ns = now;
		}
		p->scx.slice = 0;
		struct pcpu_stats *ps = get_pstats();
		if (ps)
			ps->tick_mig_reqs++;
	}
}

/* Immediately revoke probe lease if affinity changes to exclude CCD0 */
SEC("struct_ops/x3d_set_cpumask")
void BPF_PROG(x3d_set_cpumask, struct task_struct *p, const struct cpumask *cpumask)
{
	if (!p || !cpumask)
		return;
	struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL, 0);
	if (tctx && tctx->cls == CLS_VCACHE_PROBE && !cpumask_allows_ccd(cpumask, 0)) {
		trial_release((u32)p->pid, tctx->my_trial_gen);
		clear_probe_state(tctx);
		tctx->cls = CLS_UNKNOWN;
		struct pcpu_stats *ps = get_pstats();
		if (ps)
			ps->trial_revokes++;
	}
}

/* Pre-allocate task storage unconditionally for every task in all arms */
SEC("struct_ops.s/x3d_init_task")
s32 BPF_PROG(x3d_init_task, struct task_struct *p, struct scx_init_task_args *args)
{
	if (!bpf_task_storage_get(&task_ctxs, p, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE))
		return -12; /* -ENOMEM */
	return 0;
}

SEC("struct_ops/x3d_exit_task")
void BPF_PROG(x3d_exit_task, struct task_struct *p, struct scx_exit_task_args *args)
{
	if (!p)
		return;
	struct task_ctx *tctx = bpf_task_storage_get(&task_ctxs, p, NULL, 0);
	if (tctx && tctx->my_trial_gen != 0) {
		trial_release((u32)p->pid, tctx->my_trial_gen);
		tctx->my_trial_gen = 0;
	}
}

SEC("struct_ops/x3d_exit")
void BPF_PROG(x3d_exit, struct scx_exit_info *ei)
{
	struct ctrl_state *ctrl = get_ctrl();
	if (ctrl && ei) {
		ctrl->exit_kind = (s32)ei->kind;
		ctrl->exit_code = ei->exit_code;
		ctrl->exit_fired = 1;
	}
}

SEC("struct_ops.s/x3d_init")
s32 BPF_PROG(x3d_init)
{
	s32 err = scx_bpf_create_dsq(DSQ_CCD0, -1);
	if (err) return err;
	err = scx_bpf_create_dsq(DSQ_CCD1_NORM, -1);
	if (err) return err;
	return scx_bpf_create_dsq(DSQ_CCD1_QUAR, -1);
}

SEC(".struct_ops.link")
struct sched_ext_ops x3d_vcache_ops = {
	.select_cpu  = (void *)x3d_select_cpu,
	.enqueue     = (void *)x3d_enqueue,
	.dispatch    = (void *)x3d_dispatch,
	.running     = (void *)x3d_running,
	.stopping    = (void *)x3d_stopping,
	.tick        = (void *)x3d_tick,
	.set_cpumask = (void *)x3d_set_cpumask,
	.init_task   = (void *)x3d_init_task,
	.exit_task   = (void *)x3d_exit_task,
	.init        = (void *)x3d_init,
	.exit        = (void *)x3d_exit,
	.flags       = SCX_OPS_KEEP_BUILTIN_IDLE | SCX_OPS_ENQ_LAST,
	.name        = "x3d_vcache_rs",
};
