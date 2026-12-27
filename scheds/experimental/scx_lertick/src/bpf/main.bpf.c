/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2026 Hungyu Lin <dennylin0707@gmail.com>
 *
 * scx_lertick: weighted vtime scheduling with a learned wakeup CPU.
 *
 * The base is weighted vtime with one fixed slice. Each run is charged to
 * the task's position, its time scaled by the inverse of the task's
 * weight, up to the time the task can have run (see charge()). A task
 * waits with its position rounded down to a whole slice as its key (see
 * key_budget()): a DSQ keeps the tasks of one key in their order of
 * arrival, so a run a few microseconds longer than the rest does not cost
 * a round unless it takes the position across a slice boundary. A new
 * task's first key is not rounded (see first_key()), and a task put back
 * after a run more than 8 slices past its list's progress may have part of
 * its lead taken off its key (see put_back_key()). The usage itself is
 * never cut. At a dispatch the task that ran, if it can still run, is
 * keyed the same way, as if it had been queued again with key_budget()'s
 * key. It runs on with a new slice if a scan finds no head and leaves no
 * queue out, or if the head it picked is later than that key; when the
 * dispatch retries, it sets the task's slice to 1 ns and requests
 * preemption (see lertick_dispatch()).
 *
 * Tasks that may run on every CPU wait on the preferred DSQ of the CPU
 * they are queued on, which every CPU checks. A task bound to one CPU
 * waits on that CPU's DSQ, which only that CPU checks. Any other task
 * waits on the DSQ of its CPU list, one per list (see list_of()), which
 * the CPUs of that list check. So every CPU may take the head of each DSQ
 * it checks, and a dispatch compares heads only, kernel threads among
 * them, in the order of the keys it read and could trust; on its last try
 * a head it could not trust is left out (see earliest_queue()), and an
 * earlier task may then wait behind a later one.
 *
 * On a synchronous wakeup ops.select_cpu() suggests either the CPU
 * handling the wakeup or an idle CPU (see lertick_select_cpu()). By
 * default it predicts, from the waker's voluntary context switches,
 * whether the waker goes on running, and looks for an idle CPU only then;
 * the choice can be fixed instead, to compare it with the learned one.
 * The suggestion enters no key and no charge: every task still goes
 * through ops.enqueue() and the queues above.
 */
#include <scx/common.bpf.h>
#include <bpf_atomic.h>
#include "intf.h"

char _license[] SEC("license") = "GPL";

/* Set by user space before load. */
const volatile u64 slice_ns	 = NSEC_PER_MSEC;
const volatile u32 select_mode	 = LERTICK_SELECT_LEARN;
/* nr_cpu_ids, as user space sized the per-CPU tables (see lertick_init()) */
const volatile u32 nr_cpu_slots	 = 0;

/* Each CPU counts in its own slot, so the counters share no cache line. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, u64);
	__uint(max_entries, LERTICK_NR_STATS);
} stats SEC(".maps");

static __always_inline void stat_inc(u32 idx)
{
	u64 *cnt = bpf_map_lookup_elem(&stats, &idx);

	if (cnt)
		(*cnt)++;
}

UEI_DEFINE(uei);

/*
 * Two queues per CPU and one per CPU list. One CPU queue is for tasks bound
 * to that CPU, which only it reads. The other prefers that CPU for movable
 * work, which must still be visible to every CPU that can run it. A list
 * DSQ holds the tasks allowed on exactly its CPUs, more than one and not
 * all, whatever CPU they are on (see list_of()), which the CPUs of the list
 * read. Each kind has its own upper 32 bits above the CPU or list ID, so
 * that no two meet at any CPU ID, nor meet a built-in DSQ (bit 63).
 */
#define CPU_DSQ(cpu) ((1ULL << 32) | (u32)(cpu))
#define PREFERRED_DSQ(cpu) ((2ULL << 32) | (u32)(cpu))
#define LIST_DSQ(list) ((5ULL << 32) | (u32)(list))

/*
 * Weights count from WEIGHT_MIN to WEIGHT_MAX: nice -6 to 6 (weights 381 to
 * 27) keep their ratios, and heavier and lighter tasks count as about nice
 * -6 and 6.
 */
#define WEIGHT_MIN 25
#define WEIGHT_MAX 400

/*
 * The wakeup CPU choice (see lertick_select_cpu()): a waker's record of
 * whether its voluntary switch count stayed the same between its eligible
 * synchronous wakeups, kept in two groups by the outcome it saw last.
 */
#define SEL_ORDER 1
#define SEL_MASK ((1U << SEL_ORDER) - 1)

/* Only the thread as current updates this part of its own storage. */
struct sel_learn {
	u64 count;
	s8  votes[1 << SEL_ORDER];
	u8  group, known, seen, valid;
};

struct task_ctx {
	bool running;
	bool unrun; /* queued, not run since: queued again, keeps its vtime */
	u64  run_start; /* sum_exec_runtime the current run is charged from */
	u64  charged_ts; /* time the current run is charged up to (charge()) */
	u64  pause_ts; /* time its CPU began a dispatch for it, or 0 */
	u64  pos; /* where it queues from: its usage, kept near its list */
	u64  usage; /* its weighted run charged so far, ns */
	u64  join_prog; /* its list's progress as it joined that list */
	u64  join_usage; /* its usage then */
	u64  round_usage; /* its usage as its round began (put_back_key()) */
	u32  frac; /* the part of a ns of the last charge, in 1/256 ns */
	u32  w; /* the weight its runs are charged at (see charge()) */
	u32  list; /* the CPU list its position and key are kept in */
	u8   state; /* TASK_NEW, TASK_FRESH or TASK_IN */
	/* as a waker, its record for the wakeup CPU (see sel_predict()) */
	struct sel_learn sl;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctx_stor SEC(".maps");

/*
 * Where a task stands with this scheduler. A new task storage is zeroed:
 * TASK_NEW until its first ops.enable(). TASK_FRESH: enabled, not yet
 * queued or run, keyed at its first queueing (see first_key()). TASK_IN:
 * queued or run since, in sched_ext or out of it.
 */
enum {
	TASK_NEW,
	TASK_FRESH,
	TASK_IN,
};

static struct task_ctx *task_ctx(struct task_struct *p)
{
	return bpf_task_storage_get(&task_ctx_stor, p, 0, 0);
}

/*
 * The head earliest_queue() last found on this CPU: its key as queued,
 * which bounds the move of its DSQ's head (move_found()), and as this CPU
 * compares it (see list_shift()). Per CPU, so that dispatching CPUs do not
 * write one cache line.
 */
struct found_key {
	u64 raw;
	u64 cmp;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct found_key);
} found_vtime SEC(".maps");

/*
 * smp_rmb() of bpf_atomic.h, the result of its atomic kept: clang before 20
 * turns an atomic whose result is unused into one without fetch, which the
 * arm64 JIT emits as STSET, no barrier; with fetch it is LDSETAL, fully
 * ordered. A compiler barrier on x86.
 */
static __always_inline void read_barrier(void)
{
	if (!CONFIG_X86_64) {
		volatile u64 v = 0;

		v = __sync_fetch_and_or(&v, 0);
	} else {
		barrier();
	}
}

/*
 * CPU lists. A task waits with an ID for the CPUs it may run on: 0 none, 1
 * to LIST_SLOTS a list of more than one CPU and not all, LIST_ALL every
 * possible CPU, and LIST_ONE + c CPU c alone (a bound task, one whose
 * migration is disabled, or one waiting alone; see list_of()). Each of the
 * LIST_SLOTS IDs has a DSQ, made in ops.init() on any machine, which the
 * CPUs of the list read once it is published (see list_find()). Tasks of
 * one list never wait apart, as they would take turns by DSQ on ties, not
 * by vtime alone, and tasks of different lists never wait together, as a
 * head one CPU may not run would hold back the tasks behind it that it may
 * (see earliest_allowed()).
 *
 * A list's ID is the slot it is first published in, looked for from the low
 * byte of its mask and told apart by the whole mask: on up to 8 CPUs every
 * list of more than one CPU and not all (246 on 8) gets its mask as its ID.
 * An ID is never reused while the scheduler runs, its DSQ empty or not, nor
 * are its shifts and raises (see list_shift()). A CPU's visible[] (see
 * struct cpu_state) has bit j set once list j, holding that CPU, is
 * published; a dispatch checks only the DSQs of those lists.
 */
#define LIST_SLOTS 254
#define LIST_ALL 255
#define LIST_ONE 256
#define LIST_WORDS ((LIST_ALL + 1) / 64)

/* The possible CPUs, counted in ops.init() (see all_possible()) */
static u32 nr_possible;

/*
 * The index of the one bit set in @low: a de Bruijn multiply and a table,
 * no branch. With a test per bit of the index, the verifier walked the
 * list scan's loop once per outcome of each test and took dispatch past
 * its million instructions.
 */
static const u8 bit_index_of[64] = {
	0,  1,  48, 2,  57, 49, 28, 3,	61, 58, 50, 42, 38, 29, 17, 4,
	62, 55, 59, 36, 53, 51, 43, 22, 45, 39, 33, 30, 24, 18, 12, 5,
	63, 47, 56, 27, 60, 41, 37, 16, 54, 35, 52, 21, 44, 32, 23, 11,
	46, 26, 40, 15, 34, 20, 31, 10, 25, 14, 19, 9,	13, 8,	7,  6,
};

static __always_inline u32 bit_index(u64 low)
{
	return bit_index_of[(low * 0x03f79d71b4cb0a89ULL) >> 58];
}

/*
 * The queue key. A task queued from position X waits with the key X
 * rounded down to a whole slice: tasks whose positions fall in the same
 * slice keep their order of arrival, as a vtime DSQ orders equal keys
 * (between DSQs, see earliest_queue()), and one a slice or more past
 * another waits behind it, but for a put back that shortens a long lead
 * (see put_back_key()). The position is raised to L behind its list's
 * progress first (see list_progress()), so that a task that sat out does
 * not come back with an unbounded lead. The key is only an order; the
 * position keeps every charge. L is 16 slices.
 */
#define KEY_L_SLICES 16

/*
 * Each CPU's progress, H: the largest key, as that CPU compares keys, of a
 * task that started there, ran on past a slice end or was charged there,
 * less the part of the task's first slice of usage it has not used (see
 * debit_left()), or as far as a charge took the first slice the task ran in
 * its list, from where it joined that list (see charge()). Only that CPU's
 * running() and dispatch, and charges of a task running there, write it,
 * under its run queue lock, with a plain store; it is on a cache line
 * of its own, which the enqueues of the tasks that may run there read. It
 * starts at the time of ops.init(), not 0: the queue scans read a vtime of
 * 0 as no task.
 *
 * A CPU compares a key K of list m as K - z[m]: z shifts a list's whole
 * queue, as that CPU sees it, by what its other CPUs went ahead of it (see
 * list_shift()). The order within a list never changes. Only that CPU's
 * dispatch writes its z[], and only upward.
 */
/*
 * raised[]: the lists whose shift the CPU raised at its present progress:
 * a list's shift on a CPU rises at most once while that CPU's progress
 * stays the same (see list_shift()). A word of lists, as in visible[], with
 * the progress its bits were set at; a word set at an earlier progress
 * holds none now, so nothing is cleared as the progress moves. Only that
 * CPU's dispatch reads and writes it.
 *
 * All of one CPU is one element of cpu_states, by CPU ID, which user space
 * sizes to nr_cpu_ids before load: a CPU's H, z[] and visible[] take one
 * lookup. The array is mmapable, so it starts on a page; each element, and
 * h, raised[] with visible[], and z[] in it, start on a cache line.
 */
struct shift_word {
	u64 h;	   /* the CPU's progress as these bits were set */
	u64 lists; /* the lists of the word raised at that progress */
};

struct cpu_state {
	u64		  h; /* its progress, H */
	u64		  pad[7];
	struct shift_word raised[LIST_WORDS];
	u64		  visible[LIST_WORDS]; /* the published lists with it */
	u64		  pad2[4];
	u64		  z[LIST_ALL + 1]; /* the lists' shifts, by list ID */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, u32);
	__type(value, struct cpu_state);
	__uint(max_entries, 1);
} cpu_states SEC(".maps");

static __always_inline struct cpu_state *cpu_state(s32 cpu)
{
	u32 c = cpu;

	return bpf_map_lookup_elem(&cpu_states, &c);
}

/*
 * The lists published so far, by ID. A slot goes from free to claimed by
 * one CPU (one compare-and-swap) to live, and once live never back. Its
 * mask is a copy of the list's, put in the slot, and the list's bit is set
 * in visible[] of each of its CPUs, all before the slot goes live with a
 * fully ordered compare-and-swap; the mask then never changes, and is
 * freed with the map as the scheduler ends.
 */
#define SLOT_FREE 0
#define SLOT_CLAIMED 1
#define SLOT_LIVE 2

struct list_slot {
	u32			   state;
	u32			   pad;
	struct bpf_cpumask __kptr *mask;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, u32);
	__type(value, struct list_slot);
	__uint(max_entries, LIST_SLOTS + 1);
} list_slots SEC(".maps");

/* Enqueues of a task that waited alone, its list not had (see list_of()) */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, u64);
	__uint(max_entries, 1);
} list_alone SEC(".maps");

static __always_inline void alone_inc(void)
{
	u32 zero = 0;
	u64 *cnt = bpf_map_lookup_elem(&list_alone, &zero);

	if (cnt)
		(*cnt)++;
}

/*
 * Publish @p's CPUs as list @id in slot @s, which this CPU just claimed:
 * the mask copied and put in the slot, the list's bit set in visible[] of
 * each of its CPUs, then the slot live. False, the slot freed again, if no
 * mask could be had.
 */
static __always_inline bool list_publish(struct list_slot *s, u32 id,
					 const struct task_struct *p)
{
	u32 c, n = scx_bpf_nr_cpu_ids();
	struct bpf_cpumask *m;
	struct cpu_state *st;

	m = bpf_cpumask_create();
	if (!m) {
		WRITE_ONCE(s->state, SLOT_FREE);
		return false;
	}
	bpf_cpumask_copy(m, p->cpus_ptr);
	m = bpf_kptr_xchg(&s->mask, m);
	if (m)
		bpf_cpumask_release(m);
	bpf_for(c, 0, n) {
		if (!bpf_cpumask_test_cpu(c, p->cpus_ptr))
			continue;
		st = cpu_state(c);
		if (st)
			__sync_fetch_and_or(&st->visible[(id / 64) &
							 (LIST_WORDS - 1)],
					    1ULL << (id % 64));
	}
	__sync_val_compare_and_swap(&s->state, SLOT_CLAIMED, SLOT_LIVE);
	return true;
}

/*
 * Live slot @s: 1 if it holds exactly @want, 0 if another list, -1 if its
 * mask is not seen. No explicit RCU section: list_find() runs only in
 * programs that cannot sleep (ops.enqueue(), ops.dispatch() and
 * ops.enable()), which the verifier takes as within one already, so the
 * mask loaded from the slot and @want stay RCU pointers; an explicit
 * unlock here made @want untrusted for the next slot's compare. RCU only
 * keeps the mask alive; the order of the reads is list_find()'s barrier.
 */
static __always_inline int slot_holds(struct list_slot *s,
				      const struct cpumask *want)
{
	struct bpf_cpumask *m = s->mask;

	if (!m)
		return -1;
	return bpf_cpumask_equal(cast_mask(m), want) ? 1 : 0;
}

/*
 * The ID of @p's list of more than one CPU and not all: the live slot
 * holding its whole mask, looked for from the slot its mask's low byte
 * names (a byte of 0 or 255: slot 1), each slot in turn. With @claim, a
 * free slot met first is claimed and the list published there (see
 * list_publish()): a list is published once, in the first slot of its
 * order not holding another, as a live slot is never freed: only a slot
 * known to hold another list is passed. 0 for a task that waits alone
 * this time: no slot holds the list and @claim is 0, a slot met is being
 * published by another CPU (perhaps with this list) or is live with its
 * mask not seen, the claim or the mask could not be had, or every slot
 * holds another list. It takes no lock of its own, and nothing waits.
 * Once a slot is seen live, a barrier orders the reads of its mask and of
 * the list's visible[] bits after that.
 */
__noinline u32 list_find(struct task_struct *p __arg_trusted, u32 claim)
{
	const struct cpumask *want;
	struct list_slot *s;
	u32 i, id, start, st;
	int eq;

	if (!p)
		return 0;
	want  = p->cpus_ptr;
	start = want->bits[0] & 0xff;
	if (!start || start > LIST_SLOTS)
		start = 1;
	bpf_for(i, 0, LIST_SLOTS) {
		id = start + i;
		if (id > LIST_SLOTS)
			id -= LIST_SLOTS;
		s = bpf_map_lookup_elem(&list_slots, &id);
		if (!s)
			return 0;
		st = READ_ONCE(s->state);
		if (st == SLOT_FREE) {
			if (!claim)
				return 0;
			if (__sync_val_compare_and_swap(&s->state, SLOT_FREE,
							SLOT_CLAIMED) !=
			    SLOT_FREE)
				return 0;
			return list_publish(s, id, p) ? id : 0;
		}
		if (st != SLOT_LIVE)
			return 0;
		read_barrier();
		eq = slot_holds(s, want);
		if (eq < 0)
			return 0;
		if (eq)
			return id;
	}
	return 0;
}

/*
 * The CPU a task that waits alone (see list_of()) waits for at its real
 * queueing: @cpu if @p may run there and it is online, else an allowed CPU
 * online; -1 if none is.
 */
static __always_inline s32 serve_cpu(const struct task_struct *p, s32 cpu)
{
	const struct cpumask *online;
	u32 c;

	online = scx_bpf_get_online_cpumask();
	if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr) &&
	    bpf_cpumask_test_cpu(cpu, online))
		c = cpu;
	else
		c = bpf_cpumask_any_and_distribute(p->cpus_ptr, online);
	scx_bpf_put_cpumask(online);
	return c < scx_bpf_nr_cpu_ids() ? (s32)c : -1;
}

/*
 * Whether @p, allowed on at least as many CPUs as are possible, may run on
 * every possible CPU: so with no hole in the CPU IDs; with holes its mask
 * is compared, as a kernel thread's may hold CPUs that are not possible.
 */
static __always_inline bool all_possible(const struct task_struct *p)
{
	const struct cpumask *possible;
	bool all;

	if (nr_possible == scx_bpf_nr_cpu_ids())
		return true;
	possible = scx_bpf_get_possible_cpumask();
	all	 = bpf_cpumask_subset(possible, p->cpus_ptr);
	scx_bpf_put_cpumask(possible);
	return all;
}

/*
 * The CPU list @p waits with, as an ID: CPU @cpu alone for a bound task or
 * one whose migration is disabled, LIST_ALL for one allowed on every
 * possible CPU, else its own list's (see list_find()), published first
 * with @claim. A task whose list is not had waits alone (*@alone), as a
 * task bound to one CPU, in that CPU's queue order and with its keys; its
 * other CPUs cannot take it meanwhile, and may sit idle. Returned as @cpu
 * alone: lertick_enqueue() then puts it on an allowed CPU online (see
 * serve_cpu()); ops.enable() and dispatch's trial for @prev keep @cpu, the
 * CPU it is on, and report nothing. Its next queueing looks again.
 */
static __always_inline u32 list_of(struct task_struct *p, s32 cpu,
				   bool claim, bool *alone)
{
	u32 id;

	*alone = false;
	if (p->nr_cpus_allowed == 1 || is_migration_disabled(p))
		return LIST_ONE + (u32)cpu;
	if (p->nr_cpus_allowed >= nr_possible && all_possible(p))
		return LIST_ALL;
	id = list_find(p, claim);
	if (id)
		return id;
	*alone = true;
	return LIST_ONE + (u32)cpu;
}

#define KEY_D_SLICES 16

/* A task's key worked out, and the position committing it writes. */
struct key_budget {
	u64 x1; /* its position, raised to L behind the progress */
	u64 k;	/* the key */
	u64 r;	/* the list's progress it was worked out at */
	u32 list;
};

/*
 * @id as an index of z[] (its 256 slots, LIST_ALL + 1): the mask kept
 * past the callers' range tests, which let the compiler drop it while the
 * verifier, reading the value back from the stack, did not see the range.
 * Only for z[]: never for a CPU ID or a task's list.
 */
static __always_inline u32 shift_index(u32 id)
{
	barrier_var(id);
	return id & LIST_ALL;
}

/* @list's shift in @st, its CPU's state; 0 for none or one CPU. */
static __always_inline u64 list_zs(const struct cpu_state *st, u32 list)
{
	if (!list || list >= LIST_ONE)
		return 0;
	return READ_ONCE(st->z[shift_index(list)]);
}

/* @list's shift as @cpu sees it; 0 for one CPU. */
static __always_inline u64 list_z(u32 list, s32 cpu)
{
	struct cpu_state *st = cpu_state(cpu);

	return st ? list_zs(st, list) : 0;
}

/* Whether CPU @c, whose state is @st, is in @list. */
static __always_inline bool list_has(const struct cpu_state *st, u32 list,
				     u32 c)
{
	if (list >= LIST_ONE)
		return list - LIST_ONE == c;
	if (list == LIST_ALL)
		return true;
	/*
	 * Past the two returns the compiler knows @list is below LIST_ALL and
	 * may drop the mask on visible[]'s index, which the verifier then
	 * reads back from the stack unbounded: the barrier keeps the mask.
	 */
	barrier_var(list);
	return READ_ONCE(st->visible[(list / 64) & (LIST_WORDS - 1)]) &
	       (1ULL << (list % 64));
}

/*
 * The progress a list's positions are kept near: the furthest of its CPUs,
 * each in the list's terms, H + z. One CPU alone is read directly. A CPU
 * of the list that never ran keeps the progress of ops.init(), behind any
 * that did. A global function, verified once on its own: inlined at each
 * of dispatch's queue scans, its CPU loop took dispatch past the
 * verifier's million instructions.
 */
__noinline u64 list_progress(u32 list)
{
	u32 c, n = scx_bpf_nr_cpu_ids();
	struct cpu_state *st;
	u64 r = 0, v;

	stat_inc(LERTICK_STAT_PROGRESS_READS);
	if (list >= LIST_ONE) {
		st = cpu_state(list - LIST_ONE);
		return st ? READ_ONCE(st->h) : 0;
	}
	bpf_for(c, 0, n) {
		st = cpu_state(c);
		if (!st || !list_has(st, list, c))
			continue;
		v = READ_ONCE(st->h) + list_zs(st, list);
		if (!r || time_after(v, r))
			r = v;
	}
	return r;
}

/* Two lists' progress, read together (see lists_progress()). */
struct list_pair {
	u64 from; /* the list a task leaves */
	u64 to;	  /* the list it joins */
};

/*
 * The progress of @from and of @to (see list_progress()), each CPU of
 * either read once and counted in each list with that list's shift. Read
 * apart, a CPU of both could move between the two reads, and a task's lead
 * on @from would be taken at one time and put on @to's progress at another.
 *
 * The CPUs only one list has are read first, then those both have. Where
 * one list holds the other, both stay level and neither is shifted (Z 0
 * on every CPU), the CPUs both have are read last, and as progress only
 * moves up, their furthest is at least any CPU read before: both lists
 * come out at it. In CPU order, a CPU of both read before another went
 * ahead would put that lead in one list only. A CPU both have, shifted
 * differently in each, can still do so; that is left as it is. A read
 * barrier keeps the two groups in order on arm64; it orders these reads,
 * not other CPUs' writes.
 *
 * Global, as list_progress() is; the verifier takes @rp as possibly NULL.
 */
__noinline int lists_progress(u32 from, u32 to, struct list_pair *rp)
{
	u32 j, c, n = scx_bpf_nr_cpu_ids();
	bool in_f, in_t, only = false, fenced = false;
	struct cpu_state *st;
	u64 rf = 0, rt = 0, h, v;

	if (!rp)
		return 0;
	stat_inc(LERTICK_STAT_PROGRESS_READS);
	bpf_for(j, 0, 2 * n) {
		c  = j < n ? j : j - n;
		st = cpu_state(c);
		if (!st)
			continue;
		in_f = list_has(st, from, c);
		in_t = list_has(st, to, c);
		if (!in_f && !in_t)
			continue;
		if (j < n) {
			if (in_f && in_t)
				continue;
			only = true;
		} else {
			if (!in_f || !in_t)
				continue;
			if (only && !fenced) {
				read_barrier();
				fenced = true;
			}
		}
		h = READ_ONCE(st->h);
		if (in_f) {
			v = h + list_zs(st, from);
			if (!rf || time_after(v, rf))
				rf = v;
		}
		if (in_t) {
			v = h + list_zs(st, to);
			if (!rt || time_after(v, rt))
				rt = v;
		}
	}
	rp->from = rf;
	rp->to	 = rt;
	return 0;
}

/* @cpu ran a task whose key it compared as @e: its progress moves up. */
static __always_inline void progress_raise(s32 cpu, u64 e)
{
	struct cpu_state *st = cpu_state(cpu);

	if (st && time_after(e, st->h))
		WRITE_ONCE(st->h, e);
}

/*
 * The part of a task's first slice of usage not yet used: the slice less
 * its usage, down to 0. A new task is keyed a slice past its list's
 * progress; its CPU's progress moves to its key less this, so as far as
 * it has run (see lertick_enable()). Past a slice of usage it is 0.
 */
static __always_inline u64 debit_left(const struct task_ctx *tctx)
{
	return tctx->usage < slice_ns ? slice_ns - tctx->usage : 0;
}

/*
 * Note where @tctx joins its list: @r, the list's progress now, and its
 * usage. Set as a new task is enabled, at its first queueing and at each
 * change of its list; read by charge().
 */
static __always_inline void note_join(struct task_ctx *tctx, u64 r)
{
	tctx->join_prog	 = r;
	tctx->join_usage = tctx->usage;
}

/* @cpu's progress (see progress_raise()). */
static __always_inline u64 progress_of(s32 cpu)
{
	struct cpu_state *st = cpu_state(cpu);

	return st ? READ_ONCE(st->h) : 0;
}

/*
 * list_shift() past its test of the list: the shift of @list as @cpu sees
 * it, read once, and with @whole raised first when due. A global
 * function, verified once on its own rather than in every scan that
 * weighs a list, the read included.
 */
__noinline u64 shared_shift(u32 list, s32 cpu, u64 f, bool whole)
{
	struct cpu_state *st = cpu_state(cpu);
	u32 l = shift_index(list);
	struct shift_word *w;
	u64 z, h, top, r, bit;
	s64 nz;

	if (!st)
		return 0;
	z = READ_ONCE(st->z[l]);
	if (!whole)
		return z;
	h = READ_ONCE(st->h);
	if (!time_after(f - z, h + KEY_D_SLICES * slice_ns))
		return z;
	w   = &st->raised[(l / 64) & (LIST_WORDS - 1)];
	bit = 1ULL << (l % 64);
	if (w->h == h && (w->lists & bit))
		return z;
	r   = list_progress(list) - KEY_L_SLICES * slice_ns;
	top = time_before(f, r) ? f : r;
	nz  = (s64)(top - h) - (s64)(KEY_D_SLICES * slice_ns);
	if (nz > (s64)z) {
		z = (u64)nz;
		WRITE_ONCE(st->z[l], z);
		if (w->h != h) {
			w->h	 = h;
			w->lists = 0;
		}
		w->lists |= bit;
		stat_inc(LERTICK_STAT_SHIFTS);
	}
	return z;
}

/*
 * The shift of @list as @cpu sees it, its earliest key known here being
 * @f (its head's, or @prev's if earlier): when @f, shifted, is more than
 * D past this CPU's progress, the list's queue moves down by what its
 * furthest CPU went ahead, at most to L behind that CPU, so that the list
 * comes back to D past this CPU and no nearer. Not by @f alone: a task
 * that only ran more than the others would lose what it ran. Lists of one
 * CPU never shift.
 *
 * The shift rises at most once while this CPU's progress stays the same
 * (see raised[]). A task keyed from an earlier progress of the list, and
 * queued only once a scan here has raised the shift past that progress,
 * comes in early by what the list went ahead since. With the shift raised
 * again and again while this CPU's progress stays put, such tasks could go
 * one after another before a task waiting here. Once this CPU's progress
 * moves, the shift can rise again. A raise counts even when the scan then
 * takes another task, or its move fails.
 *
 * With @whole false the shift is only read, not raised: a list not read
 * whole compares its heads at the shift it has (see weigh_head()).
 */
static __always_inline u64 list_shift(u32 list, s32 cpu, u64 f, bool whole)
{
	if (!list || list >= LIST_ONE)
		return 0;
	return shared_shift(list, cpu, f, whole);
}

/*
 * @tctx's position in @list's terms, and @list's progress in @r: in
 * another list than its own, it keeps its lead on its own list's progress,
 * at most L behind, on @list's, both lists read in one pass (see
 * lists_progress()). Nothing of @tctx is written.
 */
static __always_inline u64 pos_in(const struct task_ctx *tctx, u32 list,
				  u64 *r)
{
	struct list_pair rp = {};
	s64 d;

	if (!tctx->list || tctx->list == list) {
		*r = list_progress(list);
		return tctx->pos;
	}
	lists_progress(tctx->list, list, &rp);
	d = (s64)(tctx->pos - rp.from);
	if (d < -(s64)(KEY_L_SLICES * slice_ns))
		d = -(s64)(KEY_L_SLICES * slice_ns);
	*r = rp.to;
	return rp.to + d;
}

/*
 * @tctx's CPU list changed to @list: its position moves to the new list's
 * terms (see pos_in()). The key is then worked out afresh; the task is off
 * its old DSQ and goes to another, so queue scans still see each DSQ's key
 * change only with its task gone (see head_key()).
 */
static __always_inline void rebase(struct task_ctx *tctx, u32 list)
{
	u64 r;

	tctx->pos  = pos_in(tctx, list, &r);
	tctx->list = list;
	note_join(tctx, r);
}

/*
 * A new task's first queueing, in @list: one slice after the list's
 * progress, position and key alike, as CFS's START_DEBIT placed a new
 * task. Returns the key.
 */
static __always_inline u64 first_key(struct task_ctx *tctx, u32 list)
{
	u64 r = list_progress(list), k = r + slice_ns;

	tctx->pos   = k;
	tctx->list  = list;
	tctx->state = TASK_IN;
	note_join(tctx, r);
	return k;
}

/*
 * Work out the key in @list, whose progress is @r, of a task at position
 * @pos, as charged, in that list's terms. Nothing is written: a key for
 * @prev may not be used (see lertick_dispatch()). Committing it writes the
 * position raised, b->x1, with b->list, and b->r as where a task that
 * changed lists joined the new one.
 */
static __always_inline void key_budget(u64 pos, u32 list, u64 r,
				       struct key_budget *b)
{
	u64 x1 = pos;

	if (time_before(x1, r - KEY_L_SLICES * slice_ns))
		x1 = r - KEY_L_SLICES * slice_ns;
	b->x1	= x1;
	b->k	= x1 - x1 % slice_ns;
	b->r	= r;
	b->list = list;
}

/*
 * The key of a task queued again after a run, not woken, in the same list
 * and with usage charged since its round began (running(), its last run
 * on or ops.enable()): @b as key_budget() worked it out. A run of 2 slices
 * at the least weight (WEIGHT_MIN) is charged at most 8 slices of
 * position, so a task no more than 8 slices past its list's progress
 * keeps key_budget()'s key, at any weight. Past that, the lead beyond 8
 * slices is split in two: what this round added beyond 8 slices and what
 * was there before. The larger part counts an eighth in this key, the
 * other in full, so that a lead shortened once is not shortened again with
 * the next round's on top of it. The position and the usage keep every
 * charge for the next key worked out; only this key is shortened. Nothing
 * here bounds a wait, and the order of two tasks at a queueing is not
 * their positions' order.
 */
#define KEY_B_SLICES 8

static __always_inline u64 put_back_key(const struct task_ctx *tctx,
					const struct key_budget *b)
{
	u64 lim = KEY_B_SLICES * slice_ns, a, d, v, m, y;

	if (!time_after(b->x1, b->r + lim) ||
	    !time_after(tctx->usage, tctx->round_usage))
		return b->k;
	a = b->x1 - b->r - lim;
	d = tctx->usage - tctx->round_usage;
	v = d > lim ? MIN(d - lim, a) : 0;
	m = MAX(v, a - v);
	y = b->x1 - m + (m >> 3);
	return y - y % slice_ns;
}

/* Select only for movable, system-wide TTWU tasks. */
static __always_inline bool sel_eligible(struct task_struct *p, u32 this,
					 u64 wake_flags)
{
	if (!(wake_flags & SCX_WAKE_TTWU) || (wake_flags & SCX_WAKE_FORK))
		return false;
	if (this >= scx_bpf_nr_cpu_ids() || p->nr_cpus_allowed < 2 ||
	    is_migration_disabled(p))
		return false;
	/* list_of()'s LIST_ALL, holes in the CPU IDs counted */
	if ((u32)p->nr_cpus_allowed < nr_possible || !all_possible(p))
		return false;
	return bpf_cpumask_test_cpu(this, p->cpus_ptr);
}

/*
 * The previous suggestion forecast the interval ending now. Score it
 * against this observation in its original group before advancing the
 * group. Missing or cold history always falls back to the current CPU.
 * True: the waker is predicted to wake again with its count the same, and
 * an idle CPU is tried.
 */
static __always_inline bool sel_predict(struct sel_learn *sl, u64 count)
{
	bool again = sl->seen && count == sl->count;
	u32 g = sl->group & SEL_MASK;

	if (sl->valid) {
		s8 v = sl->votes[g];

		if (again && v < 4)
			sl->votes[g]++;
		else if (!again && v > -4)
			sl->votes[g]--;
		sl->known |= 1U << g;
	}
	if (sl->seen)
		g = ((g << 1) | again) & SEL_MASK;
	if (sl->seen < 3)
		sl->seen++;
	sl->count = count;
	sl->group = g;
	sl->valid = sl->seen > SEL_ORDER;
	return sl->valid && (sl->known & (1U << g)) && sl->votes[g] > 0;
}

/*
 * Selection picks the wakeup CPU. Every task still goes through enqueue(),
 * even for an idle target, unlike scx_simple: on a sync wakeup the kernel
 * reports the waker's CPU as idle when its local DSQ is empty, and two
 * tasks waking each other there through the local DSQ would keep the tasks
 * queued for that CPU waiting.
 *
 * An eligible wakeup (see sel_eligible()) gets the CPU handling it, or on
 * a synchronous wakeup an idle CPU if select_mode asks for one first: always
 * (LERTICK_SELECT_IDLE), never (LERTICK_SELECT_CURRENT), or as the waker's
 * record predicts (LERTICK_SELECT_LEARN, see sel_predict()). With no idle
 * CPU found it gets the CPU handling it. Any other wakeup gets the
 * kernel's default pick.
 */
s32 BPF_STRUCT_OPS(lertick_select_cpu, struct task_struct *p, s32 prev_cpu,
		   u64 wake_flags)
{
	u32 this = bpf_get_smp_processor_id();
	bool idle_first = false, is_idle;
	s32 idle;

	if (!sel_eligible(p, this, wake_flags))
		return scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags,
					      &is_idle);
	if (wake_flags & SCX_WAKE_SYNC) {
		if (select_mode == LERTICK_SELECT_IDLE) {
			idle_first = true;
		} else if (select_mode == LERTICK_SELECT_LEARN && task_ctx(p)) {
			struct task_struct *w = bpf_get_current_task_btf();
			struct task_ctx *issuer = w && w != p ? task_ctx(w) : NULL;

			if (issuer)
				idle_first = sel_predict(&issuer->sl, w->nvcsw);
		}
	}
	if (!idle_first)
		return (s32)this;
	stat_inc(LERTICK_STAT_IDLE_FIRST);
	idle = scx_bpf_pick_idle_cpu(p->cpus_ptr, 0);
	if (idle < 0)
		return (s32)this;
	stat_inc(LERTICK_STAT_IDLE_FOUND);
	return idle;
}

/*
 * Queue @p by vtime, on a CPU, preferred or list DSQ, then kick an idle CPU
 * that may take it. A wakeup preempts no task: the running task keeps its
 * slice, and its CPU picks the next task in ops.dispatch() as always.
 */
void BPF_STRUCT_OPS(lertick_enqueue, struct task_struct *p, u64 enq_flags)
{
	struct task_ctx *tctx = task_ctx(p);
	u64 vtime = p->scx.dsq_vtime;
	s32 cpu = scx_bpf_task_cpu(p);
	bool alone;
	u32 list;
	u64 dsq;

	/*
	 * A task that may not run on every CPU waits apart from the tasks that
	 * may: in a shared DSQ it would stand in front of tasks other CPUs
	 * could take. One bound to one CPU waits on that CPU's DSQ, where no
	 * other CPU looks, so that it never stands in front of tasks they
	 * could take either; one allowed on more waits with the tasks of its
	 * CPU list (see list_of()). The others wait in the preferred DSQ of
	 * the CPU they are queued on, which every CPU reads.
	 *
	 * A task whose migration is disabled can run only on its CPU: the
	 * kernel narrows its CPU list to that CPU and keeps nr_cpus_allowed.
	 * In a shared DSQ its head would hide the DSQ from every other CPU
	 * until its own CPU took it (see earliest_allowed()), so it waits on
	 * that CPU's DSQ too. is_migration_disabled(), as scx_cosmos uses it,
	 * tells it apart from a task queued again as its slice ends, the
	 * current task, whose count the BPF prolog itself can raise to 1. The
	 * test reads one more field of each task allowed on more than one CPU.
	 *
	 * A task whose list no slot holds this time waits alone, on one online
	 * CPU it may run on, as a task bound there (see list_of() and
	 * serve_cpu()); with none, the scheduler stops with an error rather
	 * than queue it where no CPU may take it. The list is worked out once
	 * here: its DSQ, its key and its charges all follow from it.
	 */
	list = list_of(p, cpu, true, &alone);
	if (alone) {
		s32 c = serve_cpu(p, cpu);

		if (c < 0) {
			scx_bpf_error("no online CPU for task %d to wait for",
				      p->pid);
			return;
		}
		list = LIST_ONE + (u32)c;
		alone_inc();
	}
	if (list >= LIST_ONE) {
		dsq = CPU_DSQ(list - LIST_ONE);
	} else if (list != LIST_ALL) {
		dsq = LIST_DSQ(list);
	} else {
		dsq = PREFERRED_DSQ(cpu);
	}
	/*
	 * A task queued again without having run since it was last queued (a
	 * change of its CPUs, weight, group or class takes it off its queue and
	 * back) keeps its vtime, as it keeps its place. A vtime then changes
	 * only once its task has run, or as it rejoins sched_ext, which queue
	 * scans rely on (see head_key()).
	 *
	 * A woken task keeps its position, raised to a slice behind its
	 * list's progress: what it used before it slept stays charged, and
	 * sleeping earns it at most a slice. It waits at its position, rounded
	 * down to a slice as key_budget() rounds it. Any other task is keyed by
	 * key_budget(), one queued again after a run in the same list then
	 * by put_back_key(). A task whose CPU list changed is moved to the new
	 * list's terms first (see rebase()) and keyed afresh, run or not. A
	 * new task's first queueing is first_key()'s.
	 */
	if (tctx && tctx->state == TASK_FRESH) {
		vtime = first_key(tctx, list);
	} else if (tctx) {
		bool moved = tctx->list != list;

		if (moved && tctx->list)
			rebase(tctx, list);
		tctx->list = list;
		if (tctx->unrun && !moved) {
			/* keeps its vtime, as it keeps its place */
		} else if (enq_flags & SCX_ENQ_WAKEUP) {
			u64 r = list_progress(list) - slice_ns;

			if (time_before(tctx->pos, r))
				tctx->pos = r;
			vtime = tctx->pos - tctx->pos % slice_ns;
		} else {
			struct key_budget b;

			key_budget(tctx->pos, list, list_progress(list), &b);
			tctx->pos = b.x1;
			vtime	  = moved ? b.k : put_back_key(tctx, &b);
		}
	}
	scx_bpf_dsq_insert_vtime(p, dsq, slice_ns, vtime, enq_flags);
	if (tctx)
		tctx->unrun = true;
	stat_inc(LERTICK_STAT_QUEUED);
	if (alone) {
		/* only its one CPU takes it: woken if idle */
		scx_bpf_kick_cpu(list - LIST_ONE, SCX_KICK_IDLE);
	} else if (p->nr_cpus_allowed > 1) {
		s32 idle = scx_bpf_pick_idle_cpu(p->cpus_ptr, 0);

		if (idle >= 0)
			scx_bpf_kick_cpu(idle, SCX_KICK_IDLE);
	}
}

/*
 * A vtime a queue scan cannot trust; earliest_allowed() reports it as the
 * earliest of all, so that the scan ends there and the dispatch scans
 * again. Real keys start at the progress' origin, the time of ops.init(),
 * far above it.
 */
#define VTIME_UNSURE 1ULL

/*
 * A queue scan reads a vtime after the task was found, without the DSQ's
 * lock. Another CPU can take the task meanwhile, run it, charge it and
 * queue it again, in the same DSQ too, and a later vtime would hide an
 * earlier task behind it. This scheduler changes a vtime only once its task
 * has run since it was last queued: as it runs or stops, or as it is queued
 * after (lertick_enqueue() keeps the vtime of a task queued again without
 * having run); the kernel takes a task off a DSQ before it runs, with full
 * barriers between (__schedule()). Or as its CPU list changes, which
 * takes it off its DSQ and queues it on another (see rebase()): a scan of
 * the old DSQ no longer finds it first. Or as the task rejoins sched_ext
 * (lertick_enable()): the change of class that took it off its DSQ held a
 * run queue lock, and the one that brings it back takes one only after
 * that was released (a migration between, move_queued_task(), releases the
 * first CPU's lock before it takes the next one's). So a head's vtime is
 * the task's key as found if, read after it past a barrier, the task is
 * still @q's first task, then the same vtime again past another barrier.
 * The kernel sets the first task after its vtime (rcu_assign_pointer()), so
 * @p was then first at that vtime.
 *
 * The barriers cost nothing on x86 and an atomic each elsewhere: two per
 * head read.
 */
static __always_inline bool head_key(struct task_struct *p,
				     struct scx_dispatch_q *q, u64 *vtime)
{
	*vtime = READ_ONCE(p->scx.dsq_vtime);
	read_barrier();
	if (READ_ONCE(q->first_task) != p)
		return false;
	read_barrier();
	return READ_ONCE(p->scx.dsq_vtime) == *vtime;
}

/*
 * Return the vtime of @dsq's head, zero if it has none, or VTIME_UNSURE if
 * the head had left its place (see head_key()) or is one this CPU may not
 * take.
 *
 * No DSQ read here holds a task this CPU may not take: tasks bound to one
 * CPU, or whose migration is disabled, wait where only that CPU looks, a
 * list DSQ holds the tasks of one list and only its CPUs read it, and the
 * preferred DSQs hold tasks that may run on every CPU. A task's
 * CPUs change only off its DSQ, and its migration only as it runs. So a
 * head this CPU may not take was taken after head_key() read it, and its
 * CPUs or its migration changed since: the task behind it, now the head,
 * may be earlier than any other found, so the dispatch scans again. Read
 * as zero, it would hide that task. A head that stayed one this CPU may
 * not take would end each dispatch in DISPATCH_TRIES scans and a kick
 * (LERTICK_STAT_DISPATCH_RETRIES).
 *
 * In a DSQ mixing CPU lists, a task would wait behind a head its CPU may
 * not take, even with that CPU idle. Looking past the head of every DSQ
 * would take its lock at each step on Linux 7.0, and with a pinned crowd
 * every other CPU would pay it at each dispatch.
 *
 * On Linux 7.0 the head is read without the DSQ's lock. There the compat
 * helper walks an iterator, which takes the lock twice: it calls
 * scx_bpf_dsq_peek() only from Linux 7.1, which fixed a NULL for a
 * non-empty FIFO DSQ (2f2ea7709266). Every DSQ read here is this
 * scheduler's own and only ever takes vtime insertions, and Linux 7.0 sets
 * a vtime DSQ's first task whenever its head changes. A task the peek
 * returns is checked as any head is. Its NULL means empty only at a count
 * of zero: at a positive count the iterator reads the head again, and a
 * count that is an error leaves the head unsure.
 *
 * With a head's key, @at gets the jiffy it became runnable, as it woke or
 * was put back after a run (p->scx.runnable_at), which orders equal keys.
 * It is read after the key: a head taken, run and queued again at the
 * same key meanwhile gives a later jiffy, which only orders a tie.
 */
__noinline u64 earliest_allowed(u64 dsq, s32 cpu, u64 *at)
{
	struct task_struct *p = NULL;
	struct scx_dispatch_q *q;
	u64 queued;
	s32 n;

	if (bpf_ksym_exists(scx_bpf_dsq_peek) &&
	    LINUX_KERNEL_VERSION >= KERNEL_VERSION(7, 0, 0) &&
	    LINUX_KERNEL_VERSION < KERNEL_VERSION(7, 1, 0)) {
		p = scx_bpf_dsq_peek(dsq);
		if (!p) {
			n = scx_bpf_dsq_nr_queued(dsq);
			if (n < 0)
				return VTIME_UNSURE;
			if (!n)
				return 0;
		}
	}
	if (!p)
		p = __COMPAT_scx_bpf_dsq_peek(dsq);
	if (!p)
		return 0;
	/* @dsq, reached through its head: elsewhere, the head has left */
	q = p->scx.dsq;
	if (!q || q->id != dsq || !head_key(p, q, &queued))
		return VTIME_UNSURE;
	if (!bpf_cpumask_test_cpu(cpu, p->cpus_ptr) ||
	    (p->migration_disabled && scx_bpf_task_cpu(p) != cpu))
		return VTIME_UNSURE;
	if (at)
		*at = READ_ONCE(p->scx.runnable_at);
	return queued;
}

/*
 * A scan of the queues: the earliest so far, and @prev's list and key, and
 * whether that list was weighed (@plist_seen), read whole or not. On the
 * dispatch's last try (@last), a DSQ whose head cannot be trusted is read
 * once more, and if it still cannot be, left out (@left_out): the scan
 * goes on past it.
 */
struct scan {
	u64 dsq;
	u64 raw;
	u64 cmp;
	u64 at;
	u32 plist;
	u64 pk;
	bool plist_seen;
	bool unsure;
	bool last;
	bool left_out;
};

/*
 * Weigh @raw, the key of @dsq's head (see earliest_allowed()), runnable
 * since jiffy @at, a queue of @list: as this CPU compares it, after the
 * list's shift, which @prev's key (sc->pk, of sc->plist) also moves (see
 * list_shift()). Kept in @sc if it is the earliest so far, or as early
 * and runnable since an earlier jiffy. Each list is weighed once a scan,
 * so that its shift is set before any of its keys is compared (with one
 * CPU, its one list twice: a list of one CPU never shifts).
 *
 * A list not read @whole, a DSQ of it left out on the last try, compares
 * the heads it has at the shift it has: a raise worked out from part of
 * the list, or from @prev's key for it, could move them past a task in
 * the DSQ left out.
 */
static __always_inline void weigh_head(struct scan *sc, u64 dsq, u64 raw,
				       u64 at, u32 list, s32 cpu, bool whole)
{
	u64 f, cmp;

	if (raw == VTIME_UNSURE) {
		sc->unsure = true;
		sc->dsq	   = dsq;
		sc->raw	   = VTIME_UNSURE;
		sc->cmp	   = VTIME_UNSURE;
		return;
	}
	f = raw;
	if (!whole)
		sc->left_out = true;
	if (sc->pk && list == sc->plist) {
		sc->plist_seen = true;
		if (whole && (!f || time_before(sc->pk, f)))
			f = sc->pk;
	}
	if (!f)
		return;
	cmp = list_shift(list, cpu, f, whole);
	if (!raw)
		return;
	cmp = raw - cmp;
	if (sc->dsq == SCX_DSQ_INVALID || time_before(cmp, sc->cmp) ||
	    (cmp == sc->cmp && time_before(at, sc->at))) {
		sc->dsq = dsq;
		sc->raw = raw;
		sc->cmp = cmp;
		sc->at	= at;
	}
}

/* Weigh @dsq, the one queue of @list. */
static __always_inline void weigh(struct scan *sc, u64 dsq, u32 list,
				  s32 cpu)
{
	u64 raw, at = 0;

	if (sc->unsure)
		return;
	raw = earliest_allowed(dsq, cpu, &at);
	if (raw == VTIME_UNSURE && sc->last) {
		raw = earliest_allowed(dsq, cpu, &at);
		if (raw == VTIME_UNSURE) {
			weigh_head(sc, dsq, 0, 0, list, cpu, false);
			return;
		}
	}
	weigh_head(sc, dsq, raw, at, list, cpu, true);
}

/*
 * Fold @dsq's head into @best, @raw and @at, the earliest head of the
 * all-CPU list so far (@raw 0: none): an earlier key replaces it, an
 * equal one only if runnable since an earlier jiffy. True for a head that
 * cannot be trusted, which ends the search as the earliest. On the last
 * try (@last) such a head is read once more; if it still cannot be
 * trusted, @dsq is left out, the list no longer @whole, and the search
 * goes on.
 */
static __always_inline bool fold_head(u64 dsq, s32 cpu, u64 *best, u64 *raw,
				      u64 *at, bool last, bool *whole)
{
	u64 a = 0, k = earliest_allowed(dsq, cpu, &a);

	if (k == VTIME_UNSURE && last) {
		k = earliest_allowed(dsq, cpu, &a);
		if (k == VTIME_UNSURE) {
			*whole = false;
			return false;
		}
	}
	if (k == VTIME_UNSURE || (k && (!*raw || time_before(k, *raw) ||
					(k == *raw && time_before(a, *at))))) {
		*best = dsq;
		*raw  = k;
		*at   = a;
	}
	return k == VTIME_UNSURE;
}

/*
 * Weigh the all-CPU list, which waits in every CPU's preferred DSQ, all
 * under one shift as this CPU sees it. Its earliest head is found first and
 * weighed alone: each head weighed in turn, a later one could raise the
 * shift after an earlier one was compared, and win past it. At equal keys
 * the head runnable since the earlier jiffy; at the same jiffy too, the
 * head found first: this CPU's preferred DSQ, read first as its tasks were
 * queued on this CPU's run queue and taking one locks no other CPU's
 * (scx_dsq_move() locks the run queue of the task it moves), then the
 * other CPUs' in CPU order.
 */
static __always_inline void weigh_all(struct scan *sc, u32 all, s32 cpu,
				      u32 cpus)
{
	u64 best = PREFERRED_DSQ(cpu), raw = 0, at = 0;
	bool last = sc->last, whole = true;
	u32 i;

	if (sc->unsure)
		return;
	if (fold_head(PREFERRED_DSQ(cpu), cpu, &best, &raw, &at, last, &whole))
		goto out;
	bpf_for(i, 0, cpus) {
		if (i != (u32)cpu &&
		    fold_head(PREFERRED_DSQ(i), cpu, &best, &raw, &at, last,
			      &whole))
			goto out;
	}
out:
	weigh_head(sc, best, raw, at, all, cpu, whole);
}

/*
 * Return the queue open to this CPU whose head, among the heads it read and
 * could trust, has the earliest key as this CPU compares keys (see
 * list_shift()), or SCX_DSQ_INVALID; @plist and @pk are @prev's list and
 * key, if any (0 otherwise), which can shift their list. A task preferred
 * elsewhere must be considered even when this CPU has other work, so that
 * where a task waits does not by itself take it out of the order of a CPU
 * it may run on. At equal keys the head runnable since the earlier jiffy
 * wins, so that tasks of one key leave the DSQs in about their order of
 * arrival (to a jiffy, as their heads compare); then the queue scanned
 * first: this CPU's, then within the all-CPU list this CPU's preferred DSQ
 * (see weigh_all()), the other preferred DSQs, then the DSQs of this CPU's
 * lists, the lower list first.
 * The all-CPU list's DSQs are weighed as one (see weigh_all()). Tasks of
 * any other CPU list share one DSQ, which orders their ties by arrival.
 * A head that cannot be trusted (VTIME_UNSURE) ends the scan as the
 * earliest, with no queue read after it: the dispatch scans again without
 * trying to move it (see lertick_dispatch()).
 *
 * On the dispatch's last try (@last) such a head is read once more, and if
 * it still cannot be trusted, its DSQ is left out and the scan goes on, so
 * that a DSQ whose head changes between each read and its check no longer
 * voids every try of a dispatch while a task waits in another DSQ it
 * reads. A DSQ left out is not read as empty, nor does it drop a head
 * found before it. With a head found, the earliest is taken as on any
 * try; with none but a DSQ left out, the scan ends as one that met a head
 * it could not trust, so the dispatch ends as DISPATCH_TRIES lost tries
 * do.
 *
 * A scan read to its end peeks at every preferred DSQ: on a machine with
 * many CPUs that is many cache lines per scan. One that meets a head it
 * cannot trust stops early, on any try but the last.
 */
__noinline u64 earliest_queue(s32 cpu, u32 plist, u64 pk, bool last)
{
	u32 i, j, list, cpus = scx_bpf_nr_cpu_ids();
	struct cpu_state *st = cpu_state(cpu);
	u64 lists, low;
	struct scan sc = { .dsq = SCX_DSQ_INVALID, .plist = plist, .pk = pk,
			   .last = last };
	struct found_key *found;
	u32 zero = 0;

	weigh(&sc, CPU_DSQ(cpu), LIST_ONE + (u32)cpu, cpu);
	weigh_all(&sc, LIST_ALL, cpu, cpus);
	/*
	 * The published lists this CPU is in, each a bit of its visible[], the
	 * lowest first. The count is read without a lock; a head read through
	 * an iterator takes one (see earliest_allowed()). With no state for
	 * this CPU no list is read, and the scan ends with what it found. The
	 * test is made once, before the loop, and kept there: a compiler that
	 * moved the address of visible[] above it would have the verifier see
	 * arithmetic on a pointer that may be NULL.
	 */
	if (!st)
		goto lists_done;
	barrier_var(st);
	bpf_for(i, 0, LIST_WORDS) {
		if (sc.unsure)
			break;
		lists = READ_ONCE(st->visible[i]);
		if (!lists)
			continue;
		bpf_for(j, 0, 64) {
			if (!lists || sc.unsure)
				break;
			low   = lists & -lists;
			lists ^= low;
			list  = i * 64 + bit_index(low);
			if (!scx_bpf_dsq_nr_queued(LIST_DSQ(list)))
				continue;
			weigh(&sc, LIST_DSQ(list), list, cpu);
		}
	}
lists_done:
	/* no head found, a DSQ left out: as a head that cannot be trusted */
	if (sc.left_out && sc.dsq == SCX_DSQ_INVALID) {
		sc.unsure = true;
		sc.dsq	  = CPU_DSQ(cpu);
		sc.raw	  = VTIME_UNSURE;
		sc.cmp	  = VTIME_UNSURE;
	}
	/*
	 * @prev's list, its DSQ empty or not read: it still shifts. Not when it
	 * was weighed with a DSQ of it left out, which plist_seen also tells. A
	 * list raised as it was weighed stays raised whatever the scan ends in.
	 */
	if (pk && !sc.plist_seen && !sc.unsure)
		list_shift(plist, cpu, pk, true);
	if (sc.dsq != SCX_DSQ_INVALID) {
		found = bpf_map_lookup_elem(&found_vtime, &zero);
		if (found) {
			found->raw = sc.raw;
			found->cmp = sc.cmp;
		}
	}
	return sc.dsq;
}

/* Scans and moves a dispatch tries before it stops weighing the queues. */
#define DISPATCH_TRIES 4

/*
 * Move @dsq's head to this CPU if its key as queued is not later than
 * @vtime, the raw key of the task earliest_queue() found or one tied with
 * it (not the key as compared, which a shift lowers). If another CPU took
 * that task first, the next one may be later than a task in another queue,
 * so it is left, and false sends the caller back to scan every queue.
 */
__noinline bool move_found(u64 dsq, s32 cpu, u64 vtime)
{
	struct task_struct *p;

	bpf_for_each(scx_dsq, p, dsq, 0) {
		if (time_after(p->scx.dsq_vtime, vtime) ||
		    !bpf_cpumask_test_cpu(cpu, p->cpus_ptr) ||
		    (p->migration_disabled && scx_bpf_task_cpu(p) != cpu))
			return false;
		return scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p,
					SCX_DSQ_LOCAL_ON | (u32)cpu, 0);
	}
	return false;
}

/*
 * Charge @p's run since it started, or was last charged, to its position
 * and its usage, scaled by the inverse of the weight it ran at, tctx->w
 * (see lertick_set_weight()), and start the next part there. The part of a
 * ns is carried in 1/256 ns, so that how often a run is charged changes its
 * total by less than 1/256 ns a charge. Its key is not touched.
 *
 * The run is what Linux counts, but no more than the time the task can
 * have run. Linux counts it on its run queue's clock, which may not advance
 * while a CPU picks a task: the time a pick takes can be counted to the
 * task picked, or to @prev while ops.dispatch() runs for it.
 * tctx->charged_ts is the time the run is charged up to: where it started
 * (lertick_running()), moved on by each part charged, unweighted, and over
 * each dispatch its CPU ran for it (lertick_dispatch()). During one, time
 * stands where the dispatch began, for a run restored within it too, which
 * starts there (lertick_running()). A part Linux counts later than the task
 * ran it is charged then, within the same run. A part beyond that time is
 * left out, and not charged later either. Times read on two CPUs can be out
 * of order by a little: nothing is charged then.
 */
static __always_inline void charge(struct task_struct *p,
				   struct task_ctx *tctx)
{
	u64 now = p->se.sum_exec_runtime, x, u0 = tctx->usage, v0;
	s32 cpu;

	if (tctx->running && now > tctx->run_start && tctx->w) {
		u64 t = tctx->pause_ts ? tctx->pause_ts : bpf_ktime_get_ns();
		u64 ran = now - tctx->run_start;

		if (t < tctx->charged_ts)
			t = tctx->charged_ts;
		ran = MIN(ran, t - tctx->charged_ts);
		tctx->charged_ts += ran;
		x = ran * 100 * 256 / tctx->w + tctx->frac;
		tctx->pos += x >> 8;
		tctx->usage += x >> 8;
		tctx->frac = x & 0xff;
		/*
		 * Within the first slice the task runs in its list, its CPU
		 * moves on with it now, as it may leave the list or exit before
		 * it runs there again: as far as that run has gone from where it
		 * joined the list (see note_join()), by no more than this
		 * charge; and within its first slice of usage to its committed
		 * key less the part of that slice not used (see debit_left()).
		 * Its key alone loses that run: a task keyed again in another
		 * list takes along only its lead on this list's progress, so
		 * tasks moving between CPUs would leave a CPU's progress where
		 * it was, and a task bound there waiting behind them.
		 */
		v0 = u0 - tctx->join_usage;
		if (v0 < slice_ns && tctx->usage > u0) {
			u64 v1 = MIN(tctx->usage - tctx->join_usage, slice_ns);
			u64 z, e, h, k;

			cpu = scx_bpf_task_cpu(p);
			z   = list_z(tctx->list, cpu);
			h   = progress_of(cpu) + (v1 - v0);
			e   = tctx->join_prog + v1 - z;
			if (time_after(e, h))
				e = h;
			k = p->scx.dsq_vtime - z - debit_left(tctx);
			if (u0 < slice_ns && time_after(k, e))
				e = k;
			progress_raise(cpu, e);
		}
	}
	tctx->run_start = now;
}

/*
 * The dispatch @tctx's CPU ran for it ends: its run is charged again from
 * now on, the time the dispatch took left out (see charge()). The pause is
 * the dispatch's, whatever happened to the task while the dispatch dropped
 * the run queue's lock: stopped, restored, or out of sched_ext. A run that
 * has stopped starts afresh at its next lertick_running().
 */
static __always_inline void end_pause(struct task_ctx *tctx)
{
	if (tctx) {
		tctx->charged_ts += bpf_ktime_get_ns() - tctx->pause_ts;
		tctx->pause_ts = 0;
	}
}

/* The weight counted from WEIGHT_MIN to WEIGHT_MAX. */
static __always_inline u32 weight_of(u32 weight)
{
	return MIN(MAX(weight, WEIGHT_MIN), WEIGHT_MAX);
}

/*
 * A CPU picks its next task. The task whose slice ended, if still runnable,
 * competes as if it had been queued again: its slice is charged and its key
 * worked out as key_budget() does for ops.enqueue() (before any shortening
 * of a put back, see put_back_key()), and @prev runs on unless a task this
 * CPU may take is before it. Alone, it is charged too: a task alone for a
 * minute is a minute further on, and one that joins starts from the CPU's
 * progress, which the run on moves.
 */
void BPF_STRUCT_OPS(lertick_dispatch, s32 cpu, struct task_struct *prev)
{
	bool prev_on = prev && (prev->scx.flags & SCX_TASK_QUEUED);
	struct task_ctx *pctx = prev_on ? task_ctx(prev) : NULL;
	struct task_ctx *paused = NULL; /* @prev's, its run paused here */
	u64 dsq, pos = 0;
	bool retry = false;
	struct key_budget pb = {};
	struct found_key *found;
	u32 i, from = 0, zero = 0;

	found = bpf_map_lookup_elem(&found_vtime, &zero);
	/*
	 * @prev is charged, alone or not, and its key worked out as
	 * key_budget() does for ops.enqueue() (not put_back_key()'s); then
	 * every queue is scanned for a task at or before it, as this CPU
	 * compares keys: at equal keys the queued task goes first, as it
	 * would before a requeued @prev.
	 *
	 * The key is committed only if @prev runs on. If @prev is switched
	 * out, ops.stopping() charges the rest of its run and ops.enqueue()
	 * keys it afresh, so that its run is charged once.
	 *
	 * @prev's run is charged up to here until this dispatch ends: the
	 * time it takes is not @prev's run (see charge()). Every way out of
	 * it ends the pause, @prev's context dropped below or not.
	 */
	if (pctx) {
		if (pctx->running) {
			pctx->pause_ts = bpf_ktime_get_ns();
			paused = pctx;
		}
		charge(prev, pctx);
	}
	/*
	 * A simultaneous dispatch on another CPU can take the task found: then
	 * nothing is moved and the queues are scanned again (move_found()).
	 * @prev's key is kept through the rescans unless @prev changed: a move
	 * from another CPU's run queue drops this CPU's lock, and a change to
	 * @prev's weight or CPUs can then charge more of its run (stopping())
	 * or change its list. A key worked out before would write the older
	 * position back over that charge. Nothing of @prev is written until it
	 * runs on: its position, list and key stay the ones it runs with, which
	 * a restore in that window reads (running()), and a new list is taken
	 * only with the key worked out in it, or at its next queueing.
	 */
	bpf_for(i, 0, DISPATCH_TRIES) {
		if (i)
			stat_inc(LERTICK_STAT_RESCANS);
		if (pctx) {
			bool alone;
			u32 list = prev ? list_of(prev, cpu, false, &alone) :
					   0;

			if (!i || pos != pctx->pos || from != pctx->list ||
			    list != pb.list) {
				u64 r, x;

				pos  = pctx->pos;
				from = pctx->list;
				x    = pos_in(pctx, list, &r);
				key_budget(x, list, r, &pb);
			}
		}
		dsq = earliest_queue(cpu, pctx ? pb.list : 0, pctx ? pb.k : 0,
				     i == DISPATCH_TRIES - 1);
		if (dsq == SCX_DSQ_INVALID)
			goto run_on;
		/*
		 * A head that cannot be trusted: the next scan, as after a lost
		 * move, without the move. Its key is no task's, so it neither
		 * lets @prev run on nor bounds a move that could only fail, and
		 * no lock was dropped.
		 */
		if (found && found->raw == VTIME_UNSURE)
			continue;
		/* @prev's key as compared, its list shifted by the scan */
		if (pctx && found &&
		    time_after(found->cmp, pb.k - list_z(pb.list, cpu)))
			goto run_on;
		if (found && move_found(dsq, cpu, found->raw))
			goto moved;
		/* The lock is held again: @prev may have been dequeued. */
		barrier();
		if (prev_on && !(prev->scx.flags & SCX_TASK_QUEUED)) {
			prev_on = false;
			pctx	= NULL;
		}
	}
	/*
	 * DISPATCH_TRIES races lost, each to another CPU taking the task found
	 * or to a head that could not be trusted (see earliest_allowed()); on
	 * the last try, such a head ends it only if no other head could be
	 * trusted (see earliest_queue()).
	 * Taking a later task would pass over an earlier one, so nothing is
	 * moved and this CPU dispatches again at once: a kick of itself ends
	 * @prev's run on, or brings the CPU back from idle, so that a task
	 * bound to it is not left. Only this path pays for the kick; the
	 * counter says how often.
	 */
	if (found) {
		retry = true;
		stat_inc(LERTICK_STAT_DISPATCH_RETRIES);
		scx_bpf_kick_cpu(cpu, prev_on ? SCX_KICK_PREEMPT : SCX_KICK_IDLE);
	}
run_on:
	end_pause(paused);
	if (!prev_on)
		return;
	if (pctx) {
		/*
		 * @prev's run on is a start: its position, list and key are
		 * committed together, with where it joined a new list (the
		 * progress its key was worked out at), and this CPU's progress
		 * moves to its key less the part of its first slice it has not
		 * used (see debit_left()), or a task queued next would be keyed
		 * behind it by as much as @prev has run on. On a retry neither:
		 * it is not known to be first, and its run so far stays
		 * charged.
		 */
		if (!retry) {
			bool moved = pctx->list != pb.list;

			pctx->pos  = pb.x1;
			pctx->list = pb.list;
			pctx->round_usage = pctx->usage;
			if (moved)
				note_join(pctx, pb.r);
			scx_bpf_task_set_dsq_vtime(prev, pb.k);
			progress_raise(cpu, pb.k - list_z(pb.list, cpu) -
					    debit_left(pctx));
		}
	}
	/*
	 * On a retry @prev runs on only until the kick lands, and at most to
	 * its next tick: a slice refilled whole would let it run on that long
	 * if the kick came late. A task's wait can still span several retries
	 * in a row; the counter says how often they happen.
	 */
	scx_bpf_task_set_slice(prev, retry ? 1 : slice_ns);
	if (!retry)
		stat_inc(LERTICK_STAT_CONTINUATIONS);
	return;
moved:
	end_pause(paused);
	if (!prev)
		stat_inc(LERTICK_STAT_IDLE_DISPATCHES);
}

/*
 * @p starts running: this CPU's progress moves to its key as the CPU
 * compares it, less the part of its first slice it has not used (see
 * debit_left()), and its run is charged from here.
 */
void BPF_STRUCT_OPS(lertick_running, struct task_struct *p)
{
	struct task_ctx *tctx = task_ctx(p);
	s32 cpu = scx_bpf_task_cpu(p);

	if (!tctx)
		return;
	progress_raise(cpu, p->scx.dsq_vtime - list_z(tctx->list, cpu) -
			    debit_left(tctx));
	tctx->run_start = p->se.sum_exec_runtime;
	tctx->round_usage = tctx->usage;
	/* restored in its CPU's dispatch for it: from where that began */
	tctx->charged_ts = tctx->pause_ts ? tctx->pause_ts : bpf_ktime_get_ns();
	tctx->running	= true;
	tctx->unrun	= false;
	/* run before any queueing, as the current task at load: keyed */
	if (tctx->state == TASK_FRESH)
		tctx->state = TASK_IN;
}

/* Charge the run that just ended. */
void BPF_STRUCT_OPS(lertick_stopping, struct task_struct *p, bool runnable)
{
	struct task_ctx *tctx = task_ctx(p);

	if (!tctx)
		return;
	charge(p, tctx);
	tctx->running = false;
}

/*
 * Allocate the context of a new task. Sleepable, so that the context is
 * allocated with GFP_KERNEL: an atomic allocation can fail, which keeps the
 * scheduler from starting during attach and fails a fork after.
 */
s32 BPF_STRUCT_OPS_SLEEPABLE(lertick_init_task, struct task_struct *p,
			    struct scx_init_task_args *args)
{
	if (!bpf_task_storage_get(&task_ctx_stor, p, 0,
				  BPF_LOCAL_STORAGE_GET_F_CREATE))
		return -ENOMEM;
	return 0;
}

/*
 * A task joins sched_ext. A new one has no usage: its parent's is not
 * passed on. It is keyed at its first queueing (first_key()), one slice
 * after its list's progress then, behind the tasks that ran a slice from
 * there. Until it has used a slice, its CPU's progress moves only as far
 * as it has run from the progress it was keyed from (see debit_left()).
 * Moved to its key as it starts, each new task would move it a slice, and
 * a burst of forks would carry it far past the tasks already waiting; not
 * moved, new tasks that each run a little and exit would hold it while a
 * task a slice ahead waits. Until then its position stands there as of
 * now.
 *
 * A task back from another class keeps its usage and its position, moved
 * to its new list's terms if its list changed (see rebase()), and is keyed
 * afresh at its next queueing. Its run is charged from here: its time in
 * the other class is not. One that was waiting, unrun, as it left, and is
 * back with no run since and the same list keeps its key and stays unrun,
 * as a task put back on its queue does: going out and back does not move
 * its place. Its run_start is the sum_exec_runtime of its last charge
 * until it runs again, here or in the other class.
 *
 * A task that comes in running, the current task restored to sched_ext,
 * starts with no ops.enqueue(), on the slice it brings: 20 ms, the
 * kernel's default, for one new to sched_ext. One longer than the fixed
 * slice is cut to it; a shorter one, or none left, is kept.
 *
 * A queued task that leaves sched_ext and comes back gets here too, under
 * a run queue lock taken only after the change of class that took it off
 * its DSQ released its own; a migration between releases one CPU's lock
 * before it takes the next one's. Queue scans rely on it (see head_key()).
 */
void BPF_STRUCT_OPS(lertick_enable, struct task_struct *p)
{
	struct task_ctx *tctx = task_ctx(p);
	bool waited, alone;
	u32 list = list_of(p, scx_bpf_task_cpu(p), true, &alone);

	if (p->scx.slice > slice_ns)
		scx_bpf_task_set_slice(p, slice_ns);
	if (!tctx) {
		scx_bpf_task_set_dsq_vtime(p, list_progress(list) + slice_ns);
		return;
	}
	waited = tctx->state == TASK_IN && tctx->unrun && tctx->list == list &&
		 tctx->run_start == p->se.sum_exec_runtime;
	if (tctx->state == TASK_NEW) {
		u64 r = list_progress(list);

		tctx->pos   = r + slice_ns;
		tctx->usage = 0;
		tctx->frac  = 0;
		tctx->list  = list;
		note_join(tctx, r);
		tctx->state = TASK_FRESH;
	} else if (tctx->list != list) {
		rebase(tctx, list);
	}
	tctx->w		= weight_of(p->scx.weight);
	tctx->run_start = p->se.sum_exec_runtime;
	tctx->round_usage = tctx->usage;
	if (waited)
		return;
	tctx->unrun = false;
	scx_bpf_task_set_dsq_vtime(p, tctx->pos);
}

/*
 * The weight changes: the run so far is charged at the old one first. The
 * kernel has already stored the new weight in p->scx.weight, so the old
 * one is the copy in tctx->w. sum_exec_runtime may lag the task's run by
 * up to a tick here; that part is charged later at the new weight.
 */
void BPF_STRUCT_OPS(lertick_set_weight, struct task_struct *p, u32 weight)
{
	struct task_ctx *tctx = task_ctx(p);

	if (!tctx)
		return;
	charge(p, tctx);
	tctx->w = weight_of(weight);
}

/* @p leaves the scheduler: its run is no longer charged here. */
void BPF_STRUCT_OPS(lertick_disable, struct task_struct *p)
{
	struct task_ctx *tctx = task_ctx(p);

	if (tctx)
		tctx->running = false;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(lertick_init)
{
	u32 d, list, n = scx_bpf_nr_cpu_ids(), last = n - 1;
	const struct cpumask *possible;
	struct cpu_state *st;
	u64 now;
	s32 ret;

	/*
	 * The per-CPU tables, sized by user space before load to the
	 * nr_cpu_ids it read: that must be the kernel's, and each table must
	 * hold its last CPU, or nothing is attached.
	 */
	if (!n || n != nr_cpu_slots || !cpu_state(last)) {
		scx_bpf_error("per-CPU tables for %u CPU IDs, not %u",
			      nr_cpu_slots, n);
		return -EINVAL;
	}
	possible    = scx_bpf_get_possible_cpumask();
	nr_possible = bpf_cpumask_weight(possible);
	scx_bpf_put_cpumask(possible);
	now = bpf_ktime_get_ns();
	bpf_for(d, 0, n) {
		st = cpu_state(d);
		if (st)
			st->h = now;
	}
	bpf_for(d, 0, n)
	{
		ret = scx_bpf_create_dsq(CPU_DSQ(d), -1);
		if (ret) {
			scx_bpf_error("failed to create CPU DSQ %u (%d)", d, ret);
			return ret;
		}
		ret = scx_bpf_create_dsq(PREFERRED_DSQ(d), -1);
		if (ret) {
			scx_bpf_error("failed to create preferred DSQ %u (%d)", d, ret);
			return ret;
		}
	}
	/* every list ID's DSQ, on any machine (see list_find()) */
	bpf_for(list, 1, LIST_SLOTS + 1) {
		ret = scx_bpf_create_dsq(LIST_DSQ(list), -1);
		if (ret) {
			scx_bpf_error("failed to create list DSQ %u (%d)", list, ret);
			return ret;
		}
	}
	return 0;
}

/* Debug dump, printed by the kernel when the scheduler exits with an error. */
void BPF_STRUCT_OPS(lertick_dump, struct scx_dump_ctx *dctx)
{
	scx_bpf_dump("lertick select_mode=%u", select_mode);
}

void BPF_STRUCT_OPS(lertick_dump_task, struct scx_dump_ctx *dctx,
		    struct task_struct *p)
{
	struct task_ctx *tctx = task_ctx(p);
	u64 h;

	if (!tctx)
		return;
	h = progress_of(scx_bpf_task_cpu(p));
	scx_bpf_dump("lertick key=%lld pos=%lld from its CPU usage=%llu "
		     "list=%x",
		     (s64)(p->scx.dsq_vtime - h), (s64)(tctx->pos - h),
		     tctx->usage, tctx->list);
}

void BPF_STRUCT_OPS(lertick_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(lertick_ops, .select_cpu = (void *)lertick_select_cpu,
	       .enqueue	   = (void *)lertick_enqueue,
	       .dispatch   = (void *)lertick_dispatch,
	       .running	   = (void *)lertick_running,
	       .stopping   = (void *)lertick_stopping,
	       .init_task  = (void *)lertick_init_task,
	       .enable	   = (void *)lertick_enable,
	       .set_weight = (void *)lertick_set_weight,
	       .disable	   = (void *)lertick_disable,
	       .init	   = (void *)lertick_init,
	       .exit	   = (void *)lertick_exit,
	       .dump	   = (void *)lertick_dump,
	       .dump_task  = (void *)lertick_dump_task,
	       .name	   = "lertick");
