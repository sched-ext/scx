/* Build with pool_regressions.py, which includes the current Cake callbacks. */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include "intf.h"

#define CAKE_RMW_FULL(op, ptr, value) __atomic_fetch_##op(ptr, value, __ATOMIC_SEQ_CST)
#define CAKE_LOAD_ACQ(ptr) __atomic_load_n(ptr, __ATOMIC_ACQUIRE)
#define READ_ONCE(x) (*(const volatile typeof(x) *)&(x))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define cake_stat_inc(site) ((void)(site))
#define __noinline __attribute__((noinline))
#define SCX_DEQ_SLEEP 1
#define SCX_DSQ_GLOBAL (1ULL << 63)

struct cake_groove { u16 pool_tag; };
struct task_struct {
	struct { u64 slice; } scx;
	struct cake_groove storage;
	u64 verdict_slice;
	bool allocation_failure;
};
struct cake_llc_slot { u64 counts; u64 mark; };
static struct { struct cake_llc_slot pool[MAX_LLCS]; } cake;
static u32 nr_llcs = 2;
static u64 pool_pending(u32 llc) { return cake.pool[llc].counts >> CAKE_POOL_PEND_SHIFT; }
static u64 pool_unserved(u32 llc) { return cake.pool[llc].counts & CAKE_POOL_UNSERVED_MASK; }
static u32 depth[MAX_LLCS], kicks[MAX_LLCS];
static bool starved[MAX_LLCS];
static int cake_grooves, storage_reads;

static struct cake_groove *cake_groove_of(struct task_struct *p)
{
	return p->allocation_failure ? NULL : &p->storage;
}

static struct cake_groove *bpf_task_storage_get(int *map, struct task_struct *p,
						void *value, u64 flags)
{
	assert(map == &cake_grooves && !value && !flags);
	storage_reads++;
	return p->allocation_failure ? NULL : &p->storage;
}

/* Each modeled CPU belongs to its own LLC. */
static u32 cake_llc_of(s32 cpu) { return (u32)cpu; }
static u64 cake_pool_dsq(u32 llc) { return LLC_WAKE_DSQ_BASE + llc; }
static s32 cake_nrq(u64 dsq) { return (s32)depth[dsq - LLC_WAKE_DSQ_BASE]; }
static bool cake_wake_starved(u32 llc) { return starved[llc & (MAX_LLCS - 1)]; }

static u64 fallback_flags;
static bool cake_dsq_insert(struct task_struct *p, u64 dsq, u64 slice, u64 flags)
{
	assert(dsq == SCX_DSQ_GLOBAL && !p->verdict_slice);
	p->verdict_slice = slice;
	fallback_flags = flags;
	return true;
}

static bool cake_dsq_insert_vtime(struct task_struct *p, u64 dsq, u64 slice,
				  u64 vtime, u64 flags)
{
	assert(dsq >= LLC_WAKE_DSQ_BASE && !p->verdict_slice);
	(void)vtime;
	(void)flags;
	p->verdict_slice = slice;
	return true;
}

static void land(struct task_struct *p, u32 llc)
{
	assert(p->verdict_slice);
	p->scx.slice = p->verdict_slice;
	p->verdict_slice = 0;
	depth[llc]++;
}

static bool cake_move_to_local(u64 dsq, s32 cpu, s32 count)
{
	u32 llc = dsq - LLC_WAKE_DSQ_BASE;

	assert(cpu == (s32)llc && count == (s32)depth[llc]);
	if (!depth[llc])
		return false;
	depth[llc]--;
	return true;
}

static void scx_bpf_kick_cpu(s32 cpu, u64 flags)
{
	assert(flags == 0);
	kicks[cake_llc_of(cpu)]++;
}

#include "callbacks.h"

static void test_repool(void)
{
	struct task_struct task = {};

	cake_pool_insert(&task, 0, SLICE_NS, 0, 0);
	land(&task, 0);
	depth[0]--;
	task.scx.slice = SLICE_NS;
	cake_pool_seen(&task);
	cake_pool_insert(&task, 1, SLICE_NS, 0, 0);
	assert(!pool_pending(0) && pool_pending(1) == 1);
	cake_idle_interlock(0);
	assert(!pool_unserved(0) && !kicks[0]);
	land(&task, 1);
	assert(cake_pool_serve(cake_pool_dsq(1), 1, 1, depth[1]));
	cake_pool_seen(&task);
	assert(!pool_pending(1) && !pool_unserved(1));
}

static void test_packed_lane_safety(void)
{
	struct task_struct a = {}, b = {};
	u64 stale = 2; /* hi32=0, lo32=2 */

	/* Claim with pending > 0 and unserved == 0 must never borrow from the pending lane. */
	cake_pool_insert(&a, 0, SLICE_NS, 0, 0);
	land(&a, 0);
	assert(cake_pool_serve(cake_pool_dsq(0), 0, 0, depth[0]));
	assert(pool_pending(0) == 1 && pool_unserved(0) == 0);
	assert(!cake_pool_claim(0));
	assert(pool_pending(0) == 1 && pool_unserved(0) == 0);

	/* A stale zero-heal read from when pending == 0 cannot succeed once pending > 0. */
	assert(!__sync_bool_compare_and_swap(&cake.pool[0].counts, stale, 0));
	assert(pool_pending(0) == 1 && pool_unserved(0) == 0);

	/* Non-starved unserved == 0 with depth > 0 must not steal an in-flight claimant's task. */
	depth[0]++;
	assert(!cake_pool_serve(cake_pool_dsq(0), 0, 0, depth[0]));
	assert(depth[0] == 1 && pool_pending(0) == 1 && pool_unserved(0) == 0);

	/* Once starved past WAKE_STARVE_WALL_NS, bounded recovery drains the visible task. */
	starved[0] = true;
	assert(cake_pool_serve(cake_pool_dsq(0), 0, 0, depth[0]));
	starved[0] = false;
	assert(!depth[0] && pool_pending(0) == 1 && pool_unserved(0) == 0);

	/* Retire a cleanly before testing failed move and deferred mark retirement. */
	cake_pool_seen(&a);
	assert(!pool_pending(0) && !pool_unserved(0));

	/* Failed move (depth == 0) must return the claimed credit and republish mark. */
	cake_pool_insert(&b, 0, SLICE_NS, 0, 0);
	cake.pool[0].mark = 0;
	assert(!cake_pool_serve(cake_pool_dsq(0), 0, 0, depth[0]));
	assert(pool_pending(0) == 1 && pool_unserved(0) == 1 && cake.pool[0].mark == 1);

	/* Multi-LLC deferred insert: remote retire before land() must keep mark set. */
	assert(cake.pool[0].mark == 1);
	cake_wake_mark_retire(0);
	assert(cake.pool[0].mark == 1);
	land(&b, 0);
	assert(cake_pool_serve(cake_pool_dsq(0), 0, 0, depth[0]));
	cake_pool_seen(&b);
	assert(!pool_pending(0) && !pool_unserved(0) && !depth[0]);
	cake_wake_mark_retire(0);
	assert(cake.pool[0].mark == 0);

	/* Cancelled task while another task remains pending clamps unserved down to pending. */
	cake_pool_insert(&a, 0, SLICE_NS, 0, 0);
	cake_pool_insert(&b, 0, SLICE_NS, 0, 0);
	assert(pool_pending(0) == 2 && pool_unserved(0) == 2);
	cake_quiescent(&b, 0);
	b.verdict_slice = 0;
	assert(pool_pending(0) == 1 && pool_unserved(0) == 2);
	assert(cake_pool_unserved(0) == 1);
	assert(pool_pending(0) == 1 && pool_unserved(0) == 1);
	land(&a, 0);
	assert(cake_pool_serve(cake_pool_dsq(0), 0, 0, depth[0]));
	cake_pool_seen(&a);
	cake_wake_mark_retire(0);
	assert(!pool_pending(0) && !pool_unserved(0) && !depth[0] && !cake.pool[0].mark);

	/* Cancelled task before land(): retire heals unserved and clears stale mark. */
	cake_pool_insert(&b, 0, SLICE_NS, 0, 0);
	assert(cake.pool[0].mark == 1);
	cake_quiescent(&b, 0);
	cake_wake_mark_retire(0);
	assert(!pool_pending(0) && !pool_unserved(0) && cake.pool[0].mark == 0);
}

int main(void)
{
	struct task_struct canceled = {}, overwritten = {}, real = {}, unpooled = {};
	struct task_struct unsupported = { .allocation_failure = true };

	cake_pool_seen(&unpooled);
	cake_quiescent(&unpooled, SCX_DEQ_SLEEP);
	assert(!storage_reads);

	/* An insert verdict precedes kernel publication. Preserve this idle wake. */
	cake_pool_insert(&real, 1, SLICE_NS, 0, 0);
	cake_idle_interlock(1);
	assert(!depth[1] && kicks[1] == 1);

	cake_pool_insert(&canceled, 0, SLICE_NS, 0, 0);
	land(&canceled, 0);
	cake_pool_insert(&overwritten, 0, SLICE_NS, 0, 0);
	land(&overwritten, 0);
	cake_quiescent(&canceled, 0);
	depth[0]--;
	canceled.scx.slice = SLICE_NS;
	cake_quiescent(&canceled, 0);
	assert(pool_pending(0) == 1);
	overwritten.scx.slice = SLICE_NS + 2;
	cake_quiescent(&overwritten, 0);
	depth[0]--;
	assert(overwritten.scx.slice == SLICE_NS + 2);
	for (int i = 0; i < 100; i++)
		cake_idle_interlock(0);
	assert(!kicks[0] && !pool_pending(0) && !pool_unserved(0));
	assert(pool_pending(1) == 1 && pool_unserved(1) == 1);

	/* Kernel slice residue can look exactly like the other pool's token. */
	unpooled.scx.slice = SLICE_NS + 2;
	cake_pool_seen(&unpooled);
	cake_quiescent(&unpooled, 0);
	assert(pool_pending(1) == 1);

	land(&real, 1);
	assert(cake_pool_serve(cake_pool_dsq(1), 1, 1, depth[1]));
	cake_pool_seen(&real);
	cake_quiescent(&real, 0);
	cake_idle_interlock(1);
	assert(!depth[1] && kicks[1] == 1);
	assert(!pool_pending(1) && !pool_unserved(1));

	/* A store allocation failure still grants the task a dispatchable queue. */
	cake_pool_insert(&unsupported, 0, SLICE_NS, 0, 42);
	assert(unsupported.verdict_slice == SLICE_NS && fallback_flags == 42);
	assert(!pool_pending(0) && !pool_unserved(0));
	test_repool();
	test_packed_lane_safety();
	puts("Pool cancel, deferred insert, tag residue, lane safety and fallback passed.");
}
