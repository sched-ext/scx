/* SPDX-License-Identifier: GPL-2.0 */
/*
 * A load tracking facade over <lib/ravg.h> and <lib/walt.h>.
 *
 * Both estimators answer the same question - how much of a CPU has this
 * entity been using - and differ in how they weigh the past. ravg decays
 * exponentially and has no horizon; walt keeps a fixed number of windows and
 * forgets completely beyond them. Which one suits a workload is an empirical
 * question, so this header lets a scheduler ask the question once and choose
 * the answer at load time.
 *
 * Everything here reports on the 0..LOAD_SCALE range, which is what the
 * consumers in this tree already expect: scx_lavd accumulates LAVD_SCALE and
 * shifts its ravg reads down by RAVG_FRAC_BITS, and scx_eevdf shifts by
 * UTIL_SHIFT, defined as RAVG_FRAC_BITS - 10. Both land on 0..1024 today, so
 * adopting the facade changes no consumer.
 *
 * A scheduler defines the four tunables once, in the translation unit that
 * holds its other rodata:
 *
 *	LOAD_DEFINE_GLOBALS(MY_HALF_LIFE_NS, MY_WINDOW_NS);
 *
 * and userspace sets load_use_walt before attach. The branch is on a
 * const volatile global, so it is constant for the lifetime of the scheduler
 * and costs nothing measurable.
 *
 * Assumes vmlinux.h has already been included.
 */
#ifndef __SCX_LOAD_BPF_H__
#define __SCX_LOAD_BPF_H__

#include <lib/ravg.h>
#include <lib/walt.h>

enum load_consts {
	LOAD_SCALE_SHIFT	= 10,
	LOAD_SCALE		= 1 << LOAD_SCALE_SHIFT,	/* fully busy */
};

/**
 * struct load_tracker - one entity's utilization state, either flavor
 *
 * Sized to the larger member, so adopting this costs 8 bytes per tracked
 * entity over a bare ravg_data. Zeroing is enough for initialization under
 * both backends.
 */
struct load_tracker {
	union {
		struct ravg_data	ravg;
		struct walt_data	walt;
	};
};

extern const volatile bool load_use_walt;
extern const volatile u32 load_half_life_ns;
extern const volatile u32 load_window_ns;
extern const volatile u32 load_walt_policy;

/**
 * LOAD_DEFINE_GLOBALS - define the tunables in the scheduler's rodata
 * @dfl_half_life_ns: ravg half-life to use when the walt backend is off
 * @dfl_window_ns: walt window to use when it is on
 *
 * Userspace overrides all four through the skeleton's rodata before attach.
 * The names are part of the interface: the Rust side writes them by name.
 */
#define LOAD_DEFINE_GLOBALS(dfl_half_life_ns, dfl_window_ns)			\
	const volatile bool load_use_walt;					\
	const volatile u32 load_half_life_ns = (dfl_half_life_ns);		\
	const volatile u32 load_window_ns = (dfl_window_ns);			\
	const volatile u32 load_walt_policy = WALT_POLICY_MAX_RECENT_AVG

#ifdef __BPF__

#define LOAD_FN_ATTRS __attribute__((unused, always_inline))

/*
 * The operations, emitted once per address space. @use_walt is a parameter
 * rather than a direct read of the global so that the selftest can drive both
 * backends in one run; the public wrappers pass the global and the compiler
 * folds it away.
 */
#define __LOAD_DEFINE_OPS(AS, SFX)						\
										\
static LOAD_FN_ATTRS								\
void __load_reset##SFX(struct load_tracker AS *lt, u64 now, bool use_walt)	\
{										\
	if (use_walt)								\
		walt_reset##SFX(&lt->walt, now);				\
	else									\
		__builtin_memset(&lt->ravg, 0, sizeof(lt->ravg));		\
}										\
										\
static LOAD_FN_ATTRS								\
void __load_set_running##SFX(struct load_tracker AS *lt, bool running,		\
			     u64 now, bool use_walt)				\
{										\
	if (use_walt)								\
		walt_set_level##SFX(&lt->walt,					\
				    running ? WALT_SCALE_MAX : 0,		\
				    now, load_window_ns);			\
	else									\
		ravg_accumulate##SFX(&lt->ravg, running ? LOAD_SCALE : 0,	\
				     now, load_half_life_ns);			\
}										\
										\
static LOAD_FN_ATTRS								\
void __load_charge##SFX(struct load_tracker AS *lt, u64 delta_exec,		\
			u64 now, bool use_walt)					\
{										\
	if (use_walt)								\
		walt_charge##SFX(&lt->walt, delta_exec, now, load_window_ns);	\
	else									\
		ravg_accumulate##SFX(&lt->ravg, LOAD_SCALE, now,		\
				     load_half_life_ns);			\
}										\
										\
static LOAD_FN_ATTRS								\
u32 __load_read##SFX(struct load_tracker AS *lt, u64 now, bool use_walt)	\
{										\
	if (use_walt)								\
		return walt_scale_to_cap(walt_read_now##SFX(&lt->walt, now,	\
					 load_window_ns, load_walt_policy));	\
										\
	return ravg_read##SFX(&lt->ravg, now, load_half_life_ns)		\
		>> RAVG_FRAC_BITS;						\
}										\
										\
static LOAD_FN_ATTRS								\
u32 __load_peek##SFX(struct load_tracker AS *lt, u64 now, bool use_walt)	\
{										\
	if (use_walt)								\
		return walt_scale_to_cap(walt_read##SFX(&lt->walt,		\
					 load_walt_policy));			\
										\
	return ravg_read##SFX(&lt->ravg, now, load_half_life_ns)		\
		>> RAVG_FRAC_BITS;						\
}										\
										\
static LOAD_FN_ATTRS								\
void load_reset##SFX(struct load_tracker AS *lt, u64 now)			\
{										\
	__load_reset##SFX(lt, now, load_use_walt);				\
}										\
										\
static LOAD_FN_ATTRS								\
void load_set_running##SFX(struct load_tracker AS *lt, bool running, u64 now)	\
{										\
	__load_set_running##SFX(lt, running, now, load_use_walt);		\
}										\
										\
static LOAD_FN_ATTRS								\
void load_charge##SFX(struct load_tracker AS *lt, u64 delta_exec, u64 now)	\
{										\
	__load_charge##SFX(lt, delta_exec, now, load_use_walt);			\
}										\
										\
static LOAD_FN_ATTRS								\
u32 load_read##SFX(struct load_tracker AS *lt, u64 now)				\
{										\
	return __load_read##SFX(lt, now, load_use_walt);			\
}										\
										\
static LOAD_FN_ATTRS								\
u32 load_peek##SFX(struct load_tracker AS *lt, u64 now)				\
{										\
	return __load_peek##SFX(lt, now, load_use_walt);			\
}

__LOAD_DEFINE_OPS(, )
__LOAD_DEFINE_OPS(__arena, _arena)

#undef __LOAD_DEFINE_OPS

#endif /* __BPF__ */

#endif /* __SCX_LOAD_BPF_H__ */
