/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The host environment shared by the programs in this directory that run
 * lib/ravg and lib/walt natively: the type shims, and the two implementation
 * files instantiated for plain pointers.
 *
 * Define HALF_LIFE_NS and WINDOW_NS before including this to change the
 * tunables from scx_lavd's.
 */
#pragma once

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

/*
 * lib/ravg.h keeps its struct and prototypes behind __BPF__, and uses the
 * arena qualifiers. Neutralise both; everything we touch is plain integer
 * arithmetic.
 */
#define __BPF__		1
#define __arena
#define __arg_arena
#define __weak

typedef int64_t  s64;
typedef int32_t  s32;
typedef u64 __attribute__((may_alias)) __u64_alias_t;

#include <lib/ravg.h>
#include <lib/walt.h>

/*
 * The two helpers lib/ravg_impl.bpf.h needs, copied verbatim from
 * lib/ravg.bpf.c, which cannot be included here because it pulls in
 * scx/common.bpf.h.
 */
static const u64 ravg_full_sum[] = {
	 524288,  786432,  917504,  983040,
	1015808, 1032192, 1040384, 1044480,
	1046528, 1047552, 1048064, 1048320,
	1048448, 1048512, 1048544, 1048560,
	1048568, 1048572, 1048574, 1048575,
};
static const int ravg_full_sum_len =
	sizeof(ravg_full_sum) / sizeof(ravg_full_sum[0]);

static inline u64 u64_x_u32_rshift(u64 a, u32 b, u32 rshift)
{
	const u64 mask32 = (u32)-1;
	u64 al = a & mask32;
	u64 ah = (a & (mask32 << 32)) >> 32;

	al *= b;
	ah *= b;

	al >>= rshift;
	if (rshift <= 32)
		ah <<= 32 - rshift;
	else
		ah >>= rshift - 32;

	return al + ah;
}

#define RAVG_AS
#define RAVG_ARG
#define RAVG_FN(name)	name
#include "../../ravg_impl.bpf.h"

#define WALT_AS
#define WALT_ARG
#define WALT_INIT()	do { } while (0)
#define WALT_FN(name)	name
#include "../../walt_impl.bpf.h"

/*
 * scx_lavd's values by default: 128 ms half-life, and the window derived from
 * it as twice the half-life spread over WALT_HIST_SIZE windows, which puts the
 * two estimators on a comparable horizon. Override both to match another
 * scheduler.
 */
#ifndef HALF_LIFE_NS
#define HALF_LIFE_NS	(128u * 1000000u)
#endif
#ifndef WINDOW_NS
#define WINDOW_NS	(HALF_LIFE_NS * 2 / WALT_HIST_SIZE)	/* 32 ms */
#endif
