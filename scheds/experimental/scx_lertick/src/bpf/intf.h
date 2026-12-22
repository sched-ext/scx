/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2026 Hungyu Lin <dennylin0707@gmail.com>
 *
 * This software may be used and distributed according to the terms of the GNU
 * General Public License version 2.
 */
#ifndef __INTF_H
#define __INTF_H

#include <limits.h>

#define MAX(x, y) ((x) > (y) ? (x) : (y))
#define MIN(x, y) ((x) < (y) ? (x) : (y))

enum consts {
	NSEC_PER_USEC = 1000ULL,
	NSEC_PER_MSEC = (1000ULL * NSEC_PER_USEC),
	NSEC_PER_SEC  = (1000ULL * NSEC_PER_MSEC),
};

/* Statistics, one counter per CPU each, summed by user space. */
enum lertick_stat {
	LERTICK_STAT_IDLE_DISPATCHES,
	LERTICK_STAT_QUEUED,
	LERTICK_STAT_CONTINUATIONS,
	LERTICK_STAT_DISPATCH_RETRIES,
	LERTICK_STAT_RESCANS,
	/* the queue keys: a list's shifts, its progress worked out */
	LERTICK_STAT_SHIFTS,
	LERTICK_STAT_PROGRESS_READS,
	/* the wakeup CPU: idle CPUs looked for first, and found */
	LERTICK_STAT_IDLE_FIRST,
	LERTICK_STAT_IDLE_FOUND,
	LERTICK_NR_STATS,
};

/* Which CPU a synchronous wakeup suggests: learned, or fixed. */
enum lertick_select {
	LERTICK_SELECT_LEARN,
	LERTICK_SELECT_CURRENT,
	LERTICK_SELECT_IDLE,
};

#ifndef __VMLINUX_H__
typedef unsigned char  u8;
typedef unsigned short u16;
typedef unsigned int   u32;
typedef unsigned long  u64;

typedef signed char    s8;
typedef signed short   s16;
typedef signed int     s32;
typedef signed long    s64;

typedef int	       pid_t;
#endif /* __VMLINUX_H__ */

#endif /* __INTF_H */
