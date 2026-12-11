/*
 * SPDX-License-Identifier: GPL-2.0
 * Copyright (c) 2026 Meta Platforms, Inc. and affiliates.
 */

#include <scx/common.bpf.h>

#include <lib/sdt_task.h>
#include <lib/load.h>

#include "selftest.h"

LOAD_DEFINE_GLOBALS(32000000U, 8000000U);

#define ST_WINDOW	8000000ULL
#define ST_BASE		(1000ULL * ST_WINDOW)

/*
 * The invariant that keeps the two backends interchangeable: a fully busy
 * entity reads as LOAD_SCALE and an entity idle for long enough reads as
 * zero, whichever estimator produced the number. Everything downstream of
 * the facade is written against that range, so if this drifts, consumers
 * silently change meaning when the flag is flipped.
 */
static
int scx_selftest_load_scale(bool use_walt)
{
	struct load_tracker lt = {};
	u64 now = ST_BASE;
	u32 v;
	int i;

	__load_reset(&lt, now, use_walt);
	__load_set_running(&lt, true, now, use_walt);

	/* busy for well past both the half-life and the window horizon */
	bpf_for(i, 0, 64) {
		now += ST_WINDOW;
		__load_set_running(&lt, true, now, use_walt);
	}

	v = __load_read(&lt, now, use_walt);
	if (v < LOAD_SCALE - 2 || v > LOAD_SCALE)
		return -EINVAL;

	/* idle for long enough that both backends must reach exactly zero */
	__load_set_running(&lt, false, now, use_walt);
	now += 100000ULL * ST_WINDOW;

	v = __load_read(&lt, now, use_walt);
	if (v)
		return -EINVAL;

	return 0;
}

/* A half-busy duty cycle must land near the middle under both backends. */
static
int scx_selftest_load_duty_cycle(bool use_walt)
{
	struct load_tracker lt = {};
	u64 now = ST_BASE;
	u32 v;
	int i;

	__load_reset(&lt, now, use_walt);
	__load_set_running(&lt, false, now, use_walt);

	bpf_for(i, 0, 64) {
		__load_set_running(&lt, true, now, use_walt);
		now += ST_WINDOW / 2;
		__load_set_running(&lt, false, now, use_walt);
		now += ST_WINDOW / 2;
	}

	v = __load_read(&lt, now, use_walt);
	if (v < LOAD_SCALE / 4 || v > (3 * LOAD_SCALE) / 4)
		return -EINVAL;

	return 0;
}

/* load_peek() must not mutate, so that a remote reader is safe. */
static
int scx_selftest_load_peek(bool use_walt)
{
	struct load_tracker lt = {};
	u64 now = ST_BASE;
	u32 a, b;
	int i;

	__load_reset(&lt, now, use_walt);
	__load_set_running(&lt, true, now, use_walt);

	bpf_for(i, 0, 16) {
		now += ST_WINDOW;
		__load_set_running(&lt, true, now, use_walt);
	}

	a = __load_peek(&lt, now, use_walt);
	b = __load_peek(&lt, now, use_walt);
	if (a != b)
		return -EINVAL;

	return 0;
}

/* The charge entry point must agree with the level entry point on a full load. */
static
int scx_selftest_load_charge(bool use_walt)
{
	struct load_tracker lt = {};
	u64 now = ST_BASE;
	u32 v;
	int i;

	__load_reset(&lt, now, use_walt);
	__load_charge(&lt, 0, now, use_walt);

	bpf_for(i, 0, 64) {
		now += ST_WINDOW;
		__load_charge(&lt, ST_WINDOW, now, use_walt);
	}

	v = __load_read(&lt, now, use_walt);
	if (v < LOAD_SCALE - 2 || v > LOAD_SCALE)
		return -EINVAL;

	return 0;
}

__weak
int scx_selftest_load(void)
{
	SCX_SELFTEST(scx_selftest_load_scale, false);
	SCX_SELFTEST(scx_selftest_load_scale, true);
	SCX_SELFTEST(scx_selftest_load_duty_cycle, false);
	SCX_SELFTEST(scx_selftest_load_duty_cycle, true);
	SCX_SELFTEST(scx_selftest_load_peek, false);
	SCX_SELFTEST(scx_selftest_load_peek, true);
	SCX_SELFTEST(scx_selftest_load_charge, false);
	SCX_SELFTEST(scx_selftest_load_charge, true);

	return 0;
}
