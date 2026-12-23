/* SPDX-License-Identifier: GPL-2.0 */
/*
 * WALT - Window-Assisted Load Tracking. See <lib/walt.h> for the rationale
 * and the API, and lib/walt_impl.bpf.h for the implementation, which is
 * instantiated below once for native pointers and once for arena-resident
 * state, exactly as lib/ravg.bpf.c does.
 */
#include <scx/common.bpf.h>

#include <lib/sdt_alloc.h>
#include <lib/walt.h>

/* the operations, once for native and once for arena-resident state */
#define WALT_AS
#define WALT_ARG
#define WALT_INIT()	do { } while (0)
#define WALT_FN(name)	name
#include "walt_impl.bpf.h"
#undef WALT_AS
#undef WALT_ARG
#undef WALT_INIT
#undef WALT_FN

/*
 * An arena-resident flavour has to reference the arena map from inside each
 * global subprogram, or the verifier cannot resolve the arg:arena tag and the
 * pointer arrives as a scalar. scx_arena_subprog_init() is the library idiom
 * for that; every other arena consumer in lib/ opens with it.
 */
#define WALT_AS		__arena
#define WALT_ARG	__arg_arena
#define WALT_INIT()	scx_arena_subprog_init()
#define WALT_FN(name)	name##_arena
#include "walt_impl.bpf.h"
