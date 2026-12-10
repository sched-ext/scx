#ifndef __MITOSIS_CGROUP_BW_BPF_H
#define __MITOSIS_CGROUP_BW_BPF_H

#include <lib/cgroup.h>

struct mitosis_bw_task_ctx {
	struct scx_task_cgroup_bw bw; /* must be first: the library casts the context to it */
	pid_t pid;
};

typedef struct mitosis_bw_task_ctx __arena mitosis_bw_task_ctx;

const volatile u64 mitosis_bw_task_ctx_size = sizeof(struct mitosis_bw_task_ctx);

static __always_inline struct mitosis_bw_task_ctx *mitosis_bw_task_ctx_create(struct task_struct *p)
{
	struct mitosis_bw_task_ctx *bw_tctx;

	bw_tctx = (struct mitosis_bw_task_ctx *)scx_task_alloc(p);
	if (!bw_tctx)
		return NULL;

	bw_tctx->pid = p->pid;
	return bw_tctx;
}

static __always_inline struct mitosis_bw_task_ctx *mitosis_bw_task_ctx_lookup(struct task_struct *p)
{
	return (struct mitosis_bw_task_ctx *)scx_task_data(p);
}

static __always_inline void mitosis_bw_task_ctx_free(struct task_struct *p)
{
	scx_task_free(p);
}

#endif
