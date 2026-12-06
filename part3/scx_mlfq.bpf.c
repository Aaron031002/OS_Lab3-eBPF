/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_mlfq: a three-level MLFQ scheduler.
 *
 * Fill in the TODOs. Do not change the code outside them.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define MLFQ_NR_LEVELS	3

/* time slice of each level (the loader may change these with -s) */
const volatile u64 slice_ns[MLFQ_NR_LEVELS] = {
	2ULL * 1000 * 1000,	/* level 0: 2 ms */
	4ULL * 1000 * 1000,	/* level 1: 4 ms */
	8ULL * 1000 * 1000,	/* level 2: 8 ms */
};

/* boost period (the loader may change it with -b) */
const volatile u64 boost_ns = 200ULL * 1000 * 1000;	/* 200 ms */

static u64 last_boost;	/* time of the last boost */
static u64 boost_gen;	/* how many boosts so far */

UEI_DEFINE(uei);

/* per-task data */
struct task_ctx {
	u32 level;
	u64 gen;	/* boost_gen when this task was last updated */
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctx_stor SEC(".maps");

/* statistics, read by the loader */
enum mlfq_stat_idx {
	MLFQ_STAT_ENQ0,		/* enqueued at level 0 */
	MLFQ_STAT_ENQ1,		/* enqueued at level 1 */
	MLFQ_STAT_ENQ2,		/* enqueued at level 2 */
	MLFQ_STAT_DEMOTE,	/* demotions */
	MLFQ_STAT_BOOST,	/* boosts */
	MLFQ_NR_STATS,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
	__uint(max_entries, MLFQ_NR_STATS);
} stats SEC(".maps");

static void stat_inc(u32 idx)
{
	u64 *cnt_p = bpf_map_lookup_elem(&stats, &idx);
	if (cnt_p)
		(*cnt_p)++;
}

static struct task_ctx *lookup_task_ctx(struct task_struct *p)
{
	struct task_ctx *tctx;

	tctx = bpf_task_storage_get(&task_ctx_stor, p, 0, 0);
	if (!tctx)
		scx_bpf_error("task_ctx lookup failed for %s[%d]", p->comm, p->pid);
	return tctx;
}

s32 BPF_STRUCT_OPS(mlfq_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	bool is_idle = false;

	/* only pick a CPU; the task always goes through enqueue */
	return scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
}

void BPF_STRUCT_OPS(mlfq_enqueue, struct task_struct *p, u64 enq_flags)
{
	/*
	 * TODO 3: put the task into the DSQ of its level, with that level's slice.
	 * A task that missed a boost (gen != boost_gen) goes back to level 0 first.
	 * Count it with stat_inc(MLFQ_STAT_ENQ0 + level).
	 */
}

static void maybe_boost(void)
{
	u64 now = scx_bpf_now();
	u64 last = last_boost;

	if (now - last < boost_ns)
		return;

	/* several CPUs may get here at the same time; only one does the boost */
	if (__sync_val_compare_and_swap(&last_boost, last, now) != last)
		return;

	boost_gen++;
	stat_inc(MLFQ_STAT_BOOST);

	/*
	 * TODO 6: move every task waiting in DSQ 1 and DSQ 2 back to DSQ 0,
	 * with level 0 and the level-0 slice.
	 */
}

void BPF_STRUCT_OPS(mlfq_dispatch, s32 cpu, struct task_struct *prev)
{
	maybe_boost();

	/* TODO 4: move one task to this CPU, starting from level 0. */
}

void BPF_STRUCT_OPS(mlfq_stopping, struct task_struct *p, bool runnable)
{
	/*
	 * TODO 5: demote the task by one level if it used up its whole slice.
	 * Count it with stat_inc(MLFQ_STAT_DEMOTE).
	 */
}

s32 BPF_STRUCT_OPS(mlfq_init_task, struct task_struct *p, struct scx_init_task_args *args)
{
	/* TODO 2: create the task_ctx of this task; a new task starts at level 0. */
	return 0;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(mlfq_init)
{
	last_boost = scx_bpf_now();

	/* TODO 1: create one DSQ for each level (DSQ id = level). */
	return 0;
}

void BPF_STRUCT_OPS(mlfq_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(mlfq_ops,
	       .select_cpu		= (void *)mlfq_select_cpu,
	       .enqueue			= (void *)mlfq_enqueue,
	       .dispatch		= (void *)mlfq_dispatch,
	       .stopping		= (void *)mlfq_stopping,
	       .init_task		= (void *)mlfq_init_task,
	       .init			= (void *)mlfq_init,
	       .exit			= (void *)mlfq_exit,
	       .name			= "mlfq");
