#!/usr/bin/env python3
"""Exercise Cake's cake_irq_hot_set under concurrent set/set, clear/set, 4-way SMT and wide races."""
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from review_regressions import function

HARNESS = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "intf.h"

#define READ_ONCE(x) (*(const volatile typeof(x) *)&(x))
#define barrier_var(var) asm volatile("" : "+r"(var))
#define __noinline __attribute__((noinline))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

static u8 cake_one_word = 1;
static u32 cake_smt_shift = CPU_WORD_BITS;
static u64 cake_smt_left;
static u64 cake_smt_right;
static u64 cake_core_mates[CPU_WORD_BITS];
static u64 cpu_irq_hot_words[QMASK_WORDS];
static u64 cpu_irq_hot_cores;
static u64 cpu_irq_hot_count;
static u32 nr_cpu_online3;

static __always_inline u32 cake_ctz64(u64 word)
{
	return (u32)__builtin_ctzll(word);
}

static __always_inline u32 cake_popcnt64(u64 word)
{
	return (u32)__builtin_popcountll(word);
}

#include "callbacks.h"

static void reset_state(u8 one_word, u32 online_cpus)
{
	cake_one_word = one_word;
	cake_smt_shift = CPU_WORD_BITS;
	cake_smt_left = 0;
	cake_smt_right = 0;
	memset(cake_core_mates, 0, sizeof(cake_core_mates));
	memset(cpu_irq_hot_words, 0, sizeof(cpu_irq_hot_words));
	cpu_irq_hot_cores = 0;
	cpu_irq_hot_count = 0;
	nr_cpu_online3 = online_cpus * 3;
}

static u32 popcnt_words(void)
{
	u32 total = 0;
	for (u32 i = 0; i < QMASK_WORDS; i++)
		total += (u32)__builtin_popcountll(cpu_irq_hot_words[i]);
	return total;
}

static void assert_one_word_cores_consistent(void)
{
	u64 expect = cpu_irq_hot_words[0] ? cake_smt_expand(cpu_irq_hot_words[0]) : 0;
	assert(cpu_irq_hot_cores == expect);
}

struct race_arg {
	pthread_barrier_t *bar;
	u32 cpu;
	bool hot;
};

static void *worker(void *arg)
{
	struct race_arg *a = arg;
	pthread_barrier_wait(a->bar);
	cake_irq_hot_set(a->cpu, a->hot);
	return NULL;
}

static void test_concurrent_set_respects_physical_core_cap(void)
{
	/* 8 logical CPUs (4 SMT cores: 0/4, 1/5, 2/6, 3/7): cap < 1/2 cores -> at most 1 core! */
	for (int iter = 0; iter < 500; iter++) {
		pthread_barrier_t bar;
		pthread_t t0, t1, t2;
		struct race_arg a0, a1, a2;

		reset_state(1, 8);
		cake_smt_shift = 4;
		cake_smt_left = 0x0f;
		cake_smt_right = 0xf0;
		for (u32 c = 0; c < 4; c++) {
			cake_core_mates[c] = 1ULL << (c + 4);
			cake_core_mates[c + 4] = 1ULL << c;
		}
		pthread_barrier_init(&bar, NULL, 3);

		a0 = (struct race_arg){ &bar, 0, true };
		a1 = (struct race_arg){ &bar, 1, true };
		a2 = (struct race_arg){ &bar, 2, true };
		pthread_create(&t0, NULL, worker, &a0);
		pthread_create(&t1, NULL, worker, &a1);
		pthread_create(&t2, NULL, worker, &a2);
		pthread_join(t0, NULL);
		pthread_join(t1, NULL);
		pthread_join(t2, NULL);
		pthread_barrier_destroy(&bar);

		assert(cake_popcnt64(cpu_irq_hot_cores) * 6 < nr_cpu_online3);
		assert(popcnt_words() == 1);
		assert_one_word_cores_consistent();
	}
}

static void test_four_way_smt_expands_all_mates(void)
{
	/* 4 cores x 4 threads (16 CPUs): hot CPU 0 marks {0,1,2,3} and blocks a second core (8*6 >= 48). */
	reset_state(1, 16);
	for (u32 core = 0; core < 4; core++) {
		u64 mask = 0xfULL << (core * 4);
		for (u32 t = 0; t < 4; t++) {
			u32 c = core * 4 + t;
			cake_core_mates[c] = mask & ~(1ULL << c);
		}
	}
	cake_irq_hot_set(0, true);
	assert(cpu_irq_hot_words[0] == 1ULL);
	assert(cpu_irq_hot_cores == 0xfULL);
	/* Second thread on the SAME core is still allowed (expanded core count stays 4 < 8). */
	cake_irq_hot_set(2, true);
	assert(cpu_irq_hot_words[0] == 5ULL);
	assert(cpu_irq_hot_cores == 0xfULL);
	/* Another physical core would hit 8*6 == 48 >= 48 -> rejected by physical-core cap. */
	cake_irq_hot_set(4, true);
	assert(cpu_irq_hot_words[0] == 5ULL);
	assert(cpu_irq_hot_cores == 0xfULL);
	cake_irq_hot_set(0, false);
	assert(cpu_irq_hot_words[0] == 4ULL);
	assert(cpu_irq_hot_cores == 0xfULL);
	cake_irq_hot_set(2, false);
	assert(cpu_irq_hot_words[0] == 0ULL);
	assert(cpu_irq_hot_cores == 0ULL);
}

struct flip_arg {
	pthread_barrier_t *bar;
	u32 cpu;
	int rounds;
};

static void *flipper(void *arg)
{
	struct flip_arg *a = arg;
	pthread_barrier_wait(a->bar);
	for (int i = 0; i < a->rounds; i++) {
		cake_irq_hot_set(a->cpu, (i & 1) == 0);
	}
	cake_irq_hot_set(a->cpu, false);
	return NULL;
}

static void test_concurrent_multi_event_sibling_flips(void)
{
	/* Hammer set/clear/set on sibling pair (0,8) to catch stranding past 2-pass sync. */
	for (int iter = 0; iter < 200; iter++) {
		pthread_barrier_t bar;
		pthread_t t0, t1;
		struct flip_arg a0, a1;

		reset_state(1, 16);
		cake_smt_shift = 8;
		cake_smt_left = 0x00ff;
		cake_smt_right = 0xff00;
		cake_core_mates[0] = 1ULL << 8;
		cake_core_mates[8] = 1ULL << 0;
		pthread_barrier_init(&bar, NULL, 2);

		a0 = (struct flip_arg){ &bar, 0, 16 };
		a1 = (struct flip_arg){ &bar, 8, 16 };
		pthread_create(&t0, NULL, flipper, &a0);
		pthread_create(&t1, NULL, flipper, &a1);
		pthread_join(t0, NULL);
		pthread_join(t1, NULL);
		pthread_barrier_destroy(&bar);

		assert(cpu_irq_hot_words[0] == 0ULL);
		assert(cpu_irq_hot_cores == 0ULL);
	}
}

static void test_wide_host_cross_word_race(void)
{
	for (int iter = 0; iter < 500; iter++) {
		pthread_barrier_t bar;
		pthread_t t0, t1;
		struct race_arg a0, a1;

		reset_state(0, 128);
		cake_irq_hot_set(0, true);
		assert(cake_cpu_irq_hot(0));

		pthread_barrier_init(&bar, NULL, 2);
		a0 = (struct race_arg){ &bar, 0, false };
		a1 = (struct race_arg){ &bar, 64, true };
		pthread_create(&t0, NULL, worker, &a0);
		pthread_create(&t1, NULL, worker, &a1);
		pthread_join(t0, NULL);
		pthread_join(t1, NULL);
		pthread_barrier_destroy(&bar);

		assert(!cake_cpu_irq_hot(0));
		assert(cake_cpu_irq_hot(64));
		assert(cpu_irq_hot_count == 1);
		assert(popcnt_words() == 1);
	}
}

int main(void)
{
	test_concurrent_set_respects_physical_core_cap();
	test_four_way_smt_expands_all_mates();
	test_concurrent_multi_event_sibling_flips();
	test_wide_host_cross_word_race();
	puts("IRQ hot physical-core cap, 4-way SMT, sibling flip and wide-host race tests passed.");
	return 0;
}
"""


def main():
    bench = Path(__file__).resolve().parent
    bpf = bench.parent / "src" / "bpf"
    source = (bpf / "cake.bpf.c").read_text()
    callbacks = [
        "cake_smt_expand_walk",
        "cake_smt_expand",
        "cake_cpu_irq_hot",
        "cake_irq_hot_cores_sync",
        "cake_irq_hot_set",
    ]
    with tempfile.TemporaryDirectory(prefix="cake-irq-test-") as directory:
        scratch = Path(directory)
        (scratch / "callbacks.h").write_text(
            "\n\n".join(function(source, name) for name in callbacks)
        )
        harness = scratch / "irq_hot_regressions.c"
        harness.write_text(HARNESS)
        binary = scratch / "irq_hot_regressions"
        subprocess.run([
            "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-Wdeclaration-after-statement",
            "-fsanitize=undefined", "-fno-sanitize-recover=all", "-I", str(bpf),
            "-I", str(scratch), str(harness), "-o", str(binary),
        ], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    main()
