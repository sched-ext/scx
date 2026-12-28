# scx_lertick

This is a single user-defined scheduler used within [`sched_ext`](https://github.com/sched-ext/scx/tree/main), which is a Linux kernel feature which enables implementing kernel thread schedulers in BPF and dynamically loading them. [Read more about `sched_ext`](https://github.com/sched-ext/scx/tree/main).

## Overview

`scx_lertick` is an experimental weighted vtime scheduler that learns
scheduling choices from how tasks behave. The first, and so far the only
one, is which CPU to suggest on a synchronous wakeup. The CPU handling
the wakeup can suit the wakee if the waker soon blocks. An idle CPU can
suit it if the waker goes on running. Each waker thread learns on its
own, so threads of one program can get different suggestions. The signal
is the waker's voluntary context switch count, not wait times.

Fairness stays with the base, which charges and orders tasks by the same
rules under all three choices. There is no starvation guard and no
periodic scan.

On a PostgreSQL load that alternates reads and writes, the learned
choice had more throughput and used less CPU time per transaction than
either fixed choice. The costs include a higher read-write p99 than
`current`. Against EEVDF, it used more CPU time per transaction in
read-only runs, had less read-only throughput when bound to half of the
CPUs, and took longer on hackbench.

The choice is an option of the same binary:

```
scx_lertick                       # learned (default)
scx_lertick --select-cpu current  # the CPU handling the wakeup
scx_lertick --select-cpu idle     # an idle CPU first, if found
```

It needs Linux 6.19 or later with `sched_ext`.

## Design

Each task is charged for its run time in inverse proportion to its
weight, clamped to 25 to 400 (about nice 6 to -6). It waits with a vtime
key worked out from those charges, and a CPU tries to run the earliest
key it can read reliably. A task that wakes is normally placed less than
two slices behind the progress of the CPUs it may run on, so a long
sleep earns little. The slice is 1 ms by default.

The learned choice applies to a synchronous wakeup of a task that can
migrate and may run on every possible CPU. Each waker thread has two
vote counters, one for after its switch count changed between two such
wakeups and one for after it did not. They predict whether it will
change before the next one. If not, the scheduler tries to claim an idle
CPU. Otherwise, with too little history, or when no idle CPU is found,
it suggests the CPU handling the wakeup. Another CPU can still run the
task.

If such a task is woken without the synchronous flag, the scheduler
suggests the CPU handling the wakeup. The kernel picks the CPU for a new
task's first wakeup, and for every wakeup of a task that cannot migrate
or may not run on every possible CPU.

Every wakee is still queued by key, and no key or charge takes the
prediction as an input. A wakee can wait in a different queue after a
wrong prediction, but every CPU's complete scan visits that queue. The
order is not strict. Among other things, the queue can decide ties, and
on the last of four attempts a CPU can skip a head it cannot read
reliably and run a later key. No rule bounds a single wait. The comments
in `src/bpf/main.bpf.c` give the details.

## Typical Use Case

Servers whose tasks wake each other synchronously, such as database
backends with many clients on the same machine. The performance of the
three choices has been compared only on PostgreSQL.

## Results

In each run, 16 pgbench clients each did 75,000 read-only (RO) and 1,500
read-write (RW) transactions, twice. Each value is the median log ratio
of learned to fixed over 12 paired rounds, converted back to a
percentage change. Latencies were sampled at 20%.

| Against | Throughput | CPU per transaction | RO p99 | RO p99.9 | RW p99 | RW p99.9 |
|---|---:|---:|---:|---:|---:|---:|
| `idle` | +2.50% | -2.79% | -1.17% | -5.48% | -3.14% | -3.41% |
| `current` | +6.37% | -5.48% | -21.62% | -12.60% | +8.15% | +7.59% |

The learned choice had more throughput and used less CPU time per
transaction in every round. Against `current` its RW p99 rose past the
5% limit set before the runs. CPU time is the VM's busy time. Taken as
the CPU capacity less idle, iowait and steal, it is -6.67% against
`idle` and -5.36% against `current`. No choice was paired against
itself, so the noise in these ratios is not known.

Fairness was checked in two ways:

- An offline replay of the scheduler's code, with stand-ins for the
  kernel, made all 4,102 scored predictions of each learned run wrong. A
  low-weight task kept getting CPU time, and its longest gap in replay
  steps was the same as with either fixed choice. This does not cover
  real concurrency.
- With three busy workers per CPU on 1 to 8 CPUs, at equal weights and
  at nice 0, 3 and 6, the lowest CPU time per `sched_ext` weight was at
  least 99.6% of the highest in every 4 s run.

Each of these ran once against EEVDF:

- hackbench took 1.7 to 1.8 times as long, and
  `perf bench sched messaging` 1.7 times.
- schbench had 5% more requests per second, but a request p99 of 30.2 ms
  against 23.4 ms.
- Read-only PostgreSQL on all 8 CPUs had 5% more throughput and a lower
  p99.9, 0.614 ms against 0.738 ms, but used 28% more CPU per
  transaction, or 16% by the second CPU measure above.
- Bound to 4 of the 8 CPUs, where the learned choice does not apply, it
  had 30% less throughput, a higher p99.9, 0.628 ms against 0.292 ms,
  and used 43% more CPU per transaction.
- With 2,200 busy tasks pinned to two CPUs, a probe pinned to the same
  two took 1.5 s from launch to its first clock read against 0.2 s. Its
  longest gap between reads was 2.2 s against 3.3 s.

## Production Ready?

No. `scx_lertick` has been measured only on one arm64 VM with 8 vCPUs
and Linux 7.0. It does not apply cgroup weights, and large machines are
untested.
