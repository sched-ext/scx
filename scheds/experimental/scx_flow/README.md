# scx_flow

**scx_flow** is a CPU scheduler for Linux built on [sched_ext](https://docs.kernel.org/scheduler/sched-ext.html), the kernel's framework for schedulers written in [BPF](https://docs.kernel.org/bpf/). It orders tasks by a *latency score* rather than by tunable settings, so it has no knobs to adjust. Tasks that wake up often and run briefly, such as the main thread of a game or an audio callback, score high and run soon after they wake. Tasks that compute for long stretches score low and pay for their CPU time with a later deadline.

> [!NOTE]
> In this README, a *processor* is the whole chip, a *core* is one physical core of it, and a *CPU* is what Linux counts as a CPU, a single hardware thread. A core with [simultaneous multithreading](https://en.wikipedia.org/wiki/Simultaneous_multithreading) (SMT) runs two CPUs, and a core without it runs one.

## Design

### Queues

Each [last-level cache](https://en.wikipedia.org/wiki/CPU_cache#Multi-level_caches) (LLC) owns one queue for the tasks that may run on any of its CPUs, ordered by *virtual deadline*. Each CPU also owns one queue for tasks that are pinned to it, and a single first-in, first-out queue serves as a fallback.

### Latency score

A task's score grows with how often it wakes up and shrinks with how long it runs, with run times compressed on a logarithmic scale. Scores pass between a task and the tasks it wakes, so the workers of a game's main thread rank close to it. Long bursts of CPU time cost more virtual time, which moves the task's next deadline further out.

### Placement

When a task wakes up, scx_flow claims an idle CPU atomically, so two CPUs never pick the same one, and it prefers a CPU whose whole core is idle. It looks first in the largest L3 cache (for latency critical tasks), then in the same core group, the same LLC and the same NUMA node. A task that wins an idle CPU is dispatched straight to it, and a task that is still running when its slice ends simply continues if nothing else is waiting.

### Time slices

Each CPU splits a budget of 10 ms among the tasks waiting for it, with extra time for tasks that run long frames. A timer ends every slice on time, whatever the kernel's tick rate.

### Preemption

An urgent task that is queued behind a running one shortens that task's slice and interrupts its CPU, both when it is queued and again when its deadline arrives. A thread that calls `sched_yield()` hands its CPU to a task that is due sooner.

### Power and hybrid processors

CPUs that recently ran a latency critical task are kept out of deep idle states, which take longer to wake from. Busy CPUs ask for the highest frequency, and CPUs that have been idle for a while ask for half of it. On [hybrid processors](https://en.wikipedia.org/wiki/Heterogeneous_computing) with fast and slow cores, latency critical tasks prefer the fast cores and long-running tasks prefer the slow ones.

## Typical use cases

- **Latency sensitive work**, such as audio editing.
- **Desktop use**, such as gaming with browser tabs open.
- **Batch work**, such as compiling and rendering.

> [!TIP]
> Start scx_flow with `--helicoprion` to try the *helicoprion mode*. This mode is for research into whether it benefits users more than running without it. User feedback may be shared with other developers to help improve other schedulers and, where possible, the [helicoprion](https://github.com/Seafoam-Labs/helicoprion) benchmark itself.

## Capping the clock

Games can push a laptop processor to its thermal limit, where the firmware [throttles](https://en.wikipedia.org/wiki/Dynamic_frequency_scaling) it. scx_flow can lower the highest clock of every CPU while it runs, which often keeps the processor out of throttling at nearly the same frame rate.

On a Ryzen 7 6800H laptop with the performance power profile, a cap of 3600 MHz gave the following results in a game benchmark.

| | Average FPS | 1% low | 0.1% low | Power | Temperature |
|---|---|---|---|---|---|
| No cap | 161 | 124 | 106 | 55 W | 100°C |
| 3600 MHz cap | 160 | 121 | 98 | 26 W | 63°C |

The cap only changes `scaling_max_freq` in [cpufreq](https://docs.kernel.org/admin-guide/pm/cpufreq.html). Boost, the governor, the energy performance preference and the power profile are left as they are. The old limits are written back when scx_flow exits, and a reboot clears the cap as well.

### Options

- **`--max-freq <MHz>`** caps every CPU at the same clock. On processors with fast and slow cores, such as Intel P-cores and E-cores or Arm [big.LITTLE](https://en.wikipedia.org/wiki/ARM_big.LITTLE), each CPU is capped at the lower of the value and its own maximum, so a CPU that already runs at or below the value is left alone. A value above the fastest CPU's maximum, or below the highest minimum of any CPU, is rejected, and the error shows the valid range.
- **`--max-freq-percent <N>`** caps each CPU at *N* percent of its own maximum, where *N* is a whole number from `1` to `99`. It cannot be combined with `--max-freq`.
- **`--restore-freq`** is a one-off command. It writes back the clock limits and idle state limits that a killed scx_flow left behind, then exits without starting the scheduler. If no clock limits were saved, it raises every CPU to its own maximum instead. It takes no other options, and it refuses to run while another scx_flow that owns the limits is still running.

The cap options are off by default and accept only whole numbers, so values such as `3.6GHz` or `50%` are refused before anything is changed. When the cap is applied or removed, scx_flow logs `Frequency:` lines showing the old and new clock of each CPU, and which CPUs were skipped.

```bash
sudo scx_flow --max-freq 3600
sudo scx_flow --helicoprion --max-freq-percent 75
sudo scx_flow --restore-freq
```

### Choosing a value

The simplest way is to use `--max-freq-percent`. Start at `50`, play for a few minutes while watching the frame rate and the processor temperature, then raise the value in small steps, such as `5` at a time. Stop at the value where the frame rate holds steady and the temperature is still comfortable. On the Ryzen 7 6800H above, `75` comes to about 3600 MHz, the cap used in the table.

### After a crash

If scx_flow is killed with `kill -9`, it cannot write the old limits back. The next start of scx_flow restores them, unless another scx_flow that owns them is still running. Running `sudo scx_flow --restore-freq` restores them without starting the scheduler.

## Limitations

- Adding or removing CPUs while it runs (hotplug) makes scx_flow reload.
- Linux 7.2 or newer is recommended.

## Credits

scx_flow is made possible by the support of the sched_ext community. Credit goes to the developers and contributors whose work inspired it and who helped with its development.
