<div align="center">

# scx_cake

**A zero-flag Linux `sched_ext` CPU scheduler tuned for games and everyday responsiveness.**

![Version 1.4.9](https://img.shields.io/badge/version-1.4.9-1f6feb?style=flat-square)
![Linux 6.12–7.4+](https://img.shields.io/badge/linux-6.12%20%E2%80%93%207.4%2B-238636?style=flat-square)
![Zero-Flag Policy](https://img.shields.io/badge/config-zero--flag-8957e5?style=flat-square)
![License GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-6e7681?style=flat-square)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Hardware](#hardware-aware-out-of-the-box) · [Kernel features](#kernel-features) · [Limits](#limits) · [Research](#research) · [Development](#development)

</div>

`scx_cake` schedules purely from live thread behavior and CPU topology — never
from a game name or a profile. Named after the CAKE network queue manager, it
runs on any Linux kernel with `sched_ext` (6.12+) and needs no flags: the
default *is* the policy.

- **Zero idle waste:** no runnable task waits while an eligible CPU sits free.
- **Cache-first anchors:** dominant game and render threads keep warm physical cores via *Fixed Homes* and *Seats*.
- **Fair, self-sizing slices:** virtual runtime and 1-division burst slices keep compute tasks from starving interactive frames.

> [!NOTE]
> This README describes this checkout. An installed package may be older
> or newer, so check `scx_cake --version` and `scx_cake --help`.

---

## Quick start

With a distribution package, through `scx_loader`:

```sh
scxctl start --sched cake    # start cake
scxctl get                   # show the running scheduler
scxctl stop                  # return to the kernel's default scheduler
```

From this checkout, after a [build](#build):

```sh
./target/release/scx_cake    # run the default policy; Ctrl+C stops it
```

Loading a scheduler needs permission from your scheduler service or an
admin. While cake runs, `cat /sys/kernel/sched_ext/root/ops` starts with
`cake`.

Two flags inspect the host and the binary without attaching:

```sh
scx_cake --version           # version and binary SHA-256
scx_cake --print-topology    # CPU policy limits, core ranks and preferred cache domain
```

> [!TIP]
> Cake discovers CPU topology and calibrates switch latency once at startup.
> Apply BIOS, X3D mode, and CPU frequency policy changes before starting Cake,
> and restart it to pick up later changes. Run `--print-topology` to inspect
> what a fresh start will use.

Unknown options, such as the legacy `--profile gaming` or `-p powersave`
from `scx_loader`, are skipped with a warning and Cake still starts.

---

## How it works

```mermaid
flowchart LR
    W["Task wakes"]

    subgraph FAST["Fast Path (select_cpu)"]
        S["Fixed Home / Handoff / Seat / Warm / Clean Idle"]
    end

    subgraph SLOW["Contention & Steal Path"]
        E["enqueue"]
        Q["Owner Queue or LLC Wake Pool"]
        D["dispatch (oldest vtime)"]
        E --> Q --> D
    end

    L["CPU Local DSQ"]
    R["CPU runs task"]

    W --> S
    S -->|"idle claimed"| L
    S -->|"no idle CPU"| E
    E -->|"preempt"| L
    D --> L
    L --> R
    R -->|"slice used up"| E
```

1. **Direct idle placement:** when a task wakes, Cake tries to anchor it on its
   Fixed Home, hand it off serially, retake its Seat, reuse its warm CPU, or
   claim a clean idle CPU. If claimed, it runs there next with zero queue wait.
2. **Contention routing:** if no CPU took the wake immediately, `enqueue`
   preempts an occupant whose turn is up (shielding elevated-nice and
   Fixed-Home anchors) or places the task in its LLC wake pool or CPU owner
   queue. A task pinned to one CPU goes straight to its local DSQ when its
   owner queue is empty and the CPU is idle or preemptible.
3. **Slice expiry:** a task that uses up its slice returns to its CPU's owner
   queue.
4. **Work-conserving dispatch:** a CPU needing work takes remote LLC offers
   first, then its own queue or LLC pool (oldest `vtime` first), deflects work
   away from active Fixed-Home/seat cores when a free peer exists, and steals
   from other owner queues in cache-topology order last.
5. **Cooperative yields:** a task calling `sched_yield` keeps its slice unless
   work is waiting for its CPU.

**Placement & IRQ awareness:** Placement weighs a warm cache, whole idle cores,
SMT siblings, big cores first on hybrid CPUs, platform core ranking, and IRQ
load (measured IRQ+softirq share, live in-handler depth, and imminent tick).

**Self-sizing slices:** Slice length comes from the task's own run time, age,
and voluntary switches. Wake-protection uses the startup-calibrated floor
(`512` to `4096 ns`), while execution grants enforce a `32.8 us` floor
(`750 us` for Fixed-Home wakes) and cap at `1.5 ms` (`750 us` for compute
tasks). Kernel threads placed directly receive a flat `3 ms`.

The complete policy, with every route and threshold, is documented in
[DESIGN.md](./DESIGN.md#where-work-goes).

<details>
<summary><b>Glossary (terms used in Cake)</b></summary>

| Term | Meaning |
|---|---|
| `sched_ext` | the kernel interface for CPU schedulers written in BPF; Cake's policy runs in the kernel, its loader in user space |
| LLC | the last-level cache that a group of CPUs shares |
| DSQ | a `sched_ext` dispatch queue; each CPU also has a local DSQ that it runs tasks from |
| Owner queue | the DSQ each CPU owns for its own tasks |
| Wake pool | one shared DSQ per LLC for wakes that no CPU took at once |
| Virtual runtime | CPU time scaled by nice weight; queues are ordered by it, oldest first |
| Slice | how long a task may run before the scheduler looks again |
| Seat | a CPU that a pipeline-stage task — one whose mean burst meets the calibrated seat-burst threshold (`64` to `256 us`) — returns to; a preference, not a reservation |
| Fixed home | a physical core anchored to a busy, unpinned, normal-or-elevated priority thread on one-word hosts; under heavy worker-pool crowding, switches to a Tier-1 cap (25% of cores) for the dominant frame/render threads |

</details>

<details>
<summary><b>BPF callback map (<code>src/bpf/cake.bpf.c</code>)</b></summary>

Each step in the pipeline maps to a `sched_ext` callback in
[src/bpf/cake.bpf.c](./src/bpf/cake.bpf.c):

| Callback | The kernel calls it when | Cake |
|---|---|---|
| `cake_select_cpu` | a task that may run on more than one CPU wakes | fixed home, serial handoff, seat retake, warm home, or idle claim |
| `cake_enqueue` | a task becomes runnable and was not placed | picks the route in step 2 |
| `cake_dispatch` | a CPU's local DSQ is empty | moves work as in step 4 |
| `cake_yield` | a task calls `sched_yield` | keeps or zeroes the slice |
| `cake_running`, `cake_stopping` | a task starts or stops running | stamps the run, advances the frontier locklessly, charges virtual runtime, and samples fixed homes |
| `cake_init_task` | a task is forked, or Cake attaches | creates the task's storage record while no rq lock is held |
| `cake_cpu_release` | a higher scheduling class takes the CPU | re-enqueues waiting local tasks and kicks an idle CPU to serve the owner queue when possible |
| `cake_update_idle` | a CPU goes idle or wakes | serves pool work that arrived as it went idle; keeps Cake's idle word, or tracks idle CPUs past ID 63 on wide hosts |

</details>

---

## Hardware-aware out of the box

Nothing from the build machine is baked in. At launch, Cake reads topology,
core classes, cache layout, and runs microsecond switch probes to calibrate
its thresholds to the host:

| Platform | Automatic behavior (zero flags) |
|---|---|
| **AMD X3D / Multi-CCD** | Detects asymmetric L3 cache sizes and BIOS X3D/preferred-core mode; anchors Fixed Homes and stage tasks onto the preferred CCD. |
| **Intel Hybrid (P / E / LP-E)** | Reads kernel core classes (`cpu_core`, `cpu_atom`, `cpu_lowpower`) and CPPC preferred-core ranks; prioritizes P-cores, whole idle cores, and clean non-IRQ cores first. |
| **Desktop & Workstation (0–63 CPUs)** | Uses Cake's lockless 64-bit idle word, per-LLC wake pools (up to 16 LLCs), Fixed Homes, and Seats with zero builtin-idle overhead. |
| **Wide Hosts (>64 CPUs)** | Automatically falls back to the kernel idle picker and scales cleanly up to 1,024 CPU IDs with cache-aware steal rings (IDs `0–127`). |

---

## Requirements

Cake needs **Linux 6.12 or newer** with `CONFIG_SCHED_CLASS_EXT=y`, BPF, and
BTF (see [kernel.config](../../../kernel.config)). Building from source needs
the repository's [Rust toolchain](../../../rust-toolchain.toml), Clang with
BPF support, and the [build dependencies](../../../README.md#build--install).

### Kernel features

Cake inspects the **running kernel's live BTF and symbols at startup** — never
the build machine — and disables unsupported paths before attach so fallbacks
carry **zero hot-path latency**.

| Feature | Requires | Without it (automatic fallback) |
|---|---|---|
| Queued wakeup ops flag (`SCX_OPS_ALLOW_QUEUED_WAKEUP`) | Stock Linux 6.13+ | Omitted cleanly at launch on 6.12 |
| Cached rq clock (`ops.running`, pool stamps) | Stock Linux 6.14+ | `scx_bpf_now()` |
| Requeue cause & immediate home reclaim (`SCX_TASK_REENQ_*`, `SCX_ENQ_IMMED`) | Stock Linux 7.3 / 7.4+ | Standard wake-pool fallback |
| Native CTZ / POPCNT | Optional patch 1 + x86 BMI1 & POPCNT | Portable BPF bit math |
| Direct DSQ index | Optional patch 3 (kernel side only) | Hash lookup |
| `--kernel-signals` (input/fence wakes, IRQ time) | Optional patch 4 | Reports unavailable and runs normally |

Optional patches live in
[experimental-patches](https://github.com/RitzDaCat/experimental-patches);
patch numbers follow the `kernel/sched-ext/cachyos-<ver>/` series.

---

## Limits

| Limit | Value | Past it |
|---|---|---|
| Fast idle claim, seats, fixed homes, per-LLC pools | CPU IDs `0` to `63` | Kernel idle picker, one shared pool |
| Wake pools | `16` LLCs | One shared pool |
| Cache-aware steal order | CPU IDs `0` to `127` | Plain ring walk |
| CPU ID span | `1024`, possible CPUs included | Refuses to start |
| Starvation fallback | Fixed `24 ms` | Dispatch serves the waiting pool first ([DESIGN.md](./DESIGN.md#starvation-fallback-24-ms)) |

> [!WARNING]
> **Safety nets:** Cake can request a voluntary return to native scheduling
> during dispatch if a deep queue (`>= 64` tasks) has an overdue head
> (`>= 2.5 s`) and the dispatching CPU cannot serve its first eight tasks.
> The kernel also enforces a `5 s` runnable-task watchdog. Both recovery paths
> require the kernel to make progress.

---

## Research

Cake changes strictly by measurement: a pattern becomes the default only after
an A/B test against the current default, and rejected patterns leave the code
while keeping their record.

| Document | Contents |
|---|---|
| [STATE.md](./STATE.md) | Current state, the [pattern ledger](./STATE.md#pattern-ledger) of every pattern tried (kernel need, numbers, verdict), and owed work |
| [DESIGN.md](./DESIGN.md) | Complete scheduling policy as built and its known limits |
| [docs/PERFORMANCE.md](./docs/PERFORMANCE.md) | Measurement methodology: metric levels, slot ordering, noise grading, build identity |
| [docs/research/](./docs/research/README.md) | Dated investigations with methods and tables |
| [docs/README.md](./docs/README.md) | Full documentation map |

Results rank **game frame times** above **synthetic frames**, synthetic frames
above **per-callback nanoseconds**, and those above **static instruction
counts**. Every result names its build by the binary SHA-256 printed by
`scx_cake --version`. The bench harness and raw run data live outside this
repository; the reports above carry the numbers and methods.

---

## Development

### Build

```sh
cargo build --locked --release -p scx_cake
```

`./scheds/rust/scx_cake/cake build` builds it too.

### Tests

```sh
cargo test --locked -p scx_cake
```

The unit and CLI tests never attach. The verifier-load test is ignored by
default because it requires BPF privileges.

### Flags

The default policy needs no flags. Apart from the inspect flags, every flag is
for testing and leaves once its test ends.

<details>
<summary><b>Inspect &amp; testing flags</b></summary>

**Inspect and diagnose:**

| Flag | Does |
|---|---|
| `-h`, `--help` | list flags and toggles, then exit |
| `-V`, `--version` | print the version and binary SHA-256, then exit |
| `--print-topology` | print the CPU layout and core preferences, then exit |
| `--inspect-bpf NEW_DIR` | load the BPF, save its instructions, exit without attaching |
| `-v`, `--verbose` | libbpf output, startup detail and calibration, kernel event counts at exit |

**Testing:**

| Flag | Default | Does |
|---|---|---|
| `--toggle NAME=0\|1` | | set a toggle; repeatable, the last one wins |
| `--handoff-ns NS` | auto (`1464` fallback) | override the probed handoff floor (`32` to `750000 ns`), scaling serial handoff, sub-handoff, and deep-idle cutoffs (seat-burst scales from the cross-CPU probe when available) |
| `--native-bitops` | auto | require native CTZ/POPCNT; fail without them |
| `--portable-bitops` | off | force portable CTZ/POPCNT |
| `--kernel-signals off\|observe\|on` | `off` | patch 4: `observe` counts the signals, `on` also uses them for placement |
| `--signal-report NEW.csv` | off | save the signal counters at exit; needs `observe` or `on` |

The `probe` toggle defaults to `0`. Set to `1`, it prints placement and delay
diagnostics at exit, separate from `-v`. A bad toggle is skipped with a warning.

</details>

<details>
<summary><b>Source tree</b></summary>

| File | Purpose |
|---|---|
| [src/main.rs](./src/main.rs) | loader: flags, startup calibration, live BTF gating, host shape to rodata, attach |
| [src/exit_report.rs](./src/exit_report.rs) | reports after detach: probe census, pool counters, kernel events, signal CSV |
| [src/core_performance.rs](./src/core_performance.rs) | platform core ranking, read once at start |
| [src/build_identity.rs](./src/build_identity.rs) | SHA-256 of the running binary, for the start banner and `--version` |
| [src/inspect_bpf.rs](./src/inspect_bpf.rs) | `--inspect-bpf`: per-program BPF and JIT dump after the verifier load |
| [src/bpf/cake.bpf.c](./src/bpf/cake.bpf.c) | scheduling policy |
| [src/bpf/wake-signals.bpf.h](./src/bpf/wake-signals.bpf.h) | `--kernel-signals` reads |
| [src/bpf/intf.h](./src/bpf/intf.h) | shared constants and limits |
| [bench/README.md](./bench/README.md) | bench tools |

</details>

### Versions

Versions follow `MAJOR.MINOR.PATCH`. The minor number moves for a new default
construct or kernel feature; the patch number moves for refinements to existing
constructs and for fixes. Tester builds from `experimental-patches` end in
`-exp`.

### Bug reports

A bug report needs the version or commit, the kernel version, the CPU, the
launch arguments, and the scheduler and kernel logs.

## License

GPL-2.0-only.
