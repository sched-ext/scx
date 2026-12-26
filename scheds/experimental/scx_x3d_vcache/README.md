# scx_x3d_vcache

An experimental `sched_ext` scheduler for dual-CCD AMD Ryzen X3D processors (7900X3D, 7950X3D, 9900X3D, 9950X3D).

## Overview

On dual-CCD X3D chips, one chiplet carries 96 MiB of 3D V-Cache while the other carries 32 MiB L3 with higher boost clocks. `scx_x3d_vcache` reads three AMD hardware performance counters (`local L3 fills`, `RAM fills`, and `retired instructions`) on context switches and ticks to decide where each thread belongs:

- **Compute-heavy tasks** with low memory traffic run on the faster-clocked chiplet, choosing physical cores in CPPC preferred-core (`amd_pstate_prefcore_ranking`) order.
- **Memory-heavy tasks** with sustained DRAM traffic receive a short, serialized trial on V-Cache: tasks whose RAM misses drop stay on V-Cache, while streaming cache polluters are moved to the other chiplet so active V-Cache workloads stay fast.
- **Short interactive tasks and sync thread pairs** (games, audio, input, IPC) use zero-IPI same-core handoff when both peers are short-burst on the target chiplet, skip redundant switch-time PMU reads for sub-30 µs micro-bursters (with tick sampling preserving phase changes), and can preempt busy background tasks quickly.

Supports up to 64 CPUs, both AMD Zen 4 (Family 25) and Zen 5 (Family 26), strict fail-closed topology validation, `hotplug_seq` tracking, and `sd_notify` (`READY=1` / `WATCHDOG=1`) supervision.

## Usage

```bash
cargo build --release -p scx_x3d_vcache
sudo ./target/release/scx_x3d_vcache
```

Flags:
- `--pmu-off`: Keep counters and classification running, but disable PMU-based chiplet routing (ablation control).
- `--no-pmu-open`: Do not open perf events or attach sampling hooks.
- `--quiet`: Suppress startup banner.

A standalone repository with both this Rust version, a minimal single-binary C version, systemd opt-in units, and reproducible benchmarks is available at https://github.com/JackSkellet/scx_x3d_vcache.
