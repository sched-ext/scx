# Developer Guide

## eBPF

The scheduling logic for `sched_ext` schedulers is written in eBPF (BPF). For
high level documentation the kernel docs should be referenced.

- [kernel documentation](https://docs.kernel.org/bpf/index.html)
- [eBPF docs](https://ebpf-docs.dylanreimerink.nl/)
- [`rustdocs` and `sched_ext` for-next docs](https://sched-ext.github.io/scx/)

When working on schedulers the following documentation is rather useful as
schedulers will use a combination of BPF cpumasks, helper functions, kfuncs and
maps for scheduling logic.

- [BPF maps](https://docs.kernel.org/bpf/maps.html)
- [bpf helper functions](https://man7.org/linux/man-pages/man7/bpf-helpers.7.html)
- [kfuncs](https://docs.kernel.org/bpf/kfuncs.html)
- [BPF cpumasks](https://docs.kernel.org/bpf/cpumasks.html)

The [kernel BPF tests](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/tools/testing/selftests/bpf)
are also a useful source of examples of BPF functionality.

## Scheduling

The [kernel scheduling docs](https://docs.kernel.org/scheduler/index.html)
provide a high level overview of the existing scheduler subsystem. The kernel
docs cover various topics such as deadline scheduling, realtime scheduling and
the interaction of schedulers with other system resources.

When schedulers are written to scale beyond more than a single core eventually
the scheduler needs to implement a load balancing algorithm. Calculating the
load between scheduling domains becomes a difficult problem. `sched_ext` has a
common crate for calculating weights between scheduling domains. See the
`infeasible` crate in `rust/scx_utils/src` for the implementation.

## Development kernels

The kernels used by the CI are defined in the job matrices in
`.github/workflows/ci.yml`, which list the git URL and tag for each tested
kernel (the `for-next` branch of the `sched_ext` tree, recent stable releases
and `bpf-next`). The kernels are built with the kernel config at
`./kernel.config`.

We use `virtme-ng` for testing in the CI environment, and it should be
possible to reproduce behaviour locally with the same kernels: clone the
repository and tag listed in the matrix, build the kernel with
`./kernel.config`, and run it with `virtme-ng`.

## Rust

We use `cargo fmt` to ensure consistency in our `Rust` code. This runs on PRs in
the CI and will fail with a patch if your code doesn't match. The toolchain is
pinned in `rust-toolchain.toml` (currently stable); if you have `rustup`
installed, it will pick up the pinned version automatically.

    $ cargo fmt

### Raising the minimum Rust version

Every package states its minimum supported Rust version (MSRV) as
`rust-version` in its own `Cargo.toml`; there is no workspace-wide setting.
Cargo's resolver goes by the `rust-version` of each package that uses a
dependency, so for a shared dependency the lowest one wins, and raising only
some of the manifests unlocks nothing. `scripts/bump-msrv.sh` raises all of
them. Run it in the repository root:

    $ scripts/bump-msrv.sh 1.95

It sets `rust-version` in the `[package]` section of every `Cargo.toml` that
Git tracks, the crates outside the workspace (`bpf/`, `plugins/`) included, and
adds it to a package that has none. The virtual workspace manifest and packages
that inherit `rust-version` from the workspace are left alone. The nested
`Cargo.lock` files need no refresh: a lockfile does not record `rust-version`.

Then let the resolver pick the versions the new minimum allows, and check that
the workspace builds with exactly that toolchain:

    $ cargo update
    $ cargo +1.95 check --workspace

`README.md` states the minimum toolchain too (`Rust` toolchain: >=1.91) and has
to follow. `rust-toolchain.toml` and the CI use the stable channel, so there is
nothing to change in them.

To see what a higher minimum would unlock before changing any manifest, with
`cargo upgrade` from [cargo-edit](https://github.com/killercup/cargo-edit):

    $ cargo upgrade --incompatible --rust-version 1.95 --dry-run

## Useful Tools

## [systing](https://github.com/josefbacik/systing)

`systing` is a tool that generates perfetto traces and collects stack traces.
It produces a large amount of process specific info for debugging scheduling
issues. It is able to target by pid or cgroup.

## [scxtop](https://github.com/sched-ext/scx/blob/main/tools/scxtop/README.md)

`scxtop` is a top like tool that collects and aggregates various perf and
`sched_ext` events. See the
[README](https://github.com/sched-ext/scx/blob/main/tools/scxtop/README.md) for
more details.

## [scxtui](https://github.com/sched-ext/scx/blob/main/tools/scxtui/README.md)

`scxtui` is a terminal UI for `scx.service`: it starts, switches, stops and
restarts the scheduler the unit runs, shows the kernel's own `sched_ext`
state next to it, and browses the unit's journal. See the
[README](https://github.com/sched-ext/scx/blob/main/tools/scxtui/README.md) for
more details.

### [Perfetto](https://perfetto.dev/)

[Perfetto](https://perfetto.dev/) is a profiling and trace visualization
platform. It can be used to view scheduling data, which is useful for
understanding scheduling decisions. The [`sched_ftrace.py`](scripts/sched_ftrace.py)
script can be used to generate a ftrace compatible with Perfetto.

```bash
$ sudo ./scripts/sched_ftrace.py > sched.ftrace
```

The output of the script can then be loaded into the perfetto UI:
![perfetto](https://github.com/user-attachments/assets/23e18bd4-8016-40e7-8b49-d2be8ef62f1b)

### perf

The Linux `perf` tool has a subcommand for profiling scheduling `perf sched`.
The interface is text driven, but is able to provide various timeline views and
aggregations of scheduler events. The following is an example of using `perf
sched` to get a timeline histogram with additional scheduling metrics.

```bash
$ perf sched record
$ perf sched timehist -Vw --state
           time    cpu  0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0  task name                       wait time  sch delay   run time  state
                                                                                                           [tid/pid]                          (msec)     (msec)     (msec)
--------------- ------  ---------------------------------------------------------------------------------  ------------------------------  ---------  ---------  ---------  -----
  960264.500659 [0000]                                                                                     perf[1635250]                                                    awakened: migration/0[19]
  960264.500680 [0000]  s                                                                                  perf[1635250]                       0.000      0.000      0.000      D
  960264.500683 [0000]                                                                                     migration/0[19]                                                  awakened: perf[1635250]
  960264.500809 [0001]                                                                                     perf[1635250]                                                    awakened: migration/1[24]
  960264.500814 [0001]   s                                                                                 perf[1635250]                       0.000      0.000      0.000      D
  960264.500816 [0001]                                                                                     migration/1[24]                                                  awakened: perf[1635250]
  960264.500824 [0001]   s                                                                                 migration/1[24]                     0.000      0.005      0.009      S
  960264.502403 [0001]   i                                                                                 <idle>                              0.000      0.000      1.579      I
  960264.502418 [0001]   s                                                                                 HTTPSrvExec39[3403538/3403436]      0.000      0.000      0.014      S
  960264.506002 [0001]   i                                                                                 <idle>                              0.014      0.000      3.583      I
  960264.506045 [0001]   s                                                                                 CfgrIO0[13302/13094]                0.000      0.000      0.043      S
  960264.506763 [0001]                                                                                     swapper                                                          awakened: chef-client[1629157]
  960264.506767 [0001]   i                                                                                 <idle>                              0.043      0.000      0.721      I
  960264.506784 [0001]   s                                                                                 chef-client[1629157]                0.000      0.003      0.017      S
  960264.507622 [0001]   i                                                                                 <idle>                              0.017      0.000      0.837      I
  960264.507806 [0001]                                                                                     mcrcfg-fci[1635235/1635080]                                      awakened: GlobalCPUThread[1635186/1635080
  960264.507937 [0001]                                                                                     mcrcfg-fci[1635235/1635080]                                       awakened: FalconClientThr[1635187/1635080
  960264.507996 [0001]                                                                                     mcrcfg-fci[1635235/1635080]                                       awakened: CfgrIO0[1635185/1635080]
  960264.508007 [0001]   s                                                                                 mcrcfg-fci[1635235/1635080]          0.000      0.000      0.384      S
  960264.508079 [0001]   i                                                                                 <idle>                               0.384      0.000      0.071      I
  960264.508100 [0001]                                                                                     ThriftSrv.N2104[1635036/2683498                                   awakened: IOThreadPool0[2685229/2683498]
  960264.508108 [0001]   s                                                                                 ThriftSrv.N2104[1635036/2683498      0.000      0.000      0.029      S
  960264.508638 [0001]   i                                                                                 <idle>                               0.029      0.000      0.529      I
  960264.508655 [0001]                                                                                     ThriftSrv.N2104[1635036/2683498                                   awakened: ThriftIO70[2683693/2683498]

```

### `bpftool`

[`bpftool`](https://github.com/libbpf/bpftool) contains many utilities for
interacting with the BPF subsystem and BPF programs. If you need to know
what BPF programs, maps, iterators are loaded on a system `bpftool` will
provide all this information.

Listing BPF maps:

```bash
$ sudo bpftool map list
11: hash_of_maps  name cgroup_hash  flags 0x0
        key 8B  value 4B  max_entries 2048  memlock 172992B
        pids systemd(1)
```

Listing `struct_ops`:

```bash
$ sudo bpftool struct_ops list
21381: layered         sched_ext_ops
```

### `retsnoop`

[`retsnoop`](https://github.com/anakryiko/retsnoop) is a BPF tool for tracing
linux. It is very useful if you are trying to understand the flow of kernel
functions. This can be useful when BPF verification issues are encountered. The
following example shows how the verifier `do_check_common` function can be
traced.

```bash
$ sudo retsnoop -e 'do_check*' -a ':kernel/bpf/*.c' -T
07:55:28.049718 -> 07:55:28.049797 TID/PID 270611/270611 (bpftool/bpftool):

FUNCTION CALL TRACE                 RESULT     DURATION
---------------------------------   ---------  --------
→ do_check_common
    → init_func_state
        ↔ tnum_const                [0]         2.084us
    ← init_func_state               [void]      6.648us
    ↔ tnum_const                    [0]         2.662us
    → do_check
        ↔ mark_reg_unknown          [void]      2.251us
        ↔ tnum_const                [0]         2.421us
        ↔ reg_bounds_sanity_check   [0]         2.049us
        ↔ check_reference_leak      [0]         2.014us
        → check_return_code
            ↔ mark_reg_read         [0]         2.212us
        ← check_return_code         [0]         6.531us
        ↔ pop_stack                 [-ENOENT]   2.099us
    ← do_check                      [0]        34.822us
    ↔ pop_stack                     [-ENOENT]   2.167us
← do_check_common                   [0]        76.413us

                    entry_SYSCALL_64_after_hwframe+0x4b  (entry_SYSCALL_64 @ arch/x86/entry/entry_64.S:130:0)
                    do_syscall_64+0x6a                   (arch/x86/entry/common.c:0:0)
                    __x64_sys_bpf+0x18                   (kernel/bpf/syscall.c:5792:1)
                    . __se_sys_bpf                       (kernel/bpf/syscall.c:5792:1)
                    . __do_sys_bpf                       (kernel/bpf/syscall.c:5794:9)
                    __sys_bpf+0x27e                      (kernel/bpf/syscall.c:0:9)
                    bpf_prog_load+0x593                  (kernel/bpf/syscall.c:2908:6)
                    bpf_check+0x1066                     (kernel/bpf/verifier.c:21608:8)
                    . do_check_main                      (kernel/bpf/verifier.c:20938:8)
    76us [0]        do_check_common+0x552                (kernel/bpf/verifier.c:20856:9)
!    2us [-ENOENT]  pop_stack
```

### `bpftrace`

[`bpftrace`](https://github.com/bpftrace/bpftrace) is a high level tracing
language for BPF. When working with `sched_ext` `bpftrace` programs can be used
for understanding scheduler run queue latency as other scheduler internals. See
the `scripts` dir for examples.

### `bpftop`

[`bpftop`](https://github.com/Netflix/bpftop) is a top/htop like program that
provides an overview of bpf program usage. It shows period and total average
runtime for each eBPF program, which is useful in understanding each scheduler
subprogram.

### `stress-ng`

For generating synthetic load on a system
[`stress-ng`](https://github.com/ColinIanKing/stress-ng) can be used.
`stress-ng` can generate different types of load on the system including cpu
bound, fork heavy, NUMA, cache heavy and more.

### `veristat`

[`veristat`](https://github.com/libbpf/veristat) is a tool to provide statistics
from the BPF verifier for BPF programs. It can also be used to compare
verification stats across runs. This is useful when trying to optimize BPF
programs for their instruction count.

### `turbostat`

[`turbostat`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/tools/power/x86/turbostat)
is a tool for inspecting CPU frequency as well as power utilization. When
optimizing schedulers for energy performance `turbostat` can be used to
understand the energy required per operation.

### `schbench`

[`schbench`](https://github.com/masoncl/schbench)
is a synthetic scheduler benchmark designed to mimic production web workloads.
It targets three key aspects: full CPU saturation, long timeslices, and low wakeup latency.
These characteristics help reveal scheduler issues that can affect request-per-second (RPS) performance.

### `cachyos-benchmarker`

[`cachyos-benchmarker`](https://github.com/CachyOS/cachyos-benchmarker)
is a lightweight benchmarking and stress testing tool, based on [mini-benchmarker](https://gitlab.com/torvic9/mini-benchmarker) by Tor Vic.
It runs a variety of real-world and synthetic workloads, such as kernel build, ffmpeg, x265, y-cruncher, and more.
It’s particularly useful for exposing scheduler issues under stress, and works across most Linux distributions.
