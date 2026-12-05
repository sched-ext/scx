# scx_rustsched_loader

Loading and running a Rust BPF sched_ext scheduler from user space: the
configuration table's kernel entries resolved from the running kernel's BTF,
the struct_ops map the kernel can take, the map sizes set before the load,
the attach, the exit record, the arena statistics, the per-callback profiler
and the sampler of the per-CID queues, which reads them from the arena
through scx_rustsched's `edq.rs`. `tiers` reads the CPU capacities and the
kernel's asymmetric packing priorities and hands them to the BPF program per
CPU.

`main!` is a scheduler's whole `main()`: it parses the command line,
loads and attaches the scheduler, and runs it until Ctrl-C, the end of
`--duration`, or the kernel ejects it. Every scheduler gets `--verify`,
`--exit-dump-len`, `--timeout-ms` (the watchdog timeout, in place of the
scheduler's own), `--version` and libbpf's options from it. What a
scheduler adds is its options and what it implements of `Scheduler`.

## Options and tunables

`Opts` is a `clap::Args` structure, written as in any other scheduler,
and each of its fields sets the tunable of the same name. The BPF side
declares those from the same structure, with `scx_rustsched::opts!()`:

```rust
#[derive(clap::Args)]
struct Opts {
    /// Scheduling slice duration in microseconds.
    #[clap(short = 's', long, default_value = "5000")]
    slice_us: u64,
}

impl scx_rustsched_loader::Scheduler for Opts {}

scx_rustsched_loader::main!("description", Opts);
```

`--slice-us 1000` then sets `SLICE_NS`, to 1000000: an option in
microseconds or milliseconds, named `_us` or `_ms`, sets the tunable in
nanoseconds. The default the scheduler starts with is the one in `Opts`.

An option that is not the tunable's value as it stands has a name of its
own, and `Scheduler::settings()` sets the tunable from it, which the BPF
side declares with `scx_rustsched::params!`. A list of CPUs that the
scheduler takes as a mask, an array tunable, is one:

```rust
#[derive(clap::Args)]
struct Opts {
    /// CPUs to run tasks on first, as a list.
    #[clap(short = 'm', long, default_value = "")]
    primary_domain: String,
}

impl Scheduler for Opts {
    fn settings(&self, params: &mut Params) -> Result<()> {
        params.set("primary_cpus", &mask_of(&self.primary_domain)?)
    }
}
```

`Params::set()` takes values of the tunable's own type: one for an integer
or a bool, and for an array at most as many as it has elements, the rest
of which become zero. `settings()` sees only what the names leave over:
every other option is set before it runs.

An option that only the loader uses, such as one that says how to read
the CPU capacities, is marked `#[opts(no_bpf)]`, on a structure that also
derives `scx_rustsched_loader::Opts`. `opts!()` then declares no tunable for
it:

```rust
#[derive(clap::Args, scx_rustsched_loader::Opts)]
struct Opts {
    /// Treat every CPU as having the same capacity.
    #[opts(no_bpf)]
    #[clap(long)]
    uniform_capacity: bool,
}
```

`settings()` also chooses the ops flags the scheduler is loaded with,
starting from the ones `#[scheduler(flags = ...)]` declares. A flag the
kernel may lack is added there, from `compat`, which reads 0 for it on
such a kernel, and the BPF side asks `scx_rustsched::ops::enabled()` what it
got:

```rust
fn settings(&self, params: &mut Params) -> Result<()> {
    if !self.no_proxy_exec {
        params.add_flags(*compat::SCX_OPS_ENQ_BLOCKED);
    }
    Ok(())
}
```

Every tunable has to be set, by an option of its name or by
`settings()`. A scheduler with one that nothing sets does not start,
which is what a misspelled option comes to.

## Statistics

A scheduler has no statistics unless it provides them. `--stats`,
`--monitor` and `--help-stats` are every scheduler's options, and they
work for the one whose `Scheduler::stats()` returns its two callbacks:

```rust
impl Scheduler for Opts {
    fn stats(&self) -> Option<Stats> {
        Some(Stats::new(
            server_data,                           // describes Metrics
            |object| metrics(object),              // reads one sample
            |metrics, interval| show(&metrics),    // prints one sample
        ))
    }
}
```

The first callback reads the scheduler's metrics, a structure of its own
that scx_stats can serve, from the running object when a client asks. The
second prints what a client received, with `--stats` beside the scheduler
and with `--monitor` from another process.

`Stats::idle()` adds a third, called about ten times a second while
nobody asks, for what is kept only for a client, such as the callback
profiler's accounting, to be dropped.

`OpsProfiler`, `QueueSampler`, `arena_usage()` and `ArenaView` are there
for a scheduler's metrics to use.

## Startup and exit

What a scheduler prints when it starts and stops is its own. The loader
calls `Scheduler::attached()` once the scheduler is attached and its init
has run, and `Scheduler::stopped()` when it was unregistered without an
error. Each prints one line by default. `Attached` has a method for each
thing the loader knows about the run, such as `nr_cpus()`, `tick_ns()`,
`ops_flags()`, `tiers()` and `arena_usage()`, and `object()` to read what
the scheduler's init computed:

```rust
impl Scheduler for Opts {
    fn attached(&self, attached: &Attached<'_>) {
        info!("{} on {} CPUs, flags {:#x}", attached.name(),
              attached.nr_cpus().unwrap_or(0), attached.ops_flags());
    }
}
```

An error exit is reported by the loader, with the kernel's debug dump.
Every line goes through the logger the loader sets up, at info level, with
the time.

## The runtime's options

`Scheduler::runtime()` returns what the scheduler asks of the runtime, a
mask of `config::runtime`'s bits, and `Scheduler::capacity()` how the
CPUs' capacities and packing ranks are read.

## Load-time plugins

`--plugin PATH` loads a BPF ELF object (`.bpf.o`) that replaces callbacks
exported by the scheduler.
Repeat the option for disjoint callback sets. Conflicts are
errors; command-line order does not give a plugin precedence. `--verify`
loads the providers and populates the composed table without registering a
scheduler. Initialization and scheduling behavior require an attached test.

Plugins require Linux 7.3 or newer, or a kernel with the corresponding
features backported. Before opening the objects, the loader checks kernel
BTF for the sched_ext CID interface and the three-argument
`scx_bpf_cid_topo(cid, out, out__sz)` prototype. It reports missing features
and incompatible topology prototypes without relying on the kernel version.
Without plugins, schedulers still support the older topology interface.

A scheduler opts in from its BPF side. Its library says what it offers, in an
implementation of `plugin::Host`, and `#[scheduler]` names that type:

```rust,ignore
use scx_rustsched::plugin::{Callback, Host};

impl Host for MyScheduler {
    const NAME: &'static str = "scx_my_scheduler";
    const CONTRACT: u32 = 1;
    const CALLBACKS: &'static [Callback] = &[Callback::SelectCid, Callback::Enqueue];
}

#[scx_rustsched::scheduler(name = "my", plugin_host = MyScheduler)]
impl Native { ... }
```

A plugin links that library and defines the callbacks it replaces:

```rust,ignore
#[scx_rustsched::plugin(host = my_scheduler::MyScheduler, name = "fifo")]
impl Fifo {
    fn enqueue(task: &Task, flags: EnqFlags) { ... }
}
```

Each attribute generates a header in a section of the object, `.scx.host` and
`.scx.plugin`: the host's name, its contract version, the runtime ABI and the
plugin's name. The plugin's copy comes from the host's library. The loader
compares the two headers and reads the rest from the objects. The programs of
the plugin are the callbacks it replaces. A callback the host does not offer
fails the build of the plugin, and the loader checks it again.

`CONTRACT` is specific to the scheduler. Increment it when arena layouts or
callback semantics change. The verifier and the layout checks do not see
those. The runtime ABI is `scx_rustsched_abi::PLUGIN_ABI`.

`#[plugin]` takes the same typed arguments and returns as `#[scheduler]`. Use
`scx_rustsched_build::build_plugin()` for the existing kfunc/BTF fixups and
object variants.

The initial implementation supports CID-form callbacks. It protects the
framework lifecycle callbacks: init, exit, init_task, exit_task, enable,
dequeue, dispatch and update_idle. Replacing a callback replaces all of it,
including any scheduler accounting it performs. Plugins cannot call through
to the original implementation or change scheduler identity and ops flags.

The loader links the maps by name. A map that the host has too is the host's,
tunables and the arena included, and the plugin's object reuses its FD before
it is loaded. Map types, flags, dimensions, map_extra and BTF layouts must
match; runtime-sized entry counts and the exit dump buffer are adjusted to the
host. Matching sizes alone are insufficient.

Read-only literal data stays private. So does mutable state that says so in its
name: a `plugin_` map or a section that starts with `.data.plugin` or
`.bss.plugin`. Any other map the host does not have is an error, so a missing
runtime map cannot silently create a second allocator or independent
task-state table. Statics without a section of their own are refused as well,
since `.data` of the plugin is not `.data` of the host.

Each plugin has a partial struct_ops map for libbpf's verifier-target
resolution. That map is never populated or attached. The loader translates
the host's selected shadow table to the running kernel's BTF layout, puts
the selected program FDs into it, then populates and attaches the host map
once. This avoids cross-object pointers in libbpf's shadow table and keeps
every selected program associated with only the final table.
The host is loaded in full, so replaced built-in callbacks are still
verified even though the composed scheduler does not execute them.

`Loaded` retains all provider objects along with the host. Detachment
precedes their destruction. `OpsProfiler::sample_loaded()` reports the
selected callback providers; `sample()` remains available for an individual
object. Replacing callbacks adds no plugin dispatch to the scheduling path.

A plugin declares tunables of its own, integers or `bool`s, with a default:

```rust,ignore
scx_rustsched::plugin_params! {
    /// Cores in a group.
    GROUP_CORES: u32 = 8;
}
```

`--plugin-param my_plugin.group_cores=4` sets it, with the name of the plugin
and the tunable in lower case. Repeat the option for more parameters. The
values are written before the plugin is loaded and frozen, as the host's
tunables are, so reading one costs no map lookup. An unknown name and a value
outside the range of the type are errors. The loader prints the value of every
parameter at startup, also with `--verify`. The host's tunables keep their own
options, and a plugin reads them as the host does.

A plugin declares counters with `plugin_counters!`, and adds to one with
`HITS.add(1)`:

```rust,ignore
scx_rustsched::plugin_counters! {
    /// Wakeups placed by the plugin.
    HITS;
}
```

Its label is `my_plugin.hits`. Plugins loaded together have different names.
`Loaded::plugin_counters()` reads them by label, allowing a host to transport
and display a generic map of counters without knowing any plugin's policy,
map names or individual fields. `Loaded::plugin_objects()` remains available
for custom readers.

A plugin sets up what it needs in an `init()` of its own, which replaces
nothing in the host:

```rust,ignore
scx_rustsched::timer_map!(pub plugin_beat: Beat, entries: 1, callback: fire);

fn fire(_key: u32, timer: &Timer) {
    timer.start(1_000_000);
}

#[scx_rustsched::plugin(host = my_scheduler::MyScheduler, name = "beat")]
impl BeatPlugin {
    fn init() -> Result<(), Error> {
        Error::check(Beat::init(0))?;
        Beat::start(0, 1_000_000);
        Ok(())
    }
}
```

The loader runs it once, as a syscall program, after the scheduler is attached.
The host's state is ready then, but callbacks of the plugin can already have
run. If `init()` returns an error, the loader detaches the scheduler and exits.
`--verify` loads the program without running it. The timer map has a `plugin_`
name because it belongs to the plugin, and the kernel cancels its timers when
the loader exits. A plugin that only observes needs no callback at all.

See `scheds/experimental/scx_reevdf/plugins/` for example plugins and a VM
integration test. Plugins cannot be replaced at runtime; restart the scheduler
to change them.
