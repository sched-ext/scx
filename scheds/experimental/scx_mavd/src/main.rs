// SPDX-License-Identifier: GPL-2.0
//
// Copyright (c) 2024 Valve Corporation.
// Author: Changwoo Min <changwoo@igalia.com>

// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

mod bpf_skel;
pub use bpf_skel::*;
pub mod bpf_intf;
mod bpf_streams;
pub use bpf_intf::*;

mod cpu_order;
use scx_utils::Topology;
use scx_utils::init_libbpf_logging;
mod stats;
use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::c_int;
use std::mem;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::path::PathBuf;
use std::str;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread::ThreadId;
use std::time::Duration;

use anyhow::Context;
use anyhow::Result;
use clap::Parser;
use clap_num::number_range;
use cpu_order::CpuOrder;
use cpu_order::PerfCpuOrder;
use crossbeam::channel;
use crossbeam::channel::RecvTimeoutError;
use crossbeam::channel::Sender;
use crossbeam::channel::TrySendError;
use libbpf_rs::AsRawLibbpf;
use libbpf_rs::OpenObject;
use libbpf_rs::PrintLevel;
use libbpf_rs::ProgramInput;
use libbpf_rs::skel::OpenSkel;
use libbpf_rs::skel::Skel;
use libc::c_char;
use plain::Plain;
use scx_arena::ArenaLib;
use scx_stats::prelude::*;
use scx_utils::EnergyModel;
use scx_utils::NR_CPU_IDS;
use scx_utils::TopologyArgs;
use scx_utils::UserExitInfo;
use scx_utils::autopower::{PowerProfile, fetch_power_profile};
use scx_utils::build_id;
use scx_utils::compat;
use scx_utils::libbpf_clap_opts::LibbpfOpts;
use scx_utils::scx_ops_attach;
use scx_utils::scx_ops_cid_load;
use scx_utils::scx_ops_cid_open;
use scx_utils::try_set_rlimit_infinity;
use scx_utils::uei_exited;
use scx_utils::uei_report;
use stats::SchedSample;
use stats::SchedSamples;
use stats::StatsReq;
use stats::StatsRes;
use stats::SysStats;
use tracing::{debug, info, warn};
use tracing_subscriber::filter::EnvFilter;

const SCHEDULER_NAME: &str = "scx_mavd";
/// scx_mavd: Latency-criticality Aware Virtual Deadline (LAVD) scheduler
///
/// The rust part is minimal. It processes command line options and logs out
/// scheduling statistics. The BPF part makes all the scheduling decisions.
/// See the more detailed overview of the LAVD design at main.bpf.c.
#[derive(Debug, Parser)]
struct Opts {
    /// Deprecated, noop, use RUST_LOG or --log-level instead.
    #[clap(short = 'v', long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Automatically decide the scheduler's power mode (performance vs.
    /// powersave vs. balanced), CPU preference order, etc, based on system
    /// load. The options affecting the power mode and the use of core compaction
    /// (--autopower, --performance, --powersave, --balanced,
    /// --no-core-compaction) cannot be used with this option. When no option
    /// is specified, this is a default mode.
    #[clap(long = "autopilot", action = clap::ArgAction::SetTrue)]
    autopilot: bool,

    /// Automatically decide the scheduler's power mode (performance vs.
    /// powersave vs. balanced) based on the system's active power profile.
    /// The scheduler's power mode decides the CPU preference order and the use
    /// of core compaction, so the options affecting these (--autopilot,
    /// --performance, --powersave, --balanced, --no-core-compaction) cannot
    /// be used with this option.
    #[clap(long = "autopower", action = clap::ArgAction::SetTrue)]
    autopower: bool,

    /// Run the scheduler in performance mode to get maximum performance.
    /// This option cannot be used with other conflicting options (--autopilot,
    /// --autopower, --balanced, --powersave, --no-core-compaction)
    /// affecting the use of core compaction.
    #[clap(long = "performance", action = clap::ArgAction::SetTrue)]
    performance: bool,

    /// Run the scheduler in powersave mode to minimize power consumption.
    /// This option cannot be used with other conflicting options (--autopilot,
    /// --autopower, --performance, --balanced, --no-core-compaction)
    /// affecting the use of core compaction.
    #[clap(long = "powersave", action = clap::ArgAction::SetTrue)]
    powersave: bool,

    /// Run the scheduler in balanced mode aiming for sweetspot between power
    /// and performance. This option cannot be used with other conflicting
    /// options (--autopilot, --autopower, --performance, --powersave,
    /// --no-core-compaction) affecting the use of core compaction.
    #[clap(long = "balanced", action = clap::ArgAction::SetTrue)]
    balanced: bool,

    /// Maximum scheduling slice duration in microseconds.
    #[clap(long = "slice-max-us", default_value = "5000")]
    slice_max_us: u64,

    /// Minimum scheduling slice duration in microseconds.
    #[clap(long = "slice-min-us", default_value = "500")]
    slice_min_us: u64,

    /// Target load percentage for turbulent CPUs relative to non-turbulent
    /// CPUs' per-capacity utilization. 100 means turbulent CPUs should carry
    /// the same per-capacity load as non-turbulent CPUs. Values below 100
    /// route fewer tasks to turbulent CPUs; values above 100 route more.
    /// Range: 0-200. Default: 100.
    #[clap(long = "lat-load-target-pct", default_value = "100", value_parser=Opts::lat_load_target_pct_range)]
    lat_load_target_pct: u16,

    /// Migration delta threshold percentage (0-100). When set to a non-zero value,
    /// the migration threshold is mig-delta-pct percent of the average load.
    /// Additionally, disables force task stealing in the consume path, relying only
    /// on the is_stealer/is_stealee thresholds for more predictable load balancing.
    /// Default is 0 (disabled, uses dynamic threshold based on load with both
    /// probabilistic and force task stealing enabled). This is an experimental feature.
    #[clap(long = "mig-delta-pct", default_value = "0", value_parser=Opts::mig_delta_pct_range)]
    mig_delta_pct: u8,

    /// Warm-CPU wait. Maximum time, in microseconds, a waking latency-tolerant
    /// task waits for its previous CPU to free up before migrating to an idle
    /// one, queueing on that CPU's per-CPU DSQ meanwhile. The wait is predicted
    /// from the previous CPU's estimated free time, and warm cache/TLB state on
    /// that CPU extends the budget up to 2x. 0 disables (default).
    #[clap(long = "warm-cpu-us", default_value = "0")]
    warm_cpu_us: u64,

    /// Low utilization threshold percentage (0-100) for periodic load balancing.
    /// When set to a non-zero value, periodic load balancing is skipped when
    /// the maximum per-domain utilization is below this percentage.
    /// Default is 25 (skip periodic LB below 25% utilization).
    /// Set to 0 to disable. Set to 100 to always skip periodic LB.
    #[clap(long = "lb-low-util-pct", default_value = "25", value_parser=Opts::lb_low_util_pct_range)]
    lb_low_util_pct: u8,

    /// Low utilization threshold percentage (0-100) for bypassing deadline
    /// scheduling. When set to a non-zero value, tasks are dispatched directly
    /// to the local DSQ (FIFO) instead of using deadline-based ordering when
    /// the per-CPU utilization is below this percentage.
    /// Default is 10 (bypass deadline scheduling below 10% utilization).
    /// Set to 0 to disable. Set to 100 to always bypass deadline scheduling.
    #[clap(long = "lb-local-dsq-util-pct", default_value = "10", value_parser=Opts::lb_local_dsq_util_pct_range)]
    lb_local_dsq_util_pct: u8,

    /// Least completion-time gain, in microseconds, that justifies migrating
    /// a task across big and LITTLE clusters sharing an L3. When the load
    /// balancer has classified the sticky cpdom as overloaded and it has no
    /// idle CPU, a task is migrated to a neighbor cpdom only if its estimated
    /// completion time there is shorter by more than this much. A smaller
    /// difference is treated as no difference, and the task stays where its
    /// cache is warm.
    ///
    /// Only meaningful on heterogeneous (big.LITTLE) systems. On a
    /// homogeneous machine this is forced to 0, since completion-time
    /// migration would override the cache-locality bias without a capacity
    /// payoff.
    ///
    /// Default is 350. Set to 0 to disable.
    #[clap(long = "xmig-min-gain-us", default_value = "350", value_parser=Opts::xmig_min_gain_us_range)]
    xmig_min_gain_us: u64,

    /// Slice duration in microseconds to use for all tasks when pinned tasks
    /// are running on a CPU. Must be between slice-min-us and slice-max-us.
    /// When this option is enabled, pinned tasks are always enqueued to per-CPU DSQs
    /// and the dispatch logic compares vtimes across all DSQs to select the lowest
    /// vtime task. This helps improve responsiveness for pinned tasks. By default,
    /// this option is on with a default value of 5000 (5 msec). To turn off the option,
    /// explicitly set the value to 0.
    #[clap(long = "pinned-slice-us", default_value = "5000")]
    pinned_slice_us: Option<u64>,

    /// Limit the ratio of preemption to the roughly top P% of latency-critical
    /// tasks. When N is given as an argument, P is 0.5^N * 100. The default
    /// value is 6, which limits the preemption for the top 1.56% of
    /// latency-critical tasks.
    #[clap(long = "preempt-shift", default_value = "6", value_parser=Opts::preempt_shift_range)]
    preempt_shift: u8,

    /// List of CPUs in preferred order (e.g., "0-3,7,6,5,4"). The scheduler
    /// uses the CPU preference mode only when the core compaction is enabled
    /// (i.e., balanced or powersave mode is specified as an option or chosen
    /// in the autopilot or autopower mode). When "--cpu-pref-order" is given,
    /// it implies "--no-use-em".
    #[clap(long = "cpu-pref-order", default_value = "")]
    cpu_pref_order: String,

    /// Do not use the energy model in making CPU preference order decisions.
    #[clap(long = "no-use-em", action = clap::ArgAction::SetTrue)]
    no_use_em: bool,

    /// Do not boost futex holders.
    #[clap(long = "no-futex-boost", action = clap::ArgAction::SetTrue)]
    no_futex_boost: bool,

    /// Default: --no-fast-lb is deactivated (fast load balancer is on).
    /// Disable the fast (batch-migration) load balancer and fall back to
    /// the pre-fast-lb load-balancer behavior.
    #[clap(long = "no-fast-lb", action = clap::ArgAction::SetTrue)]
    no_fast_lb: bool,

    /// Default: --no-ovrflw-extend is deactivated (overflow-set extension
    /// on wake-up is on). Disable the proactive overflow-set extension in
    /// ops.select_cpu() that absorbs bursty wake-ups by adding a fresh
    /// LLC-anchored CPU to the overflow set when active+overflow has no
    /// idle CPU.
    /// Implied by --performance, where every CPU is already active.
    #[clap(long = "no-ovrflw-extend", action = clap::ArgAction::SetTrue)]
    no_ovrflw_extend: bool,

    /// Disable preemption.
    #[clap(long = "no-preemption", action = clap::ArgAction::SetTrue)]
    no_preemption: bool,

    /// Disable an optimization for synchronous wake-up.
    #[clap(long = "no-wake-sync", action = clap::ArgAction::SetTrue)]
    no_wake_sync: bool,

    /// Disable dynamic slice boost for long-running tasks.
    #[clap(long = "no-slice-boost", action = clap::ArgAction::SetTrue)]
    no_slice_boost: bool,

    /// Enables DSQs per CPU, this enables task queuing and dispatching
    /// from CPU specific DSQs. This generally increases L1/L2 cache
    /// locality for tasks and lowers lock contention compared to shared DSQs,
    /// but at the cost of higher load balancing complexity. This is a
    /// highly experimental feature.
    #[clap(long = "per-cpu-dsq", action = clap::ArgAction::SetTrue)]
    per_cpu_dsq: bool,

    /// Enable CPU bandwidth control using cpu.max in cgroup v2.
    /// This is a highly experimental feature.
    #[clap(long = "enable-cpu-bw", action = clap::ArgAction::SetTrue)]
    enable_cpu_bw: bool,

    /// Attach as a sub-scheduler to the cgroup v2 at PATH and schedule its
    /// subtree on the cids the parent scheduler grants. Experimental.
    #[clap(long = "cgroup", value_name = "PATH")]
    cgroup: Option<String>,

    /// Maximum number of cgroups CPU bandwidth control (cpu.max) can manage.
    /// Cgroups beyond the cap run unmanaged. Only meaningful with
    /// --enable-cpu-bw.
    #[clap(long = "cpu-bw-max-cgroups", default_value = "2048", value_parser = Opts::cpu_bw_max_cgroups_range)]
    cpu_bw_max_cgroups: u32,

    /// Maximum cgroup nesting depth CPU bandwidth control (cpu.max) can manage.
    /// Cgroups nested deeper run unmanaged. Only meaningful with
    /// --enable-cpu-bw.
    #[clap(long = "cpu-bw-max-tree-height", default_value = "32", value_parser = Opts::cpu_bw_max_tree_height_range)]
    cpu_bw_max_tree_height: u32,

    /// If specified, only tasks which have their scheduling policy set to
    /// SCHED_EXT using sched_setscheduler(2) are switched. Otherwise, all
    /// tasks are switched.
    #[clap(long = "partial", action = clap::ArgAction::SetTrue)]
    partial: bool,

    ///
    /// Disable core compaction so the scheduler uses all the online CPUs.
    /// The core compaction attempts to minimize the number of actively used
    /// CPUs for unaffinitized tasks, respecting the CPU preference order.
    /// Normally, the core compaction is enabled by the power mode (i.e.,
    /// balanced or powersave mode is specified as an option or chosen in
    /// the autopilot or autopower mode). This option cannot be used with the
    /// other options that control the core compaction (--autopilot,
    /// --autopower, --performance, --balanced, --powersave).
    #[clap(long = "no-core-compaction", action = clap::ArgAction::SetTrue)]
    no_core_compaction: bool,

    /// Disable controlling the CPU frequency.
    #[clap(long = "no-freq-scaling", action = clap::ArgAction::SetTrue)]
    no_freq_scaling: bool,

    /// Enable stats monitoring with the specified interval.
    #[clap(long)]
    stats: Option<f64>,

    /// Run in stats monitoring mode with the specified interval. Scheduler is not launched.
    /// With --cgroup, monitor the sub-scheduler attached to that cgroup.
    #[clap(long)]
    monitor: Option<f64>,

    /// Run in monitoring mode. Show the specified number of scheduling
    /// samples every second.
    #[clap(long)]
    monitor_sched_samples: Option<u64>,

    /// Specify the logging level. Accepts rust's envfilter syntax for modular
    /// logging: https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html#example-syntax. Examples: ["info", "warn,tokio=info"]
    #[clap(long, default_value = "info")]
    log_level: String,

    /// Exit debug dump buffer length in bytes. 0 selects the kernel default
    /// of 32 KiB, which lavd overruns: ops.dump_task() adds three lines per
    /// runnable task on top of the five lines and stack trace the kernel
    /// already emits, so the dump grows with runqueue depth, not CPU count.
    #[clap(long, default_value = "262144")]
    exit_dump_len: u32,

    /// Print scheduler version and exit.
    #[clap(short = 'V', long, action = clap::ArgAction::SetTrue)]
    version: bool,

    /// Optional run ID for tracking scheduler instances.
    #[clap(long)]
    run_id: Option<u64>,

    /// Show descriptions for statistics.
    #[clap(long)]
    help_stats: bool,

    #[clap(flatten, next_help_heading = "Libbpf Options")]
    pub libbpf: LibbpfOpts,

    /// Topology configuration options
    #[clap(flatten)]
    topology: Option<TopologyArgs>,
}

impl Opts {
    fn can_autopilot(&self) -> bool {
        !self.autopower
            && !self.performance
            && !self.powersave
            && !self.balanced
            && !self.no_core_compaction
    }

    fn can_autopower(&self) -> bool {
        !self.autopilot
            && !self.performance
            && !self.powersave
            && !self.balanced
            && !self.no_core_compaction
    }

    fn can_performance(&self) -> bool {
        !self.autopilot && !self.autopower && !self.powersave && !self.balanced
    }

    fn can_balanced(&self) -> bool {
        !self.autopilot
            && !self.autopower
            && !self.performance
            && !self.powersave
            && !self.no_core_compaction
    }

    fn can_powersave(&self) -> bool {
        !self.autopilot
            && !self.autopower
            && !self.performance
            && !self.balanced
            && !self.no_core_compaction
    }

    fn proc(&mut self) -> Option<&mut Self> {
        if !self.autopilot {
            self.autopilot = self.can_autopilot();
        }

        if self.autopilot {
            if !self.can_autopilot() {
                info!("Autopilot mode cannot be used with conflicting options.");
                return None;
            }
            info!("Autopilot mode is enabled.");
        }

        if self.autopower {
            if !self.can_autopower() {
                info!("Autopower mode cannot be used with conflicting options.");
                return None;
            }
            info!("Autopower mode is enabled.");
        }

        if self.performance {
            if !self.can_performance() {
                info!("Performance mode cannot be used with conflicting options.");
                return None;
            }
            info!("Performance mode is enabled.");
            self.no_core_compaction = true;
            // Every CPU is active in performance mode, so there is no
            // overflow set left to extend.
            self.no_ovrflw_extend = true;
        }

        if self.powersave {
            if !self.can_powersave() {
                info!("Powersave mode cannot be used with conflicting options.");
                return None;
            }
            info!("Powersave mode is enabled.");
            self.no_core_compaction = false;
        }

        if self.balanced {
            if !self.can_balanced() {
                info!("Balanced mode cannot be used with conflicting options.");
                return None;
            }
            info!("Balanced mode is enabled.");
            self.no_core_compaction = false;
        }

        // Completion-time migration only says anything where cpdoms differ in
        // capacity. On a homogeneous machine, zero the option.
        if self.xmig_min_gain_us > 0 {
            let topo = match self.topology.as_ref() {
                Some(args) => Topology::with_args(args),
                None => Topology::new(),
            };
            match topo {
                Ok(topo) if !topo.has_little_cores() => {
                    info!("Completion-time migration is disabled on a homogeneous machine.");
                    self.xmig_min_gain_us = 0;
                }
                Ok(_) => {}
                Err(e) => warn!(
                    "Could not read the topology to classify the machine; \
                     leaving --xmig-min-gain-us as set: {}",
                    e
                ),
            }
        }

        if !EnergyModel::has_energy_model() || !self.cpu_pref_order.is_empty() {
            self.no_use_em = true;
        }
        if self.no_use_em {
            info!("Energy model won't be used for CPU preference order.");
        }

        if let Some(pinned_slice) = self.pinned_slice_us {
            if pinned_slice == 0 {
                info!("Pinned task slice mode is disabled. Pinned tasks will use per-domain DSQs.");
            } else if pinned_slice < self.slice_min_us || pinned_slice > self.slice_max_us {
                info!(
                    "pinned-slice-us ({}) must be between slice-min-us ({}) and slice-max-us ({})",
                    pinned_slice, self.slice_min_us, self.slice_max_us
                );
                return None;
            } else {
                info!(
                    "Pinned task slice mode is enabled ({} us). Pinned tasks will use per-CPU DSQs.",
                    pinned_slice
                );
            }
        }

        Some(self)
    }

    fn preempt_shift_range(s: &str) -> Result<u8, String> {
        number_range(s, 0, 10)
    }

    fn cpu_bw_max_cgroups_range(s: &str) -> Result<u32, String> {
        number_range(s, 1, u32::MAX)
    }

    fn cpu_bw_max_tree_height_range(s: &str) -> Result<u32, String> {
        number_range(s, 1, u32::MAX)
    }

    fn lat_load_target_pct_range(s: &str) -> Result<u16, String> {
        number_range(s, 0, 200)
    }

    fn mig_delta_pct_range(s: &str) -> Result<u8, String> {
        number_range(s, 0, 100)
    }

    fn lb_low_util_pct_range(s: &str) -> Result<u8, String> {
        number_range(s, 0, 100)
    }

    fn lb_local_dsq_util_pct_range(s: &str) -> Result<u8, String> {
        number_range(s, 0, 100)
    }

    fn xmig_min_gain_us_range(s: &str) -> Result<u64, String> {
        number_range(s, 0, 100_000)
    }
}

unsafe impl Plain for msg_task_ctx {}

impl msg_task_ctx {
    fn from_bytes(buf: &[u8]) -> &msg_task_ctx {
        plain::from_bytes(buf).expect("The buffer is either too short or not aligned!")
    }
}

impl introspec {
    fn new() -> Self {
        unsafe { mem::MaybeUninit::<introspec>::zeroed().assume_init() }
    }
}

struct Scheduler<'a> {
    _arenalib: ArenaLib,
    skel: BpfSkel<'a>,
    struct_ops: Option<libbpf_rs::Link>,
    intrspc: introspec,
    monitor_tid: Option<ThreadId>,
    stats_server: StatsServer<StatsReq, StatsRes>,
    mseq_id: u64,
}

impl<'a> Scheduler<'a> {
    fn init(
        opts: &'a Opts,
        open_object: &'a mut MaybeUninit<OpenObject>,
        sub: Option<(u64, PathBuf)>,
    ) -> Result<Self> {
        if *NR_CPU_IDS > LAVD_CPU_ID_MAX as usize {
            panic!(
                "Num possible CPU IDs ({}) exceeds maximum of ({})",
                *NR_CPU_IDS, LAVD_CPU_ID_MAX
            );
        }

        try_set_rlimit_infinity();

        // Open the BPF prog first for verification.
        let debug_level = if opts.log_level.contains("trace") {
            2
        } else if opts.log_level.contains("debug") {
            1
        } else {
            0
        };
        let mut skel_builder = BpfSkelBuilder::default();
        skel_builder.obj_builder.debug(debug_level > 1);
        init_libbpf_logging(Some(PrintLevel::Debug));

        let open_opts = opts.libbpf.clone().into_bpf_open_opts();
        let mut skel = scx_ops_cid_open!(skel_builder, open_object, lavd_ops, open_opts)?;

        // Enable futex tracing using ftrace if available. If the ftrace is not
        // available, use tracepoint, which is known to be slower than ftrace.
        if !opts.no_futex_boost && !Self::attach_futex_ftraces(&mut skel)? {
            info!("Fail to attach futex ftraces. Try with tracepoints.");
            if !Self::attach_futex_tracepoints(&mut skel)? {
                info!("Fail to attach futex tracepoints.");
            }
        }

        // Initialize CPU topology with CLI arguments
        let order = CpuOrder::new(opts.topology.as_ref(), opts.no_use_em).unwrap();
        Self::init_cpus(&mut skel, &order);

        // When there are multiple domains, hook the execve() syscall family
        // to enable aggressive cross-domain migration when execve() is called.
        if order.cpdom_map.len() > 1 {
            Self::attach_execve_tracepoints(&mut skel)?;
        }

        // Initialize skel according to @opts.
        Self::init_globals(
            &mut skel,
            opts,
            &order,
            debug_level,
            sub.as_ref().map(|s| s.0),
        )?;

        // Mirror the cpu.max caps into rodata so the BPF admission gates match
        // the map sizes set just below.
        if let Some(rodata) = skel.maps.rodata_data.as_mut() {
            rodata.nr_cgrp_max = opts.cpu_bw_max_cgroups;
            rodata.tree_height_max = opts.cpu_bw_max_tree_height;
        }

        // Size the cpu.max maps to this system before loading (a map's
        // max_entries is fixed at load time).
        scx_utils::resize_cgroup_bw(
            skel.open_object_mut(),
            opts.cpu_bw_max_cgroups,
            opts.cpu_bw_max_tree_height,
            order.nr_llcs,
        )?;

        // Initialize arena
        let mut skel = scx_ops_cid_load!(skel, lavd_ops, uei)?;
        let task_size = std::mem::size_of::<types::task_ctx>();
        let arenalib = ArenaLib::setup(skel.object_mut(), task_size, 0, *NR_CPU_IDS)?;
        // Programs start observing the arena globals at attach, so seed them first.
        Self::init_arena_globals(&mut skel, &order, opts)?;

        // A sub-scheduler serves its stats under its cgroup's path. Launch
        // before attaching so that a failure here does not pull the cgroup's
        // tasks through an attach and a detach.
        let mut stats_server = StatsServer::new(stats::server_data(*NR_CPU_IDS as u64));
        if let Some((_, sched_path)) = &sub {
            stats_server = stats_server.set_sched_path(sched_path);
        }
        let stats_server = stats_server.launch()?;

        // Attach, next to a running root scheduler in sub mode. The kernel
        // refuses a sub-scheduler before creating it for the reasons below,
        // with no exit info to report. Every later failure is reported through
        // ops.exit() like a root scheduler's.
        let struct_ops = if sub.is_some() {
            if !compat::is_sched_ext_enabled().context("Failed to read the sched_ext state")? {
                anyhow::bail!("--cgroup needs a running root scheduler");
            }
            skel.attach()
                .context("Failed to attach non-struct_ops BPF programs")?;
            match skel.maps.lavd_ops.attach_struct_ops() {
                Ok(link) => Some(link),
                Err(e) => {
                    let why = match e.kind() {
                        libbpf_rs::ErrorKind::Unsupported => {
                            "the root scheduler has no sub-scheduler support"
                        }
                        libbpf_rs::ErrorKind::NotFound => {
                            "the cgroup is outside this cgroup namespace"
                        }
                        _ => "a sub-scheduler may already be attached at or above the cgroup",
                    };
                    return Err(e)
                        .with_context(|| format!("Failed to attach as a sub-scheduler: {why}"));
                }
            }
        } else {
            Some(scx_ops_attach!(skel, lavd_ops)?)
        };

        Ok(Self {
            _arenalib: arenalib,
            skel,
            struct_ops,
            intrspc: introspec::new(),
            monitor_tid: None,
            stats_server,
            mseq_id: 0,
        })
    }

    fn attach_futex_ftraces(skel: &mut OpenBpfSkel) -> Result<bool> {
        let ftraces = vec![
            ("__futex_wait", &skel.progs.fexit___futex_wait),
            ("futex_wait_multiple", &skel.progs.fexit_futex_wait_multiple),
            (
                "futex_wait_requeue_pi",
                &skel.progs.fexit_futex_wait_requeue_pi,
            ),
            ("futex_wake", &skel.progs.fexit_futex_wake),
            ("futex_wake_op", &skel.progs.fexit_futex_wake_op),
            ("futex_lock_pi", &skel.progs.fexit_futex_lock_pi),
            ("futex_unlock_pi", &skel.progs.fexit_futex_unlock_pi),
        ];

        if !compat::tracer_available("function")? {
            info!("Ftrace is not enabled in the kernel.");
            return Ok(false);
        }

        compat::cond_kprobes_enable(ftraces)
    }

    fn attach_futex_tracepoints(skel: &mut OpenBpfSkel) -> Result<bool> {
        let tracepoints = vec![
            ("syscalls:sys_enter_futex", &skel.progs.rtp_sys_enter_futex),
            ("syscalls:sys_exit_futex", &skel.progs.rtp_sys_exit_futex),
            (
                "syscalls:sys_exit_futex_wait",
                &skel.progs.rtp_sys_exit_futex_wait,
            ),
            (
                "syscalls:sys_exit_futex_waitv",
                &skel.progs.rtp_sys_exit_futex_waitv,
            ),
            (
                "syscalls:sys_exit_futex_wake",
                &skel.progs.rtp_sys_exit_futex_wake,
            ),
        ];

        compat::cond_tracepoints_enable(tracepoints)
    }

    fn attach_execve_tracepoints(skel: &mut OpenBpfSkel) -> Result<bool> {
        let tracepoints = vec![
            (
                "syscalls:sys_enter_execve",
                &skel.progs.cond_hook_sys_enter_execve,
            ),
            (
                "syscalls:sys_enter_execveat",
                &skel.progs.cond_hook_sys_enter_execveat,
            ),
        ];

        compat::cond_tracepoints_enable(tracepoints)
    }

    fn init_cpus(skel: &mut OpenBpfSkel, order: &CpuOrder) {
        debug!("{:#?}", order);

        // Initialize performance vs. CPU order table.
        let nr_pco_states: u8 = order.perf_cpu_order.len() as u8;
        if nr_pco_states > LAVD_PCO_STATE_MAX as u8 {
            panic!(
                "Generated performance vs. CPU order stats are too complex ({nr_pco_states}) to handle"
            );
        }

        skel.maps.rodata_data.as_mut().unwrap().nr_pco_states = nr_pco_states;
        for (_, pco) in order.perf_cpu_order.iter() {
            info!("{:#}", pco);
        }
    }

    fn write_cpu_tables(uptrs: &types::mavd_uptrs, order: &CpuOrder) {
        let cpu_capacity =
            unsafe { &mut *(uptrs.cpu_capacity as *mut [u16; LAVD_CPU_ID_MAX as usize]) };
        let cpu_big = unsafe { &mut *(uptrs.cpu_big as *mut [u8; LAVD_CPU_ID_MAX as usize]) };
        let cpu_turbo = unsafe { &mut *(uptrs.cpu_turbo as *mut [u8; LAVD_CPU_ID_MAX as usize]) };

        for cpu in order.cpuids.iter() {
            cpu_capacity[cpu.cpu_adx] = cpu.cpu_cap as u16;
            cpu_big[cpu.cpu_adx] = cpu.big_core as u8;
            cpu_turbo[cpu.cpu_adx] = cpu.turbo_core as u8;
        }
    }

    fn write_pco_order(uptrs: &types::mavd_uptrs, i: usize, pco: &PerfCpuOrder) {
        let cpus_perf = pco.cpus_perf.borrow();
        let cpus_ovflw = pco.cpus_ovflw.borrow();
        let pco_nr_primary = cpus_perf.len();
        let bounds = unsafe { &mut *(uptrs.pco_bounds as *mut [u32; LAVD_PCO_STATE_MAX as usize]) };
        let nr_primary =
            unsafe { &mut *(uptrs.pco_nr_primary as *mut [u16; LAVD_PCO_STATE_MAX as usize]) };
        let table = uptrs.pco_table as *mut [u16; LAVD_CPU_ID_MAX as usize];
        let cpu_order = unsafe { &mut *table.add(i) };

        bounds[i] = pco.perf_cap as u32;
        nr_primary[i] = pco_nr_primary as u16;

        for (j, &cpu_adx) in cpus_perf.iter().enumerate() {
            cpu_order[j] = cpu_adx as u16;
        }

        for (j, &cpu_adx) in cpus_ovflw.iter().enumerate() {
            cpu_order[j + pco_nr_primary] = cpu_adx as u16;
        }
    }

    fn init_cpdoms(uptrs: &types::mavd_uptrs, order: &CpuOrder) {
        // Initialize compute domain contexts
        let cpdom_ctxs = uptrs.cpdom_ctxs as *mut types::cpdom_ctx;
        if order.cpdom_map.len() > LAVD_CPDOM_MAX_NR as usize {
            panic!("The processor topology is too complex to handle in BPF.");
        }
        for (k, v) in order.cpdom_map.iter() {
            let cpdomc = unsafe { &mut *cpdom_ctxs.add(v.cpdom_id) };
            cpdomc.id = v.cpdom_id as u64;
            cpdomc.alt_id = v.cpdom_alt_id.get() as u64;
            cpdomc.numa_id = k.numa_adx as u8;
            cpdomc.llc_id = k.llc_adx as u8;
            cpdomc.is_big = k.is_big as u8;
            cpdomc.is_valid = 1;
            for cpu_id in v.cpu_ids.iter() {
                let i = cpu_id / 64;
                let j = cpu_id % 64;
                cpdomc.__cpumask[i] |= 0x01 << j;
            }

            if v.neighbor_map.borrow().iter().len() > LAVD_CPDOM_MAX_DIST as usize {
                panic!("The processor topology is too complex to handle in BPF.");
            }

            for (k, (_d, neighbors)) in v.neighbor_map.borrow().iter().enumerate() {
                let nr_neighbors = neighbors.borrow().len() as u8;
                if nr_neighbors > LAVD_CPDOM_MAX_NR as u8 {
                    panic!("The processor topology is too complex to handle in BPF.");
                }
                cpdomc.nr_neighbors[k] = nr_neighbors;
                for (i, &id) in neighbors.borrow().iter().enumerate() {
                    let idx = (k * LAVD_CPDOM_MAX_NR as usize) + i;
                    cpdomc.neighbor_ids[idx] = id as u8;
                }
            }
        }
    }

    fn fetch_uptrs(skel: &mut BpfSkel) -> Result<types::mavd_uptrs> {
        let ret = skel
            .progs
            .mavd_publish_uptrs
            .test_run(ProgramInput::default())?;
        if ret.return_value != 0 {
            anyhow::bail!("fetching arena addresses: {}", ret.return_value as i32);
        }
        Ok(skel.maps.bss_data.as_ref().unwrap().mavd_uptrs)
    }

    // The arena globals only exist once the object is loaded, so they are seeded
    // between load and attach through the addresses BPF publishes.
    fn init_arena_globals(skel: &mut BpfSkel, order: &CpuOrder, opts: &Opts) -> Result<()> {
        let uptrs = Self::fetch_uptrs(skel)?;

        Self::write_cpu_tables(&uptrs, order);

        let nr_pco_states = order.perf_cpu_order.len();
        for (i, (_, pco)) in order.perf_cpu_order.iter().enumerate() {
            Self::write_pco_order(&uptrs, i, pco);
        }

        let (_, last_pco) = order.perf_cpu_order.last_key_value().unwrap();
        for i in nr_pco_states..LAVD_PCO_STATE_MAX as usize {
            Self::write_pco_order(&uptrs, i, last_pco);
        }

        Self::init_cpdoms(&uptrs, order);

        unsafe {
            std::ptr::write_volatile(uptrs.no_preemption as *mut bool, opts.no_preemption);
            std::ptr::write_volatile(
                uptrs.no_core_compaction as *mut bool,
                opts.no_core_compaction,
            );
            std::ptr::write_volatile(uptrs.no_freq_scaling as *mut bool, opts.no_freq_scaling);
            std::ptr::write_volatile(uptrs.is_powersave_mode as *mut bool, opts.powersave);
        }
        Ok(())
    }

    fn init_globals(
        skel: &mut OpenBpfSkel,
        opts: &Opts,
        order: &CpuOrder,
        debug_level: u8,
        sub_cgid: Option<u64>,
    ) -> Result<()> {
        let rodata = skel.maps.rodata_data.as_mut().unwrap();
        rodata.nr_llcs = order.nr_llcs as u64;
        rodata.nr_cpu_ids = *NR_CPU_IDS as u32;
        rodata.is_smt_active = order.smt_enabled;
        rodata.is_autopilot_on = opts.autopilot;
        rodata.verbose = debug_level;
        rodata.slice_max_ns = opts.slice_max_us * 1000;
        rodata.slice_min_ns = opts.slice_min_us * 1000;
        rodata.pinned_slice_ns = opts.pinned_slice_us.map(|v| v * 1000).unwrap_or(0);
        rodata.preempt_shift = opts.preempt_shift;
        rodata.lat_load_target_pct = opts.lat_load_target_pct;
        rodata.mig_delta_pct = opts.mig_delta_pct;
        rodata.warm_cpu_ns = opts.warm_cpu_us * 1000;
        rodata.lb_low_util_wall = ((opts.lb_low_util_pct as u64) << 10) / 100;
        rodata.lb_local_dsq_util_wall = ((opts.lb_local_dsq_util_pct as u64) << 10) / 100;
        rodata.xmig_min_gain_ns = opts.xmig_min_gain_us * 1000;
        rodata.no_use_em = opts.no_use_em as u8;
        rodata.no_fast_lb = opts.no_fast_lb as u8;
        rodata.no_ovrflw_extend = opts.no_ovrflw_extend as u8;

        rodata.no_wake_sync = opts.no_wake_sync;
        rodata.no_slice_boost = opts.no_slice_boost;
        rodata.per_cpu_dsq = opts.per_cpu_dsq;
        rodata.enable_cpu_bw = opts.enable_cpu_bw;

        if let Some(cgid) = sub_cgid {
            rodata.sub_mode = true;
            rodata.sub_cgroup_id = cgid;
            skel.struct_ops.lavd_ops_mut().sub_cgroup_id = cgid;
        }

        scx_utils::setup_cgroup_bw(skel.open_object_mut(), "lavd_cgroup_set_bandwidth")?;

        // CID kernels use the sched_switch hook to drain tasks on RT/DL takeover.
        unsafe {
            libbpf_rs::libbpf_sys::bpf_program__set_autoload(
                skel.progs.lavd_sched_switch.as_libbpf_object().as_ptr(),
                true,
            );
        }

        skel.struct_ops.lavd_ops_mut().flags = *compat::SCX_OPS_ENQ_EXITING
            | *compat::SCX_OPS_ENQ_LAST
            | *compat::SCX_OPS_ENQ_MIGRATION_DISABLED;

        if opts.partial {
            skel.struct_ops.lavd_ops_mut().flags |= *compat::SCX_OPS_SWITCH_PARTIAL;
        }

        skel.struct_ops.lavd_ops_mut().exit_dump_len = opts.exit_dump_len;

        Ok(())
    }

    fn get_msg_seq_id() -> u64 {
        static mut MSEQ: u64 = 0;
        unsafe {
            MSEQ += 1;
            MSEQ
        }
    }

    fn relay_introspec(data: &[u8], intrspc_tx: &Sender<SchedSample>) -> i32 {
        let mt = msg_task_ctx::from_bytes(data);
        let tx = mt.taskc_x;

        // No idea how to print other types than LAVD_MSG_TASKC
        if mt.hdr.kind != LAVD_MSG_TASKC {
            return 0;
        }

        let mseq = Scheduler::get_msg_seq_id();

        let c_tx_cm: *const c_char = (&tx.comm as *const [c_char; 17]) as *const c_char;
        let c_tx_cm_str: &CStr = unsafe { CStr::from_ptr(c_tx_cm) };
        let tx_comm: &str = c_tx_cm_str.to_str().unwrap();

        let c_waker_cm: *const c_char = (&tx.waker_comm as *const [c_char; 17]) as *const c_char;
        let c_waker_cm_str: &CStr = unsafe { CStr::from_ptr(c_waker_cm) };
        let waker_comm: &str = c_waker_cm_str.to_str().unwrap();

        let c_tx_st: *const c_char = (&tx.stat as *const [c_char; 5]) as *const c_char;
        let c_tx_st_str: &CStr = unsafe { CStr::from_ptr(c_tx_st) };
        let tx_stat: &str = c_tx_st_str.to_str().unwrap();

        match intrspc_tx.try_send(SchedSample {
            mseq,
            pid: tx.pid,
            comm: tx_comm.into(),
            stat: tx_stat.into(),
            cpu_id: tx.cpu_id,
            prev_cpu_id: tx.prev_cpu_id,
            suggested_cpu_id: tx.suggested_cpu_id,
            waker_pid: tx.waker_pid,
            waker_comm: waker_comm.into(),
            slice_wall: tx.slice_wall,
            lat_cri: tx.lat_cri,
            avg_lat_cri: tx.avg_lat_cri,
            static_prio: tx.static_prio,
            rerunnable_interval_wall: tx.rerunnable_interval_wall,
            resched_interval_wall: tx.resched_interval_wall,
            run_freq: tx.run_freq,
            avg_runtime_wall: tx.avg_runtime_wall,
            wait_freq: tx.wait_freq,
            wake_freq: tx.wake_freq,
            perf_cri: tx.perf_cri,
            thr_perf_cri: tx.thr_perf_cri,
            cpuperf_cur: tx.cpuperf_cur,
            cpu_util_wall: tx.cpu_util_wall,
            cpu_util_invr: tx.cpu_util_invr,
            steal_util_wall: tx.steal_util_wall,
            steal_util_invr: tx.steal_util_invr,
            dom_pinned_util_wall: tx.dom_pinned_util_wall,
            dom_pinned_util_invr: tx.dom_pinned_util_invr,
            nr_active: tx.nr_active,
            dsq_id: tx.dsq_id,
            dsq_consume_lat: tx.dsq_consume_lat,
            lat_headroom: tx.lat_headroom,
            vuln_thresh: tx.vuln_thresh,
            task_util_est: tx.task_util_est,
            norm_lat_cri: tx.norm_lat_cri,
            cpu_heat: tx.cpu_heat,
            warm_cpu_id: tx.warm_cpu_id,
            slice_used_wall: tx.last_slice_used_wall,
        }) {
            Ok(()) | Err(TrySendError::Full(_)) => 0,
            Err(e) => panic!("failed to send on intrspc_tx ({})", e),
        }
    }

    fn prep_introspec(&mut self) {
        if !self.skel.maps.bss_data.as_ref().unwrap().is_monitored {
            self.skel.maps.bss_data.as_mut().unwrap().is_monitored = true;
        }
        self.skel.maps.bss_data.as_mut().unwrap().intrspc.cmd = self.intrspc.cmd;
        self.skel.maps.bss_data.as_mut().unwrap().intrspc.arg = self.intrspc.arg;
    }

    fn cleanup_introspec(&mut self) {
        self.skel.maps.bss_data.as_mut().unwrap().intrspc.cmd = LAVD_CMD_NOP;
    }

    fn get_pc(x: u64, y: u64) -> f64 {
        100. * x as f64 / y as f64
    }

    fn get_power_mode(power_mode: i32) -> &'static str {
        match power_mode as u32 {
            LAVD_PM_PERFORMANCE => "performance",
            LAVD_PM_BALANCED => "balanced",
            LAVD_PM_POWERSAVE => "powersave",
            _ => "unknown",
        }
    }

    /// Collect the scheduling samples the BPF side has queued, waiting up to
    /// @timeout for them, or draining without waiting when it is None.
    ///
    /// Built per request rather than kept: crossbeam initializes every slot up
    /// front, so a standing bounded(65536) channel cost 17.5MB resident. Unbounded
    /// because the count depends on load, not on the request; intrspc.arg caps it.
    fn drain_sched_samples(&mut self, timeout: Option<Duration>) -> Result<Vec<SchedSample>> {
        let (intrspc_tx, intrspc_rx) = channel::unbounded();

        {
            let mut builder = libbpf_rs::RingBufferBuilder::new();
            builder.add(&self.skel.maps.introspec_msg, move |data| {
                Scheduler::relay_introspec(data, &intrspc_tx)
            })?;
            let rb_mgr = builder.build()?;

            match timeout {
                Some(timeout) => rb_mgr.poll(timeout)?,
                None => rb_mgr.consume()?,
            }
        }

        Ok(intrspc_rx.try_iter().collect())
    }

    fn stats_req_to_res(&mut self, req: &StatsReq) -> Result<StatsRes> {
        Ok(match req {
            StatsReq::NewSampler(tid) => {
                /* Discard whatever the BPF side queued before this client. */
                self.drain_sched_samples(None)?;
                self.monitor_tid = Some(*tid);
                StatsRes::Ack
            }
            StatsReq::SysStatsReq { tid } => {
                if Some(*tid) != self.monitor_tid {
                    return Ok(StatsRes::Bye);
                }
                self.mseq_id += 1;

                let uptrs = &self.skel.maps.bss_data.as_ref().unwrap().mavd_uptrs;
                // BPF updates the arena globals during the copy, so statistics
                // remain an approximate snapshot.
                let st =
                    unsafe { std::ptr::read_volatile(uptrs.sys_stat as *const types::sys_stat) };
                let mode = unsafe { std::ptr::read_volatile(uptrs.power_mode as *const i32) };
                let performance_mode_ns =
                    unsafe { std::ptr::read_volatile(uptrs.performance_mode_ns as *const u64) };
                let balanced_mode_ns =
                    unsafe { std::ptr::read_volatile(uptrs.balanced_mode_ns as *const u64) };
                let powersave_mode_ns =
                    unsafe { std::ptr::read_volatile(uptrs.powersave_mode_ns as *const u64) };

                let mseq = self.mseq_id;
                let nr_queued_task = st.nr_queued_task;
                let nr_active = st.nr_active;
                let nr_sched = st.nr_sched;
                let nr_preempt = st.nr_preempt;
                let nr_reenq_kfunc = st.nr_reenq_kfunc;
                let pc_pc = Self::get_pc(st.nr_perf_cri, nr_sched);
                let pc_lc = Self::get_pc(st.nr_lat_cri, nr_sched);
                let pc_x_migration = Self::get_pc(st.nr_x_migration, nr_sched);
                let nr_stealee = st.nr_stealee;
                let nr_big = st.nr_big;
                let pc_big = Self::get_pc(nr_big, nr_sched);
                let pc_pc_on_big = Self::get_pc(st.nr_pc_on_big, nr_big);
                let pc_lc_on_big = Self::get_pc(st.nr_lc_on_big, nr_big);
                let power_mode = Self::get_power_mode(mode);
                let total_time = performance_mode_ns + balanced_mode_ns + powersave_mode_ns;
                let pc_performance = Self::get_pc(performance_mode_ns, total_time);
                let pc_balanced = Self::get_pc(balanced_mode_ns, total_time);
                let pc_powersave = Self::get_pc(powersave_mode_ns, total_time);

                StatsRes::SysStats(SysStats {
                    mseq,
                    nr_queued_task,
                    nr_active,
                    nr_sched,
                    nr_preempt,
                    nr_reenq_kfunc,
                    pc_pc,
                    pc_lc,
                    pc_x_migration,
                    nr_stealee,
                    pc_big,
                    pc_pc_on_big,
                    pc_lc_on_big,
                    power_mode: power_mode.to_string(),
                    pc_performance,
                    pc_balanced,
                    pc_powersave,
                })
            }
            StatsReq::SchedSamplesNr {
                tid,
                nr_samples,
                interval_ms,
            } => {
                if Some(*tid) != self.monitor_tid {
                    return Ok(StatsRes::Bye);
                }

                self.intrspc.cmd = LAVD_CMD_SCHED_N;
                self.intrspc.arg = *nr_samples;
                self.prep_introspec();
                std::thread::sleep(Duration::from_millis(*interval_ms));

                let samples = self.drain_sched_samples(Some(Duration::from_millis(100)))?;

                self.cleanup_introspec();

                StatsRes::SchedSamples(SchedSamples { samples })
            }
        })
    }

    fn stop_monitoring(&mut self) {
        if self.skel.maps.bss_data.as_ref().unwrap().is_monitored {
            self.skel.maps.bss_data.as_mut().unwrap().is_monitored = false;
        }
    }

    pub fn exited(&mut self) -> bool {
        uei_exited!(&self.skel, uei)
    }

    fn set_power_profile(&mut self, mode: u32) -> Result<(), u32> {
        let prog = &mut self.skel.progs.set_power_profile;
        let mut args = power_arg {
            power_mode: mode as c_int,
        };
        let input = ProgramInput {
            context_in: Some(unsafe {
                std::slice::from_raw_parts_mut(
                    &mut args as *mut _ as *mut u8,
                    std::mem::size_of_val(&args),
                )
            }),
            ..Default::default()
        };
        let out = prog.test_run(input).unwrap();
        if out.return_value != 0 {
            return Err(out.return_value);
        }

        Ok(())
    }

    fn update_power_profile(&mut self, prev_profile: PowerProfile) -> (bool, PowerProfile) {
        let profile = fetch_power_profile(false);
        if profile == prev_profile {
            // If the profile is the same, skip updating the profile for BPF.
            return (true, profile);
        }

        let _ = match profile {
            PowerProfile::Performance => self.set_power_profile(LAVD_PM_PERFORMANCE),
            PowerProfile::Balanced { .. } => self.set_power_profile(LAVD_PM_BALANCED),
            PowerProfile::Powersave => self.set_power_profile(LAVD_PM_POWERSAVE),
            PowerProfile::Unknown => {
                // We don't know how to handle an unknown energy profile,
                // so we just give up updating the profile from now on.
                return (false, profile);
            }
        };

        info!("Set the scheduler's power profile to {profile} mode.");
        (true, profile)
    }

    fn run(&mut self, opts: &Opts, shutdown: Arc<AtomicBool>) -> Result<UserExitInfo> {
        let (res_ch, req_ch) = self.stats_server.channels();
        let mut autopower = opts.autopower;
        let mut profile = PowerProfile::Unknown;
        let mut immed_warned = false;

        if opts.performance {
            let _ = self.set_power_profile(LAVD_PM_PERFORMANCE);
        } else if opts.powersave {
            let _ = self.set_power_profile(LAVD_PM_POWERSAVE);
        } else {
            let _ = self.set_power_profile(LAVD_PM_BALANCED);
        }

        while !shutdown.load(Ordering::Relaxed) && !self.exited() {
            if autopower {
                (autopower, profile) = self.update_power_profile(profile);
            }
            if !immed_warned
                && self
                    .skel
                    .maps
                    .bss_data
                    .as_ref()
                    .unwrap()
                    .sub_immed_only_seen
            {
                immed_warned = true;
                warn!(
                    "A cid granted ENQ_IMMED alone is left unused: borrowing is not implemented."
                );
            }

            match req_ch.recv_timeout(Duration::from_secs(1)) {
                Ok(req) => {
                    let res = self.stats_req_to_res(&req)?;
                    res_ch.send(res)?;
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.stop_monitoring();
                }
                Err(e) => {
                    self.stop_monitoring();
                    Err(e)?
                }
            }
            self.cleanup_introspec();
        }

        bpf_streams::dump_bpf_streams(&mut self.skel);
        let _ = self.struct_ops.take();
        uei_report!(&self.skel, uei)
    }
}

impl Drop for Scheduler<'_> {
    fn drop(&mut self) {
        info!("Unregister {SCHEDULER_NAME} scheduler");

        if let Some(struct_ops) = self.struct_ops.take() {
            drop(struct_ops);
        }
    }
}

/// `sun_path` is 108 bytes including the terminating NUL.
const UNIX_SOCKET_PATH_MAX: usize = 107;

/// Return whether the stats socket for `sched_path` fits under `base_path`.
fn sched_path_fits(base_path: &Path, sched_path: &Path) -> bool {
    base_path.join(sched_path).join("stats").as_os_str().len() <= UNIX_SOCKET_PATH_MAX
}

/// Mirror under sub/, falling back to sub/<cgid>; None if neither fits.
fn choose_sched_path(rel: Option<&Path>, cgid: u64, base_path: &Path) -> Option<PathBuf> {
    if let Some(rel) = rel.filter(|rel| !rel.as_os_str().is_empty()) {
        let mirrored = Path::new("sub").join(rel);
        if sched_path_fits(base_path, &mirrored) {
            return Some(mirrored);
        }
    }

    let fallback = PathBuf::from(format!("sub/{cgid}"));
    sched_path_fits(base_path, &fallback).then_some(fallback)
}

/// Resolve the attach cgroup: its id, which is its inode number, and the
/// scheduler path its stats server lives under. The path mirrors the cgroup's
/// path below /sys/fs/cgroup under sub/, or is sub/<id> for a cgroup outside
/// that mount or with a path too long for a socket. A path that is not a
/// cgroup, the cgroup root, or too long even for sub/<id> is refused.
fn sub_cgroup(path: &str) -> Result<(u64, PathBuf)> {
    let path = std::fs::canonicalize(path)
        .with_context(|| format!("Failed to resolve cgroup path {path}"))?;
    let cpath = CString::new(path.as_os_str().as_bytes())?;
    let mut st: libc::statfs = unsafe { mem::zeroed() };
    if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("Failed to statfs {}", path.display()));
    }
    if st.f_type as u64 != libc::CGROUP2_SUPER_MAGIC as u64 || !path.is_dir() {
        anyhow::bail!("{} is not a cgroup", path.display());
    }
    let cgid = std::fs::metadata(&path)
        .with_context(|| format!("Failed to stat cgroup {}", path.display()))?
        .ino();
    if cgid <= 1 {
        anyhow::bail!("{} is the cgroup root", path.display());
    }
    let base_path = scx_stats::DEFAULT_BASE_PATH.as_path();
    let Some(sched_path) =
        choose_sched_path(path.strip_prefix("/sys/fs/cgroup").ok(), cgid, &base_path)
    else {
        anyhow::bail!(
            "stats socket path for {} is too long for base {}",
            path.display(),
            base_path.display()
        );
    };
    Ok((cgid, sched_path))
}

/// Return heap freed during initialization to the OS.
///
/// libbpf drops its copy of the BPF object's sections and its BTF once loading
/// finishes, and the CPU topology and energy model are dropped once the BPF side
/// has been initialized from them. glibc holds those pages until asked.
///
/// glibc only: musl has no malloc_trim(), and needs none, since it returns freed
/// memory to the kernel rather than parking it in per-arena free lists.
fn trim_heap_after_init() {
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }
}

fn init_log(opts: &Opts) {
    let env_filter = EnvFilter::try_from_default_env()
        .or_else(|_| match EnvFilter::try_new(&opts.log_level) {
            Ok(filter) => Ok(filter),
            Err(e) => {
                eprintln!(
                    "invalid log envvar: {}, using info, err is: {}",
                    opts.log_level, e
                );
                EnvFilter::try_new("info")
            }
        })
        .unwrap_or_else(|_| EnvFilter::new("info"));

    match tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .with_thread_ids(true)
        .with_file(true)
        .with_line_number(true)
        .try_init()
    {
        Ok(()) => {}
        Err(e) => eprintln!("failed to init logger: {}", e),
    }
}

#[clap_main::clap_main]
fn main(mut opts: Opts) -> Result<()> {
    if opts.version {
        println!(
            "scx_mavd {}",
            build_id::full_version(env!("CARGO_PKG_VERSION"))
        );
        return Ok(());
    }

    if opts.help_stats {
        let sys_stats_meta_name = SysStats::meta().name;
        let sched_sample_meta_name = SchedSample::meta().name;
        let stats_meta_names: &[&str] = &[
            sys_stats_meta_name.as_str(),
            sched_sample_meta_name.as_str(),
        ];
        stats::server_data(0).describe_meta(&mut std::io::stdout(), Some(stats_meta_names))?;
        return Ok(());
    }

    init_log(&opts);

    if opts.verbose > 0 {
        warn!("Setting verbose via -v is deprecated and will be an error in future releases.");
    }

    if let Some(run_id) = opts.run_id {
        info!("scx_mavd run_id: {}", run_id);
    }

    if opts.monitor.is_none() && opts.monitor_sched_samples.is_none() {
        opts.proc().unwrap();
        info!("{:#?}", opts);
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::Relaxed);
    })
    .context("Error setting Ctrl-C handler")?;

    // A sub-scheduler serves its stats under its cgroup's path.
    let sub = opts.cgroup.as_deref().map(sub_cgroup).transpose()?;
    let sched_path = sub.as_ref().map(|s| s.1.clone());

    if let Some(nr_samples) = opts.monitor_sched_samples {
        let shutdown_copy = shutdown.clone();
        let jh = std::thread::spawn(move || {
            stats::monitor_sched_samples(nr_samples, shutdown_copy, sched_path).unwrap()
        });
        let _ = jh.join();
        return Ok(());
    }

    if let Some(intv) = opts.monitor.or(opts.stats) {
        let shutdown_copy = shutdown.clone();
        let jh = std::thread::spawn(move || {
            stats::monitor(Duration::from_secs_f64(intv), shutdown_copy, sched_path).unwrap()
        });
        if opts.monitor.is_some() {
            let _ = jh.join();
            return Ok(());
        }
    }

    let mut open_object = MaybeUninit::uninit();
    loop {
        let mut sched = Scheduler::init(&opts, &mut open_object, sub.clone())?;
        info!(
            "scx_mavd scheduler is initialized (build ID: {})",
            build_id::full_version(env!("CARGO_PKG_VERSION"))
        );
        info!("scx_mavd scheduler starts running.");
        trim_heap_after_init();
        if !sched.run(&opts, shutdown.clone())?.should_restart() {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sched_path_limit() {
        let fits = |base: &str, len: usize| {
            sched_path_fits(Path::new(base), &PathBuf::from("x".repeat(len)))
        };
        assert!(fits("/var/run/scx", 88));
        assert!(!fits("/var/run/scx", 89));
        assert!(fits("/var/run/scx/", 88));
        assert!(!fits("/var/run/scx/", 89));
        assert!(fits("/data/local/tmp/scx", 81));
        assert!(!fits("/data/local/tmp/scx", 82));
        assert!(fits("/", 100));
        assert!(!fits("/", 101));
    }

    #[test]
    fn sched_path_selection() {
        fn choose(rel: Option<&str>, base: &str) -> Option<PathBuf> {
            choose_sched_path(rel.map(Path::new), 42, Path::new(base))
        }

        let default_base = "/var/run/scx";
        assert_eq!(choose(None, default_base), Some(PathBuf::from("sub/42")));
        assert_eq!(
            choose(Some("foo/bar"), default_base),
            Some(PathBuf::from("sub/foo/bar"))
        );

        let android_base = "/data/local/tmp/scx";
        let max = "x".repeat(77);
        assert_eq!(
            choose(Some(max.as_str()), android_base),
            Some(Path::new("sub").join(&max))
        );

        // 78 bytes under this base makes the socket path 108 bytes.
        let over = "x".repeat(78);
        assert_eq!(
            choose(Some(over.as_str()), android_base),
            Some(PathBuf::from("sub/42"))
        );

        let too_long_base = format!("/{}", "x".repeat(120));
        assert_eq!(choose(Some("foo"), &too_long_base), None);
    }
}
