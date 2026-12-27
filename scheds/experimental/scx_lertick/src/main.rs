// SPDX-License-Identifier: GPL-2.0
//
// Copyright (c) 2026 Hungyu Lin <dennylin0707@gmail.com>

// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

mod bpf_skel;
pub use bpf_skel::*;
pub mod bpf_intf;
pub use bpf_intf::*;

mod stats;
use std::mem::MaybeUninit;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use clap::Parser;
use clap::ValueEnum;
use crossbeam::channel::RecvTimeoutError;
use libbpf_rs::MapCore as _;
use libbpf_rs::MapFlags;
use libbpf_rs::OpenObject;
use log::{debug, info, warn};
use scx_stats::prelude::*;
use scx_utils::NR_CPU_IDS;
use scx_utils::UserExitInfo;
use scx_utils::build_id;
use scx_utils::compat;
use scx_utils::libbpf_clap_opts::LibbpfOpts;
use scx_utils::scx_ops_attach;
use scx_utils::scx_ops_load;
use scx_utils::scx_ops_open;
use scx_utils::try_set_rlimit_infinity;
use scx_utils::uei_exited;
use scx_utils::uei_report;
use stats::Metrics;

const SCHEDULER_NAME: &str = "scx_lertick";

/// scx_lertick: weighted vtime scheduling with a learned wakeup CPU.
///
/// The base is weighted vtime with a fixed slice. On a synchronous wakeup,
/// Lertick predicts from the waker's voluntary context switches whether the
/// waker goes on running. If so it suggests an idle CPU for the wakee,
/// otherwise the CPU handling the wakeup. The choice can also be fixed, to
/// compare it with the learned one.
///
/// The BPF part makes all the scheduling decisions (see src/bpf/main.bpf.c).
#[derive(Debug, Parser)]
struct Opts {
    /// Exit debug dump buffer length. 0 indicates default.
    #[clap(long, default_value = "0")]
    exit_dump_len: u32,

    /// Time slice in microseconds.
    #[clap(short = 's', long, default_value = "1000")]
    slice_us: u64,

    /// Which CPU a synchronous wakeup suggests.
    #[clap(long, value_enum, default_value_t = SelectCpu::Learn)]
    select_cpu: SelectCpu,

    /// Enable stats monitoring with the specified interval.
    #[clap(long, value_parser = parse_interval)]
    stats: Option<f64>,

    /// Run in stats monitoring mode with the specified interval. Scheduler
    /// is not launched.
    #[clap(long, value_parser = parse_interval)]
    monitor: Option<f64>,

    /// Enable verbose output, including libbpf details.
    #[clap(short = 'v', long, action = clap::ArgAction::SetTrue)]
    verbose: bool,

    /// Print scheduler version and exit.
    #[clap(short = 'V', long, action = clap::ArgAction::SetTrue)]
    version: bool,

    /// Show descriptions for statistics.
    #[clap(long)]
    help_stats: bool,

    #[clap(flatten, next_help_heading = "Libbpf Options")]
    pub libbpf: LibbpfOpts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum SelectCpu {
    /// Learn it for each waker.
    Learn,
    /// Always the CPU handling the wakeup.
    Current,
    /// An idle CPU if one is found, else the CPU handling the wakeup.
    Idle,
}

/// A --stats or --monitor interval in seconds: one that converts to a
/// Duration of more than zero, so that the monitor neither panics on it nor
/// polls with no pause.
fn parse_interval(s: &str) -> Result<f64, String> {
    let v: f64 = s.parse().map_err(|e| format!("{e}"))?;
    match Duration::try_from_secs_f64(v) {
        Ok(d) if !d.is_zero() => Ok(v),
        _ => Err(format!("{v} is not an interval of more than zero seconds")),
    }
}

/// Longest accepted time slice in microseconds: one second, far below the
/// watchdog timeout and far from overflowing the nanosecond conversion.
const MAX_SLICE_US: u64 = 1_000_000;

struct Scheduler<'a> {
    skel: BpfSkel<'a>,
    struct_ops: Option<libbpf_rs::Link>,
    stats_server: StatsServer<(), Metrics>,
}

impl<'a> Scheduler<'a> {
    fn init(opts: &'a Opts, open_object: &'a mut MaybeUninit<OpenObject>) -> Result<Self> {
        try_set_rlimit_infinity();

        if !(1..=MAX_SLICE_US).contains(&opts.slice_us) {
            bail!("--slice-us must be between 1 and {MAX_SLICE_US}");
        }

        info!(
            "{} {}",
            SCHEDULER_NAME,
            build_id::full_version(env!("CARGO_PKG_VERSION"))
        );

        // Print command line.
        info!(
            "scheduler options: {}",
            std::env::args().collect::<Vec<_>>().join(" ")
        );

        // Initialize BPF connector.
        let mut skel_builder = BpfSkelBuilder::default();
        skel_builder.obj_builder.debug(opts.verbose);
        let open_opts = opts.libbpf.clone().into_bpf_open_opts();
        let mut skel = scx_ops_open!(skel_builder, open_object, lertick_ops, open_opts)?;

        skel.struct_ops.lertick_ops_mut().exit_dump_len = opts.exit_dump_len;

        // Every task goes through lertick_enqueue() and the keys: by default
        // the kernel puts a task whose migration is disabled, or one that
        // is exiting, on its CPU's local DSQ, past every queued task. The
        // BPF side finds a task's data through its task storage, never by
        // pid, so an exiting task is safe to queue.
        skel.struct_ops.lertick_ops_mut().flags =
            *compat::SCX_OPS_ENQ_MIGRATION_DISABLED | *compat::SCX_OPS_ENQ_EXITING;

        // Override default BPF scheduling parameters.
        let rodata = skel.maps.rodata_data.as_mut().unwrap();
        rodata.slice_ns = opts.slice_us * 1000;
        rodata.select_mode = match opts.select_cpu {
            SelectCpu::Learn => lertick_select_LERTICK_SELECT_LEARN,
            SelectCpu::Current => lertick_select_LERTICK_SELECT_CURRENT,
            SelectCpu::Idle => lertick_select_LERTICK_SELECT_IDLE,
        };

        // The BPF side keeps its per-CPU tables in arrays of nr_cpu_ids
        // entries, sized here before load.
        let nr_cpus = *NR_CPU_IDS;
        let slots = u32::try_from(nr_cpus).context("CPU IDs past u32")?;
        rodata.nr_cpu_slots = slots;
        info!("{} CPUs", nr_cpus);
        skel.maps.cpu_states.set_max_entries(slots)?;

        // Load the BPF program for validation. A CPU going on or offline
        // between the open above and the attach below makes the kernel
        // refuse it (EBUSY), and the loader exits with that error, on
        // purpose: it takes a hotplug within this short window, and a
        // caller can start it again. Once attached, a hotplug ends the
        // scheduler with a restart request, which main() follows.
        let mut skel = scx_ops_load!(skel, lertick_ops, uei)?;

        // Attach the scheduler.
        let struct_ops = Some(scx_ops_attach!(skel, lertick_ops)?);
        let stats_server = StatsServer::new(stats::server_data()).launch()?;

        Ok(Self {
            skel,
            struct_ops,
            stats_server,
        })
    }

    /// Sum one statistic over the per-CPU slots of the stats map.
    fn stat(&self, idx: u32) -> u64 {
        self.skel
            .maps
            .stats
            .lookup_percpu(&idx.to_ne_bytes(), MapFlags::ANY)
            .ok()
            .flatten()
            .map_or(0, |cpus| {
                cpus.iter()
                    .map(|v| u64::from_ne_bytes(v.as_slice().try_into().unwrap_or([0; 8])))
                    .sum()
            })
    }

    fn get_metrics(&self) -> Metrics {
        Metrics {
            nr_idle_dispatches: self.stat(lertick_stat_LERTICK_STAT_IDLE_DISPATCHES),
            nr_queued: self.stat(lertick_stat_LERTICK_STAT_QUEUED),
            nr_continuations: self.stat(lertick_stat_LERTICK_STAT_CONTINUATIONS),
            nr_dispatch_retries: self.stat(lertick_stat_LERTICK_STAT_DISPATCH_RETRIES),
            nr_rescans: self.stat(lertick_stat_LERTICK_STAT_RESCANS),
            nr_shifts: self.stat(lertick_stat_LERTICK_STAT_SHIFTS),
            nr_progress_reads: self.stat(lertick_stat_LERTICK_STAT_PROGRESS_READS),
            nr_idle_first: self.stat(lertick_stat_LERTICK_STAT_IDLE_FIRST),
            nr_idle_found: self.stat(lertick_stat_LERTICK_STAT_IDLE_FOUND),
        }
    }

    pub fn exited(&mut self) -> bool {
        uei_exited!(&self.skel, uei)
    }

    fn run(&mut self, shutdown: Arc<AtomicBool>) -> Result<UserExitInfo> {
        let (res_ch, req_ch) = self.stats_server.channels();
        while !shutdown.load(Ordering::Relaxed) && !self.exited() {
            match req_ch.recv_timeout(Duration::from_secs(1)) {
                Ok(()) => res_ch.send(self.get_metrics())?,
                Err(RecvTimeoutError::Timeout) => {}
                Err(e) => Err(e)?,
            }
        }

        let _ = self.struct_ops.take();
        uei_report!(&self.skel, uei)
    }
}

impl Drop for Scheduler<'_> {
    fn drop(&mut self) {
        info!("Unregister {SCHEDULER_NAME} scheduler");
    }
}

fn main() -> Result<()> {
    let opts = Opts::parse();

    if opts.version {
        println!(
            "{} {}",
            SCHEDULER_NAME,
            build_id::full_version(env!("CARGO_PKG_VERSION"))
        );
        return Ok(());
    }

    if opts.help_stats {
        stats::server_data().describe_meta(&mut std::io::stdout(), None)?;
        return Ok(());
    }

    let loglevel = simplelog::LevelFilter::Info;

    let mut lcfg = simplelog::ConfigBuilder::new();
    lcfg.set_time_offset_to_local()
        .expect("Failed to set local time offset")
        .set_time_level(simplelog::LevelFilter::Error)
        .set_location_level(simplelog::LevelFilter::Off)
        .set_target_level(simplelog::LevelFilter::Off)
        .set_thread_level(simplelog::LevelFilter::Off);
    simplelog::TermLogger::init(
        loglevel,
        lcfg.build(),
        simplelog::TerminalMode::Stderr,
        simplelog::ColorChoice::Auto,
    )?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::Relaxed);
    })
    .context("Error setting Ctrl-C handler")?;

    if let Some(intv) = opts.monitor.or(opts.stats) {
        let shutdown_copy = shutdown.clone();
        let jh = std::thread::spawn(move || {
            match stats::monitor(Duration::from_secs_f64(intv), shutdown_copy) {
                Ok(_) => {
                    debug!("stats monitor thread finished successfully")
                }
                Err(error_object) => {
                    warn!(
                        "stats monitor thread finished because of an error {}",
                        error_object
                    )
                }
            }
        });
        if opts.monitor.is_some() {
            let _ = jh.join();
            return Ok(());
        }
    }

    let mut open_object = MaybeUninit::uninit();
    loop {
        let mut sched = Scheduler::init(&opts, &mut open_object)?;
        if !sched.run(shutdown.clone())?.should_restart() {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Opts;
    use super::SelectCpu;
    use clap::Parser;

    fn parse(args: &[&str]) -> Result<Opts, clap::Error> {
        Opts::try_parse_from(std::iter::once("scx_lertick").chain(args.iter().copied()))
    }

    #[test]
    fn defaults_to_learn_and_one_ms() {
        let opts = parse(&[]).unwrap();
        assert_eq!(opts.select_cpu, SelectCpu::Learn);
        assert_eq!(opts.slice_us, 1000);
    }

    #[test]
    fn takes_each_select_cpu_mode() {
        for (arg, mode) in [
            ("learn", SelectCpu::Learn),
            ("current", SelectCpu::Current),
            ("idle", SelectCpu::Idle),
        ] {
            assert_eq!(parse(&["--select-cpu", arg]).unwrap().select_cpu, mode);
        }
        assert!(parse(&["--select-cpu", "llc"]).is_err());
    }

    #[test]
    fn rejects_intervals_that_are_not_positive_durations() {
        for opt in ["--stats", "--monitor"] {
            assert!(parse(&[format!("{opt}=0.5").as_str()]).is_ok());
            for bad in ["0", "-1", "NaN", "inf", "1e300", "1e-12", "x"] {
                let arg = format!("{opt}={bad}");
                assert!(parse(&[arg.as_str()]).is_err(), "{arg}");
            }
        }
    }
}
