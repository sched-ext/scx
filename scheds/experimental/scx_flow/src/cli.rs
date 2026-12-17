// SPDX-License-Identifier: GPL-2.0
//! Command line options of scx_flow, and the mode they select. The clock cap
//! of --max-freq and --max-freq-percent is done in freqcap.rs.
//!
//! Copyright (c) 2026 Galih Tama <galpt@v.recipes>

use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use clap_complete::Shell;
use scx_utils::libbpf_clap_opts::LibbpfOpts;

pub const SCHEDULER_NAME: &str = "scx_flow";

pub fn full_version() -> String {
    scx_utils::build_id::full_version(env!("CARGO_PKG_VERSION"))
}

/// Log to stderr with local timestamps, at debug level when @verbose.
pub fn init_logging(verbose: bool) -> Result<()> {
    let loglevel = if verbose {
        simplelog::LevelFilter::Debug
    } else {
        simplelog::LevelFilter::Info
    };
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
    Ok(())
}

/// Statistics interval in seconds, which must be above zero and at most
/// one hour.
fn poll_interval_secs(v: f64) -> Result<Duration> {
    if !v.is_finite() || v <= 0.0 || v > 3600.0 {
        anyhow::bail!("invalid statistics interval {v}");
    }
    Ok(Duration::from_secs_f64(v))
}

/// The scheduling mode that the flags select. Whatever depends on the mode
/// is decided here, so the rest of the code does not look at the flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Default,
    Helicoprion,
}

impl Mode {
    pub fn helicoprion(self) -> bool {
        self == Mode::Helicoprion
    }

    /// Whether the wakeup and enqueue paths of the BPF program do the work of
    /// ops.runnable(), ops.stopping() and ops.quiescent(), which are left out
    /// then. The cgroup callbacks are only needed in that case too, as no
    /// other mode follows the cgroup weights.
    pub fn folds_task_callbacks(self) -> bool {
        self.helicoprion()
    }

    /// What to tell the user once, when scx_flow starts.
    pub fn startup_notice(self) -> Option<&'static str> {
        self.helicoprion().then_some(
            "The --helicoprion mode is for research into whether it benefits users more than \
             running without it. User feedback may be shared with other developers to help \
             improve other schedulers and, where possible, the helicoprion benchmark itself.",
        )
    }
}

#[derive(Debug, Parser)]
#[command(name = SCHEDULER_NAME, version, disable_version_flag = true)]
pub struct Opts {
    /// Print statistics every this many seconds while scheduling.
    #[clap(long)]
    pub stats: Option<f64>,

    /// Print statistics of an already running instance every this many
    /// seconds, without starting the scheduler.
    #[clap(long)]
    pub monitor: Option<f64>,

    /// Tune scheduling for the wakeup latencies that helicoprion measures.
    #[clap(long)]
    pub helicoprion: bool,

    /// Cap the highest clock of every CPU at this many MHz while scx_flow
    /// runs, to keep a laptop out of thermal throttling. On CPUs with fast
    /// and slow cores the value is clamped to the maximum of each CPU.
    #[clap(
        long,
        value_name = "MHZ",
        value_parser = crate::freqcap::parse_mhz,
        allow_hyphen_values = true,
        conflicts_with = "max_freq_percent"
    )]
    pub max_freq: Option<u32>,

    /// Cap the highest clock of every CPU at this percentage of its own
    /// maximum, from 1 to 99.
    #[clap(
        long,
        value_name = "PERCENT",
        value_parser = crate::freqcap::parse_percent,
        allow_hyphen_values = true
    )]
    pub max_freq_percent: Option<u8>,

    /// A one-off command that takes no other option and never starts the
    /// scheduler. It writes back the clock limits and idle state limits that
    /// a killed scx_flow left behind, or raises every CPU's limit to its own
    /// maximum if no clocks were saved, and exits. Refused while another
    /// scx_flow runs and owns them.
    #[clap(long, exclusive = true)]
    pub restore_freq: bool,

    /// Enable debug output, including libbpf messages.
    #[clap(short = 'v', long, action = clap::ArgAction::SetTrue)]
    pub verbose: bool,

    /// Size of the debug dump buffer printed on exit, in bytes. Zero keeps
    /// the kernel default.
    #[clap(long, default_value = "0")]
    pub exit_dump_len: u32,

    /// Print the version and exit.
    #[clap(short = 'V', long, action = clap::ArgAction::SetTrue)]
    pub version: bool,

    /// Describe the statistics and exit.
    #[clap(long)]
    pub help_stats: bool,

    /// Generate shell completions and exit.
    #[clap(long, value_name = "SHELL", hide = true)]
    pub completions: Option<Shell>,

    #[clap(flatten, next_help_heading = "Libbpf Options")]
    pub libbpf: LibbpfOpts,
}

impl Opts {
    /// The mode that the flags select.
    pub fn mode(&self) -> Mode {
        if self.helicoprion {
            Mode::Helicoprion
        } else {
            Mode::Default
        }
    }

    /// How often to print statistics, if either flag asks for it.
    pub fn poll_interval(&self) -> Result<Option<Duration>> {
        self.monitor
            .or(self.stats)
            .map(poll_interval_secs)
            .transpose()
    }

    /// Only print the statistics of a running instance, without starting a
    /// scheduler.
    pub fn monitor_only(&self) -> bool {
        self.monitor.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_freq_takes_no_other_option() {
        assert!(Opts::try_parse_from(["scx_flow", "--restore-freq"]).is_ok());
        for other in [
            &["--helicoprion"][..],
            &["--verbose"],
            &["--stats", "1"],
            &["--max-freq", "3600"],
            &["--max-freq-percent", "75"],
        ] {
            let flags = ["scx_flow", "--restore-freq"].iter().chain(other);
            assert!(Opts::try_parse_from(flags).is_err(), "{other:?}");
            let flags = ["scx_flow"].iter().chain(other).chain(&["--restore-freq"]);
            assert!(Opts::try_parse_from(flags).is_err(), "{other:?}");
        }
    }

    #[test]
    fn performance_is_gone() {
        assert!(Opts::try_parse_from(["scx_flow", "--performance"]).is_err());
    }

    #[test]
    fn interval_bounds() {
        assert!(poll_interval_secs(0.5).is_ok());
        assert!(poll_interval_secs(3600.0).is_ok());
        for bad in [0.0, -1.0, 3600.5, f64::NAN, f64::INFINITY] {
            assert!(poll_interval_secs(bad).is_err());
        }

        let opts = Opts::try_parse_from(["scx_flow", "--monitor", "2", "--stats", "9"]).unwrap();
        assert_eq!(opts.poll_interval().unwrap(), Some(Duration::from_secs(2)));
        assert!(opts.monitor_only());
        let opts = Opts::try_parse_from(["scx_flow"]).unwrap();
        assert_eq!(opts.poll_interval().unwrap(), None);
        assert!(!opts.monitor_only());
    }

    #[test]
    fn flags_select_the_mode() {
        let mode = |flags: &[&str]| {
            Opts::try_parse_from(["scx_flow"].iter().chain(flags))
                .unwrap()
                .mode()
        };

        assert_eq!(mode(&[]), Mode::Default);
        assert_eq!(mode(&["--helicoprion"]), Mode::Helicoprion);
        assert!(Mode::Helicoprion.startup_notice().is_some());
        assert!(Mode::Default.startup_notice().is_none());
    }
}
