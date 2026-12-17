// SPDX-License-Identifier: GPL-2.0
//! scx_flow: a latency criticality scheduler for gaming and desktop use.
//!
//! Besides the scheduler, it can cap the CPU clock, see freqcap.rs. With
//! --restore-freq it writes back the limits of a run that was killed, see
//! freqcap.rs and pmqos.rs.
//!
//! Copyright (c) 2026 Galih Tama <galpt@v.recipes>
mod bpf_skel;
pub use bpf_skel::*;
pub mod bpf_intf;
pub mod cache;
pub mod capacity;
pub mod cli;
pub mod freqcap;
pub mod loglines;
pub mod metrics;
pub mod owner;
pub mod pmqos;
pub mod run;
pub mod stats;
pub mod topology;

use anyhow::Result;
use anyhow::bail;
use clap::CommandFactory;
use clap::Parser;
use clap_complete::generate;
use log::info;

fn main() -> Result<()> {
    let opts = cli::Opts::parse();

    if let Some(shell) = opts.completions {
        generate(
            shell,
            &mut cli::Opts::command(),
            cli::SCHEDULER_NAME,
            &mut std::io::stdout(),
        );
        return Ok(());
    }
    if opts.version {
        println!("{} {}", cli::SCHEDULER_NAME, cli::full_version());
        return Ok(());
    }
    if opts.help_stats {
        stats::Metrics::server_data().describe_meta(&mut std::io::stdout(), Some(&["Metrics"]))?;
        return Ok(());
    }

    cli::init_logging(opts.verbose)?;
    if opts.restore_freq {
        if let Some(pid) = freqcap::FreqCap::live_owner().or_else(pmqos::IdleLimits::live_owner) {
            bail!("scx_flow with pid {pid} is running and owns the limits, not restoring them");
        }
        freqcap::FreqCap::restore_or_reset();
        if pmqos::IdleLimits::restore_saved() == 0 {
            info!("no idle state limits were left behind");
        }
        return Ok(());
    }
    info!("{} {}", cli::SCHEDULER_NAME, cli::full_version());
    if let Some(notice) = opts.mode().startup_notice() {
        info!("{notice}");
    }
    run::Scheduler::drive(&opts)
}
