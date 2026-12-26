// SPDX-License-Identifier: GPL-2.0
//
// Copyright (c) 2026 Hungyu Lin <dennylin0707@gmail.com>

// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Result;
use scx_stats::prelude::*;
use scx_stats_derive::Stats;
use scx_stats_derive::stat_doc;
use serde::Deserialize;
use serde::Serialize;

#[stat_doc]
#[derive(Clone, Debug, Default, Serialize, Deserialize, Stats)]
#[stat(top)]
pub struct Metrics {
    #[stat(desc = "Number of dispatches that moved a task to a CPU with no previous task")]
    pub nr_idle_dispatches: u64,
    #[stat(desc = "Number of enqueues, a task counted at each")]
    pub nr_queued: u64,
    #[stat(desc = "Number of dispatches after which the previous task ran on with a new slice")]
    pub nr_continuations: u64,
    #[stat(
        desc = "Number of dispatches whose scans all met an untrusted head or a failed move, retried with a kick"
    )]
    pub nr_dispatch_retries: u64,
    #[stat(
        desc = "Number of queue scans a dispatch made again, after an untrusted head or a failed move"
    )]
    pub nr_rescans: u64,
    #[stat(desc = "Number of times a CPU's shift of a CPU list grew")]
    pub nr_shifts: u64,
    #[stat(desc = "Number of calls working out a CPU list's progress, not lines read")]
    pub nr_progress_reads: u64,
    #[stat(desc = "Number of synchronous wakeups that looked for an idle CPU first")]
    pub nr_idle_first: u64,
    #[stat(desc = "Number of those that found one")]
    pub nr_idle_found: u64,
}

impl Metrics {
    fn format<W: Write>(&self, w: &mut W) -> Result<()> {
        writeln!(
            w,
            "[{}] idle: {:<6} queued: {:<6} cont: {:<6} retry: {:<6} rescan: {:<6} shift: {:<6} progress: {:<6} idle_first: {:<6} idle_found: {:<6}",
            crate::SCHEDULER_NAME,
            self.nr_idle_dispatches,
            self.nr_queued,
            self.nr_continuations,
            self.nr_dispatch_retries,
            self.nr_rescans,
            self.nr_shifts,
            self.nr_progress_reads,
            self.nr_idle_first,
            self.nr_idle_found
        )?;
        Ok(())
    }

    fn delta(&self, rhs: &Self) -> Self {
        Self {
            nr_idle_dispatches: self.nr_idle_dispatches - rhs.nr_idle_dispatches,
            nr_queued: self.nr_queued - rhs.nr_queued,
            nr_continuations: self.nr_continuations - rhs.nr_continuations,
            nr_dispatch_retries: self.nr_dispatch_retries - rhs.nr_dispatch_retries,
            nr_rescans: self.nr_rescans - rhs.nr_rescans,
            nr_shifts: self.nr_shifts - rhs.nr_shifts,
            nr_progress_reads: self.nr_progress_reads - rhs.nr_progress_reads,
            nr_idle_first: self.nr_idle_first - rhs.nr_idle_first,
            nr_idle_found: self.nr_idle_found - rhs.nr_idle_found,
        }
    }
}

pub fn server_data() -> StatsServerData<(), Metrics> {
    let open: Box<dyn StatsOpener<(), Metrics>> = Box::new(move |(req_ch, res_ch)| {
        req_ch.send(())?;
        let mut prev = res_ch.recv()?;

        let read: Box<dyn StatsReader<(), Metrics>> = Box::new(move |_args, (req_ch, res_ch)| {
            req_ch.send(())?;
            let cur = res_ch.recv()?;
            let delta = cur.delta(&prev);
            prev = cur;
            delta.to_json()
        });

        Ok(read)
    });

    StatsServerData::new()
        .add_meta(Metrics::meta())
        .add_ops("top", StatsOps { open, close: None })
}

pub fn monitor(intv: Duration, shutdown: Arc<AtomicBool>) -> Result<()> {
    scx_utils::monitor_stats::<Metrics>(
        &[],
        intv,
        || shutdown.load(Ordering::Relaxed),
        |metrics| metrics.format(&mut std::io::stdout()),
    )
}
