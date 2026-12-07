// SPDX-License-Identifier: GPL-2.0-only
//! Samples how many CPUs are idle from a timer. An example of a plugin with
//! state of its own to set up, which replaces no callback.

#![no_std]
#![no_main]

use scx_reevdf_kernel::Reevdf;
use scx_rustsched::{
    cids, loops,
    sched::{Cid, Error},
    timer::{Timer, TimerMap},
};

scx_rustsched::plugin_params! {
    /// Time between two samples, in microseconds.
    PERIOD_US: u32 = 10_000;
}

scx_rustsched::plugin_counters! {
    /// Samples taken.
    SAMPLES;
    /// The idle CPUs of every sample, added up.
    IDLE;
}

scx_rustsched::timer_map!(pub plugin_heartbeat: Heartbeat, entries: 1, callback: sample);

#[inline(always)]
fn period() -> u64 {
    u64::from(PERIOD_US.get()) * 1000
}

fn sample(_key: u32, timer: &Timer) {
    let mut idle = 0;
    for cid in loops::range(0, cids::count()) {
        idle += u64::from(Cid(cid as i32).is_idle());
    }
    IDLE.add(idle);
    SAMPLES.add(1);
    timer.start(period());
}

#[scx_rustsched::plugin(host = Reevdf, name = "heartbeat")]
impl HeartbeatPlugin {
    fn init() -> Result<(), Error> {
        if PERIOD_US.get() == 0 {
            return Err(Error::EINVAL);
        }
        Error::check(Heartbeat::init(0))?;
        Heartbeat::start(0, period());
        Ok(())
    }
}
