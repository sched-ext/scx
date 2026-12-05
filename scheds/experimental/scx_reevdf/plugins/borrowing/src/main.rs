// SPDX-License-Identifier: GPL-2.0-only
//! Wakeup-credit policy, built independently of the host's callback entries.

#![no_std]
#![no_main]

use scx_reevdf_kernel::{Reevdf, api::math};
use scx_rustsched::prelude::{EnqFlags, Task};

mod policy;

scx_rustsched::plugin_params! {
    /// Service credit at the member's effective weight, in microseconds.
    /// Repeated wakeups can receive fresh credit; this is a latency bias,
    /// not a repayment scheme. 0 grants none.
    CREDIT_US: u32 = 1000;
}

scx_rustsched::plugin_counters! {
    /// Wakeups that were granted credit.
    WAKEUPS;
}

#[scx_rustsched::plugin(host = Reevdf, name = "borrowing")]
impl BorrowingPlugin {
    #[inline(always)]
    fn enqueue(task: &Task, flags: EnqFlags) {
        Reevdf::enqueue_with(task, flags, |placed| {
            if flags.contains(EnqFlags::WAKEUP)
                && !flags.blocked()
                && !placed.is_initial()
                && !placed.is_reenqueue()
                && placed.adjust_vruntime(|position| {
                    policy::borrow_vtime(
                        position.current,
                        position.reference,
                        u64::from(CREDIT_US.get()) * 1000,
                        position.weight,
                        position.peers,
                    )
                })
            {
                WAKEUPS.add(1);
            }
        });
    }
}
