// SPDX-License-Identifier: GPL-2.0-only

//! Callback-provider API. Queued state stays private to the host; policies
//! choose numeric coordinates or idle CIDs and the host maintains their
//! accounting.

pub use scx_rustsched::cid_idle::Kind;
use scx_rustsched::{
    cid_idle,
    prelude::{Cid, EnqFlags, Task, WakeFlags},
};

pub mod math {
    pub use crate::accounting::{NICE_0_WEIGHT, place, time_before};
}

/// A task temporarily removed from its pack's average. The reference is
/// projected for rejoining at weight, and peers excludes this task.
#[derive(Clone, Copy)]
pub struct VruntimePosition {
    pub current: u64,
    pub reference: u64,
    pub weight: u64,
    pub peers: u64,
}

/// A placed task before deadline preparation and EDQ insertion. This
/// handle cannot outlive its enqueue callback or expose mutable arena data.
pub struct QueuedTask<'a> {
    task: &'a Task,
    state: &'a crate::taskctx::Context,
    cid: Cid,
    flags: EnqFlags,
    now: u64,
}

impl QueuedTask<'_> {
    #[inline(always)]
    pub fn is_initial(&self) -> bool {
        self.state.initial().get()
    }

    #[inline(always)]
    pub fn is_reenqueue(&self) -> bool {
        crate::reenq_reason(self.task, self.flags).is_some()
    }

    /// Select a new coordinate while preserving pack membership, cgroup
    /// load and the unfinished request's relative deadline. Refuse to
    /// adjust the CID's published running task. Return whether it changed.
    #[inline(always)]
    pub fn adjust_vruntime(&mut self, choose: impl FnOnce(VruntimePosition) -> u64) -> bool {
        crate::pack::rebase(self.state, self.cid, self.now, choose)
    }
}

/// An idle CID claimed for a wakeup: no other wakeup will pick it. Only
/// [`Wakeup`] makes one.
#[must_use]
pub struct Claim(Cid);

impl Claim {
    #[inline(always)]
    pub fn cid(&self) -> Cid {
        self.0
    }

    /// Give the CID back, idle again for the next wakeup.
    #[inline(always)]
    pub fn release(self) {
        self.0.unclaim();
    }
}

/// A wakeup whose target CID is known, before the search for an idle one.
/// Every claim respects the task's affinity and the preferred SMT sibling.
pub struct Wakeup<'a> {
    task: &'a Task,
    state: &'a crate::taskctx::Context,
    previous: Cid,
    target: Cid,
    now: u64,
}

impl<'a> Wakeup<'a> {
    #[inline(always)]
    pub(crate) fn new(
        task: &'a Task,
        state: &'a crate::taskctx::Context,
        previous: Cid,
        target: Cid,
        now: u64,
    ) -> Self {
        Self {
            task,
            state,
            previous,
            target,
            now,
        }
    }

    /// The CID the task last ran on, or one near it that it may run on.
    #[inline(always)]
    pub fn previous(&self) -> Cid {
        self.previous
    }

    /// The CID the host would search around: the waker's or the previous.
    #[inline(always)]
    pub fn target(&self) -> Cid {
        self.target
    }

    /// How many CPUs the task may run on.
    #[inline(always)]
    pub fn nr_cpus_allowed(&self) -> u32 {
        self.task.nr_cpus_allowed()
    }

    /// Does the host replace its LLC scan with the capacity scan here?
    #[inline(always)]
    pub fn capacity_scan(&self) -> bool {
        crate::idle::capacity_scan(self.target)
    }

    /// The CIDs the capacity scan covers, as the first and how many. They
    /// can reach past the LLC of the target.
    #[inline(always)]
    pub fn capacity_domain(&self) -> (u32, u32) {
        let range = crate::idle::asym_range(self.target);
        (range as u32, (range >> 32) as u32)
    }

    /// Does the task fit the capacity of `cid`, as the host judges it?
    #[inline(always)]
    pub fn fits(&self, cid: Cid) -> bool {
        crate::idle::task_fits(self.state, cid, self.now)
    }

    /// Claim `cid` if it is idle.
    #[inline(always)]
    pub fn claim(&self, cid: Cid) -> Option<Claim> {
        crate::idle::take(self.task, cid).get().map(Claim)
    }

    /// Claim an idle CID of `kind` among the `nr` CIDs from `base`, scanning
    /// from `start` and wrapping.
    #[inline(always)]
    pub fn claim_in(&self, base: u32, nr: u32, start: u32, kind: Kind) -> Option<Claim> {
        let found = cid_idle::pick_in_range(self.task, base, nr, start, kind).raw();
        cid_idle::claim_preferred(self.task, found).get().map(Claim)
    }
}

impl crate::Reevdf {
    /// Specialize ordinary select_cid with a policy that may place a wakeup
    /// before the host looks for an idle CID. Without a claim the host's own
    /// search runs. This is a static call, inlined into the provider's BPF
    /// object.
    #[inline(always)]
    pub fn select_cid_with(
        task: &Task,
        previous: Cid,
        flags: WakeFlags,
        policy: impl FnOnce(&Wakeup<'_>) -> Option<Claim>,
    ) -> Cid {
        crate::select_cid_with(task, previous, flags, policy)
    }

    /// Specialize ordinary enqueue with a policy applied after placement.
    /// This is a static call, inlined into the provider's BPF object.
    #[inline(always)]
    pub fn enqueue_with(task: &Task, flags: EnqFlags, policy: impl FnOnce(&mut QueuedTask<'_>)) {
        crate::enqueue_with(task, flags, |task, state, cid, flags, now| {
            policy(&mut QueuedTask {
                task,
                state,
                cid,
                flags,
                now,
            });
        });
    }
}
