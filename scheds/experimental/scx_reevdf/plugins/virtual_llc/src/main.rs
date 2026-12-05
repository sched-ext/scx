// SPDX-License-Identifier: GPL-2.0-only
//! Wakeup placement in small groups of cores within a large LLC.

#![no_std]
#![no_main]

use scx_reevdf_kernel::{
    Reevdf,
    api::{Claim, Kind, Wakeup},
};
use scx_rustsched::{
    cid_idle,
    prelude::{Cid, Task, WakeFlags},
};

mod policy;

scx_rustsched::plugin_params! {
    /// Cores in a virtual LLC, counted from the first core of each LLC. The
    /// host places every wakeup with 0 or with as many as the LLC has.
    GROUP_CORES: u32 = 8;
}

/// May the task run on the claimed CID without giving up capacity worth
/// having? Otherwise give the CID back, for the host to search by capacity.
#[inline(always)]
fn suitable(wakeup: &Wakeup<'_>, claim: Claim) -> Option<Claim> {
    if policy::near_fastest(claim.cid().capacity()) || wakeup.fits(claim.cid()) {
        Some(claim)
    } else {
        claim.release();
        None
    }
}

#[inline(always)]
fn place(wakeup: &Wakeup<'_>) -> Option<Claim> {
    let (target, previous) = (wakeup.target(), wakeup.previous());
    let ends = target.ends();
    let (llc_nr, llc_base) = target.llc_span();
    let group_nr = policy::group_cids(GROUP_CORES.get(), ends.core.saturating_sub(ends.core_base));
    let start = target.raw() as u32;
    let (base, nr) = policy::group(start, llc_base, llc_nr, group_nr);
    if nr == llc_nr || cid_idle::idle_empty() {
        return None;
    }
    let in_group = |cid: Cid| (cid.raw() as u32).wrapping_sub(base) < nr;

    // The previous CID if the group holds it, where the task's cache is,
    // then any whole idle core of the group.
    let whole_cores = cid_idle::smt() && target.has_idle_cores();
    // Without SMT every idle CPU is a whole core, and no hint tracks them.
    let search_group = whole_cores || !cid_idle::smt();
    if in_group(previous)
        && previous.is_core_idle()
        && let Some(claim) = wakeup.claim(previous)
    {
        return suitable(wakeup, claim);
    }
    if search_group && let Some(claim) = wakeup.claim_in(base, nr, start, Kind::FullCore) {
        return suitable(wakeup, claim);
    }
    // The host's LLC scans handle a full group. Its capacity scan would move
    // a busy task to the fastest CPU of the machine for a percent.
    if !wakeup.capacity_scan() {
        return None;
    }
    if whole_cores {
        if previous.same_llc(target)
            && previous.is_core_idle()
            && let Some(claim) = wakeup.claim(previous)
        {
            return suitable(wakeup, claim);
        }
        if let Some(claim) = wakeup.claim_in(llc_base, llc_nr, start, Kind::FullCore) {
            return suitable(wakeup, claim);
        }
        cid_idle::clear_idle_cores(target);
    }
    // A thread of a busy core takes a share of what runs there, so look for
    // a whole idle core past the LLC first, as far as the host does. A task
    // bound to the CPUs of one LLC would only pay for the search.
    if cid_idle::smt() && wakeup.nr_cpus_allowed() > llc_nr && cid_idle::any_idle_core() {
        let (domain_base, domain_nr) = wakeup.capacity_domain();
        if domain_nr > llc_nr
            && let Some(claim) = wakeup.claim_in(domain_base, domain_nr, start, Kind::FullCore)
        {
            return suitable(wakeup, claim);
        }
    }
    // No whole idle core is left: settle for a thread.
    if let Some(claim) = wakeup.claim_in(base, nr, start, Kind::AnyCpu) {
        return suitable(wakeup, claim);
    }
    let claim = wakeup.claim_in(llc_base, llc_nr, start, Kind::AnyCpu)?;
    suitable(wakeup, claim)
}

#[scx_rustsched::plugin(host = Reevdf, name = "virtual_llc")]
impl VirtualLlcPlugin {
    #[inline(always)]
    fn select_cid(task: &Task, previous: Cid, flags: WakeFlags) -> Cid {
        Reevdf::select_cid_with(task, previous, flags, place)
    }
}
