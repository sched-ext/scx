// SPDX-License-Identifier: GPL-2.0-only

/// Capacity of the fastest CPU, which the loader normalizes the others to.
const FASTEST: u64 = 1024;

/// CIDs in a group of `cores` cores of `threads` CIDs each.
#[inline(always)]
pub fn group_cids(cores: u32, threads: u32) -> u32 {
    cores.saturating_mul(threads)
}

/// The virtual LLC that holds `cid`, as its first CID and how many: the LLC
/// of `llc_nr` CIDs from `llc_base`, cut into groups of `group_nr`. The last
/// group is smaller where they do not divide evenly. The whole LLC without a
/// group size.
#[inline(always)]
pub fn group(cid: u32, llc_base: u32, llc_nr: u32, group_nr: u32) -> (u32, u32) {
    if group_nr == 0 || cid < llc_base || cid - llc_base >= llc_nr {
        return (llc_base, llc_nr);
    }
    let offset = (cid - llc_base) / group_nr * group_nr;
    let left = llc_nr - offset;
    (
        llc_base + offset,
        if left < group_nr { left } else { group_nr },
    )
}

/// Is no CPU faster than one of `capacity` by capacity_greater()'s margin,
/// about 5%?
#[inline(always)]
pub fn near_fastest(capacity: u64) -> bool {
    capacity * 1078 >= FASTEST * 1024
}
