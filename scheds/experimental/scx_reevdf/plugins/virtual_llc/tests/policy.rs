// SPDX-License-Identifier: GPL-2.0-only

#[path = "../src/policy.rs"]
mod policy;
use policy::{group, group_cids, near_fastest};

#[test]
fn groups_partition_the_llc() {
    // A Vera node: 88 cores of two threads, in groups of eight cores.
    for llc_base in [0, 176] {
        for cid in llc_base..llc_base + 176 {
            let (base, nr) = group(cid, llc_base, 176, 16);
            assert_eq!((base - llc_base) % 16, 0);
            assert_eq!(nr, 16);
            assert!((base..base + nr).contains(&cid));
        }
    }
}

#[test]
fn uneven_llc_ends_in_a_smaller_group() {
    assert_eq!(group(15, 0, 20, 16), (0, 16));
    assert_eq!(group(16, 0, 20, 16), (16, 4));
    assert_eq!(group(3, 0, 8, 16), (0, 8));
    assert_eq!(group(3, 0, 8, 0), (0, 8));
    assert_eq!(group(9, 0, 8, 4), (0, 8));
}

#[test]
fn group_size_out_of_range_means_the_whole_llc() {
    assert_eq!(group_cids(8, 2), 16);
    for cores in [0, 88, 1 << 31, u32::MAX] {
        assert_eq!(group(100, 0, 176, group_cids(cores, 2)), (0, 176));
    }
}

#[test]
fn margin_ignores_small_capacity_differences() {
    assert!(near_fastest(1024));
    assert!(near_fastest(999));
    assert!(near_fastest(973));
    assert!(!near_fastest(972));
    assert!(!near_fastest(512));
}
