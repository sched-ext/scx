// Copyright (c) Meta Platforms, Inc. and affiliates.

// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

//! Cell manager for userspace-driven cell creation.
//!
//! This module implements the `--cell-parent-cgroup` mode where cells are created
//! for direct child cgroups of a specified parent. Uses inotify to watch for
//! cgroup creation/destruction and manages cell ID allocation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::DirEntry;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use inotify::{Inotify, WatchMask};
use scx_utils::Cpumask;
use tracing::{debug, info};

/// Strip the cgroup mount prefix from a stored cell path, yielding the
/// root-relative cgroup path (e.g. `/sys/fs/cgroup/a/b` -> `/a/b`).
fn cgroup_root_relative(path: &Path) -> String {
    path.strip_prefix("/sys/fs/cgroup")
        .map(|rel| format!("/{}", rel.to_string_lossy()))
        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
}

/// Information about a cell created for a cgroup
#[derive(Debug)]
pub struct CellInfo {
    pub cell_id: u32,
    pub cgroup_path: Option<PathBuf>,
    pub cgid: Option<u64>,
    /// Optional cpuset mask if the cgroup has cpuset.cpus configured
    pub cpuset: Option<Cpumask>,
}

/// Minimum primary-CPU constraints for a partitioning recipient.
///
/// `protected` is a hard donor floor: satisfying another recipient's requested
/// minimum must not reduce this recipient below it. `requested` is a
/// best-effort floor reserved before weighted allocation; it may be capped when
/// satisfying it would violate another recipient's protected floor.
///
/// `preferred` is a soft floor above `protected`: the recipient is brought up
/// to it ahead of the weighted split from the CPUs it may receive, and a
/// requested minimum takes from recipients above it first. Falling short of it
/// is not an error.
#[derive(Debug, Clone, Copy, Default)]
struct CpuMinimum {
    protected: usize,
    requested: usize,
    preferred: usize,
}

impl CpuMinimum {
    /// The number of CPUs the recipient keeps where the CPUs exist.
    fn preferred_floor(&self) -> usize {
        self.preferred.max(self.protected)
    }
}

/// Generic allocation input for a CPU partitioning recipient.
///
/// `allowed` is the hard eligibility mask. `claimed=None` means the recipient
/// is unpinned: it has no preferential ownership and normally participates in
/// the unclaimed pool. Keeping eligibility separate from claims allows an
/// unpinned recipient to request a minimum from anywhere in its allowed mask.
#[derive(Debug, Clone)]
pub(crate) struct CpuRecipient {
    id: u32,
    weight: f64,
    allowed: Cpumask,
    claimed: Option<Cpumask>,
    minimum: CpuMinimum,
}

impl CpuRecipient {
    /// Create a recipient restricted to and preferentially claiming `cpus`.
    pub(crate) fn pinned(id: u32, weight: f64, cpus: &Cpumask) -> Self {
        Self {
            id,
            weight,
            allowed: cpus.clone(),
            claimed: Some(cpus.clone()),
            minimum: CpuMinimum {
                protected: 1,
                requested: 0,
                preferred: 0,
            },
        }
    }

    /// Create the unpinned root recipient with a best-effort CPU minimum.
    pub(crate) fn root(id: u32, weight: f64, domain: &Cpumask, requested: usize) -> Self {
        Self {
            id,
            weight,
            allowed: domain.clone(),
            claimed: None,
            minimum: CpuMinimum {
                protected: 0,
                requested,
                preferred: 0,
            },
        }
    }

    /// Create an unpinned recipient over the complete allocation domain.
    ///
    /// It may run anywhere in `domain`, claims no CPU preferentially, and
    /// protects one primary CPU from later redistribution.
    pub(crate) fn unpinned(id: u32, weight: f64, domain: &Cpumask) -> Self {
        Self {
            id,
            weight,
            allowed: domain.clone(),
            claimed: None,
            minimum: CpuMinimum {
                protected: 1,
                requested: 0,
                preferred: 0,
            },
        }
    }

    /// Prefer at least `cpus` primary CPUs, which a cell needs to give each
    /// of its subcells a CPU of its own.
    pub(crate) fn with_preferred_minimum(mut self, cpus: usize) -> Self {
        self.minimum.preferred = cpus;
        self
    }
}

/// Result of CPU assignment computation, containing both primary and optional borrowable masks.
#[derive(Debug)]
pub struct CpuAssignment {
    pub id: u32,
    pub primary: Cpumask,
    pub borrowable: Option<Cpumask>,
}

/// Generic CPU allocator over a fixed domain of CPUs.
struct CpuManager<'a> {
    domain: &'a Cpumask,
    /// Optional CPU -> topology partition mapping used only to rank CPUs when
    /// a requested minimum must displace preferential claims.
    cpu_to_partition: Option<&'a HashMap<usize, usize>>,
}

impl<'a> CpuManager<'a> {
    fn new(domain: &'a Cpumask) -> Self {
        Self {
            domain,
            cpu_to_partition: None,
        }
    }

    fn with_partitions(domain: &'a Cpumask, cpu_to_partition: &'a HashMap<usize, usize>) -> Self {
        Self {
            domain,
            cpu_to_partition: Some(cpu_to_partition),
        }
    }

    /// Compute the global target CPU count for each recipient.
    ///
    /// Each recipient gets a floor of 1 CPU, with the remainder distributed
    /// proportionally by weight. Returns only counts, not actual CPU assignments.
    fn compute_targets(
        total_cpus: usize,
        recipients: &[(u32, f64)],
    ) -> Result<HashMap<u32, usize>> {
        if recipients.is_empty() {
            bail!("compute_targets called with no cells");
        }
        if total_cpus < recipients.len() {
            bail!(
                "Not enough CPUs ({}) for {} cells (need at least 1 each)",
                total_cpus,
                recipients.len()
            );
        }

        let total_weight: f64 = recipients.iter().map(|(_, w)| w).sum();
        let num_recipients = recipients.len();

        if total_weight <= 0.0 {
            // Equal division fallback
            let per = total_cpus / num_recipients;
            let remainder = total_cpus % num_recipients;
            return Ok(recipients
                .iter()
                .enumerate()
                .map(|(i, (id, _))| {
                    let extra = if i < remainder { 1 } else { 0 };
                    (*id, per + extra)
                })
                .collect());
        }

        let distributable = total_cpus - num_recipients;
        let mut assigned = num_recipients;
        let mut raw: Vec<(u32, f64, usize)> = recipients
            .iter()
            .map(|(id, weight)| {
                let frac = weight / total_weight * distributable as f64;
                let floored = frac.floor() as usize;
                assigned += floored;
                (*id, frac - frac.floor(), 1 + floored)
            })
            .collect();

        let mut remainder = total_cpus - assigned;
        raw.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        for entry in raw.iter_mut() {
            if remainder == 0 {
                break;
            }
            entry.2 += 1;
            remainder -= 1;
        }

        Ok(raw.iter().map(|(id, _, count)| (*id, *count)).collect())
    }

    /// Distribute CPUs among recipients proportionally by weight.
    ///
    /// Recipients with weight 0 receive 0 CPUs. If all weights are 0, falls back to
    /// equal division. As a post-processing step, if any positive-weight recipient got
    /// 0 CPUs, 1 CPU is stolen from the recipient with the highest allocation (that has
    /// > 1) to prevent starvation.
    fn distribute_cpus_proportional(
        cpus: &[usize],
        recipients: &[(u32, f64)],
    ) -> Result<HashMap<u32, Vec<usize>>> {
        if cpus.is_empty() {
            bail!("distribute_cpus_proportional called with no CPUs");
        }
        if recipients.is_empty() {
            bail!("distribute_cpus_proportional called with no recipients");
        }

        let total_weight: f64 = recipients.iter().map(|(_, w)| w).sum();
        let n = cpus.len();

        let mut allocs: Vec<(u32, usize)> = if total_weight <= 0.0 {
            // Equal division fallback
            let per = n / recipients.len();
            let remainder = n % recipients.len();
            recipients
                .iter()
                .enumerate()
                .map(|(i, (id, _))| {
                    let extra = if i < remainder { 1 } else { 0 };
                    (*id, per + extra)
                })
                .collect()
        } else {
            // Standard proportional distribution
            let mut assigned = 0usize;
            let mut raw: Vec<(u32, f64, usize, bool)> = recipients
                .iter()
                .map(|(id, weight)| {
                    let frac = weight / total_weight * n as f64;
                    let floored = frac.floor() as usize;
                    assigned += floored;
                    (*id, frac - frac.floor(), floored, *weight > 0.0)
                })
                .collect();

            let mut remainder = n - assigned;
            raw.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            for entry in raw.iter_mut() {
                if remainder == 0 {
                    break;
                }
                entry.2 += 1;
                remainder -= 1;
            }

            // Post-processing floor guarantee: if any positive-weight recipient got 0
            // CPUs, steal 1 from the recipient with the highest allocation (> 1).
            // This prevents death spirals where cells with low but non-zero demand
            // get starved of CPUs entirely.
            loop {
                let Some(starved_idx) = raw
                    .iter()
                    .position(|(_, _, count, pos_weight)| *pos_weight && *count == 0)
                else {
                    break;
                };
                let Some(donor_idx) = raw
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, _, count, _))| *count > 1)
                    .max_by_key(|(_, (_, _, count, _))| *count)
                    .map(|(i, _)| i)
                else {
                    break; // No donor with > 1 CPU available
                };
                raw[donor_idx].2 -= 1;
                raw[starved_idx].2 += 1;
            }

            raw.iter().map(|(id, _, count, _)| (*id, *count)).collect()
        };

        // Assign actual CPU numbers
        let mut cpu_iter = cpus.iter().copied();
        allocs.sort_by_key(|(id, _)| *id);
        let mut result: HashMap<u32, Vec<usize>> = HashMap::new();
        for (id, count) in allocs {
            let cpus_for_recipient: Vec<usize> = cpu_iter.by_ref().take(count).collect();
            if cpus_for_recipient.len() != count {
                bail!(
                    "BUG: distribute_cpus_proportional: cell {} expected {} CPUs but got {}",
                    id,
                    count,
                    cpus_for_recipient.len()
                );
            }
            if !cpus_for_recipient.is_empty() {
                result.insert(id, cpus_for_recipient);
            }
        }

        Ok(result)
    }

    /// Reserve best-effort requested minima before weighted allocation.
    ///
    /// Prefer CPUs without a claim. If those are insufficient, displace claims
    /// only where every claimant remains above its protected minimum. The
    /// optional topology partition map is a tie-breaker after exclusive CPUs:
    /// prefer taking from the partition split across the most claimants.
    fn reserve_requested_minimums(
        &self,
        recipients: &[CpuRecipient],
        contention: &HashMap<usize, Vec<u32>>,
    ) -> Result<HashMap<u32, Cpumask>> {
        let by_id: HashMap<u32, &CpuRecipient> = recipients
            .iter()
            .map(|recipient| (recipient.id, recipient))
            .collect();
        let mut assignments = HashMap::new();
        let mut reserved = Cpumask::new();

        let mut requesters: Vec<&CpuRecipient> = recipients
            .iter()
            .filter(|recipient| recipient.minimum.requested > 0)
            .collect();
        requesters.sort_by_key(|recipient| recipient.id);

        let mut partition_claimants: HashMap<usize, HashSet<u32>> = HashMap::new();
        if let Some(cpu_to_partition) = self.cpu_to_partition {
            for (cpu, claimants) in contention {
                if let Some(&partition) = cpu_to_partition.get(cpu) {
                    partition_claimants
                        .entry(partition)
                        .or_default()
                        .extend(claimants);
                }
            }
        }
        let partition_pressure = |cpu: usize| {
            self.cpu_to_partition
                .and_then(|cpu_to_partition| cpu_to_partition.get(&cpu))
                .and_then(|partition| partition_claimants.get(partition))
                .map_or(0, HashSet::len)
        };

        let mut claimed_cpus: HashMap<u32, Vec<usize>> = HashMap::new();
        for (&cpu, claimants) in contention {
            for &id in claimants {
                claimed_cpus.entry(id).or_default().push(cpu);
            }
        }

        for recipient in requesters {
            let mut recipient_reserved = Cpumask::new();
            let mut unclaimed: Vec<usize> = self
                .domain
                .iter()
                .filter(|&cpu| {
                    recipient.allowed.test_cpu(cpu)
                        && !reserved.test_cpu(cpu)
                        && !contention.contains_key(&cpu)
                })
                .collect();
            unclaimed.sort_unstable();

            let mut taken = 0usize;
            for cpu in unclaimed.into_iter().take(recipient.minimum.requested) {
                recipient_reserved.set_cpu(cpu).ok();
                reserved.set_cpu(cpu).ok();
                taken += 1;
            }

            let mut taken_from: HashMap<u32, usize> =
                claimed_cpus.keys().map(|&id| (id, 0)).collect();
            while taken < recipient.minimum.requested {
                // A contested CPU cannot prove that a claimant will survive
                // later contention, so only exclusive claims count toward its
                // protected floor.
                let remaining: HashMap<u32, usize> = claimed_cpus
                    .iter()
                    .map(|(&id, cpus)| {
                        (
                            id,
                            cpus.iter()
                                .filter(|&&cpu| {
                                    !reserved.test_cpu(cpu) && contention[&cpu].len() == 1
                                })
                                .count(),
                        )
                    })
                    .collect();

                // Claimants keep their preferred floor while any of them
                // can still give a CPU from above it, and only their
                // protected floor once none can.
                let reservable_above = |cpu: usize, floor: fn(&CpuMinimum) -> usize| {
                    recipient.allowed.test_cpu(cpu)
                        && !reserved.test_cpu(cpu)
                        && contention.get(&cpu).is_some_and(|claimants| {
                            claimants.iter().all(|id| {
                                let floor = by_id.get(id).map_or(0, |r| floor(&r.minimum));
                                remaining.get(id).copied().unwrap_or(0) > floor
                            })
                        })
                };
                let donor_above = |floor: fn(&CpuMinimum) -> usize| {
                    claimed_cpus
                        .iter()
                        .filter(|(_, cpus)| cpus.iter().any(|&cpu| reservable_above(cpu, floor)))
                        .map(|(&id, _)| id)
                        .min_by(|&a, &b| {
                            taken_from[&a]
                                .cmp(&taken_from[&b])
                                .then(remaining[&b].cmp(&remaining[&a]))
                                .then(a.cmp(&b))
                        })
                        .map(|donor| (donor, floor))
                };
                let Some((donor, floor)) = donor_above(CpuMinimum::preferred_floor)
                    .or_else(|| donor_above(|minimum| minimum.protected))
                else {
                    break;
                };
                let reservable = |cpu: usize| reservable_above(cpu, floor);

                let cpu = claimed_cpus[&donor]
                    .iter()
                    .copied()
                    .filter(|&cpu| reservable(cpu))
                    .min_by(|&a, &b| {
                        let contested = |cpu: usize| contention.get(&cpu).map_or(0, Vec::len) > 1;
                        contested(a)
                            .cmp(&contested(b))
                            .then_with(|| partition_pressure(b).cmp(&partition_pressure(a)))
                            .then(a.cmp(&b))
                    })
                    .expect("donor has a reservable CPU");
                recipient_reserved.set_cpu(cpu).ok();
                reserved.set_cpu(cpu).ok();
                *taken_from.entry(donor).or_insert(0) += 1;
                taken += 1;
            }

            if recipient_reserved.weight() > 0 {
                assignments.insert(recipient.id, recipient_reserved);
            }
        }

        Ok(assignments)
    }

    /// Compute CPU assignments over `domain` for a generic set of recipients.
    ///
    /// `allowed` is hard eligibility while `claimed` expresses preferential
    /// ownership. Recipients without claims normally receive from the unclaimed
    /// pool, but may reserve a requested minimum from anywhere they are allowed
    /// without violating another recipient's protected minimum.
    ///
    /// When claimed masks overlap, contested CPUs are divided proportionally among
    /// claimants. Unclaimed CPUs go to unpinned recipients.
    ///
    /// If `compute_borrowable` is true, each assignment includes a borrowable
    /// cpumask consisting of `domain - primary`, intersected with `allowed` if
    /// present.
    fn compute_assignments(
        &self,
        recipients: &[CpuRecipient],
        compute_borrowable: bool,
    ) -> Result<Vec<CpuAssignment>> {
        let domain = self.domain;

        if recipients.is_empty() {
            bail!("compute_cpu_assignments called with no recipients");
        }

        let mut seen_ids = HashSet::new();
        for recipient in recipients {
            if recipient.weight < 0.0 {
                bail!(
                    "Recipient {} has negative weight {}",
                    recipient.id,
                    recipient.weight
                );
            }
            if !seen_ids.insert(recipient.id) {
                bail!("Duplicate recipient id {}", recipient.id);
            }
            if let Some(claimed) = &recipient.claimed {
                let claimed_outside_allowed = claimed.and(&recipient.allowed.not()).and(domain);
                if claimed_outside_allowed.weight() > 0 {
                    bail!(
                        "Recipient {} claims CPUs outside its allowed mask: {}",
                        recipient.id,
                        claimed_outside_allowed.to_cpulist()
                    );
                }
            }
        }

        // Phase 1: Build contention map - for each CPU, track which recipients claim it
        let mut contention: HashMap<usize, Vec<u32>> = HashMap::new();
        for recipient in recipients {
            if let Some(ref claimed) = recipient.claimed {
                for cpu in claimed.iter() {
                    if domain.test_cpu(cpu) {
                        contention.entry(cpu).or_default().push(recipient.id);
                    }
                }
            }
        }

        let mut recipient_cpus = self.reserve_requested_minimums(recipients, &contention)?;
        let mut reserved = Cpumask::new();
        for cpus in recipient_cpus.values() {
            reserved = reserved.or(cpus);
        }

        // Phase 2: Categorize CPUs and build initial assignments
        // - Exclusive: claimed by exactly 1 recipient -> assigned directly
        // - Contested: claimed by 2+ recipients -> distributed by weight
        // - Unclaimed: no preferred claim -> shared among unpinned recipients
        let mut contested_cpus: Vec<usize> = Vec::new();
        let mut unclaimed_cpus: Vec<usize> = Vec::new();

        for cpu in domain.iter() {
            if reserved.test_cpu(cpu) {
                continue;
            }
            match contention.get(&cpu) {
                None => unclaimed_cpus.push(cpu),
                Some(claimants) if claimants.len() == 1 => {
                    let id = claimants[0];
                    recipient_cpus
                        .entry(id)
                        .or_insert_with(Cpumask::new)
                        .set_cpu(cpu)
                        .ok();
                }
                Some(_) => contested_cpus.push(cpu),
            }
        }

        // Seed the running assignment count from requested minima and exclusive
        // claims, then satisfy protected minima from contested CPUs before
        // target-weighted distribution. Otherwise, a claimant which already has
        // an exclusive CPU can win the only contested CPU from a claimant at
        // zero merely due to recipient-ID ordering.
        //
        // A CPU none of whose claimants is below its protected minimum goes
        // to a claimant below its preferred floor, so the weighted
        // distribution does not leave a claimant with little weight below it
        // while the contested CPUs could cover it.
        let mut assigned_count: HashMap<u32, usize> = recipient_cpus
            .iter()
            .map(|(&id, mask)| (id, mask.weight()))
            .collect();
        contested_cpus.sort_unstable();
        let contested_choices: HashMap<u32, usize> = recipients
            .iter()
            .map(|recipient| {
                let choices = contested_cpus
                    .iter()
                    .filter(|cpu| {
                        contention
                            .get(cpu)
                            .is_some_and(|claimants| claimants.contains(&recipient.id))
                    })
                    .count();
                (recipient.id, choices)
            })
            .collect();
        let mut weighted_contested_cpus = Vec::new();
        for cpu in contested_cpus {
            let claimants = contention
                .get(&cpu)
                .expect("contested CPU missing contention entry");
            let claimant_below = |floor: fn(&CpuMinimum) -> usize| {
                claimants
                    .iter()
                    .filter_map(|id| {
                        let recipient = recipients
                            .iter()
                            .find(|recipient| recipient.id == *id)
                            .expect("claimant missing recipient");
                        let assigned = assigned_count.get(id).copied().unwrap_or(0);
                        let floor = floor(&recipient.minimum);
                        (assigned < floor).then(|| (*id, floor - assigned))
                    })
                    // Prefer the recipient with fewer alternative contested
                    // CPUs, then the larger deficit, then the lower ID.
                    .min_by(|(a_id, a_deficit), (b_id, b_deficit)| {
                        contested_choices[a_id]
                            .cmp(&contested_choices[b_id])
                            .then(b_deficit.cmp(a_deficit))
                            .then(a_id.cmp(b_id))
                    })
                    .map(|(id, _)| id)
            };
            let floored_recipient = claimant_below(|minimum| minimum.protected)
                .or_else(|| claimant_below(CpuMinimum::preferred_floor));

            if let Some(id) = floored_recipient {
                recipient_cpus
                    .entry(id)
                    .or_insert_with(Cpumask::new)
                    .set_cpu(cpu)
                    .ok();
                *assigned_count.entry(id).or_insert(0) += 1;
            } else {
                weighted_contested_cpus.push(cpu);
            }
        }
        let contested_cpus = weighted_contested_cpus;

        // Compute global targets for the remaining weighted allocation.
        let total_cpu_count = domain.weight();
        let mut all_recipients_with_weights: Vec<(u32, f64)> =
            recipients.iter().map(|r| (r.id, r.weight)).collect();
        all_recipients_with_weights.sort_by_key(|(id, _)| *id);

        let targets = Self::compute_targets(total_cpu_count, &all_recipients_with_weights)?;

        // Phase 3: Distribute contested CPUs among claimants using deficit weights
        let mut contested_groups: HashMap<Vec<u32>, Vec<usize>> = HashMap::new();
        for cpu in contested_cpus {
            if let Some(claimants) = contention.get(&cpu) {
                let mut sorted_claimants = claimants.clone();
                sorted_claimants.sort();
                contested_groups
                    .entry(sorted_claimants)
                    .or_default()
                    .push(cpu);
            }
        }

        // Freeze deficit weights before processing any group. Each group is an
        // independent allocation decision, so a recipient's weight should not depend
        // on HashMap iteration order (i.e., which other groups were processed
        // first). Using the initial deficit (target - exclusive_count) as weight
        // for all groups makes the result deterministic.
        let initial_deficit: HashMap<u32, f64> = targets
            .iter()
            .map(|(&id, &target)| {
                // Recipients with no exclusive CPUs have no entry yet; 0 is correct.
                let already = assigned_count.get(&id).copied().unwrap_or(0);
                let deficit = if target > already {
                    (target - already) as f64
                } else {
                    0.0
                };
                (id, deficit)
            })
            .collect();

        for (claimants, cpus) in contested_groups {
            let mut recipients_with_deficit: Vec<(u32, f64)> = Vec::new();
            let mut all_zero = true;
            for &id in &claimants {
                let deficit = *initial_deficit.get(&id).ok_or_else(|| {
                    anyhow::anyhow!(
                        "BUG: recipient {} in contention map but missing from targets",
                        id
                    )
                })?;
                if deficit > 0.0 {
                    all_zero = false;
                }
                recipients_with_deficit.push((id, deficit));
            }

            // If all claimants already meet/exceed their target, fall back to equal weights
            if all_zero {
                recipients_with_deficit = claimants.iter().map(|&id| (id, 1.0)).collect();
            }

            let distribution = Self::distribute_cpus_proportional(&cpus, &recipients_with_deficit)?;
            for (id, assigned_cpus) in distribution {
                let count = assigned_cpus.len();
                for cpu in assigned_cpus {
                    recipient_cpus
                        .entry(id)
                        .or_insert_with(Cpumask::new)
                        .set_cpu(cpu)
                        .ok();
                }
                *assigned_count.entry(id).or_insert(0) += count;
            }
        }

        // Bring unpinned recipients up to their preferred floor from the
        // unclaimed CPUs, one CPU each per round, while every other unpinned
        // recipient still without a CPU can get one from what is left.
        let mut unpinned_by_id: Vec<&CpuRecipient> = recipients
            .iter()
            .filter(|recipient| recipient.claimed.is_none())
            .collect();
        unpinned_by_id.sort_by_key(|recipient| recipient.id);
        loop {
            let mut granted = false;
            for recipient in &unpinned_by_id {
                let assigned = |id: &u32| assigned_count.get(id).copied().unwrap_or(0);
                if recipient.minimum.preferred <= recipient.minimum.protected.max(1)
                    || assigned(&recipient.id) >= recipient.minimum.preferred
                {
                    continue;
                }
                let waiting = unpinned_by_id
                    .iter()
                    .filter(|other| other.id != recipient.id && assigned(&other.id) == 0)
                    .count();
                if unclaimed_cpus.len() <= waiting {
                    continue;
                }
                let Some(pos) = unclaimed_cpus
                    .iter()
                    .position(|&cpu| recipient.allowed.test_cpu(cpu))
                else {
                    continue;
                };
                let cpu = unclaimed_cpus.remove(pos);
                recipient_cpus
                    .entry(recipient.id)
                    .or_insert_with(Cpumask::new)
                    .set_cpu(cpu)
                    .ok();
                *assigned_count.entry(recipient.id).or_insert(0) += 1;
                granted = true;
            }
            if !granted {
                break;
            }
        }

        // Phase 4: Distribute unclaimed CPUs among unpinned recipients using deficit weights
        if !unclaimed_cpus.is_empty() {
            let mut unpinned_recipients: Vec<(u32, f64)> = Vec::new();
            let mut all_zero = true;

            for recipient in recipients {
                if recipient.claimed.is_some() {
                    continue; // pinned recipients don't receive unclaimed CPUs
                }
                let target = *targets.get(&recipient.id).ok_or_else(|| {
                    anyhow::anyhow!(
                        "BUG: recipient {} is unpinned but missing from targets",
                        recipient.id
                    )
                })?;
                // Recipients with no exclusive CPUs have no entry yet; 0 is correct.
                let already = assigned_count.get(&recipient.id).copied().unwrap_or(0);
                let deficit = if target > already {
                    (target - already) as f64
                } else {
                    0.0
                };
                if deficit > 0.0 {
                    all_zero = false;
                }
                unpinned_recipients.push((recipient.id, deficit));
            }
            unpinned_recipients.sort_by_key(|(id, _)| *id);

            // If all recipients already meet/exceed their target, fall back to equal weights
            if all_zero {
                unpinned_recipients = unpinned_recipients
                    .iter()
                    .map(|(id, _)| (*id, 1.0))
                    .collect();
            }

            let distribution =
                Self::distribute_cpus_proportional(&unclaimed_cpus, &unpinned_recipients)?;
            for (id, assigned_cpus) in distribution {
                let count = assigned_cpus.len();
                for cpu in assigned_cpus {
                    recipient_cpus
                        .entry(id)
                        .or_insert_with(Cpumask::new)
                        .set_cpu(cpu)
                        .ok();
                }
                *assigned_count.entry(id).or_insert(0) += count;
            }
        }

        // Phase 5: Verify the legacy non-empty invariant and every explicit
        // protected minimum.
        for recipient in recipients {
            let assigned = recipient_cpus.get(&recipient.id).map_or(0, Cpumask::weight);
            let required = recipient.minimum.protected.max(1);
            if assigned < required {
                bail!(
                    "Recipient {} has {} CPUs assigned, below required minimum {} \
                     (nr_cpus={}, num_recipients={})",
                    recipient.id,
                    assigned,
                    required,
                    domain.weight(),
                    recipients.len()
                );
            }
        }

        let allowed_by_id: HashMap<u32, Cpumask> = recipients
            .iter()
            .map(|recipient| (recipient.id, recipient.allowed.clone()))
            .collect();

        // Phase 6: Build CpuAssignment results, optionally computing borrowable masks
        Ok(recipient_cpus
            .into_iter()
            .map(|(id, primary)| {
                let borrowable = if compute_borrowable {
                    let allowed = allowed_by_id
                        .get(&id)
                        .expect("recipient assignment missing allowed mask");
                    Some(domain.and(&primary.not()).and(allowed))
                } else {
                    None
                };
                CpuAssignment {
                    id,
                    primary,
                    borrowable,
                }
            })
            .collect())
    }
}

fn read_dir_sorted(path: &Path) -> Result<Vec<DirEntry>> {
    let readdir = std::fs::read_dir(path)
        .with_context(|| format!("Failed to read directory: {}", path.display()))?;

    let mut entries: Vec<_> = readdir
        .map(|entry| {
            entry.with_context(|| format!("Failed to read directory entry in: {}", path.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.path());

    Ok(entries)
}

/// Add `cpus` to recipient `id`'s mask in `assignments`.
fn add_cpus_to_assignment(
    assignments: &mut HashMap<u32, Cpumask>,
    id: u32,
    cpus: &[usize],
) -> Result<()> {
    let assignment = assignments
        .get_mut(&id)
        .expect("chunk assignment missing initialized recipient");
    for &cpu in cpus {
        assignment
            .set_cpu(cpu)
            .with_context(|| format!("adding CPU {} to recipient {}", cpu, id))?;
    }
    Ok(())
}

/// Group the CPUs of `domain` into chunks by partition (LLC), ordered by
/// partition id. CPUs without a partition become one-CPU chunks at the end.
fn partition_chunks(
    domain: &Cpumask,
    cpu_to_partition: &HashMap<usize, usize>,
) -> Vec<(usize, Vec<usize>)> {
    let mut by_partition: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut missing = Vec::new();

    for cpu in domain.iter() {
        if let Some(&partition) = cpu_to_partition.get(&cpu) {
            by_partition.entry(partition).or_default().push(cpu);
        } else {
            missing.push(cpu);
        }
    }

    let mut chunks: Vec<(usize, Vec<usize>)> = by_partition.into_iter().collect();
    chunks.extend(missing.into_iter().map(|cpu| (usize::MAX, vec![cpu])));
    chunks.sort_by(|(a_partition, a_cpus), (b_partition, b_cpus)| {
        a_partition
            .cmp(b_partition)
            .then_with(|| a_cpus[0].cmp(&b_cpus[0]))
    });
    chunks
}

/// Place the per-recipient CPU `counts` onto `domain` by partition chunk.
/// The recipient with the most CPUs left takes the largest chunk that still
/// fits, so each recipient collects whole partitions first; whatever counts
/// remain are carved contiguously from the chunks nobody could take whole.
/// `counts` must sum to the domain size.
fn assign_partition_chunks(
    domain: &Cpumask,
    counts: &[(u32, usize)],
    cpu_to_partition: &HashMap<usize, usize>,
) -> Result<HashMap<u32, Cpumask>> {
    let total_count: usize = counts.iter().map(|(_, count)| *count).sum();
    if total_count != domain.weight() {
        bail!(
            "chunk assignment count mismatch: counts sum to {} but domain has {} CPUs",
            total_count,
            domain.weight()
        );
    }

    let mut assignments: HashMap<u32, Cpumask> =
        counts.iter().map(|(id, _)| (*id, Cpumask::new())).collect();
    let mut remaining: HashMap<u32, usize> = counts.iter().copied().collect();
    let mut chunks = partition_chunks(domain, cpu_to_partition);

    while !chunks.is_empty() {
        let Some((&id, &remaining_count)) = remaining
            .iter()
            .filter(|(_, count)| **count > 0)
            .max_by(|(a_id, a_count), (b_id, b_count)| {
                a_count.cmp(b_count).then_with(|| b_id.cmp(a_id))
            })
        else {
            break;
        };

        let Some(chunk_idx) = chunks
            .iter()
            .enumerate()
            .filter(|(_, (_, cpus))| cpus.len() <= remaining_count)
            .max_by(|(_, (a_partition, a_cpus)), (_, (b_partition, b_cpus))| {
                a_cpus
                    .len()
                    .cmp(&b_cpus.len())
                    .then_with(|| b_partition.cmp(a_partition))
            })
            .map(|(idx, _)| idx)
        else {
            break;
        };

        let (_, cpus) = chunks.remove(chunk_idx);
        add_cpus_to_assignment(&mut assignments, id, &cpus)?;
        *remaining
            .get_mut(&id)
            .expect("remaining count missing recipient") -= cpus.len();
    }

    let partial_cpus: Vec<usize> = chunks.into_iter().flat_map(|(_, cpus)| cpus).collect();
    let mut offset = 0;
    let mut partial_recipients: Vec<(u32, usize)> = remaining
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .collect();
    partial_recipients.sort_by(|(a_id, a_count), (b_id, b_count)| {
        b_count.cmp(a_count).then_with(|| a_id.cmp(b_id))
    });

    for (id, count) in partial_recipients {
        let end = offset + count;
        if end > partial_cpus.len() {
            bail!(
                "chunk assignment exhausted CPUs for recipient {}: need {}, have {}",
                id,
                count,
                partial_cpus.len().saturating_sub(offset)
            );
        }
        add_cpus_to_assignment(&mut assignments, id, &partial_cpus[offset..end])?;
        offset = end;
    }

    if offset != partial_cpus.len() {
        bail!(
            "chunk assignment left {} CPUs unassigned",
            partial_cpus.len() - offset
        );
    }

    Ok(assignments)
}

/// Manages cells for direct child cgroups of a specified parent
pub struct CellManager {
    cell_parent_path: PathBuf,
    inotify: Inotify,
    /// Maps cgroup ID to cell info
    cells: HashMap<u64, CellInfo>,
    /// Maps cell ID to cgroup ID (for reverse lookup)
    cell_id_to_cgid: HashMap<u32, u64>,
    /// Freed cell IDs available for reuse
    free_cell_ids: BTreeSet<u32>,
    next_cell_id: u32,
    max_cells: u32,
    /// Cpumask of all CPUs in the system (from topology)
    all_cpus: Cpumask,
    /// Cgroup directory names to exclude from cell creation
    exclude_names: HashSet<String>,
    /// Number of CPUs to hold out for cell 0 before child cpusets are
    /// applied. 0 disables the holdout.
    cell0_min_cpus: usize,
    /// CPU -> LLC id. Steers holdout selection toward the LLC split across the
    /// most cells once unclaimed CPUs run out; empty falls back to lowest CPU
    /// number.
    cpu_to_llc: HashMap<usize, usize>,
    /// Set true (and never reset) the first time the holdout has to take a CPU
    /// already claimed by a workload cell rather than only unclaimed CPUs.
    /// Surfaced via stats so a host with unexpected performance can be checked
    /// for whether the holdout took CPUs away from a workload.
    enforced_holdout: AtomicBool,
}

impl CellManager {
    pub fn new(
        cell_parent_path: &str,
        max_cells: u32,
        all_cpus: Cpumask,
        exclude: HashSet<String>,
        cell0_min_cpus: usize,
        cpu_to_llc: HashMap<usize, usize>,
    ) -> Result<Self> {
        let path = PathBuf::from(format!("/sys/fs/cgroup{}", cell_parent_path));
        if !path.exists() {
            bail!("Cell parent cgroup path does not exist: {}", path.display());
        }
        Self::new_with_path_opts(
            path,
            max_cells,
            all_cpus,
            exclude,
            cell0_min_cpus,
            cpu_to_llc,
        )
    }

    /// Test-only 4-argument constructor with the holdout defaulted off
    /// (`cell0_min_cpus = 0`, empty `cpu_to_llc`). Tests that exercise the
    /// holdout call [`Self::new_with_path_opts`] directly with those arguments.
    #[cfg(test)]
    fn new_with_path(
        path: PathBuf,
        max_cells: u32,
        all_cpus: Cpumask,
        exclude: HashSet<String>,
    ) -> Result<Self> {
        Self::new_with_path_opts(path, max_cells, all_cpus, exclude, 0, HashMap::new())
    }

    fn new_with_path_opts(
        path: PathBuf,
        max_cells: u32,
        all_cpus: Cpumask,
        exclude: HashSet<String>,
        cell0_min_cpus: usize,
        cpu_to_llc: HashMap<usize, usize>,
    ) -> Result<Self> {
        let inotify = Inotify::init().context("Failed to initialize inotify")?;
        inotify
            .watches()
            .add(&path, WatchMask::CREATE | WatchMask::DELETE)
            .context("Failed to add inotify watch")?;

        let mut mgr = Self {
            cell_parent_path: path.clone(),
            inotify,
            cells: HashMap::new(),
            cell_id_to_cgid: HashMap::new(),
            free_cell_ids: BTreeSet::new(),
            next_cell_id: 1, // Cell 0 is reserved for root
            max_cells,
            all_cpus,
            exclude_names: exclude,
            cell0_min_cpus,
            cpu_to_llc,
            enforced_holdout: AtomicBool::new(false),
        };

        // Insert cell 0 as a permanent entry. cgid 0 is a safe sentinel —
        // real cgroup inode numbers are always > 0.
        mgr.cells.insert(
            0,
            CellInfo {
                cell_id: 0,
                cgroup_path: None,
                cgid: None,
                cpuset: None,
            },
        );
        mgr.cell_id_to_cgid.insert(0, 0);

        // Scan for existing children at startup
        mgr.scan_existing_children()
            .context("Failed to scan existing child cgroups at startup")?;
        Ok(mgr)
    }

    /// True once the holdout has had to take a CPU already claimed by a workload
    /// cell (sticky from scheduler start). Surfaced via stats.
    pub fn enforced_holdout(&self) -> bool {
        self.enforced_holdout.load(Ordering::Relaxed)
    }

    /// Number of CPUs split between the cells.
    pub fn nr_cpus(&self) -> usize {
        self.all_cpus.weight()
    }

    fn should_exclude(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .map(|name| self.exclude_names.contains(name))
            .unwrap_or(false)
    }

    fn scan_existing_children(&mut self) -> Result<Vec<(u64, u32)>> {
        let mut assignments = Vec::new();

        let entries = read_dir_sorted(&self.cell_parent_path)
            .context("Failed to read cell parent directory")?;

        for entry in entries {
            let file_type = entry.file_type().with_context(|| {
                format!("Failed to get file type for: {}", entry.path().display())
            })?;
            if file_type.is_dir() {
                let path = entry.path();
                if self.should_exclude(&path) {
                    continue;
                }
                let cgid = path
                    .metadata()
                    .with_context(|| {
                        format!("reading inode of cgroup directory {}", path.display())
                    })?
                    .ino();
                let (cgid, cell_id) =
                    self.create_cell_for_cgroup(&path, cgid).with_context(|| {
                        format!("Failed to create cell for cgroup: {}", path.display())
                    })?;
                assignments.push((cgid, cell_id));
            }
        }
        Ok(assignments)
    }

    /// Process pending inotify events. Returns list of (cgid, cell_id) for new cells
    /// and list of cell_ids that were destroyed.
    ///
    /// Rather than processing individual events, we simply check if any events occurred
    /// and then rescan the directory to reconcile state. This is simpler and handles
    /// edge cases like inotify queue overflow gracefully.
    #[allow(clippy::type_complexity)]
    pub fn process_events(&mut self) -> Result<(Vec<(u64, u32)>, Vec<u32>)> {
        let mut buffer = [0; 1024];
        let mut has_events = false;

        // Drain all pending events
        loop {
            match self.inotify.read_events(&mut buffer) {
                Ok(events) => {
                    if events.into_iter().next().is_some() {
                        has_events = true;
                    } else {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    return Err(e).context("Failed to read inotify events");
                }
            }
        }

        if !has_events {
            return Ok((Vec::new(), Vec::new()));
        }

        // Rescan directory and reconcile with our tracked state
        self.reconcile_cells()
    }

    /// Reconcile our tracked cells with the actual cgroup directory contents.
    /// Returns (new_cells, destroyed_cells).
    fn reconcile_cells(&mut self) -> Result<(Vec<(u64, u32)>, Vec<u32>)> {
        let mut new_cells = Vec::new();

        // Snapshot current child cgroups by path and inode.
        // Reconcile by identity, not path alone, so path reuse doesn't keep
        // the old cell and create a second one for the new inode.
        let mut current_entries: BTreeMap<PathBuf, u64> = BTreeMap::new();
        let entries = read_dir_sorted(&self.cell_parent_path)?;
        for entry in entries {
            let file_type = entry.file_type().with_context(|| {
                format!("Failed to get file type for: {}", entry.path().display())
            })?;
            if file_type.is_dir() {
                let path = entry.path();
                if self.should_exclude(&path) {
                    continue;
                }

                let metadata = match entry.metadata() {
                    Ok(metadata) => metadata,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        // Directory disappeared after readdir(); retry on the
                        // next reconcile instead of failing this scan.
                        continue;
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("reading inode of cgroup directory {}", path.display())
                        });
                    }
                };

                current_entries.insert(path, metadata.ino());
            }
        }

        // Remove cells for cgroups that no longer exist
        let mut destroyed_cells: BTreeSet<u32> = BTreeSet::new();
        self.cells.retain(|&cgid, info| {
            if info.cell_id == 0 {
                return true; // Cell 0 is permanent
            }
            // Non-zero cells always have a cgroup_path
            let cgroup_path = info
                .cgroup_path
                .as_ref()
                .expect("BUG: non-zero cell missing cgroup_path");
            // Same path with a different inode means the old cgroup was
            // replaced and this tracked cell must be dropped.
            if current_entries.get(cgroup_path) == Some(&cgid) {
                true
            } else {
                info!(
                    "Destroyed cell {} for cgroup {} (cgid={})",
                    info.cell_id,
                    cgroup_path.display(),
                    cgid
                );
                destroyed_cells.insert(info.cell_id);
                false
            }
        });

        // Update tracking structures for destroyed cells
        self.cell_id_to_cgid
            .retain(|cell_id, _| !destroyed_cells.contains(cell_id));
        self.free_cell_ids.extend(destroyed_cells.iter().copied());

        // Find new cgroups that we don't have cells for
        for (path, cgid) in current_entries {
            if self.cells.contains_key(&cgid) {
                continue; // Already have a cell for this cgroup
            }
            let (cgid, cell_id) = self
                .create_cell_for_cgroup(&path, cgid)
                .with_context(|| format!("Failed to create cell for cgroup: {}", path.display()))?;
            new_cells.push((cgid, cell_id));
        }

        Ok((new_cells, destroyed_cells.into_iter().collect()))
    }

    fn create_cell_for_cgroup(&mut self, path: &Path, cgid: u64) -> Result<(u64, u32)> {
        let cell_id = self.allocate_cell_id().context("allocating cell ID")?;

        let cpuset = Self::read_cpuset(path)
            .with_context(|| format!("reading cpuset for cgroup {}", path.display()))?;
        if let Some(ref mask) = cpuset {
            let cpuset_path = path.join("cpuset.cpus");
            debug!(
                "Cell {} has cpuset: {} (from {})",
                cell_id,
                mask.to_cpulist(),
                cpuset_path.display()
            );
        }

        self.cells.insert(
            cgid,
            CellInfo {
                cell_id,
                cgroup_path: Some(path.to_path_buf()),
                cgid: Some(cgid),
                cpuset,
            },
        );
        self.cell_id_to_cgid.insert(cell_id, cgid);

        info!(
            "Created cell {} for cgroup {} (cgid={})",
            cell_id,
            path.display(),
            cgid
        );

        Ok((cgid, cell_id))
    }

    /// Read cpuset.cpus from a cgroup path. Returns None if empty or unavailable.
    fn read_cpuset(cgroup_path: &Path) -> Result<Option<Cpumask>> {
        let cpuset_path = cgroup_path.join("cpuset.cpus");
        match std::fs::read_to_string(&cpuset_path) {
            Ok(content) => {
                let content = content.trim();
                if content.is_empty() {
                    Ok(None)
                } else {
                    let mask = Cpumask::from_cpulist(content).with_context(|| {
                        format!(
                            "Failed to parse cpuset '{}' from {}",
                            content,
                            cpuset_path.display()
                        )
                    })?;
                    Ok(Some(mask))
                }
            }
            // File doesn't exist - cpuset controller is not enabled for this cgroup
            Err(_) => Ok(None),
        }
    }

    fn allocate_cell_id(&mut self) -> Result<u32> {
        // Prefer reusing freed IDs to keep cell ID space compact
        if let Some(id) = self.free_cell_ids.pop_first() {
            return Ok(id);
        }

        if self.next_cell_id >= self.max_cells {
            bail!("Cell ID space exhausted (max_cells={})", self.max_cells);
        }

        let id = self.next_cell_id;
        self.next_cell_id += 1;
        Ok(id)
    }

    /// Compute CPU assignments for all cells.
    ///
    /// When cpusets overlap, contested CPUs are divided proportionally among claimants.
    /// Unclaimed CPUs go to cell 0 and any unpinned cells (cells without cpusets).
    ///
    /// If `compute_borrowable` is true, each assignment includes a borrowable cpumask
    /// (all system CPUs minus the cell's own, intersected with cpuset if present).
    /// Without demand data, borrowable masks are uncapped.
    ///
    /// Returns a Vec of CpuAssignment, or an error if any cell would
    /// receive zero CPUs (which indicates too many cells for available CPUs).
    pub fn compute_cpu_assignments(&self, compute_borrowable: bool) -> Result<Vec<CpuAssignment>> {
        // Use equal weights for all cells (no demand data)
        self.compute_cpu_assignments_inner(None, compute_borrowable)
    }

    /// Compute CPU assignments weighted by per-cell demand.
    ///
    /// `cell_demands` maps cell_id -> the cell's weight in the split. All active
    /// cells must be present in the map; missing entries or negative weights
    /// are errors.
    ///
    /// If `compute_borrowable` is true, each assignment includes a borrowable cpumask
    /// (all system CPUs minus the cell's own, intersected with cpuset if present).
    pub fn compute_demand_cpu_assignments(
        &self,
        cell_demands: &HashMap<u32, f64>,
        compute_borrowable: bool,
    ) -> Result<Vec<CpuAssignment>> {
        self.compute_cpu_assignments_inner(Some(cell_demands), compute_borrowable)
    }

    /// Compute CPU assignments for subcells inside a cell's primary CPU domain.
    ///
    /// Subcells are treated as recipients over `domain`, which is expected to be
    /// the parent cell's exclusive CPU allocation.
    pub(crate) fn compute_subcell_cpu_assignments(
        domain: &Cpumask,
        subcells: &[CpuRecipient],
        compute_borrowable: bool,
        cpu_to_llc: &HashMap<usize, usize>,
    ) -> Result<Vec<CpuAssignment>> {
        // A cell is floored at one CPU by the cell-level split, but it may
        // carry more subcells than that. A CPU serves the queues of one
        // subcell only, so subcells cannot share the CPUs. Run the cell as
        // subcell 0 alone until it grows again: BPF places in subcell 0 every
        // task that no other subcell in use matches.
        if domain.weight() < subcells.len() {
            if !subcells.iter().any(|subcell| subcell.id == 0) {
                bail!(
                    "Cannot run {} subcells on {} CPUs without subcell 0",
                    subcells.len(),
                    domain.weight()
                );
            }
            return Ok(vec![CpuAssignment {
                id: 0,
                primary: domain.clone(),
                borrowable: compute_borrowable.then(Cpumask::new),
            }]);
        }

        if let Some(assignments) = Self::compute_subcell_cpu_assignments_with_llc_chunks(
            domain,
            subcells,
            compute_borrowable,
            cpu_to_llc,
        )? {
            return Ok(assignments);
        }

        Self::compute_cpu_assignments_for(domain, subcells, compute_borrowable)
    }

    /// Size the subcells as `compute_cpu_assignments_for` would, then place
    /// those counts onto `domain` in whole LLC chunks. Returns `None` when no
    /// LLC map is available or a subcell is pinned or restricted to part of
    /// the domain, so the caller keeps the plain assignment.
    fn compute_subcell_cpu_assignments_with_llc_chunks(
        domain: &Cpumask,
        subcells: &[CpuRecipient],
        compute_borrowable: bool,
        cpu_to_llc: &HashMap<usize, usize>,
    ) -> Result<Option<Vec<CpuAssignment>>> {
        if cpu_to_llc.is_empty()
            || subcells
                .iter()
                .any(|subcell| subcell.claimed.is_some() || subcell.allowed != *domain)
        {
            return Ok(None);
        }

        let baseline = Self::compute_cpu_assignments_for(domain, subcells, false)?;
        let counts: Vec<(u32, usize)> = baseline
            .iter()
            .map(|assignment| (assignment.id, assignment.primary.weight()))
            .collect();
        let primaries = assign_partition_chunks(domain, &counts, cpu_to_llc)?;

        let mut assignments: Vec<CpuAssignment> = counts
            .into_iter()
            .map(|(id, _)| {
                let primary = primaries
                    .get(&id)
                    .cloned()
                    .expect("chunk assignment missing recipient");
                let borrowable = compute_borrowable.then(|| domain.and(&primary.not()));
                CpuAssignment {
                    id,
                    primary,
                    borrowable,
                }
            })
            .collect();
        assignments.sort_by_key(|assignment| assignment.id);

        Ok(Some(assignments))
    }

    /// Compute CPU assignments over `domain` for an explicit recipient list.
    pub(crate) fn compute_cpu_assignments_for(
        domain: &Cpumask,
        recipients: &[CpuRecipient],
        compute_borrowable: bool,
    ) -> Result<Vec<CpuAssignment>> {
        CpuManager::new(domain).compute_assignments(recipients, compute_borrowable)
    }

    /// Compute cell assignments with topology-aware requested-minimum steering.
    pub(crate) fn compute_configured_cell_cpu_assignments(
        domain: &Cpumask,
        recipients: &[CpuRecipient],
        compute_borrowable: bool,
        cpu_to_partition: &HashMap<usize, usize>,
    ) -> Result<(Vec<CpuAssignment>, bool)> {
        let assignments = CpuManager::with_partitions(domain, cpu_to_partition)
            .compute_assignments(recipients, compute_borrowable)?;
        let displaced_claim = Self::requested_minimum_displaced_claim(recipients, &assignments);
        Ok((assignments, displaced_claim))
    }

    fn requested_minimum_displaced_claim(
        recipients: &[CpuRecipient],
        assignments: &[CpuAssignment],
    ) -> bool {
        recipients
            .iter()
            .filter(|recipient| recipient.minimum.requested > 0)
            .any(|recipient| {
                let mut other_claims = Cpumask::new();
                for other in recipients.iter().filter(|other| other.id != recipient.id) {
                    if let Some(claimed) = &other.claimed {
                        other_claims = other_claims.or(claimed);
                    }
                }
                assignments
                    .iter()
                    .find(|assignment| assignment.id == recipient.id)
                    .is_some_and(|assignment| assignment.primary.and(&other_claims).weight() > 0)
            })
    }

    /// Internal implementation shared by equal-weight and demand-weighted assignment.
    fn compute_cpu_assignments_inner(
        &self,
        cell_demands: Option<&HashMap<u32, f64>>,
        compute_borrowable: bool,
    ) -> Result<Vec<CpuAssignment>> {
        let recipients: Vec<CpuRecipient> = self
            .cells
            .values()
            .map(|info| {
                let weight = match cell_demands {
                    Some(demands) => {
                        let weight = *demands
                            .get(&info.cell_id)
                            .ok_or_else(|| {
                                anyhow::anyhow!("Cell {} is missing from demands map", info.cell_id)
                            })
                            .context("building cell demand weights map")?;
                        if weight < 0.0 {
                            bail!(
                                "Cell {} has negative demand weight {}",
                                info.cell_id,
                                weight
                            );
                        }
                        weight
                    }
                    None => 1.0,
                };
                Ok(CpuRecipient {
                    id: info.cell_id,
                    weight,
                    allowed: info.cpuset.clone().unwrap_or_else(|| self.all_cpus.clone()),
                    claimed: info.cpuset.clone(),
                    minimum: if info.cell_id == 0 {
                        CpuMinimum {
                            protected: 0,
                            requested: self.cell0_min_cpus,
                            preferred: 0,
                        }
                    } else {
                        CpuMinimum {
                            protected: 1,
                            requested: 0,
                            preferred: 0,
                        }
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let assignments = CpuManager::with_partitions(&self.all_cpus, &self.cpu_to_llc)
            .compute_assignments(&recipients, compute_borrowable)?;

        // The sticky statistic records when satisfying cell 0's requested
        // minimum displaced any CPU preferentially claimed by a workload cell.
        if Self::requested_minimum_displaced_claim(&recipients, &assignments) {
            self.enforced_holdout.store(true, Ordering::Relaxed);
        }

        Ok(assignments)
    }

    /// Returns all cell assignments as (cgid, cell_id) pairs.
    /// Used to configure BPF with cgroup-to-cell mappings.
    pub fn get_cell_assignments(&self) -> Vec<(u64, u32)> {
        let mut assignments: Vec<_> = self
            .cells
            .values()
            .filter(|info| info.cell_id != 0)
            .map(|info| {
                (
                    info.cgid.expect("BUG: non-zero cell missing cgid"),
                    info.cell_id,
                )
            })
            .collect();
        assignments.sort_by_key(|(_cgid, cell_id)| *cell_id);
        assignments
    }

    /// Format the cell configuration as a compact string for logging.
    /// Example output: "[0: 0-7] [1(container-a): 8-15] [2(container-b): 16-23]"
    pub fn format_cell_config(&self, cpu_assignments: &[CpuAssignment]) -> String {
        let mut sorted: Vec<_> = cpu_assignments.iter().collect();
        sorted.sort_by_key(|a| a.id);

        let mut parts = Vec::new();
        for assignment in sorted {
            let cpulist = assignment.primary.to_cpulist();
            if assignment.id == 0 {
                parts.push(format!("[0: {}]", cpulist));
            } else {
                // Find cgroup name for this cell
                let name = self
                    .cells
                    .values()
                    .find(|info| info.cell_id == assignment.id)
                    .and_then(|info| {
                        info.cgroup_path
                            .as_ref()
                            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                    })
                    .unwrap_or_else(|| "?".to_string());
                parts.push(format!("[{}({}): {}]", assignment.id, name, cpulist));
            }
        }
        parts.join(" ")
    }

    /// Return the cgroup path for a cell, relative to the cgroup root as it
    /// appears in `/proc/<pid>/cgroup` (e.g. `/test.slice/foobar`), so consumers
    /// can map a cell id to its cgroup. Cell 0 (the root cell) is `/`.
    pub fn cgroup_path_for_cell(&self, cell_id: u32) -> String {
        self.cell_id_to_cgid
            .get(&cell_id)
            .and_then(|cgid| self.cells.get(cgid))
            .and_then(|info| info.cgroup_path.as_deref())
            .map(cgroup_root_relative)
            .unwrap_or_else(|| "/".to_string())
    }

    /// Re-read cpuset.cpus for all cells and update stored cpusets.
    /// Returns true if any cell's cpuset changed.
    pub fn refresh_cpusets(&mut self) -> Result<bool> {
        let mut changed = false;
        for info in self.cells.values_mut() {
            let Some(ref cgroup_path) = info.cgroup_path else {
                continue; // cell 0 has no cgroup
            };
            let new_cpuset = Self::read_cpuset(cgroup_path)
                .with_context(|| format!("reading cpuset for cgroup {}", cgroup_path.display()))?;
            if new_cpuset != info.cpuset {
                info!(
                    "Cell {} cpuset changed: {:?} -> {:?} ({})",
                    info.cell_id,
                    info.cpuset.as_ref().map(|m| m.to_cpulist()),
                    new_cpuset.as_ref().map(|m| m.to_cpulist()),
                    cgroup_path.display(),
                );
                info.cpuset = new_cpuset;
                changed = true;
            }
        }
        Ok(changed)
    }
}

impl AsFd for CellManager {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inotify.as_fd()
    }
}

#[cfg(test)]
impl CellManager {
    /// Returns the number of cells created for cgroups.
    /// Does not include cell 0 (the implicit root cell).
    fn cell_count(&self) -> usize {
        self.cells.values().filter(|c| c.cell_id != 0).count()
    }

    /// Get all cell IDs for cells created for cgroups.
    /// Does not include cell 0 (the implicit root cell).
    fn get_cell_ids(&self) -> Vec<u32> {
        self.cells
            .values()
            .filter(|c| c.cell_id != 0)
            .map(|c| c.cell_id)
            .collect()
    }

    /// Find a cell by cgroup directory name.
    /// Only searches cells created for cgroups, not cell 0.
    fn find_cell_by_name(&self, name: &str) -> Option<&CellInfo> {
        self.cells.values().filter(|c| c.cell_id != 0).find(|c| {
            c.cgroup_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_str() == Some(name))
                .unwrap_or(false)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn cpumask_for_range(nr_cpus: usize) -> Cpumask {
        scx_utils::set_cpumask_test_width(nr_cpus);
        let mut mask = Cpumask::new();
        for cpu in 0..nr_cpus {
            mask.set_cpu(cpu).unwrap();
        }
        mask
    }

    // ==================== cgroup path mapping tests ====================

    #[test]
    fn test_cgroup_path_for_cell() {
        let tmp = TempDir::new().unwrap();
        let child = tmp.path().join("container-a");
        std::fs::create_dir(&child).unwrap();
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        // Cell 0 is the root cell -> "/".
        assert_eq!(mgr.cgroup_path_for_cell(0), "/");

        // A created cell maps to its cgroup. The TempDir is not under the cgroup
        // mount, so the path is returned as-is (the strip falls back to the
        // absolute path); the mount-strip itself is covered below.
        let cell_id = mgr.find_cell_by_name("container-a").unwrap().cell_id;
        assert_eq!(
            mgr.cgroup_path_for_cell(cell_id),
            child.to_string_lossy().into_owned()
        );

        // A real (mount-absolute) cgroup path is reported relative to the root.
        assert_eq!(
            cgroup_root_relative(Path::new("/sys/fs/cgroup/test.slice/foobar")),
            "/test.slice/foobar"
        );
    }

    fn cpumask_from_cpulist(nr_cpus: usize, cpulist: &str) -> Cpumask {
        scx_utils::set_cpumask_test_width(nr_cpus);
        Cpumask::from_cpulist(cpulist).unwrap()
    }

    fn find_assignment(assignments: &[CpuAssignment], id: u32) -> &CpuAssignment {
        assignments.iter().find(|a| a.id == id).unwrap()
    }

    // ==================== Cell scanning and creation tests ====================

    #[test]
    fn test_scan_empty_directory() {
        let tmp = TempDir::new().unwrap();
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        assert_eq!(mgr.cell_count(), 0);
    }

    #[test]
    fn test_scan_existing_subdirectories() {
        let tmp = TempDir::new().unwrap();

        // Create some "cgroup" directories
        std::fs::create_dir(tmp.path().join("container-a")).unwrap();
        std::fs::create_dir(tmp.path().join("container-b")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        assert_eq!(mgr.cell_count(), 2);

        // Verify cells were assigned IDs 1 and 2
        let cell_ids = mgr.get_cell_ids();
        assert!(cell_ids.contains(&1));
        assert!(cell_ids.contains(&2));
    }

    #[test]
    fn test_reconcile_detects_new_directories() {
        let tmp = TempDir::new().unwrap();

        // Start with one directory
        std::fs::create_dir(tmp.path().join("container-a")).unwrap();
        let mut mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        assert_eq!(mgr.cell_count(), 1);

        // Add another directory
        std::fs::create_dir(tmp.path().join("container-b")).unwrap();

        // Reconcile should detect it
        let (new_cells, destroyed_cells) = mgr.reconcile_cells().unwrap();
        assert_eq!(new_cells.len(), 1);
        assert_eq!(destroyed_cells.len(), 0);
        assert_eq!(mgr.cell_count(), 2);
    }

    #[test]
    fn test_reconcile_detects_removed_directories() {
        let tmp = TempDir::new().unwrap();

        // Start with two directories
        std::fs::create_dir(tmp.path().join("container-a")).unwrap();
        std::fs::create_dir(tmp.path().join("container-b")).unwrap();
        let mut mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        assert_eq!(mgr.cell_count(), 2);

        // Remove one directory
        std::fs::remove_dir(tmp.path().join("container-b")).unwrap();

        // Reconcile should detect it
        let (new_cells, destroyed_cells) = mgr.reconcile_cells().unwrap();
        assert_eq!(new_cells.len(), 0);
        assert_eq!(destroyed_cells.len(), 1);
        assert_eq!(mgr.cell_count(), 1);
    }

    #[test]
    fn test_reconcile_replaces_reused_path_with_new_inode() {
        let tmp = TempDir::new().unwrap();
        let parked = TempDir::new().unwrap();

        let original_path = tmp.path().join("container-a");
        std::fs::create_dir(&original_path).unwrap();

        let mut mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        assert_eq!(mgr.cell_count(), 1);

        let old_info = mgr.find_cell_by_name("container-a").unwrap();
        let old_cell_id = old_info.cell_id;
        let old_cgid = old_info.cgid.unwrap();

        // Move the original cgroup out of the watched directory so the inode
        // stays alive while a new cgroup is created at the same path.
        std::fs::rename(&original_path, parked.path().join("container-a-old")).unwrap();
        std::fs::create_dir(&original_path).unwrap();

        let (new_cells, destroyed_cells) = mgr.reconcile_cells().unwrap();

        assert_eq!(new_cells.len(), 1);
        assert_eq!(destroyed_cells, vec![old_cell_id]);
        assert_eq!(mgr.cell_count(), 1);

        let new_info = mgr.find_cell_by_name("container-a").unwrap();
        assert_eq!(new_info.cell_id, old_cell_id);
        assert_ne!(new_info.cgid.unwrap(), old_cgid);
    }

    #[test]
    fn test_cell_id_reuse_after_destruction() {
        let tmp = TempDir::new().unwrap();

        // Create directories
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();
        std::fs::create_dir(tmp.path().join("cell3")).unwrap();

        let mut mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        // Find cell2's ID
        let cell2_info = mgr.find_cell_by_name("cell2").unwrap();
        let cell2_id = cell2_info.cell_id;

        // Remove cell2
        std::fs::remove_dir(tmp.path().join("cell2")).unwrap();
        mgr.reconcile_cells().unwrap();

        // Add a new directory - should reuse cell2's ID
        std::fs::create_dir(tmp.path().join("cell4")).unwrap();
        mgr.reconcile_cells().unwrap();

        let cell4_info = mgr.find_cell_by_name("cell4").unwrap();
        assert_eq!(cell4_info.cell_id, cell2_id);
    }

    // ==================== compute_cpu_assignments tests ====================

    #[test]
    fn test_cpu_assignments_no_cells() {
        let tmp = TempDir::new().unwrap();
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        // Only cell 0 with all CPUs
        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].id, 0);
        assert_eq!(assignments[0].primary.weight(), 16);
    }

    #[test]
    fn test_cpu_assignments_proportional() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("container")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        // 16 CPUs / 2 cells = 8 each
        assert_eq!(assignments.len(), 2);

        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        let cell1 = assignments.iter().find(|a| a.id == 1).unwrap();

        assert_eq!(cell0.primary.weight(), 8);
        assert_eq!(cell1.primary.weight(), 8);
    }

    #[test]
    fn test_cpu_assignments_remainder_to_cell0() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(10),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        // 10 CPUs / 3 cells = 3 each + 1 remainder to cell 0
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        assert_eq!(cell0.primary.weight(), 4); // 3 + 1 remainder
    }

    #[test]
    fn test_cpu_assignments_too_many_cells() {
        let tmp = TempDir::new().unwrap();

        // Create more cells than CPUs
        for i in 1..=5 {
            std::fs::create_dir(tmp.path().join(format!("cell{}", i))).unwrap();
        }

        // Only 4 CPUs but 6 cells (cell 0 + 5 user cells)
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(4),
            HashSet::new(),
        )
        .unwrap();
        let result = mgr.compute_cpu_assignments(false);

        assert!(result.is_err());
        let err_msg = format!("{:#}", result.unwrap_err());
        assert!(
            err_msg.contains("Not enough CPUs"),
            "Expected 'Not enough CPUs' error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_cpu_assignments_with_cpusets() {
        let tmp = TempDir::new().unwrap();

        // Create cgroup directories with cpuset files
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-3\n").unwrap();

        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();
        std::fs::write(cell2_path.join("cpuset.cpus"), "8-11\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        // Should have 3 assignments: cell1, cell2, and cell0
        assert_eq!(assignments.len(), 3);

        // Find each cell's assignment using find_cell_by_name
        let cell1_info = mgr.find_cell_by_name("cell1").unwrap();
        let cell2_info = mgr.find_cell_by_name("cell2").unwrap();

        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        let cell1 = assignments
            .iter()
            .find(|a| a.id == cell1_info.cell_id)
            .unwrap();
        let cell2 = assignments
            .iter()
            .find(|a| a.id == cell2_info.cell_id)
            .unwrap();

        // cell1 gets CPUs 0-3
        assert_eq!(cell1.primary.weight(), 4);
        for cpu in 0..4 {
            assert!(cell1.primary.test_cpu(cpu));
        }

        // cell2 gets CPUs 8-11
        assert_eq!(cell2.primary.weight(), 4);
        for cpu in 8..12 {
            assert!(cell2.primary.test_cpu(cpu));
        }

        // cell0 gets remaining CPUs: 4-7, 12-15
        assert_eq!(cell0.primary.weight(), 8);
        for cpu in 4..8 {
            assert!(cell0.primary.test_cpu(cpu));
        }
        for cpu in 12..16 {
            assert!(cell0.primary.test_cpu(cpu));
        }
    }

    #[test]
    fn test_cpu_assignments_cpusets_cover_all_cpus() {
        let tmp = TempDir::new().unwrap();

        // Cell 1 and cell 2's cpusets together claim every CPU. Cell 0
        // (the catch-all for unclaimed CPUs) would otherwise get nothing,
        // which is an error when cell0_min_cpus is 0 (the default).
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-7\n").unwrap();

        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();
        std::fs::write(cell2_path.join("cpuset.cpus"), "8-15\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        let result = mgr.compute_cpu_assignments(false);

        // Should error because cell 0 has no CPUs
        assert!(result.is_err());
        let err = result.unwrap_err();
        let err_msg = format!("{:#}", err);
        assert!(
            err_msg.contains("Recipient 0 has 0 CPUs assigned, below required minimum 1"),
            "Expected recipient minimum error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_cpu_assignments_cpusets_cover_all_cpus_with_holdout() {
        let tmp = TempDir::new().unwrap();

        // Same as test_cpu_assignments_cpusets_cover_all_cpus, but with
        // cell0_min_cpus=1: the holdout reserves one CPU for cell 0 before
        // assignment. Every CPU is claimed, so the holdout falls back to the
        // lowest-numbered claimed CPU (CPU 0, from cell 1).
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-7\n").unwrap();

        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();
        std::fs::write(cell2_path.join("cpuset.cpus"), "8-15\n").unwrap();

        let mgr = CellManager::new_with_path_opts(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
            1,
            HashMap::new(),
        )
        .unwrap();
        let assignments = mgr
            .compute_cpu_assignments(false)
            .expect("holdout should populate cell 0");

        let cell0 = assignments
            .iter()
            .find(|a| a.id == 0)
            .expect("cell 0 present");
        assert_eq!(cell0.primary.weight(), 1);

        let total: usize = assignments.iter().map(|a| a.primary.weight()).sum();
        assert_eq!(total, 16);

        // Every cell has at least one CPU; cell 1 yielded its lowest CPU to
        // the holdout.
        for assignment in &assignments {
            assert!(
                assignment.primary.weight() >= 1,
                "cell {} starved after holdout: {:?}",
                assignment.id,
                assignment.primary
            );
        }
        let donor_weights: Vec<usize> = assignments
            .iter()
            .filter(|a| a.id != 0)
            .map(|a| a.primary.weight())
            .collect();
        assert!(donor_weights.contains(&7));
        assert!(donor_weights.contains(&8));
    }

    #[test]
    fn test_configured_cell_assignments_apply_root_holdout() {
        let domain = cpumask_for_range(8);
        let recipients = vec![
            CpuRecipient::root(0, 1.0, &domain, 2),
            CpuRecipient::pinned(1, 1.0, &domain),
        ];
        let cpu_to_llc = (0..8).map(|cpu| (cpu, cpu / 4)).collect();

        let (assignments, displaced_claim) = CellManager::compute_configured_cell_cpu_assignments(
            &domain,
            &recipients,
            false,
            &cpu_to_llc,
        )
        .expect("configured holdout should reserve CPUs for root");

        assert_eq!(find_assignment(&assignments, 0).primary.weight(), 2);
        assert_eq!(find_assignment(&assignments, 1).primary.weight(), 6);
        assert!(displaced_claim);
    }

    #[test]
    fn test_cpu_assignments_holdout_takes_from_largest_cell() {
        let tmp = TempDir::new().unwrap();

        // 16 CPUs. cell1 claims 8 (0-7), cell2 and cell3 four each. With cpusets
        // covering every CPU and cell0_min_cpus=1, the holdout steals from the
        // largest cell first -> cell1, its lowest CPU -> CPU 0. (cpu_to_llc is
        // set but does not change the pick here: it is only the inner tie-break
        // among a donor's CPUs, and cell1's all share one LLC.)
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-7\n").unwrap();

        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();
        std::fs::write(cell2_path.join("cpuset.cpus"), "8-11\n").unwrap();

        let cell3_path = tmp.path().join("cell3");
        std::fs::create_dir(&cell3_path).unwrap();
        std::fs::write(cell3_path.join("cpuset.cpus"), "12-15\n").unwrap();

        let cpu_to_llc: HashMap<usize, usize> = (0..16usize).map(|cpu| (cpu, cpu / 8)).collect();

        let mgr = CellManager::new_with_path_opts(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
            1,
            cpu_to_llc,
        )
        .unwrap();
        let assignments = mgr
            .compute_cpu_assignments(false)
            .expect("holdout should populate cell 0");

        let cell0 = assignments
            .iter()
            .find(|a| a.id == 0)
            .expect("cell 0 present");
        assert_eq!(cell0.primary.weight(), 1);
        assert!(
            cell0.primary.test_cpu(0),
            "holdout should take CPU 0 (lowest CPU of the largest cell), got {:?}",
            cell0.primary
        );
        assert!(
            mgr.enforced_holdout(),
            "stealing a claimed CPU must set enforced_holdout"
        );

        let total: usize = assignments.iter().map(|a| a.primary.weight()).sum();
        assert_eq!(total, 16);

        // The largest cell yields exactly one CPU to the holdout (8 -> 7); the
        // two smaller cells are untouched.
        let mut child_weights: Vec<usize> = assignments
            .iter()
            .filter(|a| a.id != 0)
            .map(|a| a.primary.weight())
            .collect();
        child_weights.sort_unstable();
        assert_eq!(child_weights, vec![4, 4, 7]);

        // No child cell still holds the held-out CPU.
        for a in assignments.iter().filter(|a| a.id != 0) {
            assert!(
                !a.primary.test_cpu(0),
                "cell {} still holds held-out CPU 0",
                a.id
            );
        }
    }

    #[test]
    fn test_cpu_assignments_holdout_steals_evenly_across_cells() {
        let tmp = TempDir::new().unwrap();

        // Three equal cells with disjoint cpusets covering all 24 CPUs, one LLC
        // (no LLC steering), cell0_min_cpus=6. Every CPU is claimed, so the
        // holdout must steal six. An even steal takes two from each cell, leaving
        // each at six — not six from a single cell (which a global lowest-CPU
        // prefix would do, draining cell1 to two while cell2/cell3 keep eight).
        for (name, range) in [("cell1", "0-7"), ("cell2", "8-15"), ("cell3", "16-23")] {
            let p = tmp.path().join(name);
            std::fs::create_dir(&p).unwrap();
            std::fs::write(p.join("cpuset.cpus"), format!("{range}\n")).unwrap();
        }

        let mgr = CellManager::new_with_path_opts(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(24),
            HashSet::new(),
            6,
            HashMap::new(),
        )
        .unwrap();
        let assignments = mgr
            .compute_cpu_assignments(false)
            .expect("holdout should populate cell 0");

        let cell0 = assignments
            .iter()
            .find(|a| a.id == 0)
            .expect("cell 0 present");
        assert_eq!(
            cell0.primary.weight(),
            6,
            "cell 0 holds the six reserved CPUs"
        );

        // The steal is spread evenly: each of the three equal cells yields
        // exactly two, ending at six.
        let mut donor_weights: Vec<usize> = assignments
            .iter()
            .filter(|a| a.id != 0)
            .map(|a| a.primary.weight())
            .collect();
        donor_weights.sort_unstable();
        assert_eq!(
            donor_weights,
            vec![6, 6, 6],
            "holdout should steal evenly (two from each cell), got {donor_weights:?}"
        );

        // Concretely, cell 0 holds two CPUs from each cell's range.
        let count_in =
            |lo: usize, hi: usize| (lo..hi).filter(|&c| cell0.primary.test_cpu(c)).count();
        assert_eq!(count_in(0, 8), 2, "two CPUs taken from cell1");
        assert_eq!(count_in(8, 16), 2, "two CPUs taken from cell2");
        assert_eq!(count_in(16, 24), 2, "two CPUs taken from cell3");
    }

    #[test]
    fn test_cpu_assignments_holdout_never_starves_a_child() {
        let tmp = TempDir::new().unwrap();

        // 4 CPUs fully claimed by two 2-CPU children, cell0_min_cpus=3 -- more
        // than the 2 CPUs that can be reserved while each child keeps one. Without
        // a per-donor floor the steal drains a child to zero and re-triggers the
        // Phase 5 "no CPUs assigned" bail this holdout exists to prevent. The floor
        // caps the reservation so every child keeps >=1 CPU and cell 0 receives as
        // many as it safely can (2, not the requested 3).
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-1\n").unwrap();

        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();
        std::fs::write(cell2_path.join("cpuset.cpus"), "2-3\n").unwrap();

        let mgr = CellManager::new_with_path_opts(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(4),
            HashSet::new(),
            3,
            HashMap::new(),
        )
        .unwrap();
        let assignments = mgr
            .compute_cpu_assignments(false)
            .expect("holdout must not starve a child cell");

        let total: usize = assignments.iter().map(|a| a.primary.weight()).sum();
        assert_eq!(total, 4);

        // Every child keeps at least one CPU -- no Phase 5 bail.
        for a in assignments.iter().filter(|a| a.id != 0) {
            assert!(
                a.primary.weight() >= 1,
                "cell {} starved by the holdout: {:?}",
                a.id,
                a.primary
            );
        }

        // Cell 0 received the floor-capped count (2), not the requested 3.
        let cell0 = assignments
            .iter()
            .find(|a| a.id == 0)
            .expect("cell 0 present");
        assert_eq!(
            cell0.primary.weight(),
            2,
            "holdout should cap at total - num_children, got {:?}",
            cell0.primary
        );
    }

    #[test]
    fn test_cpu_assignments_holdout_overlapping_cpusets_no_starvation() {
        let tmp = TempDir::new().unwrap();

        // Overlapping cpusets: cell1 claims only CPU 0; cell2 claims CPUs 0-1, so
        // CPU 0 is contested. 5 CPUs total (2,3,4 unclaimed). With cell0_min_cpus=4
        // the holdout must dip past the unclaimed CPUs into a claimed one. It must
        // NOT take cell2's exclusive CPU 1: that would leave cell2 holding only the
        // contested CPU 0, which Phase 3 awards to cell1, zeroing cell2 -> the
        // Phase-5 bail. The exclusive-only floor refuses to steal a cell's last
        // exclusive CPU, so cell 0 gets only the 3 unclaimed CPUs (capped below 4)
        // and every cell keeps >=1.
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0\n").unwrap();

        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();
        std::fs::write(cell2_path.join("cpuset.cpus"), "0-1\n").unwrap();

        let mgr = CellManager::new_with_path_opts(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(5),
            HashSet::new(),
            4,
            HashMap::new(),
        )
        .unwrap();
        let assignments = mgr
            .compute_cpu_assignments(false)
            .expect("holdout must not starve a cell that shares a contested CPU");
        // The steal loop runs (3 unclaimed < 4 requested) but no claimed CPU is
        // safely reservable, so it breaks without taking one -- enforced_holdout
        // tracks an actual steal, not loop entry.
        assert!(
            !mgr.enforced_holdout(),
            "entering the steal loop without taking a claimed CPU must not set \
             enforced_holdout"
        );

        let total: usize = assignments.iter().map(|a| a.primary.weight()).sum();
        assert_eq!(total, 5);

        // Every child keeps at least one CPU -- no Phase 5 bail.
        for a in assignments.iter().filter(|a| a.id != 0) {
            assert!(
                a.primary.weight() >= 1,
                "cell {} starved by the holdout: {:?}",
                a.id,
                a.primary
            );
        }

        // The holdout could not safely steal a claimed CPU, so cell 0 holds only
        // the 3 unclaimed CPUs -- capped below the requested 4.
        let cell0 = assignments
            .iter()
            .find(|a| a.id == 0)
            .expect("cell 0 present");
        assert_eq!(
            cell0.primary.weight(),
            3,
            "holdout should cap at the 3 unclaimed CPUs, got {:?}",
            cell0.primary
        );
    }

    #[test]
    fn test_cpu_assignments_single_cpuset() {
        let tmp = TempDir::new().unwrap();

        // Only one cell with a cpuset
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0,2,4,6\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(8),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        assert_eq!(assignments.len(), 2);

        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        let cell1 = assignments.iter().find(|a| a.id != 0).unwrap();

        // cell1 gets even CPUs
        assert_eq!(cell1.primary.weight(), 4);
        for cpu in [0, 2, 4, 6] {
            assert!(cell1.primary.test_cpu(cpu));
        }

        // cell0 gets odd CPUs
        assert_eq!(cell0.primary.weight(), 4);
        for cpu in [1, 3, 5, 7] {
            assert!(cell0.primary.test_cpu(cpu));
        }
    }

    #[test]
    fn test_cpuset_parsing_from_file() {
        let tmp = TempDir::new().unwrap();

        // Test various cpuset formats
        let cell_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell_path).unwrap();
        std::fs::write(cell_path.join("cpuset.cpus"), "0-3,8-11,16\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(32),
            HashSet::new(),
        )
        .unwrap();

        // Find the cell and verify its cpuset was parsed correctly
        let cell_info = mgr.find_cell_by_name("cell1").unwrap();
        let cpuset = cell_info.cpuset.as_ref().unwrap();

        assert_eq!(cpuset.weight(), 9); // 4 + 4 + 1
        for cpu in 0..4 {
            assert!(cpuset.test_cpu(cpu));
        }
        for cpu in 8..12 {
            assert!(cpuset.test_cpu(cpu));
        }
        assert!(cpuset.test_cpu(16));
    }

    #[test]
    fn test_cpu_assignments_mixed_cpuset_and_no_cpuset() {
        let tmp = TempDir::new().unwrap();

        // cell1 has a cpuset
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-3\n").unwrap();

        // cell2 has NO cpuset (no cpuset.cpus file)
        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        // Verify cell1 has cpuset, cell2 doesn't
        let cell1_info = mgr.find_cell_by_name("cell1").unwrap();
        let cell2_info = mgr.find_cell_by_name("cell2").unwrap();
        assert!(cell1_info.cpuset.is_some());
        assert!(cell2_info.cpuset.is_none());

        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        // cell1 (pinned) gets its cpuset: 0-3 (4 CPUs)
        // Targets (equal weight, 3 cells, 16 CPUs): cell0=6, cell1=5, cell2=5
        // cell1 has 4 exclusive. Deficit = 1 (but can't participate in unclaimed)
        // 12 unclaimed CPUs split by deficit: cell0 deficit=6, cell2 deficit=5
        // Result: cell0=7, cell1=4, cell2=5
        assert_eq!(assignments.len(), 3);

        // cell1 gets its cpuset (0-3)
        let cell1_assignment = assignments
            .iter()
            .find(|a| a.id == cell1_info.cell_id)
            .unwrap();
        assert_eq!(cell1_assignment.primary.weight(), 4);

        // cell0 gets 7 CPUs (deficit-proportional share of unclaimed)
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        assert_eq!(cell0.primary.weight(), 7);

        // cell2 (unpinned) gets 5 CPUs
        let cell2_assignment = assignments
            .iter()
            .find(|a| a.id == cell2_info.cell_id)
            .unwrap();
        assert_eq!(cell2_assignment.primary.weight(), 5);
    }

    // ==================== Overlapping cpuset tests ====================

    #[test]
    fn test_cpu_assignments_partial_overlap() {
        let tmp = TempDir::new().unwrap();

        // Cell A (cpuset 0-7) and Cell B (cpuset 4-11) - overlap on 4-7
        let cell_a_path = tmp.path().join("cell_a");
        std::fs::create_dir(&cell_a_path).unwrap();
        std::fs::write(cell_a_path.join("cpuset.cpus"), "0-7\n").unwrap();

        let cell_b_path = tmp.path().join("cell_b");
        std::fs::create_dir(&cell_b_path).unwrap();
        std::fs::write(cell_b_path.join("cpuset.cpus"), "4-11\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        let cell_a_info = mgr.find_cell_by_name("cell_a").unwrap();
        let cell_b_info = mgr.find_cell_by_name("cell_b").unwrap();

        let cell_a = assignments
            .iter()
            .find(|a| a.id == cell_a_info.cell_id)
            .unwrap();
        let cell_b = assignments
            .iter()
            .find(|a| a.id == cell_b_info.cell_id)
            .unwrap();
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();

        // Cell A gets exclusive 0-3 (4 CPUs) + half of contested 4-7 (2 CPUs) = 6 CPUs
        // Cell B gets half of contested 4-7 (2 CPUs) + exclusive 8-11 (4 CPUs) = 6 CPUs
        // Cell 0 gets unclaimed 12-15 (4 CPUs)
        assert_eq!(cell_a.primary.weight(), 6);
        assert_eq!(cell_b.primary.weight(), 6);
        assert_eq!(cell0.primary.weight(), 4);

        // Verify exclusive CPUs went to correct cells
        for cpu in 0..4 {
            assert!(
                cell_a.primary.test_cpu(cpu),
                "CPU {} should be in cell_a",
                cpu
            );
        }
        for cpu in 8..12 {
            assert!(
                cell_b.primary.test_cpu(cpu),
                "CPU {} should be in cell_b",
                cpu
            );
        }
        for cpu in 12..16 {
            assert!(
                cell0.primary.test_cpu(cpu),
                "CPU {} should be in cell0",
                cpu
            );
        }

        // Verify contested CPUs 4-7 are split - each cell gets exactly 2
        let cell_a_contested: Vec<_> = (4..8).filter(|&cpu| cell_a.primary.test_cpu(cpu)).collect();
        let cell_b_contested: Vec<_> = (4..8).filter(|&cpu| cell_b.primary.test_cpu(cpu)).collect();
        assert_eq!(cell_a_contested.len(), 2);
        assert_eq!(cell_b_contested.len(), 2);

        // No CPU should be assigned to multiple cells
        for cpu in 0..16 {
            let mut count = 0;
            if cell_a.primary.test_cpu(cpu) {
                count += 1;
            }
            if cell_b.primary.test_cpu(cpu) {
                count += 1;
            }
            if cell0.primary.test_cpu(cpu) {
                count += 1;
            }
            assert!(count <= 1, "CPU {} is assigned to {} cells", cpu, count);
        }
    }

    #[test]
    fn test_cpu_assignments_three_way_overlap() {
        let tmp = TempDir::new().unwrap();

        // All three cells claim CPUs 0-5
        let cell_a_path = tmp.path().join("cell_a");
        std::fs::create_dir(&cell_a_path).unwrap();
        std::fs::write(cell_a_path.join("cpuset.cpus"), "0-5\n").unwrap();

        let cell_b_path = tmp.path().join("cell_b");
        std::fs::create_dir(&cell_b_path).unwrap();
        std::fs::write(cell_b_path.join("cpuset.cpus"), "0-5\n").unwrap();

        let cell_c_path = tmp.path().join("cell_c");
        std::fs::create_dir(&cell_c_path).unwrap();
        std::fs::write(cell_c_path.join("cpuset.cpus"), "0-5\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(12),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        let cell_a_info = mgr.find_cell_by_name("cell_a").unwrap();
        let cell_b_info = mgr.find_cell_by_name("cell_b").unwrap();
        let cell_c_info = mgr.find_cell_by_name("cell_c").unwrap();

        let cell_a = assignments
            .iter()
            .find(|a| a.id == cell_a_info.cell_id)
            .unwrap();
        let cell_b = assignments
            .iter()
            .find(|a| a.id == cell_b_info.cell_id)
            .unwrap();
        let cell_c = assignments
            .iter()
            .find(|a| a.id == cell_c_info.cell_id)
            .unwrap();
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();

        // 6 contested CPUs / 3 cells = 2 each
        assert_eq!(cell_a.primary.weight(), 2);
        assert_eq!(cell_b.primary.weight(), 2);
        assert_eq!(cell_c.primary.weight(), 2);

        // Cell 0 gets unclaimed 6-11 (6 CPUs)
        assert_eq!(cell0.primary.weight(), 6);
        for cpu in 6..12 {
            assert!(cell0.primary.test_cpu(cpu));
        }

        // Verify total contested CPUs assigned = 6 (no duplicates)
        let total_contested: usize = (0..6)
            .filter(|&cpu| {
                cell_a.primary.test_cpu(cpu)
                    || cell_b.primary.test_cpu(cpu)
                    || cell_c.primary.test_cpu(cpu)
            })
            .count();
        assert_eq!(total_contested, 6);
    }

    #[test]
    fn test_cpu_assignments_odd_contested_count() {
        let tmp = TempDir::new().unwrap();

        // Two cells contesting 3 CPUs (odd number - can't split evenly)
        let cell_a_path = tmp.path().join("cell_a");
        std::fs::create_dir(&cell_a_path).unwrap();
        std::fs::write(cell_a_path.join("cpuset.cpus"), "0-2\n").unwrap();

        let cell_b_path = tmp.path().join("cell_b");
        std::fs::create_dir(&cell_b_path).unwrap();
        std::fs::write(cell_b_path.join("cpuset.cpus"), "0-2\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(8),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        let cell_a_info = mgr.find_cell_by_name("cell_a").unwrap();
        let cell_b_info = mgr.find_cell_by_name("cell_b").unwrap();

        let cell_a = assignments
            .iter()
            .find(|a| a.id == cell_a_info.cell_id)
            .unwrap();
        let cell_b = assignments
            .iter()
            .find(|a| a.id == cell_b_info.cell_id)
            .unwrap();

        // 3 CPUs / 2 cells = 1 each + 1 remainder
        // One cell gets 2, the other gets 1
        let total = cell_a.primary.weight() + cell_b.primary.weight();
        assert_eq!(total, 3);
        assert!(cell_a.primary.weight() >= 1 && cell_a.primary.weight() <= 2);
        assert!(cell_b.primary.weight() >= 1 && cell_b.primary.weight() <= 2);

        // No overlap in assignments
        for cpu in 0..3 {
            let a_has = cell_a.primary.test_cpu(cpu);
            let b_has = cell_b.primary.test_cpu(cpu);
            assert!(!(a_has && b_has), "CPU {} assigned to both cells", cpu);
        }
    }

    #[test]
    fn test_cpu_assignments_complete_overlap() {
        let tmp = TempDir::new().unwrap();

        // Two cells with identical cpusets
        let cell_a_path = tmp.path().join("cell_a");
        std::fs::create_dir(&cell_a_path).unwrap();
        std::fs::write(cell_a_path.join("cpuset.cpus"), "0-7\n").unwrap();

        let cell_b_path = tmp.path().join("cell_b");
        std::fs::create_dir(&cell_b_path).unwrap();
        std::fs::write(cell_b_path.join("cpuset.cpus"), "0-7\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        let cell_a_info = mgr.find_cell_by_name("cell_a").unwrap();
        let cell_b_info = mgr.find_cell_by_name("cell_b").unwrap();

        let cell_a = assignments
            .iter()
            .find(|a| a.id == cell_a_info.cell_id)
            .unwrap();
        let cell_b = assignments
            .iter()
            .find(|a| a.id == cell_b_info.cell_id)
            .unwrap();
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();

        // 8 contested CPUs / 2 cells = 4 each
        assert_eq!(cell_a.primary.weight(), 4);
        assert_eq!(cell_b.primary.weight(), 4);

        // Cell 0 gets unclaimed 8-15 (8 CPUs)
        assert_eq!(cell0.primary.weight(), 8);
        for cpu in 8..16 {
            assert!(cell0.primary.test_cpu(cpu));
        }

        // Verify no overlap between cell_a and cell_b
        for cpu in 0..8 {
            let a_has = cell_a.primary.test_cpu(cpu);
            let b_has = cell_b.primary.test_cpu(cpu);
            assert!(!(a_has && b_has), "CPU {} assigned to both cells", cpu);
        }
    }

    #[test]
    fn test_cpu_assignments_no_overlap() {
        // This verifies existing non-overlapping behavior still works
        let tmp = TempDir::new().unwrap();

        let cell_a_path = tmp.path().join("cell_a");
        std::fs::create_dir(&cell_a_path).unwrap();
        std::fs::write(cell_a_path.join("cpuset.cpus"), "0-3\n").unwrap();

        let cell_b_path = tmp.path().join("cell_b");
        std::fs::create_dir(&cell_b_path).unwrap();
        std::fs::write(cell_b_path.join("cpuset.cpus"), "4-7\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        let cell_a_info = mgr.find_cell_by_name("cell_a").unwrap();
        let cell_b_info = mgr.find_cell_by_name("cell_b").unwrap();

        let cell_a = assignments
            .iter()
            .find(|a| a.id == cell_a_info.cell_id)
            .unwrap();
        let cell_b = assignments
            .iter()
            .find(|a| a.id == cell_b_info.cell_id)
            .unwrap();
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();

        // No overlap - each cell gets its exact cpuset
        assert_eq!(cell_a.primary.weight(), 4);
        for cpu in 0..4 {
            assert!(cell_a.primary.test_cpu(cpu));
        }

        assert_eq!(cell_b.primary.weight(), 4);
        for cpu in 4..8 {
            assert!(cell_b.primary.test_cpu(cpu));
        }

        // Cell 0 gets remaining 8-15
        assert_eq!(cell0.primary.weight(), 8);
        for cpu in 8..16 {
            assert!(cell0.primary.test_cpu(cpu));
        }
    }

    // ==================== format_cell_config tests ====================

    #[test]
    fn test_format_cell_config_only_cell0() {
        let tmp = TempDir::new().unwrap();
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(8),
            HashSet::new(),
        )
        .unwrap();

        let mut mask = Cpumask::new();
        for cpu in 0..8 {
            mask.set_cpu(cpu).unwrap();
        }

        let assignments = vec![CpuAssignment {
            id: 0,
            primary: mask,
            borrowable: None,
        }];
        let result = mgr.format_cell_config(&assignments);

        assert_eq!(result, "[0: 0-7]");
    }

    #[test]
    fn test_format_cell_config_with_cells() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("container-a")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        let mut mask0 = Cpumask::new();
        for cpu in 0..8 {
            mask0.set_cpu(cpu).unwrap();
        }

        let mut mask1 = Cpumask::new();
        for cpu in 8..16 {
            mask1.set_cpu(cpu).unwrap();
        }

        let assignments = vec![
            CpuAssignment {
                id: 0,
                primary: mask0,
                borrowable: None,
            },
            CpuAssignment {
                id: 1,
                primary: mask1,
                borrowable: None,
            },
        ];
        let result = mgr.format_cell_config(&assignments);

        assert_eq!(result, "[0: 0-7] [1(container-a): 8-15]");
    }

    // ==================== Cell ID exhaustion tests ====================

    #[test]
    fn test_cell_id_exhaustion() {
        let tmp = TempDir::new().unwrap();

        // Create a manager with max_cells=3 (can allocate cell IDs 1 and 2)
        // Cell 0 is reserved, so we can create 2 cells before exhaustion
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();

        let mut mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            3,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        assert_eq!(mgr.cell_count(), 2); // cell1 + cell2

        // Adding a third cell should fail due to exhaustion
        std::fs::create_dir(tmp.path().join("cell3")).unwrap();
        let result = mgr.reconcile_cells();

        assert!(result.is_err());
        let err = result.unwrap_err();
        let err_chain = format!("{:#}", err);
        assert!(
            err_chain.contains("Cell ID space exhausted"),
            "Expected exhaustion error, got: {}",
            err_chain
        );
    }

    #[test]
    fn test_cell_id_reuse_prevents_exhaustion() {
        let tmp = TempDir::new().unwrap();

        // Create a manager with max_cells=3
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();

        let mut mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            3,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        assert_eq!(mgr.cell_count(), 2);

        // Remove cell1 to free up its ID
        std::fs::remove_dir(tmp.path().join("cell1")).unwrap();
        mgr.reconcile_cells().unwrap();
        assert_eq!(mgr.cell_count(), 1);

        // Now adding cell3 should succeed by reusing the freed ID
        std::fs::create_dir(tmp.path().join("cell3")).unwrap();
        let result = mgr.reconcile_cells();
        assert!(result.is_ok());
        assert_eq!(mgr.cell_count(), 2);
    }

    // ==================== Exclusion tests ====================

    #[test]
    fn test_scan_excludes_named_cgroups() {
        let tmp = TempDir::new().unwrap();

        std::fs::create_dir(tmp.path().join("container-a")).unwrap();
        std::fs::create_dir(tmp.path().join("systemd-workaround.service")).unwrap();
        std::fs::create_dir(tmp.path().join("container-b")).unwrap();

        let exclude = HashSet::from(["systemd-workaround.service".to_string()]);
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            exclude,
        )
        .unwrap();

        // Only 2 cells — the excluded cgroup is not a cell
        assert_eq!(mgr.cell_count(), 2);
        assert!(mgr.find_cell_by_name("container-a").is_some());
        assert!(mgr.find_cell_by_name("container-b").is_some());
        assert!(
            mgr.find_cell_by_name("systemd-workaround.service")
                .is_none()
        );
    }

    #[test]
    fn test_reconcile_excludes_named_cgroups() {
        let tmp = TempDir::new().unwrap();

        std::fs::create_dir(tmp.path().join("container-a")).unwrap();

        let exclude = HashSet::from(["ignored-service".to_string()]);
        let mut mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            exclude,
        )
        .unwrap();
        assert_eq!(mgr.cell_count(), 1);

        // Add an excluded cgroup — should not become a cell
        std::fs::create_dir(tmp.path().join("ignored-service")).unwrap();
        let (new_cells, destroyed_cells) = mgr.reconcile_cells().unwrap();
        assert_eq!(new_cells.len(), 0);
        assert_eq!(destroyed_cells.len(), 0);
        assert_eq!(mgr.cell_count(), 1);

        // Add a non-excluded cgroup — should become a cell
        std::fs::create_dir(tmp.path().join("container-b")).unwrap();
        let (new_cells, destroyed_cells) = mgr.reconcile_cells().unwrap();
        assert_eq!(new_cells.len(), 1);
        assert_eq!(destroyed_cells.len(), 0);
        assert_eq!(mgr.cell_count(), 2);
    }

    // ==================== Borrowable cpumask tests ====================

    #[test]
    fn test_borrowable_cpumasks_basic() {
        let tmp = TempDir::new().unwrap();

        // Create 2 cells without cpusets
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(true).unwrap();

        // Each cell should be able to borrow CPUs from other cells
        for assignment in &assignments {
            let borrow_mask = assignment.borrowable.as_ref().unwrap();
            // borrowable should have no overlap with primary
            let overlap = borrow_mask.and(&assignment.primary);
            assert_eq!(
                overlap.weight(),
                0,
                "Cell {} borrowable overlaps with primary",
                assignment.id
            );
            // borrowable + primary should cover all CPUs
            let union = borrow_mask.or(&assignment.primary);
            assert_eq!(
                union.weight(),
                16,
                "Cell {} union doesn't cover all CPUs",
                assignment.id
            );
        }
    }

    #[test]
    fn test_borrowable_cpumasks_no_overlap() {
        let tmp = TempDir::new().unwrap();

        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-3\n").unwrap();

        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();
        std::fs::write(cell2_path.join("cpuset.cpus"), "8-11\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(true).unwrap();

        // Verify no cell's borrowable mask overlaps with its own primary
        for assignment in &assignments {
            let borrow_mask = assignment.borrowable.as_ref().unwrap();
            let overlap = borrow_mask.and(&assignment.primary);
            assert_eq!(
                overlap.weight(),
                0,
                "Cell {} borrowable overlaps with primary",
                assignment.id
            );
        }
    }

    #[test]
    fn test_borrowable_cpumasks_respects_cpuset() {
        let tmp = TempDir::new().unwrap();

        // Cell 1 has cpuset 0-7, Cell 2 has cpuset 8-15
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-7\n").unwrap();

        let cell2_path = tmp.path().join("cell2");
        std::fs::create_dir(&cell2_path).unwrap();
        std::fs::write(cell2_path.join("cpuset.cpus"), "8-15\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(32),
            HashSet::new(),
        )
        .unwrap();
        let assignments = mgr.compute_cpu_assignments(true).unwrap();

        let cell1_info = mgr.find_cell_by_name("cell1").unwrap();
        let cell2_info = mgr.find_cell_by_name("cell2").unwrap();

        // Cell 1's borrowable should be restricted to its cpuset (0-7),
        // minus its own CPUs. Since cell1 gets some of 0-7 as primary,
        // the borrowable within 0-7 is whatever it doesn't own.
        let cell1_assignment = assignments
            .iter()
            .find(|a| a.id == cell1_info.cell_id)
            .unwrap();
        let cell1_borrow = cell1_assignment.borrowable.as_ref().unwrap();
        // Cell 1's borrowable should NOT include CPUs outside its cpuset (0-7)
        for cpu in 8..32 {
            assert!(
                !cell1_borrow.test_cpu(cpu),
                "Cell 1 borrowable should not include CPU {} (outside cpuset)",
                cpu
            );
        }

        // Cell 2's borrowable should be restricted to its cpuset (8-15)
        let cell2_assignment = assignments
            .iter()
            .find(|a| a.id == cell2_info.cell_id)
            .unwrap();
        let cell2_borrow = cell2_assignment.borrowable.as_ref().unwrap();
        for cpu in 0..8 {
            assert!(
                !cell2_borrow.test_cpu(cpu),
                "Cell 2 borrowable should not include CPU {} (outside cpuset)",
                cpu
            );
        }
        for cpu in 16..32 {
            assert!(
                !cell2_borrow.test_cpu(cpu),
                "Cell 2 borrowable should not include CPU {} (outside cpuset)",
                cpu
            );
        }
    }

    // ==================== compute_demand_cpu_assignments tests ====================

    #[test]
    fn test_demand_cpu_assignments_all_idle() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(12),
            HashSet::new(),
        )
        .unwrap();

        // All cells idle (0 demand) -> falls back to equal division
        let demands: HashMap<u32, f64> = [(0, 0.0), (1, 0.0), (2, 0.0)].into();
        let assignments = mgr.compute_demand_cpu_assignments(&demands, false).unwrap();

        // 12 / 3 = 4 each
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        let cell1_info = mgr.find_cell_by_name("cell1").unwrap();
        let cell2_info = mgr.find_cell_by_name("cell2").unwrap();
        let c1 = assignments
            .iter()
            .find(|a| a.id == cell1_info.cell_id)
            .unwrap();
        let c2 = assignments
            .iter()
            .find(|a| a.id == cell2_info.cell_id)
            .unwrap();

        assert_eq!(cell0.primary.weight(), 4);
        assert_eq!(c1.primary.weight(), 4);
        assert_eq!(c2.primary.weight(), 4);
    }

    #[test]
    fn test_demand_cpu_assignments_uneven_demand() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(12),
            HashSet::new(),
        )
        .unwrap();

        let cell1_info = mgr.find_cell_by_name("cell1").unwrap();
        let cell2_info = mgr.find_cell_by_name("cell2").unwrap();

        // cell1 is very busy (100%), cell2 is idle (1%), cell0 is moderate (50%)
        let demands: HashMap<u32, f64> = [
            (0, 50.0),
            (cell1_info.cell_id, 100.0),
            (cell2_info.cell_id, 1.0),
        ]
        .into();
        let assignments = mgr.compute_demand_cpu_assignments(&demands, false).unwrap();

        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        let c1 = assignments
            .iter()
            .find(|a| a.id == cell1_info.cell_id)
            .unwrap();
        let c2 = assignments
            .iter()
            .find(|a| a.id == cell2_info.cell_id)
            .unwrap();

        // Busy cell should get more CPUs than idle cell
        assert!(
            c1.primary.weight() > c2.primary.weight(),
            "Busy cell ({}) should have more CPUs than idle cell ({})",
            c1.primary.weight(),
            c2.primary.weight()
        );
        // Each cell should have at least 1 CPU (floor guarantee)
        assert!(c2.primary.weight() >= 1);
        assert!(cell0.primary.weight() >= 1);
        // Total should be 12
        assert_eq!(
            cell0.primary.weight() + c1.primary.weight() + c2.primary.weight(),
            12
        );
    }

    #[test]
    fn test_demand_cpu_assignments_with_cpusets() {
        let tmp = TempDir::new().unwrap();

        // Two cells with overlapping cpusets
        let cell_a_path = tmp.path().join("cell_a");
        std::fs::create_dir(&cell_a_path).unwrap();
        std::fs::write(cell_a_path.join("cpuset.cpus"), "0-7\n").unwrap();

        let cell_b_path = tmp.path().join("cell_b");
        std::fs::create_dir(&cell_b_path).unwrap();
        std::fs::write(cell_b_path.join("cpuset.cpus"), "4-11\n").unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        let cell_a_info = mgr.find_cell_by_name("cell_a").unwrap();
        let cell_b_info = mgr.find_cell_by_name("cell_b").unwrap();

        // Cell A is much busier than Cell B
        let demands: HashMap<u32, f64> = [
            (0, 10.0),
            (cell_a_info.cell_id, 90.0),
            (cell_b_info.cell_id, 10.0),
        ]
        .into();
        let assignments = mgr.compute_demand_cpu_assignments(&demands, false).unwrap();

        let cell_a = assignments
            .iter()
            .find(|a| a.id == cell_a_info.cell_id)
            .unwrap();
        let cell_b = assignments
            .iter()
            .find(|a| a.id == cell_b_info.cell_id)
            .unwrap();

        // Cell A should get more of the contested CPUs 4-7
        // Exclusive: A gets 0-3, B gets 8-11
        // Contested 4-7: A should get more due to higher demand
        assert!(
            cell_a.primary.weight() > cell_b.primary.weight(),
            "Cell A ({}) should have more CPUs than Cell B ({})",
            cell_a.primary.weight(),
            cell_b.primary.weight()
        );

        // Both should have at least their exclusive CPUs
        assert!(cell_a.primary.weight() >= 4);
        assert!(cell_b.primary.weight() >= 4);
    }

    #[test]
    fn test_demand_cpu_assignments_idle_cell_gets_floor() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(12),
            HashSet::new(),
        )
        .unwrap();

        let cell1_info = mgr.find_cell_by_name("cell1").unwrap();
        let cell2_info = mgr.find_cell_by_name("cell2").unwrap();

        // cell1 is very busy, cell2 is completely idle (weight 0)
        let demands: HashMap<u32, f64> = [
            (0, 50.0),
            (cell1_info.cell_id, 100.0),
            (cell2_info.cell_id, 0.0),
        ]
        .into();
        let assignments = mgr.compute_demand_cpu_assignments(&demands, false).unwrap();

        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        let c1 = assignments
            .iter()
            .find(|a| a.id == cell1_info.cell_id)
            .unwrap();
        let c2 = assignments
            .iter()
            .find(|a| a.id == cell2_info.cell_id)
            .unwrap();

        // Idle cell gets its minimum target (1 CPU) via deficit-based distribution:
        // compute_targets assigns a target of 1, giving it a deficit of 1.
        assert_eq!(
            c2.primary.weight(),
            1,
            "Idle cell should get minimum target of 1 CPU"
        );
        // Busy cell should get the most CPUs
        assert!(c1.primary.weight() > cell0.primary.weight());
        assert!(c1.primary.weight() > c2.primary.weight());
        // Total should be 12
        assert_eq!(
            cell0.primary.weight() + c1.primary.weight() + c2.primary.weight(),
            12
        );
    }

    #[test]
    fn test_demand_cpu_assignments_negative_weight_errors() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir(tmp.path().join("cell1")).unwrap();

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(8),
            HashSet::new(),
        )
        .unwrap();

        let cell1_info = mgr.find_cell_by_name("cell1").unwrap();

        let demands: HashMap<u32, f64> = [(0, 50.0), (cell1_info.cell_id, -10.0)].into();
        let result = mgr.compute_demand_cpu_assignments(&demands, false);
        assert!(result.is_err(), "Negative weight should be rejected");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("negative demand weight"),
            "Error message should mention negative weight"
        );
    }

    // ==================== Deficit distribution tests ====================

    #[test]
    fn test_deficit_distribution_with_cpusets() {
        // Two pinned cells with overlapping cpusets + cell0.
        // One cell has high demand weight -> gets more contested CPUs.
        // Cell that exceeds target from exclusive gets 0 contested.
        let tmp = TempDir::new().unwrap();

        // cell_a: cpuset 0-9 (10 CPUs)
        let cell_a_path = tmp.path().join("cell_a");
        std::fs::create_dir(&cell_a_path).unwrap();
        std::fs::write(cell_a_path.join("cpuset.cpus"), "0-9\n").unwrap();

        // cell_b: cpuset 6-11 (6 CPUs), overlaps with cell_a on 6-9
        let cell_b_path = tmp.path().join("cell_b");
        std::fs::create_dir(&cell_b_path).unwrap();
        std::fs::write(cell_b_path.join("cpuset.cpus"), "6-11\n").unwrap();

        // 16 CPUs total
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        let cell_a_info = mgr.find_cell_by_name("cell_a").unwrap();
        let cell_b_info = mgr.find_cell_by_name("cell_b").unwrap();

        // cell_a has high demand (90), cell_b has low demand (10), cell0 moderate (10)
        let demands: HashMap<u32, f64> = [
            (0, 10.0),
            (cell_a_info.cell_id, 90.0),
            (cell_b_info.cell_id, 10.0),
        ]
        .into();
        let assignments = mgr.compute_demand_cpu_assignments(&demands, false).unwrap();

        let cell_a = assignments
            .iter()
            .find(|a| a.id == cell_a_info.cell_id)
            .unwrap();
        let cell_b = assignments
            .iter()
            .find(|a| a.id == cell_b_info.cell_id)
            .unwrap();
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();

        // Verify total = 16
        assert_eq!(
            cell_a.primary.weight() + cell_b.primary.weight() + cell0.primary.weight(),
            16,
        );

        // cell_a should get the most CPUs (high demand)
        assert!(
            cell_a.primary.weight() > cell_b.primary.weight(),
            "cell_a ({}) should have more CPUs than cell_b ({})",
            cell_a.primary.weight(),
            cell_b.primary.weight()
        );

        // Every cell should have at least 1 CPU
        assert!(cell_a.primary.weight() >= 1);
        assert!(cell_b.primary.weight() >= 1);
        assert!(cell0.primary.weight() >= 1);
    }

    #[test]
    fn test_deficit_distribution_equal_weight_with_exclusive() {
        // Equal weights, one cell has cpuset covering half the CPUs.
        // The deficit adjustment should give the other cell(s) more unclaimed CPUs.
        let tmp = TempDir::new().unwrap();

        // cell1 has cpuset 0-7 (8 CPUs exclusive, no overlap)
        let cell1_path = tmp.path().join("cell1");
        std::fs::create_dir(&cell1_path).unwrap();
        std::fs::write(cell1_path.join("cpuset.cpus"), "0-7\n").unwrap();

        // cell2 has no cpuset (unpinned)
        std::fs::create_dir(tmp.path().join("cell2")).unwrap();

        // 16 CPUs total, 3 cells (cell0, cell1, cell2), equal weight
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(16),
            HashSet::new(),
        )
        .unwrap();

        let cell1_info = mgr.find_cell_by_name("cell1").unwrap();
        let cell2_info = mgr.find_cell_by_name("cell2").unwrap();

        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();
        let cell1 = assignments
            .iter()
            .find(|a| a.id == cell1_info.cell_id)
            .unwrap();
        let cell2 = assignments
            .iter()
            .find(|a| a.id == cell2_info.cell_id)
            .unwrap();

        // Targets (equal weight, 3 cells, 16 CPUs): cell0=6, cell1=5, cell2=5
        // cell1 has 8 exclusive (exceeds target of 5), deficit = 0
        // 8 unclaimed CPUs split by deficit: cell0 deficit=6, cell2 deficit=5
        // cell0 gets ceil(6/11*8) ~= 4, cell2 gets floor(5/11*8) ~= 4
        // But exact split: 6/11*8 = 4.36, 5/11*8 = 3.63
        // floor: cell0=4, cell2=3 -> assigned=7, remainder=1 -> cell0 gets it
        // Result: cell0=5, cell1=8, cell2=3

        assert_eq!(cell1.primary.weight(), 8); // Gets all its exclusive CPUs
        assert_eq!(
            cell0.primary.weight() + cell1.primary.weight() + cell2.primary.weight(),
            16,
        );

        // cell0 should get more unclaimed CPUs than cell2 (higher deficit)
        assert!(
            cell0.primary.weight() >= cell2.primary.weight(),
            "cell0 ({}) should have >= CPUs than cell2 ({})",
            cell0.primary.weight(),
            cell2.primary.weight()
        );
    }

    #[test]
    fn test_deficit_all_cells_exceed_target() {
        // Scenario where all claimants in a contested group already exceed their
        // global target from exclusive CPUs alone. Verify fallback to equal distribution.
        let tmp = TempDir::new().unwrap();

        // cell_a: cpuset 0-9 (10 CPUs, overlaps with cell_b on 8-9)
        let cell_a_path = tmp.path().join("cell_a");
        std::fs::create_dir(&cell_a_path).unwrap();
        std::fs::write(cell_a_path.join("cpuset.cpus"), "0-9\n").unwrap();

        // cell_b: cpuset 8-13 (6 CPUs, overlaps with cell_a on 8-9)
        let cell_b_path = tmp.path().join("cell_b");
        std::fs::create_dir(&cell_b_path).unwrap();
        std::fs::write(cell_b_path.join("cpuset.cpus"), "8-13\n").unwrap();

        // 20 CPUs total, 3 cells, equal weight
        // Targets: cell0=7, cell_a=7, cell_b=6 (or similar)
        // cell_a exclusive: 0-7 (8 CPUs) -> exceeds target of 7
        // cell_b exclusive: 10-13 (4 CPUs) -> below target of 6
        // Contested: 8-9 (2 CPUs) -> cell_a deficit=0, cell_b deficit=2
        // cell_b should get both contested CPUs
        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(20),
            HashSet::new(),
        )
        .unwrap();

        let cell_a_info = mgr.find_cell_by_name("cell_a").unwrap();
        let cell_b_info = mgr.find_cell_by_name("cell_b").unwrap();

        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        let cell_a = assignments
            .iter()
            .find(|a| a.id == cell_a_info.cell_id)
            .unwrap();
        let cell_b = assignments
            .iter()
            .find(|a| a.id == cell_b_info.cell_id)
            .unwrap();
        let cell0 = assignments.iter().find(|a| a.id == 0).unwrap();

        // cell_a exceeded its target from exclusive alone, so it gets 0 contested CPUs.
        // cell_b has deficit, so it gets all 2 contested CPUs.
        let cell_a_contested: Vec<_> = (8..10)
            .filter(|&cpu| cell_a.primary.test_cpu(cpu))
            .collect();
        let cell_b_contested: Vec<_> = (8..10)
            .filter(|&cpu| cell_b.primary.test_cpu(cpu))
            .collect();
        assert_eq!(
            cell_a_contested.len(),
            0,
            "cell_a should get 0 contested CPUs (exceeded target)"
        );
        assert_eq!(
            cell_b_contested.len(),
            2,
            "cell_b should get all 2 contested CPUs (has deficit)"
        );

        // Total should be 20
        assert_eq!(
            cell_a.primary.weight() + cell_b.primary.weight() + cell0.primary.weight(),
            20,
        );

        // Every cell should have at least 1 CPU
        assert!(cell0.primary.weight() >= 1);
        assert!(cell_a.primary.weight() >= 1);
        assert!(cell_b.primary.weight() >= 1);
    }

    // ==================== distribute_cpus_proportional tests ====================

    #[test]
    fn test_distribute_proportional_basic() {
        let cpus: Vec<usize> = (0..8).collect();
        let recipients = vec![(0, 3.0), (1, 1.0)];
        let result = CpuManager::distribute_cpus_proportional(&cpus, &recipients).unwrap();

        // 3/4 * 8 = 6 for cell 0, 1/4 * 8 = 2 for cell 1
        assert_eq!(result.get(&0).unwrap().len(), 6);
        assert_eq!(result.get(&1).unwrap().len(), 2);
    }

    #[test]
    fn test_distribute_proportional_zero_weight_gets_nothing() {
        let cpus: Vec<usize> = (0..6).collect();
        let recipients = vec![(0, 1.0), (1, 0.0)];
        let result = CpuManager::distribute_cpus_proportional(&cpus, &recipients).unwrap();

        // Cell 0 gets all, cell 1 gets nothing
        assert_eq!(result.get(&0).unwrap().len(), 6);
        assert!(result.get(&1).is_none() || result.get(&1).unwrap().is_empty());
    }

    #[test]
    fn test_distribute_proportional_all_zero_fallback() {
        let cpus: Vec<usize> = (0..6).collect();
        let recipients = vec![(0, 0.0), (1, 0.0)];
        let result = CpuManager::distribute_cpus_proportional(&cpus, &recipients).unwrap();

        // Falls back to equal division
        assert_eq!(result.get(&0).unwrap().len(), 3);
        assert_eq!(result.get(&1).unwrap().len(), 3);
    }

    #[test]
    fn test_distribute_proportional_skewed_weights_floor_guarantee() {
        // Heavily skewed weights: 1.0 vs 100.0 with 38 CPUs (mirrors the bug scenario).
        // Without floor guarantee, cell 0 would get floor(1/101 * 38) = 0.
        let cpus: Vec<usize> = (0..38).collect();
        let recipients = vec![(2, 1.0), (3, 100.0)];
        let result = CpuManager::distribute_cpus_proportional(&cpus, &recipients).unwrap();

        // Both cells must get at least 1 CPU
        let cell2_count = result.get(&2).map_or(0, |v| v.len());
        let cell3_count = result.get(&3).map_or(0, |v| v.len());
        assert!(
            cell2_count >= 1,
            "cell 2 must get at least 1 CPU, got {}",
            cell2_count,
        );
        assert!(
            cell3_count >= 1,
            "cell 3 must get at least 1 CPU, got {}",
            cell3_count,
        );
        assert_eq!(cell2_count + cell3_count, 38, "all CPUs must be assigned");
    }

    #[test]
    fn test_distribute_proportional_overlapping_cpusets_no_starvation() {
        // Simulates two cells sharing an identical cpuset (all CPUs contested).
        // Cell A has deficit=1 (low demand), Cell B has deficit=87 (high demand).
        // Without floor guarantee, cell A gets 0 → death spiral.
        let cpus: Vec<usize> = (24..62).collect(); // 38 CPUs (24-61)
        let recipients = vec![(2, 1.0), (3, 87.0)];
        let result = CpuManager::distribute_cpus_proportional(&cpus, &recipients).unwrap();

        let cell2_count = result.get(&2).map_or(0, |v| v.len());
        let cell3_count = result.get(&3).map_or(0, |v| v.len());
        assert!(
            cell2_count >= 1,
            "cell 2 must not be starved, got {} CPUs",
            cell2_count,
        );
        assert!(
            cell3_count >= 1,
            "cell 3 must not be starved, got {} CPUs",
            cell3_count,
        );
        assert_eq!(cell2_count + cell3_count, 38);
    }

    // ==================== compute_targets tests ====================

    #[test]
    fn test_compute_targets_equal_weight() {
        let targets = CpuManager::compute_targets(12, &[(0, 1.0), (1, 1.0), (2, 1.0)]).unwrap();
        assert_eq!(*targets.get(&0).unwrap(), 4);
        assert_eq!(*targets.get(&1).unwrap(), 4);
        assert_eq!(*targets.get(&2).unwrap(), 4);
    }

    #[test]
    fn test_compute_targets_with_remainder() {
        let targets = CpuManager::compute_targets(10, &[(0, 1.0), (1, 1.0), (2, 1.0)]).unwrap();
        // 10 / 3 = 3 each + 1 remainder
        let total: usize = targets.values().sum();
        assert_eq!(total, 10);
        for &count in targets.values() {
            assert!((3..=4).contains(&count));
        }
    }

    // ==================== CpuManager domain tests ====================

    #[test]
    fn test_cpu_manager_non_root_domain_unpinned_invariants() {
        let domain = cpumask_from_cpulist(32, "8-15");
        let recipients = vec![
            CpuRecipient {
                id: 10,
                weight: 1.0,
                allowed: domain.clone(),
                claimed: None,
                minimum: CpuMinimum::default(),
            },
            CpuRecipient {
                id: 11,
                weight: 1.0,
                allowed: domain.clone(),
                claimed: None,
                minimum: CpuMinimum::default(),
            },
            CpuRecipient {
                id: 12,
                weight: 2.0,
                allowed: domain.clone(),
                claimed: None,
                minimum: CpuMinimum::default(),
            },
        ];

        let assignments = CpuManager::new(&domain)
            .compute_assignments(&recipients, false)
            .unwrap();

        assert_eq!(assignments.len(), 3);
        assert_eq!(find_assignment(&assignments, 10).primary.weight(), 2);
        assert_eq!(find_assignment(&assignments, 11).primary.weight(), 2);
        assert_eq!(find_assignment(&assignments, 12).primary.weight(), 4);

        let total: usize = assignments.iter().map(|a| a.primary.weight()).sum();
        assert_eq!(total, domain.weight());

        for assignment in &assignments {
            assert!(
                assignment.borrowable.is_none(),
                "borrowable should stay disabled in this case"
            );
            for cpu in assignment.primary.iter() {
                assert!(domain.test_cpu(cpu), "CPU {} escaped the domain", cpu);
            }
        }

        for i in 0..assignments.len() {
            for j in (i + 1)..assignments.len() {
                let overlap = assignments[i].primary.and(&assignments[j].primary);
                assert_eq!(
                    overlap.weight(),
                    0,
                    "Recipients {} and {} overlap",
                    assignments[i].id,
                    assignments[j].id
                );
            }
        }

        let mut union = Cpumask::new();
        for assignment in &assignments {
            union = union.or(&assignment.primary);
        }
        assert_eq!(union, domain, "Primary masks should cover the whole domain");
    }

    #[test]
    fn test_cpu_manager_non_contiguous_domain_borrowable_invariants() {
        let domain = cpumask_from_cpulist(32, "8-9,12,14-15,20-21,26");
        let allowed_1 = cpumask_from_cpulist(32, "0-1,8-9,12");
        let allowed_2 = cpumask_from_cpulist(32, "9,14-15,20-22");
        let recipients = vec![
            CpuRecipient {
                id: 1,
                weight: 1.0,
                allowed: allowed_1.clone(),
                claimed: Some(allowed_1.clone()),
                minimum: CpuMinimum::default(),
            },
            CpuRecipient {
                id: 2,
                weight: 2.0,
                allowed: allowed_2.clone(),
                claimed: Some(allowed_2.clone()),
                minimum: CpuMinimum::default(),
            },
            CpuRecipient {
                id: 3,
                weight: 1.0,
                allowed: domain.clone(),
                claimed: None,
                minimum: CpuMinimum::default(),
            },
        ];

        let assignments = CpuManager::new(&domain)
            .compute_assignments(&recipients, true)
            .unwrap();

        assert_eq!(assignments.len(), 3);

        for assignment in &assignments {
            for cpu in assignment.primary.iter() {
                assert!(
                    domain.test_cpu(cpu),
                    "Primary CPU {} escaped the domain",
                    cpu
                );
            }
            let borrowable = assignment.borrowable.as_ref().unwrap();
            for cpu in borrowable.iter() {
                assert!(
                    domain.test_cpu(cpu),
                    "Borrowable CPU {} escaped the domain",
                    cpu
                );
            }
            assert_eq!(
                assignment.primary.and(borrowable).weight(),
                0,
                "Primary and borrowable overlap for recipient {}",
                assignment.id
            );
        }

        let recipient_1 = find_assignment(&assignments, 1);
        let recipient_2 = find_assignment(&assignments, 2);
        let recipient_3 = find_assignment(&assignments, 3);

        for cpu in recipient_1.primary.iter() {
            assert!(
                allowed_1.test_cpu(cpu),
                "Recipient 1 got CPU {} outside allowed",
                cpu
            );
        }
        for cpu in recipient_2.primary.iter() {
            assert!(
                allowed_2.test_cpu(cpu),
                "Recipient 2 got CPU {} outside allowed",
                cpu
            );
        }

        let allowed_1_in_domain = domain.and(&allowed_1);
        let allowed_2_in_domain = domain.and(&allowed_2);
        let recipient_1_union = recipient_1
            .primary
            .or(recipient_1.borrowable.as_ref().unwrap());
        let recipient_2_union = recipient_2
            .primary
            .or(recipient_2.borrowable.as_ref().unwrap());
        assert_eq!(recipient_1_union, allowed_1_in_domain);
        assert_eq!(recipient_2_union, allowed_2_in_domain);

        let recipient_3_union = recipient_3
            .primary
            .or(recipient_3.borrowable.as_ref().unwrap());
        assert_eq!(recipient_3_union, domain);
        assert_eq!(recipient_3.primary.weight(), 1);
        assert!(!recipient_3.primary.test_cpu(8));
        assert!(!recipient_3.primary.test_cpu(9));
        assert!(recipient_3.primary.test_cpu(26));

        let mut union = Cpumask::new();
        for assignment in &assignments {
            union = union.or(&assignment.primary);
        }
        assert_eq!(union, domain, "Primary masks should cover the whole domain");
    }

    #[test]
    fn test_compute_subcell_cpu_assignments_matches_domain() {
        let domain = cpumask_from_cpulist(32, "8-9,12,14-15");
        let recipients = vec![CpuRecipient::unpinned(0, 1.0, &domain)];

        let assignments = CellManager::compute_subcell_cpu_assignments(
            &domain,
            &recipients,
            false,
            &HashMap::new(),
        )
        .unwrap();

        assert_eq!(assignments.len(), 1);
        let subcell0 = find_assignment(&assignments, 0);
        assert_eq!(subcell0.primary, domain);
        assert!(subcell0.borrowable.is_none());
    }

    #[test]
    fn test_compute_subcell_cpu_assignments_borrowable_is_empty_when_enabled() {
        let domain = cpumask_from_cpulist(32, "3-4,8,10-11");
        let recipients = vec![CpuRecipient::unpinned(0, 1.0, &domain)];

        let assignments = CellManager::compute_subcell_cpu_assignments(
            &domain,
            &recipients,
            true,
            &HashMap::new(),
        )
        .unwrap();
        let subcell0 = find_assignment(&assignments, 0);

        assert_eq!(subcell0.primary, domain);
        assert_eq!(subcell0.borrowable.as_ref().unwrap().weight(), 0);
    }

    #[test]
    fn test_compute_subcell_cpu_assignments_preserves_existing_custom_subcells() {
        let domain = cpumask_from_cpulist(32, "8-15");
        let recipients = vec![
            CpuRecipient::unpinned(0, 1.0, &domain),
            CpuRecipient::unpinned(2, 1.0, &domain),
        ];

        let assignments = CellManager::compute_subcell_cpu_assignments(
            &domain,
            &recipients,
            false,
            &HashMap::new(),
        )
        .unwrap();

        assert_eq!(assignments.len(), 2);
        assert_eq!(find_assignment(&assignments, 0).primary.weight(), 4);
        assert_eq!(find_assignment(&assignments, 2).primary.weight(), 4);
    }

    #[test]
    fn test_compute_subcell_cpu_assignments_runs_small_cell_as_subcell_zero() {
        let domain = cpumask_from_cpulist(32, "5");
        let recipients = vec![
            CpuRecipient::unpinned(0, 1.0, &domain),
            CpuRecipient::unpinned(1, 1.0, &domain),
        ];
        let cpu_to_llc: HashMap<usize, usize> = (0..32).map(|cpu| (cpu, cpu / 4)).collect();

        let assignments =
            CellManager::compute_subcell_cpu_assignments(&domain, &recipients, true, &cpu_to_llc)
                .unwrap();

        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].id, 0);
        assert_eq!(assignments[0].primary, domain);
        assert_eq!(
            assignments[0].borrowable.as_ref().map(|m| m.weight()),
            Some(0)
        );
    }

    #[test]
    fn test_compute_subcell_cpu_assignments_prefers_full_llc_chunks() {
        let domain = cpumask_from_cpulist(32, "0-15");
        let recipients = vec![
            CpuRecipient::unpinned(0, 15.0, &domain),
            CpuRecipient::unpinned(1, 85.0, &domain),
        ];
        let cpu_to_llc: HashMap<usize, usize> = (0..16).map(|cpu| (cpu, cpu / 4)).collect();

        let assignments =
            CellManager::compute_subcell_cpu_assignments(&domain, &recipients, false, &cpu_to_llc)
                .unwrap();
        let rest = find_assignment(&assignments, 0);
        let worker = find_assignment(&assignments, 1);

        assert_eq!(rest.primary.weight(), 3);
        assert_eq!(worker.primary.weight(), 13);

        let mut split_llcs = 0;
        let mut worker_full_llcs = 0;
        for llc in 0..4 {
            let llc_mask = cpumask_from_cpulist(32, &format!("{}-{}", llc * 4, llc * 4 + 3));
            let rest_cpus = rest.primary.and(&llc_mask).weight();
            let worker_cpus = worker.primary.and(&llc_mask).weight();

            if rest_cpus > 0 && worker_cpus > 0 {
                split_llcs += 1;
            }
            if worker_cpus == llc_mask.weight() {
                worker_full_llcs += 1;
            }
        }

        assert_eq!(split_llcs, 1);
        assert_eq!(worker_full_llcs, 3);
    }

    /// Symmetric pairwise overlaps must produce equal cell sizes regardless
    /// of HashMap iteration order.
    #[test]
    fn test_symmetric_pairwise_overlap_produces_equal_cells() {
        let tmp = TempDir::new().unwrap();

        // 5 cells on 56 CPUs. Every pair shares exactly 2 CPUs.
        // Each cell: 4 exclusive + 8 contested (2 per pair) = 12 in cpuset.
        // Exclusive: 0-19, contested: 20-39, unclaimed: 40-55 (cell 0).
        //
        // Shared pairs:
        //   AB: 20-21, AC: 22-23, AD: 24-25, AE: 26-27
        //   BC: 28-29, BD: 30-31, BE: 32-33
        //   CD: 34-35, CE: 36-37
        //   DE: 38-39
        let cpusets = [
            ("cell_a", "0-3,20-27"),
            ("cell_b", "4-7,20-21,28-33"),
            ("cell_c", "8-11,22-23,28-29,34-37"),
            ("cell_d", "12-15,24-25,30-31,34-35,38-39"),
            ("cell_e", "16-19,26-27,32-33,36-39"),
        ];
        for (name, cpus) in &cpusets {
            let p = tmp.path().join(name);
            std::fs::create_dir(&p).unwrap();
            std::fs::write(p.join("cpuset.cpus"), format!("{cpus}\n")).unwrap();
        }

        let mgr = CellManager::new_with_path(
            tmp.path().to_path_buf(),
            256,
            cpumask_for_range(56),
            HashSet::new(),
        )
        .unwrap();

        let assignments = mgr.compute_cpu_assignments(false).unwrap();

        let workload: Vec<_> = assignments.iter().filter(|a| a.id != 0).collect();
        assert_eq!(workload.len(), 5, "Expected 5 workload cells");

        // All workload cells must have equal CPU counts.
        let counts: Vec<(u32, usize)> = workload
            .iter()
            .map(|a| (a.id, a.primary.weight()))
            .collect();
        for &(cell_id, count) in &counts {
            assert_eq!(
                count, counts[0].1,
                "Cell {} has {} CPUs, expected {} — symmetric inputs \
                 should produce equal cell sizes. All counts: {:?}",
                cell_id, count, counts[0].1, counts,
            );
        }

        // Verify no overlap between any pair of cells.
        for i in 0..assignments.len() {
            for j in (i + 1)..assignments.len() {
                for cpu in 0..56 {
                    assert!(
                        !(assignments[i].primary.test_cpu(cpu)
                            && assignments[j].primary.test_cpu(cpu)),
                        "CPU {} assigned to both cell {} and cell {}",
                        cpu,
                        assignments[i].id,
                        assignments[j].id,
                    );
                }
            }
        }

        // Verify all 56 CPUs are assigned.
        let total: usize = assignments.iter().map(|a| a.primary.weight()).sum();
        assert_eq!(total, 56, "All CPUs must be assigned");
    }
}
