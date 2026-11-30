// SPDX-License-Identifier: GPL-2.0
//! CPU topology handling for scx_flow.
//!
//! Builds the topology tables the BPF program reads and the topology
//! lines printed at startup.
//!
//! Some hybrid parts have cores without an L3, such as the low power
//! E-cores that Intel puts on the SoC tile, next to an L3 shared by the
//! other cores. scx_utils then takes the L2 of those cores as their LLC,
//! and its id can even match the id of the L3. Either way, a queue of
//! their own would leave the tasks queued on the slowest cores of the
//! machine to them alone, while every other CPU only takes those tasks
//! once its own queue runs dry. Such cores share the LLC of the other
//! cores of their node and package instead, see Host::llc_homes().
//!
//! Copyright (c) 2026 Galih Tama <galpt@v.recipes>

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use anyhow::Result;
use anyhow::bail;
use log::info;
use log::warn;
use scx_utils::Core;
use scx_utils::Cpu;
use scx_utils::Topology;

use crate::bpf_intf;
use crate::cache::CpuCaches;
use crate::capacity::cpu_ranges;
use crate::types;

/// Cores per group when the kernel reports no cluster ids. Cores are taken
/// in id order within each LLC, so cores that are numbered close to each
/// other, and usually sit close to each other, share a group.
const GROUP_WIDTH: usize = 4;

/// Topology lines logged at startup before the rest is summarized.
const LOG_LINES: usize = 64;

/// Cluster id of a core. The kernel reports -1 or 65535 when it has none.
fn core_cluster(core: &Core) -> Option<isize> {
    let known = |id: isize| id != -1 && id != 65535;

    if known(core.cluster_id) {
        return Some(core.cluster_id);
    }
    core.cpus
        .values()
        .map(|cpu| cpu.cluster_id)
        .find(|id| known(*id))
}

/// Package and cluster id of a core. Cluster ids are only unique within a
/// package.
fn cluster_key(core: &Core) -> Option<(usize, isize)> {
    let package = core.cpus.values().next().map_or(0, |cpu| cpu.package_id);

    core_cluster(core).map(|cluster| (package, cluster))
}

fn nr_groups(groups: &BTreeMap<usize, u32>) -> usize {
    groups.values().collect::<BTreeSet<_>>().len()
}

/// Copy per-CPU values into a BPF table indexed by CPU id.
pub(crate) fn fill_per_cpu(slots: &mut [u32], values: &BTreeMap<usize, u32>) {
    for (cpu, value) in values {
        if let Some(slot) = slots.get_mut(*cpu) {
            *slot = *value;
        }
    }
}

/// The machine as scx_utils reports it, with the cache sizes of its CPUs.
/// The tables for the BPF program and the topology lines are derived from
/// it.
pub struct Host {
    topo: Topology,
    caches: BTreeMap<usize, CpuCaches>,
}

impl Host {
    /// Discover the topology and the cache sizes. Returns None when the
    /// topology cannot be read, in which case every CPU is treated as part
    /// of a single LLC.
    pub fn read() -> Option<Self> {
        let topo = Topology::new()
            .inspect_err(|e| warn!("topology discovery failed, assuming a single LLC: {e:#}"))
            .ok()?;
        let caches = topo
            .all_cpus
            .keys()
            .map(|cpu| (*cpu, CpuCaches::read(*cpu)))
            .collect();

        Some(Self::new(topo, caches))
    }

    fn new(topo: Topology, caches: BTreeMap<usize, CpuCaches>) -> Self {
        Self { topo, caches }
    }

    /// The online CPUs.
    pub fn cpus(&self) -> Vec<usize> {
        self.topo.all_cpus.keys().copied().collect()
    }

    /// True when any core runs more than one hardware thread.
    fn smt_on(&self) -> bool {
        self.topo.all_cores.values().any(|c| c.cpus.len() > 1)
    }

    /// Core group of every CPU. Cores with a cluster id are grouped by it
    /// and the remaining cores of each LLC are split into groups of
    /// GROUP_WIDTH. Group ids start at zero and have no gaps.
    fn cpu_groups(&self) -> BTreeMap<usize, u32> {
        let clusters: BTreeSet<(usize, isize)> = self
            .topo
            .all_cores
            .values()
            .filter_map(|c| cluster_key(c))
            .collect();
        let by_cluster: BTreeMap<(usize, isize), u32> = clusters.into_iter().zip(0u32..).collect();
        let mut next = by_cluster.len() as u32;
        let mut core_group: BTreeMap<usize, u32> = BTreeMap::new();
        let mut unclustered: BTreeMap<usize, Vec<usize>> = BTreeMap::new();

        for (id, core) in &self.topo.all_cores {
            match cluster_key(core).and_then(|c| by_cluster.get(&c)) {
                Some(group) => {
                    core_group.insert(*id, *group);
                }
                None => unclustered.entry(core.llc_id).or_default().push(*id),
            }
        }
        for cores in unclustered.values() {
            for chunk in cores.chunks(GROUP_WIDTH) {
                for id in chunk {
                    core_group.insert(*id, next);
                }
                next += 1;
            }
        }

        self.topo
            .all_cpus
            .iter()
            .filter_map(|(id, cpu)| core_group.get(&cpu.core_id).map(|g| (*id, *g)))
            .collect()
    }

    /// For every CPU of a core with several hardware threads, the next CPU
    /// of that core, wrapping around to the first one.
    fn cpu_siblings(&self) -> BTreeMap<usize, u32> {
        let mut siblings = BTreeMap::new();

        for core in self.topo.all_cores.values() {
            let cpus: Vec<usize> = core.cpus.keys().copied().collect();
            if cpus.len() < 2 {
                continue;
            }
            for (i, cpu) in cpus.iter().enumerate() {
                siblings.insert(*cpu, cpus[(i + 1) % cpus.len()] as u32);
            }
        }
        siblings
    }

    /// The LLC that each CPU is queued in, by scx_utils LLC id. A CPU
    /// without an L3 joins the LLC with the most CPUs among those of its
    /// node and package whose CPUs have an L3, the lowest id first on a tie.
    /// An L3 whose size the kernel does not report counts as missing, as
    /// some firmware lists one for the low power E-cores that they do not
    /// have. Where no CPU has an L3, as on ARM parts that share no more than
    /// an L2, scx_utils tells the LLCs apart by their L2 and each of them is
    /// kept. CPUs whose cache levels are unknown are left in their LLC as
    /// well.
    fn llc_homes(&self) -> BTreeMap<usize, usize> {
        let level = |cpu: &usize| self.caches.get(cpu).map_or(0, CpuCaches::top_level);
        let has_l3 = |cpu: &usize| self.caches.get(cpu).is_some_and(CpuCaches::has_l3);
        let mut l3_llcs: BTreeMap<(usize, usize), (usize, usize)> = BTreeMap::new();

        for (id, llc) in &self.topo.all_llcs {
            let nr = llc.all_cpus.keys().filter(|cpu| has_l3(cpu)).count();
            let Some(cpu) = llc.all_cpus.values().next() else {
                continue;
            };
            if nr == 0 {
                continue;
            }
            let best = l3_llcs
                .entry((cpu.node_id, cpu.package_id))
                .or_insert((*id, nr));
            if nr > best.1 {
                *best = (*id, nr);
            }
        }

        self.topo
            .all_cpus
            .iter()
            .map(|(id, cpu)| {
                let home = match l3_llcs.get(&(cpu.node_id, cpu.package_id)) {
                    Some((llc, _)) if level(id) >= 1 && !has_l3(id) => *llc,
                    _ => cpu.llc_id,
                };
                (*id, home)
            })
            .collect()
    }

    /// One line summary for the startup log.
    pub fn summary(&self) -> String {
        let packages: BTreeSet<usize> = self.topo.all_cpus.values().map(|c| c.package_id).collect();

        format!(
            "{}, {}, {}, {}, {}, SMT {}",
            count(self.topo.all_cpus.len(), "CPU"),
            count(packages.len(), "package"),
            count(self.topo.nodes.len(), "node"),
            count(self.topo.all_llcs.len(), "LLC"),
            count(nr_groups(&self.cpu_groups()).max(1), "core group"),
            if self.smt_on() { "on" } else { "off" },
        )
    }

    /// One line per core with its CPUs, LLC, node, group and cache sizes,
    /// for at most @limit cores. Also returns the number of cores.
    pub fn per_core_lines(&self, limit: usize) -> (Vec<String>, usize) {
        let groups = self.cpu_groups();
        let lines = self
            .topo
            .all_cores
            .values()
            .take(limit)
            .map(|core| {
                let cpus: Vec<String> = core.cpus.keys().map(|id| id.to_string()).collect();
                let group = core
                    .cpus
                    .keys()
                    .next()
                    .and_then(|id| groups.get(id))
                    .map_or_else(|| String::from("unknown"), |g| g.to_string());
                let [l1d, l1i, l2, l3] = core
                    .cpus
                    .keys()
                    .find_map(|id| self.caches.get(id))
                    .unwrap_or(&CpuCaches::default())
                    .describe_sizes();

                format!(
                    "Core L{} P{} cpus {} LLC {} node {} group {group} L1d {l1d} L1i {l1i} L2 {l2} L3 {l3}",
                    core.id,
                    core.kernel_id,
                    cpus.join("+"),
                    core.llc_id,
                    core.node_id,
                )
            })
            .collect();

        (lines, self.topo.all_cores.len())
    }

    /// The topology as an indented tree, for at most @limit lines. Also
    /// returns the number of lines in the whole tree. L is the scx_utils id
    /// and P the kernel id.
    pub fn tree_lines(&self, limit: usize) -> (Vec<String>, usize) {
        let topo = &self.topo;
        let mut out = CappedLines {
            lines: Vec::new(),
            total: 0,
            limit,
        };
        let show_cluster = nr_groups(&self.cpu_groups()) > 1;
        let packages: BTreeSet<usize> = topo.all_cpus.values().map(|c| c.package_id).collect();

        out.push(|| String::from("Machine"));
        for (pkg_l, pkg) in packages.into_iter().enumerate() {
            out.push(|| format!("  Package L{pkg_l} P{pkg}"));

            for node in topo.nodes.values() {
                if !node.all_cpus.values().any(|c| c.package_id == pkg) {
                    continue;
                }
                out.push(|| format!("    Node L{} P{}", node.id, node.id));

                let mut llcs: Vec<_> = node
                    .llcs
                    .values()
                    .filter(|llc| llc.all_cpus.values().any(|c| c.package_id == pkg))
                    .collect();
                llcs.sort_by_key(|llc| (llc.kernel_id, llc.id));
                for llc in llcs {
                    out.push(|| format!("      L3 L{} P{}", llc.id, llc.kernel_id));

                    let mut cores: Vec<_> = llc
                        .cores
                        .values()
                        .filter(|core| core.cpus.values().any(|c| c.package_id == pkg))
                        .collect();
                    cores.sort_by_key(|core| (core.kernel_id, core.id));
                    for core in cores {
                        let suffix = match core_cluster(core) {
                            Some(c) if show_cluster => format!(" cluster C{c}"),
                            _ => String::new(),
                        };
                        out.push(|| {
                            format!("        Core+L2 L{} P{}{suffix}", core.id, core.kernel_id)
                        });
                        for cpu in core.cpus.keys() {
                            out.push(|| format!("          PU L{cpu} P{cpu}"));
                        }
                    }
                }
            }
        }

        (out.lines, out.total)
    }

    /// Log the topology: the summary, one line per core, and at debug level
    /// the whole tree.
    pub fn log(&self) {
        info!("Topology: {}", self.summary());
        log_lines(log::Level::Info, self.per_core_lines(LOG_LINES));
        if log::log_enabled!(log::Level::Debug) {
            log_lines(log::Level::Debug, self.tree_lines(LOG_LINES));
        }
    }
}

fn log_lines(level: log::Level, (lines, total): (Vec<String>, usize)) {
    let shown = lines.len();

    for line in lines {
        log::log!(level, "Topology: {line}");
    }
    if total > shown {
        log::log!(level, "Topology: ...+{} more", total - shown);
    }
}

/// Topology tables for the BPF program. LLCs are renumbered from zero in
/// the order of their ids. Cache sizes are in kibibytes, zero if unknown.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BpfTopology {
    nr_llcs: u32,
    /// Zero when there are more groups than the BPF program can hold,
    /// which disables the group step of the idle CPU search.
    nr_groups: u32,
    cpu_llc: BTreeMap<usize, u32>,
    cpu_group: BTreeMap<usize, u32>,
    /// Another hardware thread of the same core, for CPUs that have one.
    cpu_sibling: BTreeMap<usize, u32>,
    llc_node: Vec<u32>,
    llc_kb: Vec<u32>,
}

impl BpfTopology {
    pub fn new(host: &Host) -> Result<Self> {
        let topo = &host.topo;
        let homes = host.llc_homes();
        let moved: Vec<usize> = homes
            .iter()
            .filter(|(cpu, home)| topo.all_cpus.get(cpu).is_some_and(|c| c.llc_id != **home))
            .map(|(cpu, _)| *cpu)
            .collect();
        if !moved.is_empty() {
            info!(
                "Topology: CPUs {} have no L3 and share the LLC of the other cores",
                cpu_ranges(&moved)
            );
        }
        let llc_ids: Vec<usize> = homes
            .values()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let node_ids: Vec<usize> = topo.nodes.keys().copied().collect();
        let max_llcs = bpf_intf::flow_consts_FLOW_MAX_LLCS as usize;

        if llc_ids.is_empty() {
            bail!("found no LLC");
        }
        let layout = if llc_ids.len() <= max_llcs {
            LlcLayout::Llc(llc_ids)
        } else if !node_ids.is_empty() && node_ids.len() <= max_llcs {
            warn!(
                "found {} LLCs, more than the {max_llcs} supported, so the CPUs of each \
                 NUMA node share one",
                llc_ids.len()
            );
            LlcLayout::Node(node_ids)
        } else {
            warn!(
                "found {} LLCs and {} NUMA nodes, more than the {max_llcs} supported, so all \
                 CPUs share one LLC",
                llc_ids.len(),
                node_ids.len()
            );
            LlcLayout::Single
        };
        let cpu_llc = topo
            .all_cpus
            .iter()
            .filter_map(|(id, cpu)| layout.llc_of(homes[id], cpu).map(|llc| (*id, llc)))
            .collect();

        let mut cpu_group = host.cpu_groups();
        let mut groups = nr_groups(&cpu_group);
        if groups > bpf_intf::flow_consts_FLOW_MAX_GROUPS as usize {
            cpu_group.clear();
            groups = 0;
        }

        // The cache sizes only say which LLC is the largest, which means
        // nothing once LLCs are merged.
        let (llc_node, llc_kb): (Vec<u32>, Vec<u32>) = match &layout {
            LlcLayout::Llc(ids) => ids
                .iter()
                .map(|id| {
                    let members = || homes.iter().filter(move |(_, home)| *home == id);
                    let kb = members()
                        .filter_map(|(cpu, _)| host.caches.get(cpu))
                        .map(CpuCaches::l3_kb)
                        .max()
                        .unwrap_or(0);
                    let node = members()
                        .find_map(|(cpu, _)| topo.all_cpus.get(cpu))
                        .map_or(0, |cpu| cpu.node_id);
                    (node as u32, kb)
                })
                .unzip(),
            LlcLayout::Node(nodes) => nodes.iter().map(|node| (*node as u32, 0)).unzip(),
            LlcLayout::Single => (vec![0], vec![0]),
        };

        Ok(Self {
            nr_llcs: llc_node.len() as u32,
            nr_groups: groups as u32,
            cpu_llc,
            cpu_group,
            cpu_sibling: host.cpu_siblings(),
            llc_node,
            llc_kb,
        })
    }

    /// Write the tables into the read-only data of the BPF program.
    pub fn fill(&self, rodata: &mut types::rodata) {
        rodata.flow_nr_llcs = self.nr_llcs;
        rodata.flow_nr_groups = self.nr_groups;
        fill_per_cpu(&mut rodata.flow_cpu_llc, &self.cpu_llc);
        fill_per_cpu(&mut rodata.flow_cpu_group, &self.cpu_group);
        fill_per_cpu(&mut rodata.flow_cpu_sibling, &self.cpu_sibling);
        for (slot, node) in rodata.flow_llc_node.iter_mut().zip(&self.llc_node) {
            *slot = *node;
        }
        for (slot, kb) in rodata.flow_llc_kb.iter_mut().zip(&self.llc_kb) {
            *slot = *kb;
        }
    }
}

/// How CPUs are put into the LLCs of the BPF program: by the LLC they are
/// queued in, see Host::llc_homes(), by their NUMA node when there are too
/// many LLCs, or all into one when there are too many nodes as well. Llc and
/// Node hold the sorted ids, whose positions are the LLC numbers seen by
/// the BPF program.
enum LlcLayout {
    Llc(Vec<usize>),
    Node(Vec<usize>),
    Single,
}

impl LlcLayout {
    /// LLC number of @cpu, which is queued in the LLC of id @home.
    fn llc_of(&self, home: usize, cpu: &Cpu) -> Option<u32> {
        let index = |ids: &[usize], id: usize| ids.binary_search(&id).ok().map(|i| i as u32);

        match self {
            LlcLayout::Llc(ids) => index(ids, home),
            LlcLayout::Node(ids) => index(ids, cpu.node_id),
            LlcLayout::Single => Some(0),
        }
    }
}

fn count(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

/// Collects up to a limit of lines and counts all of them.
struct CappedLines {
    lines: Vec<String>,
    total: usize,
    limit: usize,
}

impl CappedLines {
    fn push(&mut self, line: impl FnOnce() -> String) {
        self.total += 1;
        if self.lines.len() < self.limit {
            self.lines.push(line());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scx_utils::CoreType;
    use scx_utils::Cpumask;
    use scx_utils::Llc;
    use std::sync::Arc;

    fn mk_cpu(
        id: usize,
        core_id: usize,
        llc_id: usize,
        node_id: usize,
        package_id: usize,
        cluster_id: isize,
    ) -> Arc<Cpu> {
        Arc::new(Cpu {
            id,
            min_freq: 0,
            max_freq: 0,
            base_freq: 0,
            cpu_capacity: 1024,
            kernel_cpu_capacity: None,
            smt_level: 0,
            pm_qos_resume_latency_us: 0,
            trans_lat_ns: 0,
            l2_id: core_id,
            l3_id: llc_id,
            cache_size: 0,
            core_type: CoreType::Big { turbo: false },
            core_id,
            llc_id,
            node_id,
            package_id,
            cluster_id,
        })
    }

    /// A core of the given CPUs. Every CPU shares the core's LLC, node,
    /// package and cluster.
    fn mk_core(
        id: usize,
        cpus: &[usize],
        llc_id: usize,
        node_id: usize,
        package_id: usize,
        cluster_id: isize,
    ) -> Arc<Core> {
        Arc::new(Core {
            id,
            kernel_id: id,
            cluster_id,
            cpus: cpus
                .iter()
                .map(|cpu| {
                    (
                        *cpu,
                        mk_cpu(*cpu, id, llc_id, node_id, package_id, cluster_id),
                    )
                })
                .collect(),
            span: Cpumask::new(),
            core_type: CoreType::Big { turbo: false },
            llc_id,
            node_id,
        })
    }

    fn mk_llc(id: usize, cores: Vec<Arc<Core>>, node_id: usize) -> Arc<Llc> {
        Arc::new(Llc {
            id,
            kernel_id: id,
            all_cpus: cores
                .iter()
                .flat_map(|core| core.cpus.iter().map(|(k, v)| (*k, v.clone())))
                .collect(),
            cores: cores.into_iter().map(|core| (core.id, core)).collect(),
            span: Cpumask::new(),
            node_id,
        })
    }

    /// Nodes and the topology are built on top of the live ones, because
    /// optional scx_utils features can add fields a struct literal would
    /// have to name. Every field the tests rely on is overwritten.
    fn mk_topo(nodes: Vec<(usize, Vec<Arc<Llc>>)>) -> Topology {
        let live = Topology::new().expect("live topology");
        let template = live.nodes.values().next().expect("live node").clone();
        let mut topo = live;

        topo.nodes = BTreeMap::new();
        topo.all_llcs = BTreeMap::new();
        topo.all_cores = BTreeMap::new();
        topo.all_cpus = BTreeMap::new();
        for (id, llcs) in nodes {
            let mut node = template.clone();
            node.id = id;
            node.span = Cpumask::new();
            node.llcs = BTreeMap::new();
            node.all_cores = BTreeMap::new();
            node.all_cpus = BTreeMap::new();
            for llc in llcs {
                for core in llc.cores.values() {
                    node.all_cores.insert(core.id, core.clone());
                    topo.all_cores.insert(core.id, core.clone());
                }
                for (cpu_id, cpu) in &llc.all_cpus {
                    node.all_cpus.insert(*cpu_id, cpu.clone());
                    topo.all_cpus.insert(*cpu_id, cpu.clone());
                }
                node.llcs.insert(llc.id, llc.clone());
                topo.all_llcs.insert(llc.id, llc);
            }
            topo.nodes.insert(id, node);
        }
        topo.span = Cpumask::new();
        topo.smt_enabled = topo.all_cores.values().any(|c| c.cpus.len() > 1);
        topo
    }

    /// Two SMT cores in one LLC with cluster ids 0 and 1.
    fn single_host_topo() -> Topology {
        mk_topo(vec![(
            0,
            vec![mk_llc(
                0,
                vec![
                    mk_core(0, &[0, 1], 0, 0, 0, 0),
                    mk_core(1, &[2, 3], 0, 0, 0, 1),
                ],
                0,
            )],
        )])
    }

    /// Two packages, each with one node, one LLC and two cores, and no
    /// cluster ids.
    fn multi_package_topo() -> Topology {
        mk_topo(vec![
            (
                0,
                vec![mk_llc(
                    0,
                    vec![mk_core(0, &[0], 0, 0, 2, -1), mk_core(1, &[1], 0, 0, 2, -1)],
                    0,
                )],
            ),
            (
                1,
                vec![mk_llc(
                    1,
                    vec![mk_core(2, &[2], 1, 1, 5, -1), mk_core(3, &[3], 1, 1, 5, -1)],
                    1,
                )],
            ),
        ])
    }

    /// 542 single-thread cores in one LLC and no cluster ids.
    fn large_topo() -> Topology {
        let cores = (0..542).map(|id| mk_core(id, &[id], 0, 0, 0, -1)).collect();
        mk_topo(vec![(0, vec![mk_llc(0, cores, 0)])])
    }

    fn two_core_topo(first: isize, second: isize) -> Topology {
        mk_topo(vec![(
            0,
            vec![mk_llc(
                0,
                vec![
                    mk_core(0, &[0], 0, 0, 0, first),
                    mk_core(1, &[1], 0, 0, 0, second),
                ],
                0,
            )],
        )])
    }

    fn caches(cpus: &[usize], l3_kb: u32) -> BTreeMap<usize, CpuCaches> {
        cpus.iter()
            .map(|cpu| {
                let top_level = if l3_kb > 0 { 3 } else { 2 };
                (*cpu, CpuCaches::new([32, 32, 512, l3_kb], top_level))
            })
            .collect()
    }

    /// @topo without any cache sizes.
    fn host(topo: Topology) -> Host {
        Host::new(topo, BTreeMap::new())
    }

    #[test]
    fn groups_follow_known_clusters() {
        assert_eq!(nr_groups(&host(single_host_topo()).cpu_groups()), 2);

        let mixed = two_core_topo(7, -1);
        let groups = host(mixed).cpu_groups();
        assert_eq!(groups.get(&0), Some(&0));
        assert_eq!(groups.get(&1), Some(&1));

        for unknown in [-1isize, 65535] {
            assert_eq!(
                nr_groups(&host(two_core_topo(unknown, unknown)).cpu_groups()),
                1
            );
        }
    }

    #[test]
    fn clusters_are_per_package() {
        let topo = mk_topo(vec![
            (
                0,
                vec![mk_llc(
                    0,
                    vec![mk_core(0, &[0], 0, 0, 0, 0), mk_core(1, &[1], 0, 0, 0, 1)],
                    0,
                )],
            ),
            (
                1,
                vec![mk_llc(
                    1,
                    vec![mk_core(2, &[2], 1, 1, 1, 0), mk_core(3, &[3], 1, 1, 1, 1)],
                    1,
                )],
            ),
        ]);
        assert_eq!(nr_groups(&host(topo).cpu_groups()), 4);
    }

    /// @nr_llcs single-CPU LLCs spread round robin over @nr_nodes nodes.
    fn many_llc_topo(nr_llcs: usize, nr_nodes: usize) -> Topology {
        mk_topo(
            (0..nr_nodes)
                .map(|node| {
                    let llcs = (node..nr_llcs)
                        .step_by(nr_nodes)
                        .map(|id| mk_llc(id, vec![mk_core(id, &[id], id, node, 0, -1)], node))
                        .collect();
                    (node, llcs)
                })
                .collect(),
        )
    }

    #[test]
    fn too_many_llcs_fall_back() {
        let per_node = BpfTopology::new(&host(many_llc_topo(100, 2))).unwrap();
        assert_eq!(per_node.nr_llcs, 2);
        assert_eq!(per_node.llc_node, vec![0, 1]);
        assert_eq!(per_node.cpu_llc.get(&3), Some(&1));

        let single = BpfTopology::new(&host(many_llc_topo(100, 100))).unwrap();
        assert_eq!(single.nr_llcs, 1);
        assert_eq!(single.llc_kb, vec![0]);
        assert!(single.cpu_llc.values().all(|llc| *llc == 0));
    }

    #[test]
    fn unclustered_cores_split_per_llc() {
        let groups = host(multi_package_topo()).cpu_groups();
        assert_eq!(groups.get(&1), Some(&0));
        assert_eq!(groups.get(&2), Some(&1));

        let large = host(large_topo()).cpu_groups();
        assert_eq!(large.get(&3), Some(&0));
        assert_eq!(large.get(&4), Some(&1));
        assert_eq!(nr_groups(&large), 542usize.div_ceil(GROUP_WIDTH));
    }

    #[test]
    fn bpf_tables_renumber_llcs() {
        let mut sizes = caches(&[0, 1], 98304);
        sizes.extend(caches(&[2, 3], 32768));
        let tables = BpfTopology::new(&Host::new(multi_package_topo(), sizes)).unwrap();
        assert_eq!(tables.nr_llcs, 2);
        assert_eq!(tables.llc_kb, vec![98304, 32768]);
        assert_eq!(tables.nr_groups, 2);
        assert_eq!(tables.llc_node, vec![0, 1]);
        assert_eq!(
            tables.cpu_llc,
            BTreeMap::from([(0, 0), (1, 0), (2, 1), (3, 1)])
        );
        assert_eq!(
            tables.cpu_group,
            BTreeMap::from([(0, 0), (1, 0), (2, 1), (3, 1)])
        );
    }

    /// The CPUs of each LLC of @tables, in the order of their ids.
    fn llc_cpus(tables: &BpfTopology) -> Vec<Vec<usize>> {
        let mut cpus = vec![Vec::new(); tables.nr_llcs as usize];
        for (cpu, llc) in &tables.cpu_llc {
            cpus[*llc as usize].push(*cpu);
        }
        cpus
    }

    /// An LLC of @nr_cores cores with two hardware threads each and no
    /// cluster ids, numbered from core @first_core and CPU 2 * @first_core.
    fn smt_llc(id: usize, first_core: usize, nr_cores: usize, node: usize) -> Arc<Llc> {
        let cores = (first_core..first_core + nr_cores)
            .map(|core| mk_core(core, &[2 * core, 2 * core + 1], id, node, 0, -1))
            .collect();
        mk_llc(id, cores, node)
    }

    #[test]
    fn llc_cpus_follow_the_llcs() {
        let topo = mk_topo(vec![(
            0,
            vec![
                smt_llc(0, 0, 2, 0),
                smt_llc(1, 2, 2, 0),
                smt_llc(2, 4, 2, 0),
            ],
        )]);
        let tables = BpfTopology::new(&host(topo)).unwrap();
        assert_eq!(
            llc_cpus(&tables),
            vec![vec![0, 1, 2, 3], vec![4, 5, 6, 7], vec![8, 9, 10, 11]]
        );
    }

    /// A layout like that of a Core Ultra 7 155U: two P-cores with two
    /// threads each and eight E-cores share a 12M L3, and two low power
    /// E-cores have nothing but their L2. scx_utils puts the low power
    /// cores into LLC @lp_llc, which is 0, the LLC of the L3, when the id
    /// of their L2 matches that of the L3.
    fn hybrid_topo(lp_llc: usize) -> Topology {
        let mut cores = vec![
            mk_core(0, &[0, 1], 0, 0, 0, 0),
            mk_core(1, &[2, 3], 0, 0, 0, 1),
        ];
        cores.extend((2..10).map(|id| mk_core(id, &[id + 2], 0, 0, 0, 2 + (id as isize - 2) / 4)));
        let lp = vec![
            mk_core(10, &[12], lp_llc, 0, 0, 4),
            mk_core(11, &[13], lp_llc, 0, 0, 4),
        ];
        if lp_llc == 0 {
            cores.extend(lp);
            mk_topo(vec![(0, vec![mk_llc(0, cores, 0)])])
        } else {
            mk_topo(vec![(0, vec![mk_llc(0, cores, 0), mk_llc(lp_llc, lp, 0)])])
        }
    }

    fn hybrid_caches() -> BTreeMap<usize, CpuCaches> {
        let mut sizes = caches(&(0..12).collect::<Vec<_>>(), 12288);
        sizes.extend(caches(&[12, 13], 0));
        sizes
    }

    #[test]
    fn cpus_without_an_l3_join_the_l3() {
        for lp_llc in [1, 0] {
            let tables =
                BpfTopology::new(&Host::new(hybrid_topo(lp_llc), hybrid_caches())).unwrap();
            assert_eq!(tables.nr_llcs, 1);
            assert_eq!(tables.llc_kb, vec![12288]);
            assert_eq!(tables.llc_node, vec![0]);
            assert_eq!(llc_cpus(&tables), vec![(0..14).collect::<Vec<_>>()]);
        }
    }

    #[test]
    fn an_l3_of_unknown_size_counts_as_missing() {
        // The low power cores list an L3 whose size is unknown.
        let mut sizes = hybrid_caches();
        for cpu in [12, 13] {
            sizes.insert(cpu, CpuCaches::new([32, 32, 512, 0], 3));
        }
        let tables = BpfTopology::new(&Host::new(hybrid_topo(1), sizes)).unwrap();
        assert_eq!(tables.nr_llcs, 1);
        assert_eq!(llc_cpus(&tables), vec![(0..14).collect::<Vec<_>>()]);

        // Without a known L3 anywhere, every LLC is kept.
        let unknown = (0..14)
            .map(|cpu| (cpu, CpuCaches::new([32, 32, 512, 0], 3)))
            .collect();
        assert_eq!(
            BpfTopology::new(&Host::new(hybrid_topo(1), unknown))
                .unwrap()
                .nr_llcs,
            2
        );
    }

    #[test]
    fn llcs_without_an_l3_anywhere_are_kept() {
        // Unknown cache levels, then an L2 for every CPU, as on ARM parts
        // whose clusters share no more than an L2.
        let mut sizes = BTreeMap::new();
        for _ in 0..2 {
            let tables = BpfTopology::new(&Host::new(hybrid_topo(1), sizes)).unwrap();
            assert_eq!(tables.nr_llcs, 2);
            assert_eq!(tables.cpu_llc.get(&12), Some(&1));
            assert_eq!(tables.cpu_llc.get(&11), Some(&0));
            assert_eq!(tables.llc_kb, vec![0, 0]);
            sizes = caches(&(0..14).collect::<Vec<_>>(), 0);
        }
    }

    #[test]
    fn cpus_without_an_l3_pick_the_largest_l3_of_their_node() {
        // Node 0 has a two CPU L3 and a four CPU L3, node 1 a CPU without
        // one and no L3 at all, so only CPU 6 of node 0 moves.
        let topo = mk_topo(vec![
            (
                0,
                vec![
                    smt_llc(3, 0, 1, 0),
                    smt_llc(5, 1, 2, 0),
                    mk_llc(7, vec![mk_core(3, &[6], 7, 0, 0, -1)], 0),
                ],
            ),
            (1, vec![mk_llc(9, vec![mk_core(4, &[8], 9, 1, 0, -1)], 1)]),
        ]);
        let mut sizes = caches(&[0, 1, 2, 3, 4, 5], 8192);
        sizes.extend(caches(&[6, 8], 0));
        let tables = BpfTopology::new(&Host::new(topo, sizes)).unwrap();
        assert_eq!(tables.nr_llcs, 3);
        assert_eq!(
            llc_cpus(&tables),
            vec![vec![0, 1], vec![2, 3, 4, 5, 6], vec![8]]
        );
        assert_eq!(tables.llc_node, vec![0, 0, 1]);
        assert_eq!(tables.llc_kb, vec![8192, 8192, 0]);
    }

    #[test]
    fn bpf_tables_drop_groups_over_the_limit() {
        let tables = BpfTopology::new(&host(large_topo())).unwrap();
        assert_eq!(tables.nr_llcs, 1);
        assert_eq!(tables.nr_groups, 0);
        assert!(tables.cpu_group.is_empty());
        assert_eq!(tables.cpu_llc.len(), 542);
        assert_eq!(tables.llc_kb, vec![0]);
    }

    #[test]
    fn summary_names_the_shape() {
        assert_eq!(
            host(single_host_topo()).summary(),
            "4 CPUs, 1 package, 1 node, 1 LLC, 2 core groups, SMT on"
        );
        assert_eq!(
            host(multi_package_topo()).summary(),
            "4 CPUs, 2 packages, 2 nodes, 2 LLCs, 2 core groups, SMT off"
        );
    }

    #[test]
    fn tree_lists_every_level() {
        let (lines, total) = host(single_host_topo()).tree_lines(usize::MAX);
        assert_eq!(total, 10);
        assert_eq!(
            lines,
            vec![
                "Machine",
                "  Package L0 P0",
                "    Node L0 P0",
                "      L3 L0 P0",
                "        Core+L2 L0 P0 cluster C0",
                "          PU L0 P0",
                "          PU L1 P1",
                "        Core+L2 L1 P1 cluster C1",
                "          PU L2 P2",
                "          PU L3 P3",
            ]
        );

        let (lines, _) = host(multi_package_topo()).tree_lines(usize::MAX);
        assert_eq!(lines[1], "  Package L0 P2");
        assert_eq!(lines[8], "  Package L1 P5");
        assert_eq!(lines[10], "      L3 L1 P1");
        assert!(lines.iter().all(|l| !l.contains("cluster")));
    }

    #[test]
    fn tree_cluster_suffix_needs_a_known_id() {
        let (lines, _) = host(two_core_topo(7, -1)).tree_lines(usize::MAX);
        assert_eq!(lines[4], "        Core+L2 L0 P0 cluster C7");
        assert_eq!(lines[6], "        Core+L2 L1 P1");
    }

    #[test]
    fn tree_is_capped() {
        let host = host(large_topo());
        let (full, total) = host.tree_lines(usize::MAX);
        assert_eq!(total, 1088);
        assert_eq!(full.len(), 1088);

        for limit in [0, 1, 64] {
            let (capped, total) = host.tree_lines(limit);
            assert_eq!(total, 1088);
            assert_eq!(capped, full[..limit]);
        }
    }

    #[test]
    fn per_core_lines_show_cache_sizes() {
        let sized = Host::new(single_host_topo(), caches(&[0, 1, 2, 3], 16384));
        let (lines, total) = sized.per_core_lines(usize::MAX);
        assert_eq!(total, 2);
        assert_eq!(
            lines[0],
            "Core L0 P0 cpus 0+1 LLC 0 node 0 group 0 L1d 32K L1i 32K L2 512K L3 16M"
        );

        let (missing, _) = host(single_host_topo()).per_core_lines(usize::MAX);
        assert!(missing[0].ends_with("L1d unknown L1i unknown L2 unknown L3 unknown"));
    }

    #[test]
    fn per_core_lines_are_capped() {
        let host = host(large_topo());
        for limit in [0, 1, 64, 1000] {
            let (lines, total) = host.per_core_lines(limit);
            assert_eq!(total, 542);
            assert_eq!(lines.len(), limit.min(542));
        }
    }
}
