// SPDX-License-Identifier: GPL-2.0
//! Capacity of each CPU, read from sysfs.
//!
//! Hybrid processors mix cores that differ in how much work they get done
//! in the same time, such as the performance and efficiency cores of
//! recent Intel parts or the big and little clusters of ARM systems. The
//! kernel exports what it knows as cpu_capacity, scaled so that the
//! fastest CPU has 1024. It may not know: on Intel parts with SMT, the
//! kernel keeps every CPU at 1024. The highest frequency of each CPU then
//! tells the cores apart, so it is the second source.
//!
//! CPUs whose capacities lie within an eighth of each other are taken to
//! be the same kind of core, as the few CPUs that boost higher than the
//! rest of their kind, or chips binned slightly apart, are no reason to
//! treat a machine as hybrid. Each kind gets the capacity of the fastest
//! CPU of it. A machine counts as hybrid when it has more than one kind.
//!
//! Only the online CPUs are read. The scheduler is loaded again whenever a
//! CPU comes or goes, so the capacities are read again as well.
//!
//! Copyright (c) 2026 Galih Tama <galpt@v.recipes>

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use log::info;
use scx_utils::ROOT_PREFIX;

use crate::topology::fill_per_cpu;

/// Capacity of the fastest CPU.
const CAPACITY_ONE: u32 = 1024;

/// Fraction of the capacity of the fastest CPU of a kind by which a CPU
/// may fall short and still be of that kind.
const KIND_TOLERANCE: u32 = 8;

/// Where the capacities came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// cpu_capacity, the capacity the kernel scheduler uses.
    Kernel,
    /// cpufreq/cpuinfo_max_freq, the highest frequency of each CPU.
    Frequency,
    /// Neither source tells the CPUs apart.
    None,
}

impl Source {
    fn file(self) -> Option<&'static str> {
        match self {
            Source::Kernel => Some("cpu_capacity"),
            Source::Frequency => Some("cpufreq/cpuinfo_max_freq"),
            Source::None => None,
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Source::Kernel => "cpu_capacity of the kernel",
            Source::Frequency => "highest frequency of each CPU",
            Source::None => "same capacity everywhere",
        }
    }
}

/// Capacity of each online CPU, from 1 to CAPACITY_ONE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capacities {
    cap: BTreeMap<usize, u32>,
    source: Source,
}

impl Capacities {
    /// Every CPU of @cpus at CAPACITY_ONE.
    fn symmetric(cpus: &[usize]) -> Self {
        Self {
            cap: cpus.iter().map(|cpu| (*cpu, CAPACITY_ONE)).collect(),
            source: Source::None,
        }
    }

    /// Capacities from the raw values of one source, which must hold a
    /// nonzero value for every CPU. Raw values are scaled to the largest
    /// one, then every CPU gets the capacity of the fastest CPU of its
    /// kind.
    fn from_raw(raw: &BTreeMap<usize, u64>, source: Source) -> Self {
        let max = raw.values().copied().max().unwrap_or(1).max(1);
        let mut scaled: Vec<(usize, u32)> = raw
            .iter()
            .map(|(cpu, value)| {
                let cap = (value * u64::from(CAPACITY_ONE) / max).max(1);
                (*cpu, cap as u32)
            })
            .collect();
        scaled.sort_by_key(|&(cpu, cap)| (std::cmp::Reverse(cap), cpu));

        let mut cap = BTreeMap::new();
        let mut anchor = CAPACITY_ONE;
        for (cpu, value) in scaled {
            if value < anchor - anchor / KIND_TOLERANCE {
                anchor = value;
            }
            cap.insert(cpu, anchor);
        }
        Self { cap, source }
    }

    /// More than one kind of core.
    pub fn hybrid(&self) -> bool {
        self.cap.values().any(|cap| *cap != CAPACITY_ONE)
    }

    /// Copy the capacities into a BPF table indexed by CPU id. CPUs that are
    /// not listed run at CAPACITY_ONE.
    pub fn fill(&self, slots: &mut [u32]) {
        slots.fill(CAPACITY_ONE);
        fill_per_cpu(slots, &self.cap);
    }

    /// Log the capacities and where they came from, if the CPUs differ.
    pub fn log(&self) {
        if self.hybrid() {
            info!(
                "Capacity: {}, from the {}",
                self.describe(),
                self.source.describe()
            );
        }
    }

    /// The capacities as a startup log line, such as "1024 on CPUs 0-3,
    /// 811 on CPUs 4-11".
    pub fn describe(&self) -> String {
        let mut by_cap: BTreeMap<std::cmp::Reverse<u32>, Vec<usize>> = BTreeMap::new();
        for (cpu, cap) in &self.cap {
            by_cap
                .entry(std::cmp::Reverse(*cap))
                .or_default()
                .push(*cpu);
        }
        by_cap
            .iter()
            .map(|(cap, cpus)| format!("{} on CPUs {}", cap.0, cpu_ranges(cpus)))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Sorted CPU ids as ranges, such as "0-3,8".
pub fn cpu_ranges(cpus: &[usize]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;

    while i < cpus.len() {
        let mut j = i;
        while j + 1 < cpus.len() && cpus[j + 1] == cpus[j] + 1 {
            j += 1;
        }
        out.push(if i == j {
            cpus[i].to_string()
        } else {
            format!("{}-{}", cpus[i], cpus[j])
        });
        i = j + 1;
    }
    out.join(",")
}

/// The value of @file for each of @cpus under @dir, or None unless every
/// CPU has a positive one.
fn read_source(dir: &Path, cpus: &[usize], file: &str) -> Option<BTreeMap<usize, u64>> {
    cpus.iter()
        .map(|cpu| {
            let text = fs::read_to_string(dir.join(format!("cpu{cpu}/{file}"))).ok()?;
            let value: u64 = text.trim().parse().ok()?;
            (value > 0).then_some((*cpu, value))
        })
        .collect()
}

impl Capacities {
    /// Capacities of @cpus from the CPU directories under @dir: the first
    /// source that tells the CPUs apart, or the same capacity for all of
    /// them.
    fn read_from(dir: &Path, cpus: &[usize]) -> Self {
        [Source::Kernel, Source::Frequency]
            .into_iter()
            .filter_map(|source| {
                let raw = read_source(dir, cpus, source.file()?)?;
                Some(Self::from_raw(&raw, source))
            })
            .find(Self::hybrid)
            .unwrap_or_else(|| Self::symmetric(cpus))
    }

    /// Capacities of the online @cpus.
    pub fn read(cpus: &[usize]) -> Self {
        let root = format!("{}/sys/devices/system/cpu", *ROOT_PREFIX);

        Self::read_from(Path::new(&root), cpus)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sysfs-like CPU directory where each CPU has the given capacity and
    /// highest frequency, None leaving the file out. Removed when dropped.
    struct FakeCpuDir(std::path::PathBuf);

    impl FakeCpuDir {
        fn new(name: &str, cpus: &[(Option<&str>, Option<&str>)]) -> Self {
            let dir =
                std::env::temp_dir().join(format!("scx_flow_cap_{name}_{}", std::process::id()));
            for (cpu, (cap, freq)) in cpus.iter().enumerate() {
                let path = dir.join(format!("cpu{cpu}/cpufreq"));
                fs::create_dir_all(&path).unwrap();
                if let Some(cap) = cap {
                    fs::write(
                        dir.join(format!("cpu{cpu}/cpu_capacity")),
                        format!("{cap}\n"),
                    )
                    .unwrap();
                }
                if let Some(freq) = freq {
                    fs::write(path.join("cpuinfo_max_freq"), format!("{freq}\n")).unwrap();
                }
            }
            Self(dir)
        }

        fn read(&self, nr: usize) -> Capacities {
            Capacities::read_from(&self.0, &(0..nr).collect::<Vec<_>>())
        }
    }

    impl Drop for FakeCpuDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn caps(c: &Capacities) -> Vec<u32> {
        c.cap.values().copied().collect()
    }

    #[test]
    fn kernel_capacities_come_first() {
        let dir = FakeCpuDir::new(
            "kernel",
            &[
                (Some("1024"), Some("2000000")),
                (Some("1024"), Some("2000000")),
                (Some("446"), Some("2000000")),
            ],
        );
        let c = dir.read(3);
        assert_eq!(c.source, Source::Kernel);
        assert_eq!(caps(&c), vec![1024, 1024, 446]);
        assert!(c.hybrid());
    }

    #[test]
    fn equal_kernel_capacities_fall_back_to_frequency() {
        // Two P-core threads, two E-cores and an LP E-core of a part with
        // SMT, where the kernel reports 1024 everywhere.
        let dir = FakeCpuDir::new(
            "freq",
            &[
                (Some("1024"), Some("4800000")),
                (Some("1024"), Some("4800000")),
                (Some("1024"), Some("3800000")),
                (Some("1024"), Some("3800000")),
                (Some("1024"), Some("2100000")),
            ],
        );
        let c = dir.read(5);
        assert_eq!(c.source, Source::Frequency);
        assert_eq!(caps(&c), vec![1024, 1024, 810, 810, 448]);
        assert_eq!(
            c.describe(),
            "1024 on CPUs 0-1, 810 on CPUs 2-3, 448 on CPUs 4"
        );
    }

    #[test]
    fn a_missing_kernel_value_falls_back_to_frequency() {
        let dir = FakeCpuDir::new(
            "partial",
            &[(Some("1024"), Some("3000000")), (None, Some("1500000"))],
        );
        let c = dir.read(2);
        assert_eq!(c.source, Source::Frequency);
        assert_eq!(caps(&c), vec![1024, 512]);
    }

    #[test]
    fn missing_or_broken_files_mean_symmetric() {
        let dir = FakeCpuDir::new(
            "missing",
            &[
                (None, Some("3000000")),
                (Some("x"), None),
                (Some("0"), Some("0")),
            ],
        );
        let c = dir.read(3);
        assert_eq!(c.source, Source::None);
        assert_eq!(caps(&c), vec![1024; 3]);
        assert!(!c.hybrid());

        let gone = Capacities::read_from(Path::new("/nonexistent/scx_flow"), &[0, 1]);
        assert_eq!(gone, Capacities::symmetric(&[0, 1]));
    }

    #[test]
    fn small_differences_are_one_kind() {
        // Two favoured cores that boost 5% higher than the others.
        let dir = FakeCpuDir::new(
            "binning",
            &[
                (Some("1024"), Some("5300000")),
                (Some("1024"), Some("5000000")),
                (Some("1024"), Some("4800000")),
            ],
        );
        let c = dir.read(3);
        assert!(!c.hybrid());
        assert_eq!(c.source, Source::None);
    }

    #[test]
    fn kinds_follow_the_fastest_of_each() {
        let raw = BTreeMap::from([(0, 1000), (1, 950), (2, 850), (3, 760), (4, 300), (5, 290)]);
        let c = Capacities::from_raw(&raw, Source::Kernel);
        // 850 is more than an eighth below 1000 and starts a kind, 760 is
        // within an eighth of 850, and so is 290 of 300.
        assert_eq!(caps(&c), vec![1024, 1024, 870, 870, 307, 307]);
    }

    #[test]
    fn more_than_two_kinds_and_sparse_cpus() {
        let raw = BTreeMap::from([(1, 3_000_000), (4, 2_000_000), (9, 1_000_000)]);
        let c = Capacities::from_raw(&raw, Source::Frequency);
        assert_eq!(c.cap, BTreeMap::from([(1, 1024), (4, 682), (9, 341)]));
        assert_eq!(c.describe(), "1024 on CPUs 1, 682 on CPUs 4, 341 on CPUs 9");
    }

    #[test]
    fn ranges_are_compact() {
        assert_eq!(cpu_ranges(&[0, 1, 2, 3, 8, 10, 11]), "0-3,8,10-11");
        assert_eq!(cpu_ranges(&[]), "");
    }
}
