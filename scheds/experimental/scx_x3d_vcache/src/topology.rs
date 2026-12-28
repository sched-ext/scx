use anyhow::{Context, Result, ensure};
use std::{cmp::Reverse, collections::BTreeMap, fs, path::Path};

pub const MAX_PHYS_PER_CCD: usize = 16;

#[derive(Debug, PartialEq)]
pub struct Topology {
    pub online: u64,
    pub ccd0: u64,
    pub ccd1: u64,
    pub physical: u64,
    pub ccd0_phys_order: [u8; MAX_PHYS_PER_CCD],
    pub ccd0_phys_cnt: u32,
    pub ccd1_phys_order: [u8; MAX_PHYS_PER_CCD],
    pub ccd1_phys_cnt: u32,
}

pub fn cpus(mut mask: u64) -> impl Iterator<Item = u32> {
    std::iter::from_fn(move || {
        if mask == 0 {
            return None;
        }
        let cpu = mask.trailing_zeros();
        mask &= mask - 1;
        Some(cpu)
    })
}

fn cpu_list(input: &str) -> Result<u64> {
    fn id(s: &str) -> Result<u32> {
        ensure!(
            s.bytes().all(|c| c.is_ascii_digit()),
            "invalid CPU ID {s:?}"
        );
        let cpu = s.parse()?;
        ensure!(cpu < u64::BITS, "CPU ID {cpu} exceeds 63");
        Ok(cpu)
    }

    let mut mask = 0;
    for range in input.trim().split(',') {
        let (first, last) = match range.split_once('-') {
            Some((a, b)) => (id(a)?, id(b)?),
            None => {
                let cpu = id(range)?;
                (cpu, cpu)
            }
        };
        ensure!(first <= last, "descending CPU range {range}");
        for cpu in first..=last {
            let bit = 1u64 << cpu;
            ensure!(mask & bit == 0, "duplicate CPU {cpu}");
            mask |= bit;
        }
    }
    Ok(mask)
}

fn cache_kib(input: &str) -> Result<u64> {
    let input = input.trim();
    let (number, factor) = match input.as_bytes().last() {
        Some(b'K' | b'k') => (&input[..input.len() - 1], 1),
        Some(b'M' | b'm') => (&input[..input.len() - 1], 1024),
        _ => anyhow::bail!("expected cache size in K or M, got {input:?}"),
    };
    let size = number
        .parse::<u64>()?
        .checked_mul(factor)
        .context("cache size overflow")?;
    ensure!(size > 0, "zero L3 size");
    Ok(size)
}

struct Cpu {
    shared: u64,
    kib: u64,
    siblings: u64,
    prefcore_rank: u32,
}

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("read {}", path.display()))
}

fn read_cpu(root: &Path, cpu: u32) -> Result<Cpu> {
    let path = root.join(format!("cpu{cpu}"));
    let l3 = path.join("cache/index3");
    ensure!(read(&l3.join("level"))?.trim() == "3", "index3 is not L3");
    let prefcore_rank = fs::read_to_string(path.join("cpufreq/amd_pstate_prefcore_ranking"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    Ok(Cpu {
        shared: cpu_list(&read(&l3.join("shared_cpu_list"))?)?,
        kib: cache_kib(&read(&l3.join("size"))?)?,
        siblings: cpu_list(&read(&path.join("topology/thread_siblings_list"))?)?,
        prefcore_rank,
    })
}

fn build_phys_order(ccd_phys_mask: u64, ranks: &[u32; 64]) -> ([u8; MAX_PHYS_PER_CCD], u32) {
    let mut list: Vec<u32> = cpus(ccd_phys_mask).collect();
    list.sort_by_key(|&cpu| (Reverse(ranks[cpu as usize]), cpu));
    let mut order = [0u8; MAX_PHYS_PER_CCD];
    let cnt = list.len().min(MAX_PHYS_PER_CCD);
    for (slot, &cpu) in order.iter_mut().zip(list.iter().take(cnt)) {
        *slot = cpu as u8;
    }
    (order, cnt as u32)
}

impl Topology {
    pub fn discover(root: &Path) -> Result<Self> {
        let online = cpu_list(&read(&root.join("online"))?)?;
        let possible = cpu_list(&read(&root.join("possible"))?)?;
        Self::validate(online, possible, |cpu| read_cpu(root, cpu))
    }

    // Sparse CPU IDs are valid. Count and exclusive upper bound differ in that case.
    pub fn cpu_limit(&self) -> u32 {
        u64::BITS - self.online.leading_zeros()
    }

    fn validate(
        online: u64,
        possible: u64,
        mut read_cpu: impl FnMut(u32) -> Result<Cpu>,
    ) -> Result<Self> {
        ensure!(
            online != 0 && online == possible,
            "require all possible CPUs online (online={online:#x}, possible={possible:#x})"
        );
        let mut caches = BTreeMap::new();
        let mut siblings = [0; u64::BITS as usize];
        let mut ranks = [0u32; u64::BITS as usize];
        let mut physical = 0;
        for cpu in cpus(online) {
            let Cpu {
                shared,
                kib,
                siblings: threads,
                prefcore_rank,
            } = read_cpu(cpu).with_context(|| format!("cpu{cpu}"))?;
            let bit = 1u64 << cpu;
            ensure!(
                shared & bit != 0 && shared & !online == 0,
                "cpu{cpu} has invalid shared L3 mask {shared:#x}"
            );
            ensure!(
                threads & bit != 0 && threads & !shared == 0,
                "cpu{cpu} has invalid sibling mask {threads:#x}"
            );
            ensure!(
                *caches.entry(shared).or_insert(kib) == kib,
                "inconsistent L3 size on cpu{cpu}"
            );
            siblings[cpu as usize] = threads;
            ranks[cpu as usize] = prefcore_rank;
            if threads.trailing_zeros() == cpu {
                physical |= bit;
            }
        }
        for cpu in cpus(online) {
            let threads = siblings[cpu as usize];
            ensure!(
                cpus(threads).all(|other| siblings[other as usize] == threads),
                "asymmetric thread siblings on cpu{cpu}"
            );
        }
        ensure!(
            caches.len() == 2,
            "expected two L3 domains, found {}",
            caches.len()
        );
        let (a, a_kib) = caches.pop_first().unwrap();
        let (b, b_kib) = caches.pop_first().unwrap();
        ensure!(
            a & b == 0 && a | b == online,
            "L3 domains must partition online CPUs"
        );
        ensure!(a_kib != b_kib, "expected asymmetric L3 sizes");
        let (ccd0, ccd1) = if a_kib > b_kib { (a, b) } else { (b, a) };
        let (ccd0_phys_order, ccd0_phys_cnt) = build_phys_order(ccd0 & physical, &ranks);
        let (ccd1_phys_order, ccd1_phys_cnt) = build_phys_order(ccd1 & physical, &ranks);
        Ok(Self {
            online,
            ccd0,
            ccd1,
            physical,
            ccd0_phys_order,
            ccd0_phys_cnt,
            ccd1_phys_order,
            ccd1_phys_cnt,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_lists_cover_sparse_and_full_masks() {
        assert_eq!(
            cpus(cpu_list("0-2,8,31-32,63\n").unwrap()).collect::<Vec<_>>(),
            [0, 1, 2, 8, 31, 32, 63]
        );
        assert_eq!(cpu_list("0-63").unwrap(), u64::MAX);
    }

    #[test]
    fn invalid_cpu_lists_never_parse_as_a_prefix() {
        for input in [
            "", "3-1", "0-64", "64", "0,1,", "0-2,2", "0,,2", "1-2-3", "-1", "3x", "1-",
        ] {
            assert!(cpu_list(input).is_err(), "{input}");
        }
    }

    #[test]
    fn cache_sizes_require_known_units() {
        assert_eq!(cache_kib("96M\n").unwrap(), 98304);
        assert_eq!(cache_kib("32768K").unwrap(), 32768);
        for s in ["0K", "M", "64G", "1234", "96MM"] {
            assert!(cache_kib(s).is_err(), "{s}");
        }
    }

    fn layout(cpu: u32) -> Cpu {
        let (shared, kib) = if cpu.is_multiple_of(2) {
            (5, 32768)
        } else {
            (10, 98304)
        };
        Cpu {
            shared,
            kib,
            siblings: shared,
            prefcore_rank: 0,
        }
    }

    #[test]
    fn discover_requires_level_three_on_every_cpu() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let root = dir.path();
        fs::write(root.join("online"), "0,3\n").unwrap();
        fs::write(root.join("possible"), "0,3\n").unwrap();
        for (cpu, size) in [("0", "32M"), ("3", "98304K")] {
            let path = root.join(format!("cpu{cpu}"));
            let cache = path.join("cache/index3");
            fs::create_dir_all(&cache).unwrap();
            fs::create_dir(path.join("topology")).unwrap();
            fs::write(cache.join("level"), "3\n").unwrap();
            fs::write(cache.join("size"), size).unwrap();
            fs::write(cache.join("shared_cpu_list"), cpu).unwrap();
            fs::write(path.join("topology/thread_siblings_list"), cpu).unwrap();
        }
        let topo = Topology::discover(root).unwrap();
        assert_eq!(
            (topo.ccd0, topo.ccd1, topo.physical, topo.cpu_limit()),
            (8, 1, 9, 4)
        );
        fs::write(root.join("cpu3/cache/index3/level"), "2\n").unwrap();
        assert!(Topology::discover(root).is_err());
    }

    #[test]
    fn larger_cache_can_be_second_and_ids_can_have_holes() {
        let high = 1u64 << 63;
        let mask = high | 5;
        let t = Topology::validate(mask, mask, |cpu| {
            Ok(match cpu {
                0 | 2 => layout(cpu),
                63 => Cpu {
                    shared: high,
                    kib: 98304,
                    siblings: high,
                    prefcore_rank: 0,
                },
                _ => panic!("looked up absent CPU {cpu}"),
            })
        })
        .unwrap();
        assert_eq!(
            t,
            Topology {
                online: mask,
                ccd0: high,
                ccd1: 5,
                physical: high | 1,
                ccd0_phys_order: [63, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                ccd0_phys_cnt: 1,
                ccd1_phys_order: [0; MAX_PHYS_PER_CCD],
                ccd1_phys_cnt: 1,
            }
        );
        assert_eq!(t.cpu_limit(), 64);
    }

    #[test]
    fn dual_ccd_with_32_threads() {
        let t = Topology::validate(0xffff_ffff, 0xffff_ffff, |cpu| {
            let (shared, kib) = if cpu % 16 < 8 {
                (0x00ff_00ff, 98304)
            } else {
                (0xff00_ff00, 32768)
            };
            Ok(Cpu {
                shared,
                kib,
                siblings: 0x10001u64 << (cpu % 16),
                prefcore_rank: match cpu {
                    3 => 200,
                    1 => 190,
                    10 => 220,
                    _ => 150,
                },
            })
        })
        .unwrap();
        assert_eq!(
            (t.ccd0, t.ccd1, t.physical, t.cpu_limit()),
            (0x00ff_00ff, 0xff00_ff00, 0xffff, 32)
        );
        assert_eq!(t.ccd0_phys_cnt, 8);
        assert_eq!(&t.ccd0_phys_order[..3], &[3, 1, 0]);
        assert_eq!(t.ccd1_phys_cnt, 8);
        assert_eq!(&t.ccd1_phys_order[..2], &[10, 8]);
    }

    #[test]
    fn missing_or_offline_cpus_stop_discovery() {
        for (online, possible) in [(0, 0), (3, 15)] {
            assert!(Topology::validate(online, possible, |_| unreachable!()).is_err());
        }
    }

    fn reject(change: impl Fn(u32, &mut Cpu)) {
        assert!(
            Topology::validate(15, 15, |cpu| {
                let mut row = layout(cpu);
                change(cpu, &mut row);
                Ok(row)
            })
            .is_err()
        );
    }

    #[test]
    fn invalid_l3_domains_are_rejected() {
        reject(|_, r| r.kib = 32768);
        reject(|cpu, r| {
            if cpu == 0 {
                r.kib = 1
            }
        });
        reject(|_, r| r.shared = 15);
        reject(|cpu, r| {
            if cpu.is_multiple_of(2) {
                r.shared |= 2
            }
        });
        reject(|cpu, r| {
            if cpu == 3 {
                r.shared = 8;
                r.siblings = 8;
            }
        });
        reject(|_, r| r.shared |= 16);
        reject(|cpu, r| {
            if cpu == 0 {
                r.shared = 4
            }
        });
    }

    #[test]
    fn siblings_must_agree_and_share_l3() {
        reject(|cpu, r| {
            if cpu == 0 {
                r.siblings = 1
            }
        });
        reject(|_, r| r.siblings = 15);
        reject(|cpu, r| {
            if cpu == 0 {
                r.siblings = 4
            }
        });
    }
}
