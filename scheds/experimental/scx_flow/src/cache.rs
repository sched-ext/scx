// SPDX-License-Identifier: GPL-2.0
//! Cache sizes of each CPU, read from sysfs.
//!
//! scx_utils reports which CPUs share a cache but folds the sizes into a
//! single per-CPU share, so the size of every level comes from the cache
//! directories the kernel exports for each CPU. They also tell how many
//! cache levels each CPU has, see topology.rs. The directories are looked
//! up under the same root as the rest of the topology.
//!
//! Copyright (c) 2026 Galih Tama <galpt@v.recipes>

use std::fs;
use std::path::Path;

use scx_utils::ROOT_PREFIX;

/// Cache sizes seen by one CPU, in kibibytes. Zero means unknown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuCaches {
    l1d_kb: u32,
    l1i_kb: u32,
    l2_kb: u32,
    l3_kb: u32,
    /// Highest cache level the kernel lists for the CPU, whether or not its
    /// size is known. Zero when it lists none.
    top_level: u32,
}

/// Size as sysfs prints it, such as "512K" or "16M", in kibibytes.
fn parse_size_kb(text: &str) -> Option<u32> {
    let text = text.trim();
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let value: u64 = text[..digits].parse().ok()?;
    let kb = match &text[digits..] {
        "K" => value,
        "M" => value * 1024,
        "G" => value * 1024 * 1024,
        "" => value.div_ceil(1024),
        _ => return None,
    };
    u32::try_from(kb).ok()
}

/// Size of a cache in kibibytes, as K or as M when it is a whole number of
/// mebibytes.
pub fn format_kb(kb: u32) -> String {
    if kb == 0 {
        String::from("unknown")
    } else if kb.is_multiple_of(1024) {
        format!("{}M", kb / 1024)
    } else {
        format!("{kb}K")
    }
}

impl CpuCaches {
    /// The cache sizes of @cpu.
    pub fn read(cpu: usize) -> Self {
        let root = format!("{}/sys/devices/system/cpu", *ROOT_PREFIX);

        Self::read_dir(&Path::new(&root).join(format!("cpu{cpu}/cache")))
    }

    /// Read the cache sizes from one CPU's sysfs cache directory.
    fn read_dir(dir: &Path) -> Self {
        let mut caches = Self::default();
        let Ok(entries) = fs::read_dir(dir) else {
            return caches;
        };

        for entry in entries.flatten() {
            if !entry.file_name().to_string_lossy().starts_with("index") {
                continue;
            }
            let read = |name: &str| fs::read_to_string(entry.path().join(name)).ok();
            let Some(level) = read("level") else {
                continue;
            };
            if let Ok(n) = level.trim().parse::<u32>() {
                caches.top_level = caches.top_level.max(n);
            }
            let (Some(kind), Some(kb)) =
                (read("type"), read("size").and_then(|s| parse_size_kb(&s)))
            else {
                continue;
            };
            match (level.trim(), kind.trim()) {
                ("1", "Data") => caches.l1d_kb = kb,
                ("1", "Instruction") => caches.l1i_kb = kb,
                ("2", _) => caches.l2_kb = kb,
                ("3", _) => caches.l3_kb = kb,
                _ => {}
            }
        }
        caches
    }

    /// Size of the L3 in kibibytes, zero if unknown.
    pub fn l3_kb(&self) -> u32 {
        self.l3_kb
    }

    /// Highest cache level the kernel lists for the CPU, zero if none.
    pub fn top_level(&self) -> u32 {
        self.top_level
    }

    /// The kernel lists an L3 for the CPU and knows its size.
    pub fn has_l3(&self) -> bool {
        self.top_level >= 3 && self.l3_kb > 0
    }

    /// The sizes of L1d, L1i, L2 and L3 as text, see format_kb().
    pub fn describe_sizes(&self) -> [String; 4] {
        [self.l1d_kb, self.l1i_kb, self.l2_kb, self.l3_kb].map(format_kb)
    }

    /// Caches with the given sizes and top level, for the tests.
    #[cfg(test)]
    pub fn new(sizes: [u32; 4], top_level: u32) -> Self {
        let [l1d_kb, l1i_kb, l2_kb, l3_kb] = sizes;

        Self {
            l1d_kb,
            l1i_kb,
            l2_kb,
            l3_kb,
            top_level,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sysfs-like cache directory with the given (level, type, size)
    /// entries, removed again when dropped.
    struct FakeCacheDir(std::path::PathBuf);

    impl FakeCacheDir {
        fn new(name: &str, entries: &[(&str, &str, &str)]) -> Self {
            let dir = std::env::temp_dir().join(format!("scx_flow_{name}_{}", std::process::id()));
            for (i, (level, kind, size)) in entries.iter().enumerate() {
                let index = dir.join(format!("index{i}"));
                fs::create_dir_all(&index).unwrap();
                fs::write(index.join("level"), format!("{level}\n")).unwrap();
                fs::write(index.join("type"), format!("{kind}\n")).unwrap();
                fs::write(index.join("size"), format!("{size}\n")).unwrap();
            }
            Self(dir)
        }
    }

    impl Drop for FakeCacheDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sizes_parse_with_units() {
        assert_eq!(parse_size_kb("32K"), Some(32));
        assert_eq!(parse_size_kb("16384K\n"), Some(16384));
        assert_eq!(parse_size_kb("96M"), Some(98304));
        assert_eq!(parse_size_kb("1G"), Some(1048576));
        assert_eq!(parse_size_kb("1025"), Some(2));
        assert_eq!(parse_size_kb("1.5M"), None);
        assert_eq!(parse_size_kb("K"), None);
        assert_eq!(parse_size_kb(""), None);
    }

    #[test]
    fn levels_are_told_apart() {
        let dir = FakeCacheDir::new(
            "levels",
            &[
                ("1", "Data", "48K"),
                ("1", "Instruction", "32K"),
                ("2", "Unified", "1024K"),
                ("3", "Unified", "98304K"),
            ],
        );
        assert_eq!(
            CpuCaches::read_dir(&dir.0),
            CpuCaches::new([48, 32, 1024, 98304], 3)
        );
    }

    #[test]
    fn levels_count_without_a_size() {
        let dir = FakeCacheDir::new(
            "l3_nosize",
            &[("2", "Unified", "2048K"), ("3", "Unified", "unknown")],
        );
        let caches = CpuCaches::read_dir(&dir.0);
        assert_eq!(caches.top_level(), 3);
        assert_eq!(caches.l3_kb(), 0);
        assert!(!caches.has_l3());

        let dir = FakeCacheDir::new("no_l3", &[("1", "Data", "48K"), ("2", "Unified", "2M")]);
        assert_eq!(CpuCaches::read_dir(&dir.0).top_level(), 2);
    }

    #[test]
    fn missing_or_broken_entries_read_as_unknown() {
        let dir = FakeCacheDir::new(
            "broken",
            &[("2", "Unified", "lots"), ("3", "Unified", "8M")],
        );
        assert_eq!(
            CpuCaches::read_dir(&dir.0),
            CpuCaches::new([0, 0, 0, 8192], 3)
        );
        assert_eq!(
            CpuCaches::read_dir(Path::new("/nonexistent/scx_flow")),
            CpuCaches::default()
        );
    }

    #[test]
    fn cache_sizes_use_k_and_m() {
        assert_eq!(format_kb(0), "unknown");
        assert_eq!(format_kb(48), "48K");
        assert_eq!(format_kb(1536), "1536K");
        assert_eq!(format_kb(1024), "1M");
        assert_eq!(format_kb(98304), "96M");
    }

    #[test]
    fn sizes_are_described_in_order() {
        let caches = CpuCaches::new([48, 32, 1024, 98304], 3);
        assert_eq!(caches.describe_sizes(), ["48K", "32K", "1M", "96M"]);
        assert_eq!(
            CpuCaches::default().describe_sizes(),
            ["unknown", "unknown", "unknown", "unknown"]
        );
    }
}
