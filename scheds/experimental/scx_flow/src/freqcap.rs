// SPDX-License-Identifier: GPL-2.0
//! An optional cap on the highest CPU clock, for laptops that run hot.
//!
//! A game can keep every core near its top clock until the CPU gets hot
//! enough for the firmware to throttle it. A lower cap keeps the temperature
//! down at nearly the same frame rate. With --max-freq or --max-freq-percent
//! the cpufreq limit scaling_max_freq of every CPU that has one is lowered
//! while the scheduler runs. Boost, the governor, the EPP and the power
//! profile are not touched.
//!
//! CPUs may differ in their highest clock, as on a mix of fast and slow
//! cores. Each CPU gets its own target, and a CPU that is at or below it is
//! left alone.
//!
//! The old limits are written back when the scheduler stops or restarts, and
//! when the process panics. They are also saved in a file under /run, so that
//! the next start, or --restore-freq, writes them back after a run that was
//! killed. /run is emptied at boot, and so is the cap. The file also names
//! the process that made the cap, and a file whose owner still runs is left
//! alone, so a second scx_flow cannot lift the cap of the first.
//!
//! Every write is also logged. The first cap logs a summary and then one
//! "Frequency:" line per CPU, or per run of neighbouring CPUs with the same
//! result, as the topology does. A cap that is applied again after a restart
//! logs one line. The old limits going back at exit, and --restore-freq,
//! log the same kind of lines. The lines come from the results of the
//! writes, so the sysfs files are not read again for them.
//!
//! Copyright (c) 2026 Galih Tama <galpt@v.recipes>

use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;

use anyhow::Result;
use anyhow::bail;
use log::info;
use log::warn;

use crate::capacity::cpu_ranges;
use crate::loglines::LOG_LINES;
use crate::loglines::count;
use crate::loglines::log_lines;
use crate::owner;

/// The pid of the owner on the first line, then the limits that were
/// replaced, one "path value" line each. A file that is still there means the
/// old limits are not back in place.
const SAVED_CLOCKS: &str = "/run/scx_flow/freqcap";

const CPU_DIR: &str = "/sys/devices/system/cpu";

/// The limit file that is written, below cpuN/cpufreq.
const LIMIT_FILE: &str = "scaling_max_freq";

/// A CPU with cpufreq, and the clocks it can run at in kHz.
struct Cpu {
    id: usize,
    limit: PathBuf,
    min: u64,
    max: u64,
}

fn read_khz(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// The CPUs in @cpu_dir that have cpufreq, in CPU order. A CPU that is
/// offline has none.
fn cpus(cpu_dir: &Path) -> Vec<Cpu> {
    let Ok(entries) = fs::read_dir(cpu_dir) else {
        return Vec::new();
    };
    let mut cpus: Vec<Cpu> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let id = name.to_str()?.strip_prefix("cpu")?.parse().ok()?;
            let dir = e.path().join("cpufreq");
            let cpu = Cpu {
                id,
                limit: dir.join(LIMIT_FILE),
                min: read_khz(&dir.join("cpuinfo_min_freq"))?,
                max: read_khz(&dir.join("cpuinfo_max_freq"))?,
            };
            cpu.limit.exists().then_some(cpu)
        })
        .collect();
    cpus.sort_by_key(|cpu| cpu.id);
    cpus
}

/// The digits of @text as a number, if @text is nothing else. A sign, a
/// space, a decimal point and a unit such as MHz or % all make it None. A
/// number that does not fit in a u32 is an error.
fn whole_number(text: &str) -> Option<Result<u32, ()>> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(text.parse().map_err(|_| ()))
}

/// Parse the value of --max-freq, a whole number of MHz above 0. Whether
/// the CPUs can run at it is checked later, against their own clocks.
pub fn parse_mhz(text: &str) -> Result<u32, String> {
    match whole_number(text) {
        Some(Ok(mhz)) if mhz > 0 => Ok(mhz),
        Some(Ok(_)) => Err(format!("--max-freq must be above 0, got '{text}'")),
        Some(Err(())) => Err(format!("--max-freq is too large, got '{text}'")),
        None => Err(format!(
            "--max-freq takes a whole number of MHz, such as 3600, got '{text}'"
        )),
    }
}

/// Parse the value of --max-freq-percent, a whole number from 1 to 99.
pub fn parse_percent(text: &str) -> Result<u8, String> {
    match whole_number(text) {
        Some(Ok(pct @ 1..=99)) => Ok(pct as u8),
        _ => Err(format!(
            "--max-freq-percent takes a whole number from 1 to 99, got '{text}'"
        )),
    }
}

/// What the cap asks for.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cap {
    /// The same clock for every CPU, in MHz, but not above what the CPU
    /// can run at.
    Mhz(u32),
    /// A share of the highest clock of each CPU, from 1 to 99.
    Percent(u8),
}

impl Cap {
    /// The limit in kHz that @cpu gets.
    fn target(self, cpu: &Cpu) -> u64 {
        match self {
            Self::Mhz(mhz) => (u64::from(mhz) * 1000).min(cpu.max),
            Self::Percent(pct) => (cpu.max * u64::from(pct) / 100).max(cpu.min),
        }
    }

    /// Fail unless the cap does something on the CPUs in @cpu_dir. A clock
    /// above every CPU's maximum would change nothing, and one below the
    /// minimum of some CPU is a clock that it cannot run at.
    fn check_range(self, cpu_dir: &Path) -> Result<()> {
        let cpus = cpus(cpu_dir);
        let (Some(low), Some(high)) = (
            cpus.iter().map(|c| c.min).max(),
            cpus.iter().map(|c| c.max).max(),
        ) else {
            bail!("no CPU has cpufreq, so there is no clock to cap");
        };
        if let Self::Mhz(mhz) = self {
            let khz = u64::from(mhz) * 1000;
            if khz < low || khz > high {
                bail!(
                    "--max-freq {mhz} is outside the {}..{} MHz range of the CPUs",
                    low.div_ceil(1000),
                    high / 1000
                );
            }
        }
        Ok(())
    }

    /// The clock that the CPUs are capped at, as the summary words it.
    fn words(self) -> String {
        match self {
            Self::Mhz(mhz) => format!("{mhz} MHz"),
            Self::Percent(pct) => format!("{pct}% of their own maximum"),
        }
    }

    /// The summary for a cap that found nothing above it.
    fn nothing_words(self) -> String {
        match self {
            Self::Mhz(mhz) => format!("no CPU is above {mhz} MHz"),
            Self::Percent(pct) => format!("no CPU is above {pct}% of its own maximum"),
        }
    }
}

/// A clock in kHz as the log shows it, in whole MHz rounded to the nearest.
fn mhz(khz: u64) -> u64 {
    (khz + 500) / 1000
}

/// What happened to the limit of one CPU, in kHz.
#[derive(Clone, Debug, PartialEq)]
struct CpuResult {
    cpu: usize,
    /// The limit before.
    from: u64,
    /// The limit after. It is the same as @from for a CPU that was left
    /// alone.
    to: u64,
    /// The highest clock of the CPU, for the results of a cap, whose lines
    /// show it. A CPU that a reset left alone is at it.
    max: Option<u64>,
}

impl CpuResult {
    fn moved(&self) -> bool {
        self.from != self.to
    }

    /// The result as the log words it, after the CPU.
    fn describe(&self) -> String {
        let max = self
            .max
            .map_or_else(String::new, |max| format!(" (max {} MHz)", mhz(max)));
        match (self.moved(), self.max) {
            (true, _) => format!("{} -> {} MHz{max}", mhz(self.from), mhz(self.to)),
            (false, Some(_)) => format!("skipped, already at {} MHz{max}", mhz(self.from)),
            (false, None) => String::from("skipped, already at the maximum"),
        }
    }
}

/// The lines for @results, which are in CPU order, for at most @limit lines.
/// Neighbouring CPUs with the same result share one. Also returns the number
/// of lines.
fn result_lines(results: &[CpuResult], limit: usize) -> (Vec<String>, usize) {
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for result in results {
        let text = result.describe();
        match groups.last_mut() {
            Some((last, cpus)) if *last == text => cpus.push(result.cpu),
            _ => groups.push((text, vec![result.cpu])),
        }
    }
    let total = groups.len();
    let lines = groups
        .into_iter()
        .take(limit)
        .map(|(text, cpus)| {
            let what = if cpus.len() == 1 { "CPU" } else { "CPUs" };
            format!("{what} {} {text}", cpu_ranges(&cpus))
        })
        .collect();
    (lines, total)
}

/// The summary line for what @cap did to the CPUs.
fn capped_summary(cap: Cap, results: &[CpuResult]) -> String {
    let capped = results.iter().filter(|r| r.moved()).count();
    if capped == 0 {
        return format!("nothing to cap, {}", cap.nothing_words());
    }
    let cpus = if capped == results.len() {
        count(capped, "CPU")
    } else {
        format!("{capped} of {}", count(results.len(), "CPU"))
    };
    format!("capped {cpus} at {}", cap.words())
}

/// Log what @cap did to the CPUs, as the summary and one line per result. A
/// cap that changed nothing is the summary alone.
fn log_capped(cap: Cap, results: &[CpuResult]) {
    info!("Frequency: {}", capped_summary(cap, results));
    if results.iter().any(CpuResult::moved) {
        log_lines(
            log::Level::Info,
            "Frequency",
            result_lines(results, LOG_LINES),
        );
    }
}

/// The summary line for the limits that went up. @left_behind says that a
/// run which was killed saved them.
fn restored_summary(results: &[CpuResult], left_behind: bool) -> String {
    let restored = results.iter().filter(|r| r.moved()).count();
    if restored == 0 {
        return String::from("nothing to restore, no clock limit is lowered");
    }
    let origin = if left_behind {
        " left behind by an earlier run"
    } else {
        ""
    };
    format!("restored {}{origin}", count(restored, "CPU"))
}

/// Log the limits that went up, as the summary and one line per result. A
/// restore that changed nothing is the summary alone.
fn log_restored(results: &[CpuResult], left_behind: bool) {
    info!("Frequency: {}", restored_summary(results, left_behind));
    if results.iter().any(CpuResult::moved) {
        log_lines(
            log::Level::Info,
            "Frequency",
            result_lines(results, LOG_LINES),
        );
    }
}

/// Whether a saved line names a limit file with a clock in kHz. The line
/// with the pid does not.
fn is_saved_clock(path: &str, old: &str) -> bool {
    Path::new(path).file_name().is_some_and(|n| n == LIMIT_FILE) && old.parse::<u64>().is_ok()
}

/// The CPU that owns the limit file @path, such as 3 for
/// /sys/devices/system/cpu/cpu3/cpufreq/scaling_max_freq.
fn cpu_of(path: &str) -> Option<usize> {
    Path::new(path)
        .components()
        .find_map(|part| part.as_os_str().to_str()?.strip_prefix("cpu")?.parse().ok())
}

/// Write back the limits listed in @saved and forget the file, see
/// owner::restore(). Returns the CPUs that changed, in CPU order.
fn restore_from(saved: &Path) -> Vec<CpuResult> {
    let mut results: Vec<CpuResult> = owner::restore(saved, is_saved_clock)
        .into_iter()
        .filter_map(|back| {
            Some(CpuResult {
                cpu: cpu_of(&back.path)?,
                from: back.from.parse().ok()?,
                to: back.to.parse().ok()?,
                max: None,
            })
        })
        .collect();
    results.sort_by_key(|r| r.cpu);
    results
}

/// How long the kernel gets to apply a limit that was written, as it may do
/// so a moment after the write returns.
const SETTLE: Duration = Duration::from_millis(300);

/// Set the limit of every CPU in @cpu_dir to the highest clock that it can
/// run at, for a user who lowered it by hand and lost the old value. A limit
/// that is within the same MHz as that clock is already at it, as the kernel
/// may store a few kHz less than cpuinfo_max_freq. Returns what became of
/// each CPU in CPU order. A CPU whose limit cannot be read or written is
/// left out, as the warning names it. A limit that the kernel keeps lower is
/// reported once, as it is not an error.
fn reset_to_max(cpu_dir: &Path) -> Vec<CpuResult> {
    let mut results = Vec::new();
    let mut written = Vec::new();
    for cpu in cpus(cpu_dir) {
        let Some(old) = read_khz(&cpu.limit) else {
            continue;
        };
        if old / 1000 >= cpu.max / 1000 {
            results.push(CpuResult {
                cpu: cpu.id,
                from: old,
                to: old,
                max: None,
            });
            continue;
        }
        match fs::write(&cpu.limit, cpu.max.to_string()) {
            Ok(()) => written.push((cpu, old)),
            Err(e) => warn!(
                "failed to write {} to {}: {e}",
                cpu.max,
                cpu.limit.display()
            ),
        }
    }
    let deadline = Instant::now() + SETTLE;
    let mut kept = Vec::new();
    for (cpu, old) in &written {
        let mut now = read_khz(&cpu.limit).unwrap_or(*old);
        while now / 1000 < cpu.max / 1000 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            now = read_khz(&cpu.limit).unwrap_or(now);
        }
        results.push(CpuResult {
            cpu: cpu.id,
            from: *old,
            to: now,
            max: None,
        });
        if now / 1000 < cpu.max / 1000 {
            kept.push((cpu, now));
        }
    }
    if let Some((cpu, now)) = kept.first() {
        warn!(
            "the kernel kept {} CPUs below their maximum clock, such as {now} instead of {} kHz in {}",
            kept.len(),
            cpu.max,
            cpu.limit.display()
        );
    }
    results.sort_by_key(|r| r.cpu);
    results
}

/// Save the limits of the CPUs in @cpu_dir to @saved with the owner @pid on
/// the first line, then lower each one above its target for @cap to it. A
/// CPU that is at or below its target is left alone. Returns what became of
/// each CPU in CPU order, or None if every CPU is left alone, as @saved
/// exists and the current limits are not the old ones then, or the limits
/// cannot be saved. A CPU whose limit cannot be read or written is left out,
/// as the warning names it. Nothing is saved when no CPU is above its target.
fn cap_to(cpu_dir: &Path, saved: &Path, cap: Cap, pid: u32) -> Option<Vec<CpuResult>> {
    if saved.exists() {
        warn!(
            "{} is left from an earlier run, leaving the clocks alone",
            saved.display()
        );
        return None;
    }
    let plan: Vec<(PathBuf, CpuResult)> = cpus(cpu_dir)
        .into_iter()
        .filter_map(|cpu| {
            let old = read_khz(&cpu.limit)?;
            let result = CpuResult {
                cpu: cpu.id,
                from: old,
                to: cap.target(&cpu).min(old),
                max: Some(cpu.max),
            };
            Some((cpu.limit, result))
        })
        .collect();
    if plan.iter().all(|(_, result)| !result.moved()) {
        return Some(plan.into_iter().map(|(_, result)| result).collect());
    }
    let lowered = plan.iter().filter(|(_, result)| result.moved());
    let text = owner::saved_text(
        pid,
        lowered.map(|(path, result)| (path.display(), result.from)),
    );
    if let Err(e) = saved
        .parent()
        .map_or(Ok(()), fs::create_dir_all)
        .and_then(|()| fs::write(saved, text))
    {
        warn!(
            "failed to save the clocks to {}, leaving them alone: {e}",
            saved.display()
        );
        return None;
    }
    let mut results = Vec::new();
    for (path, result) in plan {
        if result.moved()
            && let Err(e) = fs::write(&path, result.to.to_string())
        {
            warn!("failed to write {} to {}: {e}", result.to, path.display());
            continue;
        }
        results.push(result);
    }
    Some(results)
}

/// The cap on the CPU clocks, if --max-freq or --max-freq-percent asks for
/// one. The old limits are written back when dropped.
pub struct FreqCap {
    cap: Option<Cap>,
    /// Whether limits are saved that have to be written back.
    capped: bool,
    /// Whether the cap was logged in full, so that a cap applied again after
    /// a restart is one line.
    announced: bool,
    /// What the last release wrote back, logged when dropped unless the cap
    /// was applied again.
    restored: Vec<CpuResult>,
}

impl FreqCap {
    /// Check that the cap asked for does something on these CPUs, and make
    /// a panic write the old limits back. Nothing is written yet. The two
    /// options cannot be given together.
    pub fn new(max_mhz: Option<u32>, percent: Option<u8>) -> Result<Self> {
        let cap = percent.map(Cap::Percent).or(max_mhz.map(Cap::Mhz));
        if let Some(cap) = cap {
            cap.check_range(Path::new(CPU_DIR))?;
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if Self::live_owner().is_none() {
                    restore_from(Path::new(SAVED_CLOCKS));
                }
                prev(info);
            }));
        }
        Ok(Self {
            cap,
            capped: false,
            announced: false,
            restored: Vec::new(),
        })
    }

    /// The pid of another scx_flow that runs and owns the saved clocks, if
    /// there is one. Its clocks must not be written back.
    pub fn live_owner() -> Option<u32> {
        owner::live_owner(Path::new(SAVED_CLOCKS))
    }

    /// What --restore-freq does for the clocks. Limits that a killed run left
    /// behind are written back. Without any, every limit goes up to the
    /// highest clock of its CPU, in case the user lowered one by hand. The
    /// CPUs are logged either way.
    pub fn restore_or_reset() {
        if Path::new(SAVED_CLOCKS).exists() {
            log_restored(&restore_from(Path::new(SAVED_CLOCKS)), true);
        } else {
            log_restored(&reset_to_max(Path::new(CPU_DIR)), false);
        }
    }

    /// Put the cap in place for the CPUs that are online now. The limits
    /// are saved first, unless leftovers could not be written back, so a
    /// capped value is never saved as an old one. Nothing is done while
    /// another scx_flow owns the cap. The first cap is logged in full, a
    /// later one after a restart as a single line.
    pub fn apply(&mut self) {
        if let Some(pid) = Self::live_owner() {
            info!("scx_flow with pid {pid} owns the clock cap, leaving the clocks alone");
            return;
        }
        let left_behind = restore_from(Path::new(SAVED_CLOCKS));
        if !left_behind.is_empty() {
            log_restored(&left_behind, true);
        }
        let Some(cap) = self.cap else {
            return;
        };
        let saved = Path::new(SAVED_CLOCKS);
        let Some(results) = cap_to(Path::new(CPU_DIR), saved, cap, std::process::id()) else {
            return;
        };
        // The file is there if any limit was saved, even when a write that
        // followed failed, and the saved limits go back at the release.
        self.capped = saved.exists();
        self.restored.clear();
        if !self.announced {
            log_capped(cap, &results);
            self.announced = true;
        } else if self.capped {
            info!("Frequency: cap applied again after the restart");
        }
    }

    /// Write the old limits back, as the scheduler is not running. They are
    /// logged when dropped, so that a restart does not log them.
    pub fn release(&mut self) {
        if self.capped {
            self.restored = restore_from(Path::new(SAVED_CLOCKS));
            self.capped = false;
        }
    }
}

impl Drop for FreqCap {
    fn drop(&mut self) {
        self.release();
        if !self.restored.is_empty() {
            log_restored(&self.restored, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake cpu directory with one CPU for each (min, max) clock in
    /// @layout, in kHz, whose limit is its max. One more CPU has no cpufreq.
    fn fake_mixed(name: &str, layout: &[(u64, u64)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("scx_flow_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (cpu, (min, max)) in layout.iter().enumerate() {
            let dir = root.join(format!("cpu{cpu}/cpufreq"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("cpuinfo_min_freq"), format!("{min}\n")).unwrap();
            fs::write(dir.join("cpuinfo_max_freq"), format!("{max}\n")).unwrap();
            fs::write(dir.join(LIMIT_FILE), format!("{max}\n")).unwrap();
        }
        fs::create_dir_all(root.join(format!("cpu{}", layout.len()))).unwrap();
        fs::create_dir_all(root.join("cpufreq")).unwrap();
        root
    }

    /// @cpus CPUs that all run between 1000 and 4800 MHz.
    fn fake_cpus(name: &str, cpus: usize) -> PathBuf {
        fake_mixed(name, &vec![(1000000, 4800000); cpus])
    }

    /// 8 fast CPUs up to 5000 MHz, then 8 slow ones up to 3800 MHz that
    /// cannot go below 1200 MHz.
    fn fake_hybrid(name: &str) -> PathBuf {
        let mut layout = vec![(800000, 5000000); 8];
        layout.extend([(1200000, 3800000); 8]);
        fake_mixed(name, &layout)
    }

    /// Whether @capped, the result of cap_to(), lowered any limit.
    fn lowered(capped: Option<Vec<CpuResult>>) -> bool {
        capped.is_some_and(|results| results.iter().any(CpuResult::moved))
    }

    fn limits(root: &Path, cpus: usize) -> Vec<String> {
        (0..cpus)
            .map(|cpu| {
                let path = root.join(format!("cpu{cpu}/cpufreq/{LIMIT_FILE}"));
                fs::read_to_string(path).unwrap().trim().to_string()
            })
            .collect()
    }

    #[test]
    fn saved_lines() {
        let saved = "4242\n\
                     /sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq 4787000\n\
                     /sys/devices/system/cpu/cpu1/cpufreq/scaling_max_freq n/a\n\
                     /sys/devices/system/cpu/cpu1/cpufreq/scaling_min_freq 1000\n\
                     garbage\n";
        assert_eq!(
            owner::parse_saved(saved, is_saved_clock),
            [(
                "/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq",
                "4787000"
            )]
        );
    }

    #[test]
    fn range_is_checked() {
        let root = fake_cpus("range", 2);
        assert!(Cap::Mhz(3600).check_range(&root).is_ok());
        assert!(Cap::Mhz(1000).check_range(&root).is_ok());
        assert!(Cap::Mhz(4800).check_range(&root).is_ok());
        assert!(Cap::Mhz(999).check_range(&root).is_err());
        assert!(Cap::Mhz(4801).check_range(&root).is_err());
        assert!(Cap::Mhz(3600).check_range(&root.join("none")).is_err());
        assert!(Cap::Percent(50).check_range(&root).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn range_of_mixed_cpus() {
        let root = fake_hybrid("mixed_range");
        // The fast CPUs can go up to 5000 and the slow ones not below 1200.
        assert!(Cap::Mhz(5000).check_range(&root).is_ok());
        assert!(Cap::Mhz(4000).check_range(&root).is_ok());
        assert!(Cap::Mhz(1200).check_range(&root).is_ok());
        assert!(Cap::Mhz(5001).check_range(&root).is_err());
        assert!(Cap::Mhz(1199).check_range(&root).is_err());
        let msg = Cap::Mhz(6000).check_range(&root).unwrap_err().to_string();
        assert!(msg.contains("1200..5000 MHz"), "{msg}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mhz_cap_leaves_slow_cpus_alone() {
        let root = fake_hybrid("mixed_mhz");
        let saved = root.join("run/freqcap");
        assert!(lowered(cap_to(&root, &saved, Cap::Mhz(4200), 4242)));
        let text = fs::read_to_string(&saved).unwrap();
        // Only the fast CPUs are saved, as the slow ones run at 3800.
        assert_eq!(owner::parse_saved(&text, is_saved_clock).len(), 8);
        let fast = vec!["4200000"; 8];
        let slow = vec!["3800000"; 8];
        assert_eq!(limits(&root, 16), [fast.clone(), slow.clone()].concat());
        assert_eq!(restore_from(&saved).len(), 8);
        assert_eq!(
            limits(&root, 16),
            [vec!["5000000"; 8], slow.clone()].concat()
        );

        // Below the slow maximum both kinds are capped to the same clock.
        assert!(lowered(cap_to(&root, &saved, Cap::Mhz(3000), 4242)));
        assert_eq!(limits(&root, 16), vec!["3000000"; 16]);
        assert_eq!(restore_from(&saved).len(), 16);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn percent_cap_scales_each_cpu() {
        let root = fake_hybrid("mixed_pct");
        let saved = root.join("run/freqcap");
        assert!(lowered(cap_to(&root, &saved, Cap::Percent(75), 4242)));
        // 75% of 5000 and of 3800 MHz.
        let want = [vec!["3750000"; 8], vec!["2850000"; 8]].concat();
        assert_eq!(limits(&root, 16), want);
        assert!(!lowered(cap_to(&root, &saved, Cap::Percent(50), 4242)));
        assert_eq!(limits(&root, 16), want);

        // Restoring after a percent cap writes the old limits back.
        assert_eq!(restore_from(&saved).len(), 16);
        let old = [vec!["5000000"; 8], vec!["3800000"; 8]].concat();
        assert_eq!(limits(&root, 16), old);
        assert!(!saved.exists());

        // A share that is below the minimum of a CPU is raised to it, and
        // the result is rounded down to kHz.
        assert!(lowered(cap_to(&root, &saved, Cap::Percent(10), 4242)));
        let low = [vec!["800000"; 8], vec!["1200000"; 8]].concat();
        assert_eq!(limits(&root, 16), low);
        assert_eq!(restore_from(&saved).len(), 16);
        fs::write(root.join(format!("cpu0/cpufreq/{LIMIT_FILE}")), "4999999\n").unwrap();
        fs::write(root.join("cpu0/cpufreq/cpuinfo_max_freq"), "4999999\n").unwrap();
        assert!(lowered(cap_to(&root, &saved, Cap::Percent(33), 4242)));
        assert_eq!(limits(&root, 1), ["1649999"]);
        assert_eq!(restore_from(&saved).len(), 16);
        assert_eq!(limits(&root, 1), ["4999999"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mhz_is_a_plain_integer() {
        assert_eq!(parse_mhz("3600"), Ok(3600));
        assert_eq!(parse_mhz("1"), Ok(1));
        assert_eq!(parse_mhz("4294967295"), Ok(u32::MAX));
        for bad in [
            "abc",
            "3600MHz",
            "50%",
            "3.6GHz",
            "98.5",
            "3600.0",
            "",
            "   ",
            " 3600",
            "3600 ",
            "-5",
            "+50",
            "0x10",
            "1e3",
            "\u{663}\u{666}",
        ] {
            let msg = parse_mhz(bad).unwrap_err();
            assert!(
                msg.starts_with("--max-freq takes a whole number"),
                "{bad}: {msg}"
            );
            assert!(msg.ends_with(&format!("got '{bad}'")), "{bad}: {msg}");
        }
        for bad in ["99999999999", "4294967296"] {
            assert!(parse_mhz(bad).unwrap_err().contains("too large"), "{bad}");
        }
        assert!(parse_mhz("0").unwrap_err().contains("above 0"));
        assert!(parse_mhz("000").unwrap_err().contains("above 0"));
    }

    #[test]
    fn percent_is_a_plain_integer_up_to_99() {
        assert_eq!(parse_percent("1"), Ok(1));
        assert_eq!(parse_percent("75"), Ok(75));
        assert_eq!(parse_percent("99"), Ok(99));
        for bad in [
            "abc",
            "3600MHz",
            "50%",
            "3.6GHz",
            "98.5",
            "3600.0",
            "",
            "   ",
            " 50",
            "50 ",
            "-5",
            "+50",
            "99999999999",
            "0",
            "100",
            "101",
            "256",
            "\u{665}\u{660}",
        ] {
            assert_eq!(
                parse_percent(bad).unwrap_err(),
                format!("--max-freq-percent takes a whole number from 1 to 99, got '{bad}'")
            );
        }
    }

    #[test]
    fn cap_and_restore() {
        let root = fake_cpus("cap", 3);
        let saved = root.join("run/freqcap");
        // A CPU that already runs below the cap keeps its limit.
        let low = root.join(format!("cpu1/cpufreq/{LIMIT_FILE}"));
        fs::write(&low, "2000000\n").unwrap();

        assert!(lowered(cap_to(&root, &saved, Cap::Mhz(3600), 4242)));
        assert_eq!(limits(&root, 3), ["3600000", "2000000", "3600000"]);
        // A second cap does not save the capped limits as the old ones.
        assert!(!lowered(cap_to(&root, &saved, Cap::Mhz(3000), 4242)));
        assert_eq!(limits(&root, 3), ["3600000", "2000000", "3600000"]);

        assert!(fs::read_to_string(&saved).unwrap().starts_with("4242\n"));

        assert_eq!(restore_from(&saved).len(), 2);
        assert_eq!(limits(&root, 3), ["4800000", "2000000", "4800000"]);
        assert!(!saved.exists());
        assert_eq!(restore_from(&saved).len(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn existing_file_is_not_capped_again() {
        let root = fake_cpus("owner", 2);
        let saved = root.join("run/freqcap");
        assert!(lowered(cap_to(&root, &saved, Cap::Mhz(3600), 4242)));
        let capped = fs::read_to_string(&saved).unwrap();
        assert!(capped.starts_with("4242\n"));

        // Another process finds the file and the clocks as they were.
        assert!(!lowered(cap_to(&root, &saved, Cap::Mhz(3000), 777)));
        assert_eq!(fs::read_to_string(&saved).unwrap(), capped);
        assert_eq!(limits(&root, 2), ["3600000", "3600000"]);
        assert_eq!(restore_from(&saved).len(), 2);
        assert_eq!(limits(&root, 2), ["4800000", "4800000"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reset_gives_each_cpu_its_own_maximum() {
        let root = fake_hybrid("reset");
        let path = |cpu: usize| root.join(format!("cpu{cpu}/cpufreq/{LIMIT_FILE}"));
        // Fast CPUs 0 and 1, and slow CPUs 8 and 9, were lowered by hand.
        for cpu in [0, 1] {
            fs::write(path(cpu), "3000000\n").unwrap();
        }
        for cpu in [8, 9] {
            fs::write(path(cpu), "2000000\n").unwrap();
        }
        // A limit within the same MHz as the maximum is at it.
        let max = root.join("cpu2/cpufreq/cpuinfo_max_freq");
        fs::write(max, "5000999\n").unwrap();

        assert_eq!(reset_to_max(&root).iter().filter(|r| r.moved()).count(), 4);
        let want: Vec<&str> = [vec!["5000000"; 8], vec!["3800000"; 8]].concat();
        assert_eq!(limits(&root, 16), want);
        // Nothing is left to change.
        assert!(reset_to_max(&root).iter().all(|r| !r.moved()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_restore_keeps_the_file() {
        let root = fake_cpus("keep", 1);
        let saved = root.join("run/freqcap");
        assert!(lowered(cap_to(&root, &saved, Cap::Mhz(3600), 4242)));
        let limit = root.join(format!("cpu0/cpufreq/{LIMIT_FILE}"));
        // Replace the limit file by a directory, so that writing fails.
        fs::remove_file(&limit).unwrap();
        fs::create_dir(&limit).unwrap();
        assert_eq!(restore_from(&saved).len(), 0);
        assert!(saved.exists());
        let _ = fs::remove_dir_all(&root);
    }

    fn lines(results: &[CpuResult]) -> Vec<String> {
        result_lines(results, usize::MAX).0
    }

    #[test]
    fn clocks_are_rounded_to_mhz() {
        assert_eq!(mhz(4787000), 4787);
        assert_eq!(mhz(3590250), 3590);
        assert_eq!(mhz(1095838), 1096);
        assert_eq!(mhz(3599500), 3600);
        assert_eq!(mhz(3599499), 3599);
    }

    #[test]
    fn cpu_is_named_by_its_path() {
        let path = "/sys/devices/system/cpu/cpu12/cpufreq/scaling_max_freq";
        assert_eq!(cpu_of(path), Some(12));
        assert_eq!(cpu_of("/sys/devices/system/cpu/cpufreq/x"), None);
    }

    #[test]
    fn cap_results_are_grouped() {
        let root = fake_hybrid("lines_group");
        let saved = root.join("run/freqcap");
        // CPU 2 was lowered by hand below the cap, and CPU 3 is the same as
        // its neighbours in the result.
        let low = root.join(format!("cpu2/cpufreq/{LIMIT_FILE}"));
        fs::write(low, "3000000\n").unwrap();
        let results = cap_to(&root, &saved, Cap::Mhz(4200), 4242).unwrap();
        assert_eq!(results.len(), 16);
        assert_eq!(
            results[0],
            CpuResult {
                cpu: 0,
                from: 5000000,
                to: 4200000,
                max: Some(5000000)
            }
        );
        assert!(!results[2].moved());
        let want = [
            "CPUs 0-1 5000 -> 4200 MHz (max 5000 MHz)",
            "CPU 2 skipped, already at 3000 MHz (max 5000 MHz)",
            "CPUs 3-7 5000 -> 4200 MHz (max 5000 MHz)",
            "CPUs 8-15 skipped, already at 3800 MHz (max 3800 MHz)",
        ];
        assert_eq!(lines(&results), want);
        assert_eq!(
            capped_summary(Cap::Mhz(4200), &results),
            "capped 7 of 16 CPUs at 4200 MHz"
        );

        // Only the first lines are kept, and the rest is counted.
        let (first, total) = result_lines(&results, 2);
        assert_eq!(first, want[..2]);
        assert_eq!(total, 4);
        assert_eq!(restore_from(&saved).len(), 7);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn percent_cap_is_logged_per_kind_of_cpu() {
        let root = fake_hybrid("lines_pct");
        let saved = root.join("run/freqcap");
        let results = cap_to(&root, &saved, Cap::Percent(75), 4242).unwrap();
        assert_eq!(
            lines(&results),
            [
                "CPUs 0-7 5000 -> 3750 MHz (max 5000 MHz)",
                "CPUs 8-15 3800 -> 2850 MHz (max 3800 MHz)",
            ]
        );
        assert_eq!(
            capped_summary(Cap::Percent(75), &results),
            "capped 16 CPUs at 75% of their own maximum"
        );

        // The CPUs that were put back are logged as the restore.
        let back = restore_from(&saved);
        assert_eq!(
            lines(&back),
            ["CPUs 0-7 3750 -> 5000 MHz", "CPUs 8-15 2850 -> 3800 MHz"]
        );
        assert_eq!(restored_summary(&back, false), "restored 16 CPUs");
        assert_eq!(
            restored_summary(&back, true),
            "restored 16 CPUs left behind by an earlier run"
        );

        // Slow CPUs that already run below their share are left alone.
        for cpu in 8..16 {
            let low = root.join(format!("cpu{cpu}/cpufreq/{LIMIT_FILE}"));
            fs::write(low, "2000000\n").unwrap();
        }
        let results = cap_to(&root, &saved, Cap::Percent(75), 4242).unwrap();
        assert_eq!(
            lines(&results),
            [
                "CPUs 0-7 5000 -> 3750 MHz (max 5000 MHz)",
                "CPUs 8-15 skipped, already at 2000 MHz (max 3800 MHz)",
            ]
        );
        assert_eq!(
            capped_summary(Cap::Percent(75), &results),
            "capped 8 of 16 CPUs at 75% of their own maximum"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mhz_summary_counts_the_capped_cpus() {
        let root = fake_hybrid("lines_mhz");
        let saved = root.join("run/freqcap");
        let results = cap_to(&root, &saved, Cap::Mhz(3600), 4242).unwrap();
        assert_eq!(
            capped_summary(Cap::Mhz(3600), &results),
            "capped 16 CPUs at 3600 MHz"
        );
        assert_eq!(
            lines(&results),
            [
                "CPUs 0-7 5000 -> 3600 MHz (max 5000 MHz)",
                "CPUs 8-15 3800 -> 3600 MHz (max 3800 MHz)",
            ]
        );
        assert_eq!(restore_from(&saved).len(), 16);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cap_that_changes_nothing_is_one_summary() {
        let root = fake_hybrid("lines_none");
        let saved = root.join("run/freqcap");
        // Nothing runs above 5000 MHz, and the slow CPUs are at their top.
        let results = cap_to(&root, &saved, Cap::Mhz(5000), 4242).unwrap();
        assert!(results.iter().all(|r| !r.moved()));
        assert_eq!(
            capped_summary(Cap::Mhz(5000), &results),
            "nothing to cap, no CPU is above 5000 MHz"
        );
        // Nothing was saved, so there is nothing to write back.
        assert!(!saved.exists());
        assert!(restore_from(&saved).is_empty());

        for cpu in 0..16 {
            let low = root.join(format!("cpu{cpu}/cpufreq/{LIMIT_FILE}"));
            fs::write(low, "1500000\n").unwrap();
        }
        let results = cap_to(&root, &saved, Cap::Percent(75), 4242).unwrap();
        assert_eq!(
            capped_summary(Cap::Percent(75), &results),
            "nothing to cap, no CPU is above 75% of its own maximum"
        );
        assert!(!saved.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reset_lines_show_the_skipped_cpus() {
        let root = fake_hybrid("lines_reset");
        let nothing = reset_to_max(&root);
        assert_eq!(
            restored_summary(&nothing, false),
            "nothing to restore, no clock limit is lowered"
        );
        assert_eq!(
            lines(&nothing),
            ["CPUs 0-15 skipped, already at the maximum"]
        );

        for cpu in [0, 1] {
            let low = root.join(format!("cpu{cpu}/cpufreq/{LIMIT_FILE}"));
            fs::write(low, "3000000\n").unwrap();
        }
        for cpu in [8, 9] {
            let low = root.join(format!("cpu{cpu}/cpufreq/{LIMIT_FILE}"));
            fs::write(low, "2000000\n").unwrap();
        }
        let results = reset_to_max(&root);
        assert_eq!(restored_summary(&results, false), "restored 4 CPUs");
        assert_eq!(
            lines(&results),
            [
                "CPUs 0-1 3000 -> 5000 MHz",
                "CPUs 2-7 skipped, already at the maximum",
                "CPUs 8-9 2000 -> 3800 MHz",
                "CPUs 10-15 skipped, already at the maximum",
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }
}
