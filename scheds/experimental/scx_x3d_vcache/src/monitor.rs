use crate::bpf::{
    ScxX3dVcacheMaps,
    types::{ctrl_state as Control, pcpu_stats as Stats},
};
use crate::{Args, OPS_NAME, notify::notify};
use anyhow::{Context, Result, ensure};
use libbpf_rs::{MapCore, MapFlags};
use std::{
    fs,
    path::Path,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const ZERO: [u8; 4] = 0u32.to_ne_bytes();
const INTERVAL: Duration = Duration::from_secs(1);
const DETACHED: u8 = 2;
const MAP_ERROR: u8 = 3;
const PMU_ERROR: u8 = 4;

pub fn hotplug_seq(root: &Path) -> Result<u64> {
    fs::read_to_string(root.join("hotplug_seq"))
        .context("read sched_ext hotplug_seq")?
        .trim()
        .parse()
        .context("invalid sched_ext hotplug_seq")
}

fn verify_kernel(root: &Path, sequence: u64) -> Result<()> {
    ensure!(
        fs::read_to_string(root.join("state"))?.trim() == "enabled",
        "sched_ext disabled"
    );
    ensure!(
        fs::read_to_string(root.join("root/ops"))?.trim() == OPS_NAME,
        "expected sched_ext root/ops {OPS_NAME}"
    );
    ensure!(
        hotplug_seq(root)? == sequence,
        "CPU hotplug sequence changed"
    );
    Ok(())
}

fn control(maps: &ScxX3dVcacheMaps<'_>) -> Result<Control> {
    let mut bytes = [0; size_of::<Control>()];
    ensure!(
        maps.ctrl_map
            .lookup_into(&ZERO, &mut bytes, MapFlags::ANY)?,
        "missing control state"
    );
    // SAFETY: the generated repr(C) ctrl_state has only native-endian integers.
    Ok(unsafe { std::mem::transmute::<[u8; size_of::<Control>()], Control>(bytes) })
}

fn check_exit(ctrl: Control) -> Result<()> {
    ensure!(
        ctrl.exit_fired == 0,
        "kernel exit kind={} code={}",
        ctrl.exit_kind,
        ctrl.exit_code
    );
    Ok(())
}

fn aggregate(rows: &[Vec<u8>]) -> Result<Stats> {
    ensure!(!rows.is_empty(), "no per-CPU statistics");
    const COUNT: usize = size_of::<Stats>() / size_of::<u64>();
    let mut sums = [0u64; COUNT];
    for row in rows {
        ensure!(
            row.len() == size_of::<Stats>(),
            "unexpected statistics size"
        );
        let (counters, _) = row.as_chunks::<8>();
        for (sum, bytes) in sums.iter_mut().zip(counters) {
            *sum = sum.wrapping_add(u64::from_ne_bytes(*bytes));
        }
    }
    // SAFETY: BTF generates pcpu_stats as a repr(C) sequence of u64 counters.
    Ok(unsafe { std::mem::transmute::<[u64; COUNT], Stats>(sums) })
}

fn stats(maps: &ScxX3dVcacheMaps<'_>) -> Result<Stats> {
    let rows = maps
        .pstats_map
        .lookup_percpu(&ZERO, MapFlags::ANY)?
        .context("missing statistics")?;
    aggregate(&rows)
}

fn stats_line(args: &Args, s: Stats) -> String {
    format!(
        concat!(
            "STATS pmu_off={} no_pmu={} pmu_samples={} tick_samples={} pmu_err={} ",
            "freq={} probe={} vcache={} polluter={} unlocks={} skips={} revokes={} ",
            "expiries={} sync_loc={} tick_reqs={} ccd_moves={} direct={} dsq0={} ",
            "dsq1n={} dsq1q={} quar_fair={} escapes={}"
        ),
        u8::from(args.pmu_off()),
        u8::from(args.no_pmu_open),
        s.pmu_samples,
        s.pmu_tick_samples,
        s.pmu_errors,
        s.cls_freq,
        s.cls_probe,
        s.cls_vcache,
        s.cls_polluter,
        s.fast_unlocks,
        s.trial_busy_skips,
        s.trial_revokes,
        s.route_expiries,
        s.sync_wake_local,
        s.tick_mig_reqs,
        s.actual_ccd_moves,
        s.direct_dispatches,
        s.dsq0_enq,
        s.dsq1n_enq,
        s.dsq1q_enq,
        s.quar_fair_dispatches,
        s.age_escapes
    )
}

fn bad_pmu_window(before: Stats, after: Stats) -> bool {
    after.pmu_errors.wrapping_sub(before.pmu_errors) >= 64
        && after.pmu_samples == before.pmu_samples
}

pub struct Monitor<'a> {
    pub root: &'a Path,
    pub sequence: u64,
    pub args: &'a Args,
    pub stop: &'a AtomicBool,
}

impl Monitor<'_> {
    pub fn ready(&self, maps: &ScxX3dVcacheMaps<'_>) -> Result<Stats> {
        verify_kernel(self.root, self.sequence)?;
        let initial = stats(maps)?;
        check_exit(control(maps)?)?;
        ensure!(
            !self.stop.load(Ordering::Relaxed),
            "interrupted during startup"
        );
        notify(&format!("READY=1\nSTATUS={OPS_NAME} active"));
        Ok(initial)
    }

    fn poll(&self, maps: &ScxX3dVcacheMaps<'_>, mut previous: Stats) -> u8 {
        let mut read_errors = 0;
        let mut pmu_errors = 0;
        let mut next = Instant::now() + INTERVAL;
        while !self.stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(50));
            let ctrl = match control(maps) {
                Ok(ctrl) => ctrl,
                Err(error) => {
                    read_errors += 1;
                    if read_errors >= 3 {
                        eprintln!("Persistent ctrl_map read failure: {error:#}");
                        return MAP_ERROR;
                    }
                    continue;
                }
            };
            read_errors = 0;
            if let Err(error) = check_exit(ctrl) {
                eprintln!("{error:#}");
                return DETACHED;
            }
            let now = Instant::now();
            if now < next {
                continue;
            }
            next += INTERVAL;
            if next <= now {
                next = now + INTERVAL;
            }
            if let Err(error) = verify_kernel(self.root, self.sequence) {
                eprintln!("Kernel attachment check failed: {error:#}");
                return DETACHED;
            }
            let totals = match stats(maps) {
                Ok(totals) => totals,
                Err(error) => {
                    eprintln!("pstats_map read failed: {error:#}");
                    return MAP_ERROR;
                }
            };
            if !self.args.no_pmu_open && bad_pmu_window(previous, totals) {
                pmu_errors += 1;
                if pmu_errors >= 2 {
                    eprintln!("Sustained PMU errors with no valid samples");
                    return PMU_ERROR;
                }
            } else {
                pmu_errors = 0;
            }
            previous = totals;
            notify("WATCHDOG=1");
        }
        0
    }

    pub fn supervise(&self, maps: &ScxX3dVcacheMaps<'_>, initial: Stats) -> ExitCode {
        let mut status = self.poll(maps, initial);
        notify("STOPPING=1");
        match stats(maps) {
            Ok(totals) => println!("{}", stats_line(self.args, totals)),
            Err(error) => {
                eprintln!("Final statistics read failed: {error:#}");
                if status == 0 {
                    status = MAP_ERROR;
                }
            }
        }
        ExitCode::from(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_checks_require_our_ops_and_unchanged_sequence() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let root = dir.path();
        fs::create_dir(root.join("root")).unwrap();
        fs::write(root.join("hotplug_seq"), "42\n").unwrap();
        fs::write(root.join("state"), "enabled\n").unwrap();
        fs::write(root.join("root/ops"), "x3d_vcache_rs\n").unwrap();
        verify_kernel(root, 42).unwrap();
        assert!(verify_kernel(root, 41).is_err());
        fs::write(root.join("root/ops"), "x3d_vcache_v4_2\n").unwrap();
        assert!(verify_kernel(root, 42).is_err());
        fs::write(root.join("root/ops"), OPS_NAME).unwrap();
        fs::write(root.join("state"), "disabled\n").unwrap();
        assert!(verify_kernel(root, 42).is_err());
    }

    #[test]
    fn per_cpu_totals_match_c_output_including_order() {
        let row = |offset: u64| {
            (1u64..=20)
                .flat_map(|n| (n + offset).to_ne_bytes())
                .collect()
        };
        let totals = aggregate(&[row(0u64), row(100u64)]).unwrap();
        let args = Args {
            pmu_off: false,
            no_pmu_open: true,
            quiet: true,
        };
        assert_eq!(
            stats_line(&args, totals),
            "STATS pmu_off=1 no_pmu=1 pmu_samples=102 tick_samples=104 pmu_err=106 freq=108 probe=110 vcache=112 polluter=114 unlocks=116 skips=118 revokes=120 expiries=122 sync_loc=124 tick_reqs=126 ccd_moves=128 direct=130 dsq0=132 dsq1n=134 dsq1q=136 quar_fair=138 escapes=140"
        );
        assert!(aggregate(&[]).is_err());
        assert!(aggregate(&[vec![0; 8]]).is_err());
    }

    #[test]
    fn pmu_threshold_uses_deltas_and_requires_no_success() {
        let before = Stats {
            pmu_errors: 80,
            pmu_samples: 12,
            ..Default::default()
        };
        let mut after = Stats {
            pmu_errors: 143,
            ..before
        };
        assert!(!bad_pmu_window(before, after));
        after.pmu_errors += 1;
        assert!(bad_pmu_window(before, after));
        after.pmu_samples += 1;
        assert!(!bad_pmu_window(before, after));
    }

    #[test]
    fn kernel_exit_reports_kind_and_signed_code() {
        assert!(check_exit(Control::default()).is_ok());
        let ctrl = Control {
            exit_fired: 1,
            exit_kind: 5,
            exit_code: -12,
            ..Default::default()
        };
        assert_eq!(
            check_exit(ctrl).unwrap_err().to_string(),
            "kernel exit kind=5 code=-12"
        );
    }
}
