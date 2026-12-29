// PANDEMONIUM -- SCHED_EXT KERNEL SCHEDULER
// ADAPTIVE DESKTOP SCHEDULING FOR LINUX
//
// SCHEDULING DECISIONS HAPPEN IN BPF (ZERO KERNEL-USERSPACE ROUND TRIPS)
// RUST USERSPACE HANDLES: ADAPTIVE CONTROL LOOP

use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use clap::Parser;

use scx_pandemonium::scheduler::Scheduler;
use scx_pandemonium::{adaptive, log_info, log_warn, topology, watchdog};
use scx_utils::build_id;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[derive(Parser)]
#[command(name = "scx_pandemonium")]
#[command(
    version,
    disable_version_flag = true,
    about = "PANDEMONIUM -- ADAPTIVE LINUX SCHEDULER"
)]
struct Cli {
    /// Accepted and ignored: sched_ext's CI starts every scheduler with -v
    #[arg(short = 'v', long = "verbose")]
    _verbose: bool,

    /// Print scheduler version and exit.
    #[arg(long)]
    version: bool,

    /// Run BPF scheduler only, disable Rust adaptive control loop
    #[arg(long)]
    no_adaptive: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.version {
        println!(
            "scx_pandemonium {}",
            build_id::full_version(env!("CARGO_PKG_VERSION"))
        );
        return Ok(());
    }

    let no_adaptive = cli.no_adaptive;

    run_scheduler(no_adaptive)
}

fn run_scheduler(no_adaptive: bool) -> Result<()> {
    ctrlc::set_handler(move || {
        SHUTDOWN.store(true, Ordering::Relaxed);
    })?;

    // EVERY CPU THE MACHINE COULD HAVE, THE BOUND ON A CPU'S NUMBER. HOW MANY ARE
    // ONLINE IS ANOTHER VALUE: THE TOPOLOGY AND THE KNOBS ARE THEIRS.
    let nr_cpus_display = libbpf_rs::num_possible_cpus().unwrap_or(1) as u64;
    let governor = std::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .unwrap_or_default()
        .trim()
        .to_string();

    let smt_on = std::fs::read_to_string("/sys/devices/system/cpu/smt/active")
        .map(|s| s.trim() == "1")
        .unwrap_or(false);

    log_info!(
        "scx_pandemonium {} SMT {}",
        build_id::full_version(env!("CARGO_PKG_VERSION")),
        if smt_on { "on" } else { "off" }
    );
    log_info!(
        "CPUS: {} ONLINE OF {} (governor: {})",
        topology::CpuTopology::online_cpu_count(),
        nr_cpus_display,
        if governor.is_empty() {
            "unknown"
        } else {
            &governor
        }
    );

    let mut open_object = MaybeUninit::uninit();
    let mut sched = Scheduler::init(&mut open_object)?;

    // POPULATE CACHE TOPOLOGY AT STARTUP -- the one detect-and-populate
    // sequence (topology.rs owns it: all computes before any map write,
    // tuning knobs written last as the "go" signal). The SAME sequence
    // re-runs on hotplug via CpuTopology::poll_hotplug from both control
    // loops, so a CPU broken at boot self-corrects and the R_eff/phi/
    // domain tables track the live width.
    let mut last_online = topology::CpuTopology::online_cpus();
    if let Err(e) = topology::CpuTopology::detect_and_populate(&mut sched, nr_cpus_display as usize)
    {
        log_warn!("CACHE TOPOLOGY DETECT FAILED: {}", e);
    }

    // WATCHDOG: ABORTS IF THE CONTROL LOOP STALLS FOR MORE THAN 10 SECONDS.
    // LIBBPF MAP OPERATIONS CAN HANG ON KERNEL STALL / VERIFIER RELOAD /
    // PERCPU CONTENTION; WITHOUT THIS, KNOB WRITES STOP SILENTLY. IT STARTS WITH
    // THE LOOP: THE BPF's LOAD AND THE TOPOLOGY SOLVE ABOVE ARE NOT THE LOOP's TIME.
    watchdog::spawn(&SHUTDOWN, Duration::from_secs(10));

    let failed = if no_adaptive {
        // BPF-ONLY MODE: SCHEDULER RUNS THE TOPOLOGY BASE KNOBS, NO RUST TUNING
        log_info!("PANDEMONIUM IS ACTIVE (BPF ONLY, CTRL+C TO EXIT)");
        while !SHUTDOWN.load(Ordering::Relaxed) && !sched.exited() {
            watchdog::LOOP_HEARTBEAT.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_secs(1));

            // HOTPLUG: re-derive topology when the online set changes
            // (BPF-only mode has no adaptive loop to carry the poll).
            topology::CpuTopology::poll_hotplug(
                &mut sched,
                nr_cpus_display as usize,
                &mut last_online,
            );
        }

        sched.read_exit_info()
    } else {
        // ADAPTIVE MODE: BPF + SINGLE-THREAD MONITOR LOOP
        log_info!("PANDEMONIUM IS ACTIVE (CTRL+C TO EXIT)");
        // THE LOOP SCALES ITS KNOBS BY THE CPUS THAT ARE ONLINE, ALL OF THEM
        // WHERE THE KERNEL'S LIST COULD NOT BE READ.
        let nr_online = match last_online.len() {
            0 => nr_cpus_display,
            n => n as u64,
        };
        adaptive::monitor_loop(&mut sched, &SHUTDOWN, nr_online)?
    };

    log_info!("PANDEMONIUM IS SHUTTING DOWN");

    // THE BPF IS UNLOADED HERE, AHEAD OF THE LAST LINE AND OF THE EXIT.
    drop(sched);

    // THE KERNEL ENDED THE SCHEDULER ON AN ERROR: A FAILED EXIT, SO A SERVICE
    // THAT RESTARTS ON FAILURE LOADS IT AGAIN.
    if failed {
        bail!("the kernel ended the scheduler on an error");
    }

    log_info!("Shutdown complete");
    Ok(())
}
