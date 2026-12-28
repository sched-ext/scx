mod bpf {
    include!(concat!(env!("OUT_DIR"), "/scx_x3d_vcache.skel.rs"));
}
mod monitor;
mod notify;
mod pmu;
mod topology;

use anyhow::{Context, Result, ensure};
use bpf::{ScxX3dVcacheSkelBuilder, types::rodata};
use clap::Parser;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use monitor::Monitor;
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
};
use std::{
    fs,
    mem::MaybeUninit,
    path::Path,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use topology::Topology;

const OPS_NAME: &str = "x3d_vcache_rs";

#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
    /// Keep sampling but disable PMU-based CCD routing.
    #[arg(long)]
    pmu_off: bool,
    /// Skip perf events and sampling links. Implies --pmu-off.
    #[arg(long)]
    no_pmu_open: bool,
    /// Suppress the attachment line. Always print final statistics.
    #[arg(long)]
    quiet: bool,
}

impl Args {
    fn pmu_off(&self) -> bool {
        self.pmu_off || self.no_pmu_open
    }
}

fn verify_config(config: &rodata, topo: &Topology, args: &Args) -> Result<()> {
    ensure!(
        config.cfg_nr_cpus == topo.cpu_limit()
            && config.cfg_ccd0_mask == topo.ccd0
            && config.cfg_ccd1_mask == topo.ccd1
            && config.cfg_phys_mask == topo.physical
            && config.cfg_ccd0_phys_cnt == topo.ccd0_phys_cnt
            && config.cfg_ccd1_phys_cnt == topo.ccd1_phys_cnt
            && config.cfg_ccd0_phys_order == topo.ccd0_phys_order
            && config.cfg_ccd1_phys_order == topo.ccd1_phys_order
            && config.cfg_pmu_off == u32::from(args.pmu_off()),
        "loaded BPF configuration differs from requested topology or mode"
    );
    Ok(())
}

fn configure(
    open: &mut bpf::OpenScxX3dVcacheSkel<'_>,
    topo: &Topology,
    args: &Args,
    sequence: u64,
) -> Result<()> {
    let config = open
        .maps
        .rodata_data
        .as_deref_mut()
        .context("missing BPF configuration")?;
    *config = rodata {
        cfg_nr_cpus: topo.cpu_limit(),
        cfg_ccd0_mask: topo.ccd0,
        cfg_ccd1_mask: topo.ccd1,
        cfg_phys_mask: topo.physical,
        cfg_ccd0_phys_cnt: topo.ccd0_phys_cnt,
        cfg_ccd1_phys_cnt: topo.ccd1_phys_cnt,
        cfg_ccd0_phys_order: topo.ccd0_phys_order,
        cfg_ccd1_phys_order: topo.ccd1_phys_order,
        cfg_pmu_off: args.pmu_off().into(),
    };
    open.struct_ops.x3d_vcache_ops_mut().hotplug_seq = sequence;
    Ok(())
}

fn run(args: Args) -> Result<ExitCode> {
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        flag::register(signal, Arc::clone(&stop))?;
    }
    let root = Path::new("/sys/kernel/sched_ext");
    let sequence = monitor::hotplug_seq(root)?;
    let topo = Topology::discover(Path::new("/sys/devices/system/cpu"))?;
    let events = pmu::events(&fs::read_to_string("/proc/cpuinfo")?, topo.online)?;
    let monitor = Monitor {
        root,
        sequence,
        args: &args,
        stop: &stop,
    };

    let mut object = MaybeUninit::uninit();
    let mut open = ScxX3dVcacheSkelBuilder::default()
        .open(&mut object)
        .context("open BPF skeleton")?;
    configure(&mut open, &topo, &args, sequence)?;
    let mut skel = open.load().context("load BPF scheduler")?;
    verify_config(
        skel.maps
            .rodata_data
            .context("missing loaded BPF configuration")?,
        &topo,
        &args,
    )?;

    // Reverse drop order detaches struct_ops before sampling, then closes perf FDs.
    let _fds;
    let _switch;
    let _tick;
    if !args.no_pmu_open {
        _fds = pmu::populate(&skel.maps, events, topo.online)?;
        _switch = skel
            .progs
            .on_sched_switch
            .attach()
            .context("attach sched_switch")?;
        _tick = skel.progs.on_scx_tick.attach().context("attach scx_tick")?;
    }
    ensure!(
        !stop.load(Ordering::Relaxed),
        "interrupted before attachment"
    );
    let _ops = skel
        .maps
        .x3d_vcache_ops
        .attach_struct_ops()
        .context("attach sched_ext ops")?;
    let initial = monitor
        .ready(&skel.maps)
        .context("post-attach verification failed")?;
    if !args.quiet {
        println!(
            "ATTACHED {OPS_NAME} nr_cpus={} ccd0={:#x} ccd1={:#x} phys={:#x} ccd0_order={:?} ccd1_order={:?} hp_seq={sequence} pmu_off={} no_pmu_open={}",
            topo.online.count_ones(),
            topo.ccd0,
            topo.ccd1,
            topo.physical,
            &topo.ccd0_phys_order[..topo.ccd0_phys_cnt as usize],
            &topo.ccd1_phys_order[..topo.ccd1_phys_cnt as usize],
            u8::from(args.pmu_off()),
            u8::from(args.no_pmu_open)
        );
    }
    Ok(monitor.supervise(&skel.maps, initial))
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(status) => status,
        Err(error) => {
            eprintln!("Startup failed: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn embedded_policy_accepts_configuration_without_loading() {
        let mut object = MaybeUninit::uninit();
        let mut open = ScxX3dVcacheSkelBuilder::default()
            .open(&mut object)
            .unwrap();
        let args = Args::try_parse_from(["scx", "--no-pmu-open"]).unwrap();
        let topo = Topology {
            online: 1 | (1 << 63),
            ccd0: 1 << 63,
            ccd1: 1,
            physical: 1 | (1 << 63),
            ccd0_phys_order: [63, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ccd0_phys_cnt: 1,
            ccd1_phys_order: [0; 16],
            ccd1_phys_cnt: 1,
        };
        configure(&mut open, &topo, &args, 42).unwrap();
        let ops = open.struct_ops.x3d_vcache_ops();
        assert_eq!(ops.hotplug_seq, 42);
        let name = ops.name.map(|c| c as u8);
        assert_eq!(name.split(|&c| c == 0).next().unwrap(), OPS_NAME.as_bytes());
        for map in [&open.maps.pmu_l3, &open.maps.pmu_dram, &open.maps.pmu_inst] {
            assert_eq!(map.max_entries(), 64);
        }
        let config = open.maps.rodata_data.unwrap();
        verify_config(config, &topo, &args).unwrap();
        config.cfg_nr_cpus = topo.online.count_ones();
        assert!(verify_config(config, &topo, &args).is_err());
    }

    #[test]
    fn cli_distinguishes_routing_from_sampling() {
        let default = Args::try_parse_from(["scx"]).unwrap();
        assert!(!default.pmu_off() && !default.no_pmu_open && !default.quiet);
        let sample = Args::try_parse_from(["scx", "--pmu-off"]).unwrap();
        assert!(sample.pmu_off() && !sample.no_pmu_open);
        let disabled = Args::try_parse_from(["scx", "--no-pmu-open", "--quiet"]).unwrap();
        assert!(disabled.pmu_off() && disabled.no_pmu_open && disabled.quiet);
        assert!(Args::try_parse_from(["scx", "--pmu-off", "--no-pmu-open"]).is_ok());
    }

    #[test]
    fn cli_help_version_and_errors_are_handled_before_startup() {
        for (arg, kind) in [
            ("--help", ErrorKind::DisplayHelp),
            ("--version", ErrorKind::DisplayVersion),
            ("--no-pmu", ErrorKind::UnknownArgument),
        ] {
            assert_eq!(Args::try_parse_from(["scx", arg]).unwrap_err().kind(), kind);
        }
    }
}
