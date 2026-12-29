// PANDEMONIUM SCHEDULER
// WRAPS THE BPF SKELETON: OPEN, CONFIGURE, LOAD, ATTACH, SHUTDOWN
// MONITORING AND ADAPTIVE CONTROL LIVE IN adaptive.rs

use std::ffi::OsStr;
use std::mem::MaybeUninit;

use anyhow::Result;
use libbpf_rs::btf::Btf;
use libbpf_rs::btf::types::{Enum, Enum64};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags};

use crate::bpf_skel::*;
use crate::tuning::{OscillatorState, Regime, TuningKnobs, scaled_regime_knobs};

// SCX EXIT KINDS (FROM KERNEL). FROM SCX_EXIT_ERROR UP THE KERNEL ENDED THE
// SCHEDULER ON AN ERROR: ITS OWN, THE BPF's OR A STALLED TASK.
const SCX_EXIT_NONE: i32 = 0;
const SCX_EXIT_ERROR: i32 = 1024;

// SCX DSQ FLAGS (STABLE KERNEL ABI -- sched_ext/sched.h)
const SCX_DSQ_FLAG_BUILTIN: u64 = 1u64 << 63;
const SCX_DSQ_FLAG_LOCAL_ON: u64 = 1u64 << 62;

// PER-CPU QUEUE RING (intf.h struct depth_ring). One slot per bucket of the
// BPF-side time grid; a slot is current for an epoch only when its epoch
// matches. A slot with no ticks carries no depth sample, and one with no runs
// carries no queue-clock sample: absent, not an empty queue.
pub const DEPTH_RING_SLOTS: usize = 512;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DepthSlot {
    pub epoch: u64,
    pub ticks: u32,
    pub own: u32,
    pub lane: u32,
    pub loc: u32,
    pub runs: u32,
    pub wakes: u32,
    pub wait_us: u32,
    pub idle: u32,
    pub min_wait_us: u32,
    pub max_wait_us: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DepthRing {
    pub domain: u32,
    pub _pad: u32,
    pub slot: [DepthSlot; DEPTH_RING_SLOTS],
}

// PER-CPU REFILL LEDGER (intf.h struct refill_ring): stopping()'s record of each
// run that ended a classed wake, (pid << 1 | crossed) << 32 | service_ns. head
// counts every append and wraps.
pub const REFILL_RING_SLOTS: usize = 1024;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RefillRing {
    pub head: u32,
    pub _pad: u32,
    pub rec: [u64; REFILL_RING_SLOTS],
}

// COMPILE-TIME ABI SAFETY: MUST MATCH STRUCT LAYOUTS IN intf.h
// 8 (head + pad) + 1024 * 8 = 8200.
const _: () = assert!(std::mem::size_of::<RefillRing>() == 8200);
// 8 (domain + pad) + 512 * 48 (epoch, ticks, own, lane, loc, runs, wakes,
// wait_us, idle, min_wait_us, max_wait_us) = 24584.
const _: () = assert!(std::mem::size_of::<DepthRing>() == 24584);
// EIGHT u64 FIELDS IN THE ORDER OF intf.h's struct tuning_knobs:
// slice_ns, batch_slice_ns, codel_thresh_ns, topology_tau_ns,
// codel_eq_ns, phi_base_ns, standing_targets, waker_leave_ns.
// 8 * 8 = 64. THE MAP's VALUE IS THIS STRUCT, WRITTEN AND READ AS RAW
// BYTES, SO THE TWO LAYOUTS MUST AGREE.
const _: () = assert!(std::mem::size_of::<TuningKnobs>() == 64);

// MAX_AFFINITY_CANDIDATES IS DEFINED IN intf.h. THE RUST MIRROR IN
// bpf_intf.rs MUST KEEP THE SAME VALUE; IF THE TWO SIDES DRIFT, THE
// BPF MAP STRIDE AND THE RUST WRITER STRIDE DISAGREE AND THE TABLE
// IS SILENTLY MIS-POPULATED.
const _: () = assert!(crate::bpf_intf::MAX_AFFINITY_CANDIDATES == crate::bpf_intf::MAX_CPUS >> 3);

// TuningKnobs LIVES IN tuning.rs (ZERO BPF DEPENDENCIES, TESTABLE OFFLINE)

// ONE KEY OF A PER-CPU MAP, A VALUE FOR EACH POSSIBLE CPU; T IS PLAIN INTEGERS.
// None WHEN THE READ FAILS.
fn percpu<T: Copy>(map: &impl MapCore, key: u32) -> Option<Vec<T>> {
    let vals = map
        .lookup_percpu(&key.to_ne_bytes(), MapFlags::ANY)
        .ok()??;
    Some(
        vals.iter()
            .filter(|v| v.len() >= std::mem::size_of::<T>())
            .map(|v| unsafe { std::ptr::read_unaligned(v.as_ptr() as *const T) })
            .collect(),
    )
}

// THE OPS FLAGS THE RUNNING KERNEL TAKES, SCX_OPS_ALL_FLAGS OF ITS OWN BTF. None
// WHERE IT CANNOT BE READ, AND THE FLAGS THEN STAND AS WRITTEN.
fn kernel_ops_flags() -> Option<u64> {
    let btf = Btf::from_vmlinux().ok()?;
    let all = Some(OsStr::new("SCX_OPS_ALL_FLAGS"));
    if let Some(flags) = btf.type_by_name::<Enum64>("scx_ops_flags") {
        return flags.iter().find(|m| m.name == all).map(|m| m.value as u64);
    }
    let flags = btf.type_by_name::<Enum>("scx_ops_flags")?;
    flags.iter().find(|m| m.name == all).map(|m| m.value as u64)
}

pub struct Scheduler<'a> {
    skel: MainSkel<'a>,
    _link: libbpf_rs::Link,
}

impl<'a> Scheduler<'a> {
    pub fn init(open_object: &'a mut MaybeUninit<libbpf_rs::OpenObject>) -> Result<Self> {
        // OPEN
        let builder = MainSkelBuilder::default();
        let mut open_skel = builder.open(open_object)?;

        // INJECT VERSION SUFFIX INTO OPS NAME
        {
            let ops = open_skel.struct_ops.pandemonium_ops_mut();
            let name_field = &mut ops.name;
            let version_suffix = scx_utils::build_id::ops_version_suffix(env!("CARGO_PKG_VERSION"));
            let bytes = version_suffix.as_bytes();
            let mut i = 0;
            let mut bytes_idx = 0;
            let mut found_null = false;
            while i < name_field.len() - 1 {
                found_null |= name_field[i] == 0;
                if !found_null {
                    i += 1;
                    continue;
                }
                if bytes_idx < bytes.len() {
                    name_field[i] = bytes[bytes_idx] as i8;
                    bytes_idx += 1;
                } else {
                    break;
                }
                i += 1;
            }
            name_field[i] = 0;
        }

        // CONFIGURE RODATA (BEFORE LOAD)
        let rodata = open_skel.maps.rodata_data.as_mut().unwrap();

        rodata.nr_cpu_ids = libbpf_rs::num_possible_cpus()? as u64;

        // POPULATE SCX ENUM VALUES
        rodata.__SCX_DSQ_FLAG_BUILTIN = SCX_DSQ_FLAG_BUILTIN;
        rodata.__SCX_DSQ_FLAG_LOCAL_ON = SCX_DSQ_FLAG_LOCAL_ON;
        rodata.__SCX_DSQ_INVALID = SCX_DSQ_FLAG_BUILTIN;
        rodata.__SCX_DSQ_GLOBAL = SCX_DSQ_FLAG_BUILTIN | 1;
        rodata.__SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN | 2;
        rodata.__SCX_DSQ_LOCAL_ON = SCX_DSQ_FLAG_BUILTIN | SCX_DSQ_FLAG_LOCAL_ON;
        rodata.__SCX_DSQ_LOCAL_CPU_MASK = 0xFFFFFFFF;
        rodata.__SCX_TASK_QUEUED = 1;

        // POPULATE SCX_KICK_* ENUM VALUES
        rodata.__SCX_KICK_IDLE = 1;
        rodata.__SCX_KICK_PREEMPT = 2;
        rodata.__SCX_KICK_WAIT = 4;

        // THE OBJECT CARRIES EVERY OPS FLAG IT WAS WRITTEN WITH, AND A KERNEL
        // REFUSES A REGISTRATION WITH ONE IT HAS NO BIT FOR: BEFORE 6.15 THERE IS
        // NO SCX_OPS_BUILTIN_IDLE_PER_NODE AND NO SCX_OPS_ALLOW_QUEUED_WAKEUP. A
        // KERNEL WITHOUT THE FIRST HAS NO PER-NODE KFUNCS EITHER, AND THE BPF's
        // __COMPAT CALLS FALL BACK WITH IT.
        if let Some(known) = kernel_ops_flags() {
            open_skel.struct_ops.pandemonium_ops_mut().flags &= known;
        }

        // LOAD (VALIDATES BPF WITH KERNEL)
        let mut skel = open_skel.load()?;

        // ATTACH STRUCT_OPS
        let link = skel.maps.pandemonium_ops.attach_struct_ops()?;

        Ok(Self { skel, _link: link })
    }

    // PER-CPU DEPTH RINGS, ONE PER POSSIBLE CPU, INDEXED BY CPU. One map read a
    // second carries every tick's sample since the last one.
    pub fn read_depth_rings(&self) -> Vec<DepthRing> {
        let key = 0u32.to_ne_bytes();
        let percpu_vals = match self
            .skel
            .maps
            .depth_ring
            .lookup_percpu(&key, libbpf_rs::MapFlags::ANY)
        {
            Ok(Some(v)) => v,
            _ => return Vec::new(),
        };
        percpu_vals
            .iter()
            .filter(|v| v.len() >= std::mem::size_of::<DepthRing>())
            .map(|v| unsafe { std::ptr::read_unaligned(v.as_ptr() as *const DepthRing) })
            .collect()
    }

    // PER-CPU REFILL RINGS, ONE PER POSSIBLE CPU. One map read a second carries
    // each CPU's newest REFILL_RING_SLOTS records.
    pub fn read_refill_rings(&self) -> Vec<RefillRing> {
        let key = 0u32.to_ne_bytes();
        let percpu_vals = match self
            .skel
            .maps
            .refill_ring
            .lookup_percpu(&key, libbpf_rs::MapFlags::ANY)
        {
            Ok(Some(v)) => v,
            _ => return Vec::new(),
        };
        percpu_vals
            .iter()
            .filter(|v| v.len() >= std::mem::size_of::<RefillRing>())
            .map(|v| unsafe { std::ptr::read_unaligned(v.as_ptr() as *const RefillRing) })
            .collect()
    }

    // FIELDS THAT MUST BE IDENTICAL ON EVERY CPU.
    //
    // tuning_knobs_map is per-CPU, which makes divergence expressible -- and
    // for these three it would be a defect rather than a feature. tau and
    // codel_eq are topology-owned and drive tau-scaling, which every CPU
    // re-derives from the same constant; phi_base_ns is one price of a
    // crossing for the whole machine. Broadcast rather than trusted: The
    // writer overwrites these in every slot from slot 0, so a caller cannot
    // diverge them by omission.
    fn broadcast_global_fields(per_cpu: &mut [TuningKnobs]) {
        let (first, rest) = match per_cpu.split_first_mut() {
            Some(v) => v,
            None => return,
        };
        for k in rest.iter_mut() {
            k.topology_tau_ns = first.topology_tau_ns;
            k.codel_eq_ns = first.codel_eq_ns;
            k.phi_base_ns = first.phi_base_ns;
        }
    }

    // WRITE ONE KNOB SET TO EVERY CPU -- CALLED BY MONITOR THREAD.
    // Every slot holds the same struct, so no CPU can observe a value another
    // CPU does not.
    pub fn write_tuning_knobs(&self, knobs: &TuningKnobs) -> Result<()> {
        let n = libbpf_rs::num_possible_cpus()?;
        self.write_tuning_knobs_percpu(&vec![*knobs; n])
    }

    // WRITE PER-CPU KNOBS. The per-CPU fields (slice, batch ceiling, the CoDel
    // rescue threshold) may differ per slot; the three global fields are
    // broadcast from slot 0 regardless of what the caller put in the others.
    pub fn write_tuning_knobs_percpu(&self, per_cpu: &[TuningKnobs]) -> Result<()> {
        let n = libbpf_rs::num_possible_cpus()?;
        let mut vals: Vec<TuningKnobs> = (0..n)
            .map(|i| {
                per_cpu
                    .get(i)
                    .copied()
                    .unwrap_or_else(|| per_cpu[0])
                    .applied()
            })
            .collect();
        Self::broadcast_global_fields(&mut vals);
        let key = 0u32.to_ne_bytes();
        let sz = std::mem::size_of::<TuningKnobs>();
        let bytes: Vec<Vec<u8>> = vals
            .iter()
            .map(|k| unsafe {
                std::slice::from_raw_parts(k as *const TuningKnobs as *const u8, sz).to_vec()
            })
            .collect();
        self.skel
            .maps
            .tuning_knobs_map
            .update_percpu(&key, &bytes, libbpf_rs::MapFlags::ANY)?;
        Ok(())
    }

    // WRITE THE TOPOLOGY-OWNED KNOBS: tau_ns, codel_eq_ns AND THE BASE SET,
    // WHICH IS A FUNCTION OF tau ALONE (scaled_regime_knobs AT THE STARTUP
    // REGIME). THE BASE IS TOPOLOGY, SO --no-adaptive RUNS IT TOO AND THE TWO
    // ARMS DIFFER BY THE LOOP ALONE. CALLED AT TOPOLOGY DETECT AND ON HOTPLUG: A
    // HOTPLUG RESETS THE ADAPTIVE LOOP'S KNOBS TO THE NEW BASE, AND ITS NEXT
    // RETUNE RE-DERIVES FROM THERE. A ZERO tau (NO SPECTRUM) WRITES THE TWO
    // TOPOLOGY FIELDS ALONE AND LEAVES THE REST AS THEY ARE.
    pub fn write_topology_fields(&self, tau_ns: u64, codel_eq_ns: u64, nr_cpus: u64) -> Result<()> {
        let mut knobs = if tau_ns > 0 {
            scaled_regime_knobs(Regime::Mixed, nr_cpus, tau_ns)
        } else {
            self.read_tuning_knobs()
        };
        knobs.topology_tau_ns = tau_ns;
        knobs.codel_eq_ns = codel_eq_ns;
        self.write_tuning_knobs(&knobs)
    }

    // READ BPF OSCILLATOR STATE FROM BSS/DATA SECTIONS.
    //
    // The BPF oscillator is the only thing adapting on rescue count. The
    // adaptive loop reads where it sits so a knob write defers while the
    // oscillator is already responding (OscillatorState::responding): two
    // controllers on the same error would fight.
    pub fn read_oscillator_state(&self) -> OscillatorState {
        let bss = match self.skel.maps.bss_data.as_ref() {
            Some(b) => b,
            None => return OscillatorState::default(),
        };
        let data = match self.skel.maps.data_data.as_ref() {
            Some(d) => d,
            None => return OscillatorState::default(),
        };
        OscillatorState {
            codel_target_ns: bss.codel_target_ns,
            codel_target_floor_ns: bss.codel_target_floor_ns,
            codel_target_max_ns: data.codel_target_max_ns,
        }
    }

    // READ PER-CPU TUNING KNOBS. One entry per CPU; the three global fields are
    // identical across slots by construction (broadcast_global_fields).
    pub fn read_tuning_knobs_percpu(&self) -> Vec<TuningKnobs> {
        percpu(&self.skel.maps.tuning_knobs_map, 0).unwrap_or_default()
    }

    // READ CURRENT TUNING KNOBS -- CPU 0'S SLOT.
    //
    // Every caller wants either a global field (tau, codel_eq, phi_base_ns) or
    // the value it just wrote uniformly, and both are identical on every CPU,
    // so slot 0 answers for all of them. A caller that needs a PER-CPU knob
    // must use read_tuning_knobs_percpu() -- this one cannot represent
    // divergence and must not be used to look for it.
    pub fn read_tuning_knobs(&self) -> TuningKnobs {
        self.read_tuning_knobs_percpu()
            .first()
            .copied()
            .unwrap_or_default()
    }

    // POPULATE EMERGENT DOMAIN MAP (T3b.2). cpu_domain[cpu] = the
    // emergent domain id from the T2 tree (the discrete domain map replacement).
    pub fn write_cpu_domain(&self, cpu: u32, domain: u32) -> Result<()> {
        let key = cpu.to_ne_bytes();
        let val = domain.to_ne_bytes();
        self.skel
            .maps
            .cpu_domain
            .update(&key, &val, libbpf_rs::MapFlags::ANY)?;
        Ok(())
    }

    // SET nr_domains (post-load mutable global). Walked from topology at startup.
    // More than one arms the tight seat.
    pub fn write_nr_domains(&mut self, nr_domains: u32) {
        if let Some(data) = self.skel.maps.data_data.as_mut() {
            data.nr_domains = nr_domains;
        }
    }

    // SET affinity_domain_peers (post-load mutable global). The MINIMUM over CPUs of
    // how many affinity_rank slots stay inside that CPU's own cache domain, floored
    // at 1 by the caller. Bounds the affinity idle-search FLOOR so the walk cannot be
    // forced past a domain narrower than the old constant 3.
    pub fn write_affinity_domain_peers(&mut self, peers: u32) {
        if let Some(data) = self.skel.maps.data_data.as_mut() {
            data.affinity_domain_peers = peers;
        }
    }

    // POPULATE RESISTANCE AFFINITY RANK MAP
    // affinity_rank[cpu * MAX_AFFINITY_CANDIDATES + slot] = target_cpu
    // SORTED BY CACHE RUNG, THEN BY ASCENDING R_EFF INSIDE ONE
    pub fn write_affinity_rank(&self, cpu: u32, slot: u32, target_cpu: u32) -> Result<()> {
        // Stride = MAX_AFFINITY_CANDIDATES. Single source of truth is the
        // C macro in src/bpf/intf.h, mirrored in bpf_intf.rs. The
        // static_assert above catches drift at compile time.
        let stride = crate::bpf_intf::MAX_AFFINITY_CANDIDATES;
        let key = (cpu * stride + slot).to_ne_bytes();
        let val = target_cpu.to_ne_bytes();
        self.skel
            .maps
            .affinity_rank
            .update(&key, &val, libbpf_rs::MapFlags::ANY)?;
        Ok(())
    }

    // POPULATE R_eff COST ORACLE MAP (PAIRS 1:1 WITH affinity_rank).
    // reff_value[cpu * MAX_AFFINITY_CANDIDATES + slot] = R_eff TO THAT TARGET, IN NS.
    pub fn write_reff_value(&self, cpu: u32, slot: u32, value: u32) -> Result<()> {
        let stride = crate::bpf_intf::MAX_AFFINITY_CANDIDATES;
        let key = (cpu * stride + slot).to_ne_bytes();
        let val = value.to_ne_bytes();
        self.skel
            .maps
            .reff_value
            .update(&key, &val, libbpf_rs::MapFlags::ANY)?;
        Ok(())
    }

    // POPULATE EMERGENT-DOMAIN CROSSING-PRICE MAP (PAIRS 1:1 WITH affinity_rank).
    // domain_phi[cpu * MAX_AFFINITY_CANDIDATES + slot] = (phi * 1e6) OF THE CUT
    // SEPARATING cpu FROM THAT RANKED PEER. (u32)-1 = SAME LEAF / UNUSED SLOT.
    pub fn write_domain_phi(&self, cpu: u32, slot: u32, value: u32) -> Result<()> {
        let stride = crate::bpf_intf::MAX_AFFINITY_CANDIDATES;
        let key = (cpu * stride + slot).to_ne_bytes();
        let val = value.to_ne_bytes();
        self.skel
            .maps
            .domain_phi
            .update(&key, &val, libbpf_rs::MapFlags::ANY)?;
        Ok(())
    }

    // POPULATE THE DIMENSIONLESS R_eff MAP (PAIRS 1:1 WITH affinity_rank).
    // reff_frac[cpu * MAX_AFFINITY_CANDIDATES + slot] = R_eff(cpu, peer) as a Q16
    // fraction of the machine's R_eff span. 0 = adjacent, 65536 = most distant
    // pair. (u32)-1 = unused slot. The warm stay and the steal multiply this by
    // codel_target_ns; the requeue preempt reads reff_value's tau fold.
    pub fn write_reff_frac(&self, cpu: u32, slot: u32, value: u32) -> Result<()> {
        let stride = crate::bpf_intf::MAX_AFFINITY_CANDIDATES;
        let key = (cpu * stride + slot).to_ne_bytes();
        let val = value.to_ne_bytes();
        self.skel
            .maps
            .reff_frac
            .update(&key, &val, libbpf_rs::MapFlags::ANY)?;
        Ok(())
    }

    // LOG WHY THE KERNEL RECORDS THE SCHEDULER ENDED. TRUE WHERE IT ENDED IT ON AN
    // ERROR: A STOP, AN UNLOAD AND SysRq-S ARE NONE.
    pub fn read_exit_info(&self) -> bool {
        let data = self.skel.maps.data_data.as_ref().unwrap();
        let kind = data.uei.kind;
        let exit_code = data.uei.exit_code;

        if kind != SCX_EXIT_NONE {
            let reason_bytes: &[u8] =
                unsafe { std::slice::from_raw_parts(data.uei.reason.as_ptr() as *const u8, 128) };
            let msg_bytes: &[u8] =
                unsafe { std::slice::from_raw_parts(data.uei.msg.as_ptr() as *const u8, 1024) };

            let reason = std::str::from_utf8(reason_bytes)
                .unwrap_or("unknown")
                .trim_end_matches('\0');
            let msg = std::str::from_utf8(msg_bytes)
                .unwrap_or("")
                .trim_end_matches('\0');

            log_warn!("BPF exit: kind={} code={}", kind, exit_code);
            if !reason.is_empty() {
                log_warn!("BPF exit reason: {}", reason);
            }
            if !msg.is_empty() {
                log_warn!("BPF exit msg: {}", msg);
            }
        }

        kind >= SCX_EXIT_ERROR
    }

    pub fn exited(&self) -> bool {
        self.skel.maps.data_data.as_ref().unwrap().uei.kind != SCX_EXIT_NONE
    }
}
