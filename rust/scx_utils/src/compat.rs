// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

use anyhow::{Context, Result, anyhow, bail};
use libbpf_rs::libbpf_sys::*;
use libbpf_rs::{AsRawLibbpf, OpenObject, OpenProgramImpl, ProgramImpl};
use log::{debug, error, info, warn};
use std::env;
use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::OsStr;
use std::ffi::c_void;
use std::io;
use std::io::BufRead;
use std::io::BufReader;
use std::mem::size_of;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::slice::from_raw_parts;

const PROCFS_MOUNTS: &str = "/proc/mounts";
const TRACEFS: &str = "tracefs";
const DEBUGFS: &str = "debugfs";

mod enums_abi {
    include!("enums_abi.autogen.rs");
}

lazy_static::lazy_static! {
    pub static ref SCX_OPS_KEEP_BUILTIN_IDLE: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_KEEP_BUILTIN_IDLE").unwrap_or(0);
    pub static ref SCX_OPS_ENQ_LAST: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_ENQ_LAST").unwrap_or(0);
    pub static ref SCX_OPS_ENQ_EXITING: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_ENQ_EXITING").unwrap_or(0);
    pub static ref SCX_OPS_SWITCH_PARTIAL: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_SWITCH_PARTIAL").unwrap_or(0);
    pub static ref SCX_OPS_ENQ_MIGRATION_DISABLED: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_ENQ_MIGRATION_DISABLED").unwrap_or(0);
    pub static ref SCX_OPS_ALLOW_QUEUED_WAKEUP: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_ALLOW_QUEUED_WAKEUP").unwrap_or(0);
    pub static ref SCX_OPS_BUILTIN_IDLE_PER_NODE: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_BUILTIN_IDLE_PER_NODE").unwrap_or(0);
    pub static ref SCX_OPS_ALWAYS_ENQ_IMMED: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_ALWAYS_ENQ_IMMED").unwrap_or(0);
    pub static ref SCX_OPS_TID_TO_TASK: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_TID_TO_TASK").unwrap_or(0);
    pub static ref SCX_OPS_ENQ_BLOCKED: u64 =
        read_enum("scx_ops_flags", "SCX_OPS_ENQ_BLOCKED").unwrap_or(0);

    pub static ref SCX_PICK_IDLE_CORE: u64 =
        read_enum("scx_pick_idle_cpu_flags", "SCX_PICK_IDLE_CORE").unwrap_or(0);
    pub static ref SCX_PICK_IDLE_IN_NODE: u64 =
        read_enum("scx_pick_idle_cpu_flags", "SCX_PICK_IDLE_IN_NODE").unwrap_or(0);

    pub static ref ROOT_PREFIX: String =
        env::var("SCX_SYSFS_PREFIX").unwrap_or("".to_string());
}

fn load_vmlinux_btf() -> &'static mut btf {
    let btf = unsafe { btf__load_vmlinux_btf() };
    if btf.is_null() {
        panic!("btf__load_vmlinux_btf() returned NULL, was CONFIG_DEBUG_INFO_BTF enabled?")
    }
    unsafe { &mut *btf }
}

lazy_static::lazy_static! {
    static ref VMLINUX_BTF: &'static mut btf = load_vmlinux_btf();
}

fn btf_kind(t: &btf_type) -> u32 {
    (t.info >> 24) & 0x1f
}

fn btf_vlen(t: &btf_type) -> u32 {
    t.info & 0xffff
}

fn btf_kflag(t: &btf_type) -> bool {
    (t.info >> 31) != 0
}

fn btf_type_plus_1(t: &btf_type) -> *const c_void {
    let ptr_val = t as *const btf_type as usize;
    (ptr_val + size_of::<btf_type>()) as *const c_void
}

fn btf_enum(t: &btf_type) -> &[btf_enum] {
    let ptr = btf_type_plus_1(t);
    unsafe { from_raw_parts(ptr as *const btf_enum, btf_vlen(t) as usize) }
}

fn btf_enum64(t: &btf_type) -> &[btf_enum64] {
    let ptr = btf_type_plus_1(t);
    unsafe { from_raw_parts(ptr as *const btf_enum64, btf_vlen(t) as usize) }
}

fn btf_members(t: &btf_type) -> &[btf_member] {
    let ptr = btf_type_plus_1(t);
    unsafe { from_raw_parts(ptr as *const btf_member, btf_vlen(t) as usize) }
}

fn btf_params(t: &btf_type) -> &[btf_param] {
    let ptr = btf_type_plus_1(t);
    unsafe { from_raw_parts(ptr as *const btf_param, btf_vlen(t) as usize) }
}

fn btf_name_str_by_offset(btf: &btf, name_off: u32) -> Result<&str> {
    let n = unsafe { btf__name_by_offset(btf, name_off) };
    if n.is_null() {
        bail!("btf__name_by_offset() returned NULL");
    }
    unsafe { CStr::from_ptr(n) }
        .to_str()
        .with_context(|| format!("Failed to convert {:?} to string", n))
}

/// Recover the true value of a 64-bit enum enumerator whose kernel BTF entry
/// was truncated to its low 32 bits.
///
/// Kernels whose BTF was generated without BTF_KIND_ENUM64 support encode
/// 64-bit enums as 8-byte BTF_KIND_ENUM entries whose enumerator values only
/// carry the low 32 bits. This happens with pahole < 1.24, which predates
/// ENUM64, and with pahole passing --skip_encoding_btf_enum64 (e.g. Google's
/// Container-Optimized OS / GKE kernels deliberately pass it for backward
/// compatibility with older BTF consumers). The high bits
/// can't be recovered from kernel BTF, so substitute the value from the
/// vmlinux.h this tree was built against, cross-checked against the low 32
/// bits the kernel did provide.
///
/// Note that this is a best-effort recovery, not a ground truth. The
/// substitution assumes the running kernel agrees with this tree's vmlinux.h
/// on the high 32 bits, but only the low 32 bits can actually be verified.
/// The cross-check is vacuous for enumerators whose value has no low bits
/// set (e.g. SCX_DSQ_FLAG_BUILTIN, __SCX_ENQ_INTERNAL_MASK,
/// SCX_ENQ_CLEAR_OPSS, SCX_ECODE_*): their lo32 is 0 and matches anything,
/// so those substitutions rest entirely on the high bits never moving. An
/// enumerator missing from the table (a kernel newer than this tree's
/// vmlinux.h, or a stale autogen table) can't be recovered at all. If a
/// substitution is ever wrong, the scheduler operates on bogus values (e.g.
/// dispatching to nonexistent DSQ ids or silently dropping flags) and can
/// wildly malfunction, which is why the mismatch and table-miss paths refuse
/// instead of guessing.
fn recover_truncated_enum64_from(
    table: &[(&str, &str, u64)],
    type_name: &str,
    name: &str,
    lo32: u32,
) -> Result<u64> {
    static WARN_ONCE: std::sync::Once = std::sync::Once::new();

    let Some(&(_, _, abi_val)) = table.iter().find(|(t, n, _)| *t == type_name && *n == name)
    else {
        // Unknown enumerator (likely a stale autogen table). Fail
        // pessimistically to avoid returning an invalid value. Log too, as
        // callers commonly swallow the error with .unwrap_or(0).
        let msg = format!(
            "kernel BTF truncates 64-bit enum {}::{} to 0x{:x}; 64-bit \
             variant not found in vmlinux.h",
            type_name, name, lo32
        );
        error!("{}", msg);
        bail!(msg);
    };

    if abi_val <= u32::MAX as u64 {
        return Ok(lo32 as u64);
    }

    if abi_val as u32 != lo32 {
        // Log too, as callers commonly swallow the error with .unwrap_or(0).
        let msg = format!(
            "kernel BTF value of {}::{} (0x{:x}) doesn't match the low 32 bits \
             of the vmlinux.h value (0x{:x}); refusing to substitute",
            type_name, name, lo32, abi_val
        );
        error!("{}", msg);
        bail!(msg);
    }

    WARN_ONCE.call_once(|| {
        warn!(
            "kernel BTF lacks BTF_KIND_ENUM64 encoding (generated by \
             pahole < 1.24 or with --skip_encoding_btf_enum64), so 64-bit \
             scx enum values are truncated to their low 32 bits in kernel \
             BTF. Substituting the full 64-bit values from the vmlinux.h \
             this binary was built against, cross-checked against the low \
             32 bits the kernel does provide. The high 32 bits cannot be \
             verified: if the running kernel's actual values differ from \
             the build-time vmlinux.h (e.g. an enum that moved in a newer \
             kernel), the scheduler will operate on bogus values, such as \
             dispatching to nonexistent DSQ ids, and can wildly malfunction."
        );
    });
    Ok(abi_val)
}

fn recover_truncated_enum64(type_name: &str, name: &str, lo32: u32) -> Result<u64> {
    recover_truncated_enum64_from(enums_abi::ENUM_ABI_VALUES, type_name, name, lo32)
}

pub fn read_enum(type_name: &str, name: &str) -> Result<u64> {
    let btf: &btf = *VMLINUX_BTF;

    let c_type_name = CString::new(type_name).unwrap();
    let tid = unsafe { btf__find_by_name(btf, c_type_name.as_ptr()) };
    if tid < 0 {
        bail!("type {:?} doesn't exist, ret={}", type_name, tid);
    }

    let t = unsafe { btf__type_by_id(btf, tid as _) };
    if t.is_null() {
        bail!("btf__type_by_id({}) returned NULL", tid);
    }
    let t = unsafe { &*t };

    match btf_kind(t) {
        BTF_KIND_ENUM => {
            for e in btf_enum(t).iter() {
                if btf_name_str_by_offset(btf, e.name_off)? == name {
                    // Try to recover a 64-bit enum from an 8-byte BTF_KIND_ENUM that was encoded
                    // without ENUM64 support (old pahole or --skip_encoding_btf_enum64). Only
                    // scx_* types are covered by the substitution table; non-scx types fall
                    // through to the raw value so this generic utility keeps working for them.
                    if unsafe { t.__bindgen_anon_1.size } == 8 && type_name.starts_with("scx_") {
                        return recover_truncated_enum64(type_name, name, e.val as u32);
                    }
                    return Ok(if btf_kflag(t) {
                        e.val as i64 as u64
                    } else {
                        e.val as u32 as u64
                    });
                }
            }
        }
        BTF_KIND_ENUM64 => {
            for e in btf_enum64(t).iter() {
                if btf_name_str_by_offset(btf, e.name_off)? == name {
                    return Ok(((e.val_hi32 as u64) << 32) | (e.val_lo32) as u64);
                }
            }
        }
        _ => (),
    }

    Err(anyhow!("{:?} doesn't exist in {:?}", name, type_name))
}

/// Read an enum value from the first BTF enum type that contains it.
pub fn read_enum_any(type_names: &[&str], name: &str) -> Result<u64> {
    let mut errors = Vec::new();

    for type_name in type_names {
        match read_enum(type_name, name) {
            Ok(val) => return Ok(val),
            Err(err) => errors.push(format!("{}: {:#}", type_name, err)),
        }
    }

    bail!(
        "{:?} doesn't exist in any of {:?}: {}",
        name,
        type_names,
        errors.join("; ")
    )
}

pub fn struct_has_field(type_name: &str, field: &str) -> Result<bool> {
    let btf: &btf = *VMLINUX_BTF;

    let c_type_name = CString::new(type_name).unwrap();
    let tid = unsafe { btf__find_by_name_kind(btf, c_type_name.as_ptr(), BTF_KIND_STRUCT) };
    if tid < 0 {
        bail!("type {:?} doesn't exist, ret={}", type_name, tid);
    }

    let t = unsafe { btf__type_by_id(btf, tid as _) };
    if t.is_null() {
        bail!("btf__type_by_id({}) returned NULL", tid);
    }
    let t = unsafe { &*t };

    for m in btf_members(t).iter() {
        if btf_name_str_by_offset(btf, m.name_off)? == field {
            return Ok(true);
        }
    }

    Ok(false)
}

pub fn ksym_exists(ksym: &str) -> Result<bool> {
    let btf: &btf = *VMLINUX_BTF;

    let ksym_name = CString::new(ksym).unwrap();
    let tid = unsafe { btf__find_by_name(btf, ksym_name.as_ptr()) };
    Ok(tid >= 0)
}

/// A raw BPF instruction for the load probes below, laid out as the kernel
/// reads it: the two register nibbles follow the host's bitfield order.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProbeInsn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

const fn probe_insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> ProbeInsn {
    #[cfg(target_endian = "little")]
    let regs = (src << 4) | dst;
    #[cfg(target_endian = "big")]
    let regs = (dst << 4) | src;
    ProbeInsn {
        code,
        regs,
        off,
        imm,
    }
}

// Opcodes composed from linux/bpf_common.h and linux/bpf.h.
const PROBE_LD_IMM64: u8 = 0x18; // BPF_LD | BPF_DW | BPF_IMM
const PROBE_MOV64_REG: u8 = 0xbf; // BPF_ALU64 | BPF_MOV | BPF_X
const PROBE_MOV64_IMM: u8 = 0xb7; // BPF_ALU64 | BPF_MOV | BPF_K
const PROBE_ATOMIC_DW: u8 = 0xdb; // BPF_STX | BPF_ATOMIC | BPF_DW
const PROBE_EXIT: u8 = 0x95; // BPF_JMP | BPF_EXIT
const PROBE_ATOMIC_OR_FETCH: i32 = 0x41; // BPF_OR | BPF_FETCH
const PROBE_ADDR_SPACE_CAST: i16 = 1;

/// Load `insns` as a GPL program of `prog_type` with the BPF_F_* `flags`.
fn probe_prog_load(
    prog_type: bpf_prog_type,
    flags: u32,
    insns: &[ProbeInsn],
) -> io::Result<OwnedFd> {
    let mut opts = bpf_prog_load_opts {
        sz: size_of::<bpf_prog_load_opts>() as _,
        prog_flags: flags,
        ..Default::default()
    };
    let fd = unsafe {
        bpf_prog_load(
            prog_type,
            std::ptr::null(),
            c"GPL".as_ptr(),
            insns.as_ptr() as *const bpf_insn,
            insns.len() as _,
            &mut opts,
        )
    };
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(-fd));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A fetching OR on arena memory, which the verifier rejects where the JIT has
/// no lowering for it. The JITs accept the fetching AND, OR and XOR as a
/// group, so one probe covers all three. The arena has to be mapped before
/// the load because the verifier requires its user address to be known.
fn probe_arena_fetch_bitops() -> bool {
    let opts = bpf_map_create_opts {
        sz: size_of::<bpf_map_create_opts>() as _,
        map_flags: BPF_F_MMAPABLE,
        ..Default::default()
    };
    let map_fd = unsafe { bpf_map_create(BPF_MAP_TYPE_ARENA, std::ptr::null(), 0, 0, 1, &opts) };
    if map_fd < 0 {
        return false;
    }
    let map = unsafe { OwnedFd::from_raw_fd(map_fd) };
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            map.as_raw_fd(),
            0,
        )
    };
    if addr == libc::MAP_FAILED {
        return false;
    }

    let insns = [
        probe_insn(
            PROBE_LD_IMM64,
            1,
            BPF_PSEUDO_MAP_VALUE as u8,
            0,
            map.as_raw_fd(),
        ),
        probe_insn(0, 0, 0, 0, 0),
        probe_insn(PROBE_MOV64_REG, 1, 1, PROBE_ADDR_SPACE_CAST, 1),
        probe_insn(PROBE_MOV64_IMM, 2, 0, 0, 1),
        probe_insn(PROBE_ATOMIC_DW, 1, 2, 0, PROBE_ATOMIC_OR_FETCH),
        probe_insn(PROBE_MOV64_IMM, 0, 0, 0, 0),
        probe_insn(PROBE_EXIT, 0, 0, 0, 0),
    ];
    let loaded = probe_prog_load(BPF_PROG_TYPE_SYSCALL, BPF_F_SLEEPABLE, &insns).is_ok();
    unsafe { libc::munmap(addr, page) };
    loaded
}

// BPF_PROG_STREAM_OPEN and its attributes, absent from the pinned libbpf. The
// command number comes from the running kernel's BTF and is None on a kernel
// without the command.
const BPF_F_STREAM_NONBLOCK: u32 = 1;

lazy_static::lazy_static! {
    static ref BPF_PROG_STREAM_OPEN: Option<u64> =
        read_enum("bpf_cmd", "BPF_PROG_STREAM_OPEN").ok();
}

#[repr(C)]
struct ProgStreamOpenAttr {
    prog_fd: u32,
    stream_id: u32,
    flags: u32,
}

/// Open a read-only descriptor on one of `prog`'s streams, `stream_id` being
/// BPF_STREAM_STDOUT or BPF_STREAM_STDERR. Reads block unless `nonblock`.
/// poll(2) reports POLLIN for data and POLLHUP once the program is freed, with
/// buffered data still readable. A kernel without the command fails with
/// EINVAL.
pub fn prog_stream_open(
    prog: BorrowedFd<'_>,
    stream_id: u32,
    nonblock: bool,
) -> io::Result<OwnedFd> {
    let attr = ProgStreamOpenAttr {
        prog_fd: prog.as_raw_fd() as u32,
        stream_id,
        flags: if nonblock { BPF_F_STREAM_NONBLOCK } else { 0 },
    };
    let Some(cmd) = *BPF_PROG_STREAM_OPEN else {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as libc::c_long,
            &attr as *const ProgStreamOpenAttr as *const c_void,
            size_of::<ProgStreamOpenAttr>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn probe_prog_stream_open() -> bool {
    let insns = [
        probe_insn(PROBE_MOV64_IMM, 0, 0, 0, 0),
        probe_insn(PROBE_EXIT, 0, 0, 0, 0),
    ];
    let Ok(prog) = probe_prog_load(BPF_PROG_TYPE_SYSCALL, BPF_F_SLEEPABLE, &insns) else {
        return false;
    };
    prog_stream_open(prog.as_fd(), BPF_STREAM_STDOUT, true).is_ok()
}

// Bits of the scx_lib_features rodata word, mirroring enum scx_lib_feature in
// scheds/include/scx/features.bpf.h.
pub const SCX_LIB_FEAT_ARENA_FETCH_BITOPS: u64 = 1 << 0;

lazy_static::lazy_static! {
    /// The JIT lowers fetching AND, OR and XOR on arena pointers.
    pub static ref ARENA_FETCH_BITOPS: bool = probe_arena_fetch_bitops();

    /// prog_stream_open() works, so BPF streams can be polled.
    pub static ref PROG_STREAM_OPEN_SUPPORTED: bool = probe_prog_stream_open();

    /// Every probed kernel feature: its name, its bit in the scx_lib_features
    /// rodata word or zero when only userspace consults it, and whether the
    /// running kernel has it.
    pub static ref LIB_FEATURES: Vec<(&'static str, u64, bool)> = vec![
        ("arena_fetch_bitops", SCX_LIB_FEAT_ARENA_FETCH_BITOPS, *ARENA_FETCH_BITOPS),
        ("prog_stream_fds", 0, *PROG_STREAM_OPEN_SUPPORTED),
    ];
}

/// Offset and size of the rodata variable `name` in an open object's BTF,
/// None when the object has no such variable.
fn rodata_var(obj: &OpenObject, name: &str) -> Result<Option<(usize, usize)>> {
    let raw = unsafe { &*obj.as_libbpf_object().as_ptr() };
    let Some(btf) = libbpf_rs::btf::Btf::from_bpf_object(raw)? else {
        return Ok(None);
    };
    let mut var_off = None;
    for sec in btf.type_by_kind::<libbpf_rs::btf::types::DataSec<'_>>() {
        if sec.name() != Some(OsStr::new(".rodata")) {
            continue;
        }
        for var in sec.iter() {
            let ty: libbpf_rs::btf::types::Var<'_> = btf
                .type_by_id(var.ty)
                .ok_or_else(|| anyhow!("BTF datasec entry {:?} is not a variable", var.ty))?;
            if ty.name() == Some(OsStr::new(name)) {
                var_off = Some((var.offset as usize, var.size));
            }
        }
    }
    Ok(var_off)
}

/// Whether an open object has the rodata variable `name`.
pub fn has_rodata_var(obj: &OpenObject, name: &str) -> Result<bool> {
    Ok(rodata_var(obj, name)?.is_some())
}

/// Write `value` over the rodata variable `name` of an open object. Returns
/// false when the object has no such variable.
pub fn set_rodata_var(obj: &mut OpenObject, name: &str, value: &[u8]) -> Result<bool> {
    let Some((off, size)) = rodata_var(obj, name)? else {
        return Ok(false);
    };
    if size != value.len() {
        bail!(
            "rodata variable {name} is {size} bytes, not {}",
            value.len()
        );
    }
    for mut map in obj.maps_mut() {
        if !map.name().to_string_lossy().ends_with(".rodata") {
            continue;
        }
        let data = map
            .initial_value_mut()
            .ok_or_else(|| anyhow!("rodata map has no initial value"))?;
        let Some(slot) = data.get_mut(off..off + size) else {
            bail!(
                "rodata variable {name} lies outside the {} byte map",
                data.len()
            );
        };
        slot.copy_from_slice(value);
        return Ok(true);
    }
    bail!("object has no .rodata map for {name}")
}

/// Hand the probed features to the BPF side of an open object and log them,
/// at info when the kernel lacks any of them and at debug otherwise.
pub fn set_lib_features(obj: &mut OpenObject) -> Result<()> {
    let mut bits = 0;
    let mut missing = false;
    let mut line = String::new();
    for (name, bit, present) in LIB_FEATURES.iter() {
        if *present {
            bits |= bit;
        } else {
            missing = true;
        }
        line.push_str(&format!(" {name}={}", if *present { "yes" } else { "no" }));
    }
    set_rodata_var(obj, "scx_lib_features", &bits.to_ne_bytes())?;
    if missing {
        info!("kernel features:{line}");
    } else {
        debug!("kernel features:{line}");
    }
    Ok(())
}

/// Scan the running kernel's vmlinux BTF for scx kfuncs whose public-facing
/// prototype still carries the implicit `aux` (struct bpf_prog_aux *) argument.
///
/// This is the KF_IMPLICIT_ARGS-on-pahole-<1.26 bug: pahole < 1.26 fails to
/// split such kfuncs into a public prototype (without `aux`) and an `_impl`
/// variant (with it), so the visible prototype keeps `aux`. BPF programs that
/// declare the kfunc without it then fail to load with the confusing
/// 'func_proto incompatible with vmlinux' error. Returns the names of the
/// affected kfuncs, so a clear diagnostic can be produced on load failure.
pub fn malformed_scx_kfuncs() -> Vec<String> {
    let btf: &btf = *VMLINUX_BTF;
    let mut bad = Vec::new();
    let cnt = unsafe { btf__type_cnt(btf) };

    for id in 1..cnt {
        let t = unsafe { btf__type_by_id(btf, id) };
        if t.is_null() {
            continue;
        }
        let t = unsafe { &*t };
        if btf_kind(t) != BTF_KIND_FUNC {
            continue;
        }

        let Ok(name) = btf_name_str_by_offset(btf, t.name_off) else {
            continue;
        };
        if !(name.starts_with("scx_bpf_") || name.starts_with("__scx_bpf_")) {
            continue;
        }
        // The implicit `aux` argument legitimately appears on the `_impl`
        // variant that resolve_btfids splits off; only the public-facing name
        // (without the `_impl` suffix) should be free of it. On a broken kernel
        // the split never happens, so there is no `_impl` variant and the
        // public name itself keeps `aux`.
        if name.ends_with("_impl") {
            continue;
        }

        // FUNC -> FUNC_PROTO
        let proto_id = unsafe { t.__bindgen_anon_1.type_ };
        let pt = unsafe { btf__type_by_id(btf, proto_id) };
        if pt.is_null() {
            continue;
        }
        let pt = unsafe { &*pt };
        if btf_kind(pt) != BTF_KIND_FUNC_PROTO {
            continue;
        }

        if btf_params(pt).iter().any(|p| {
            p.name_off != 0 && matches!(btf_name_str_by_offset(btf, p.name_off), Ok("aux"))
        }) {
            bad.push(name.to_string());
        }
    }

    bad
}

pub fn in_kallsyms(ksym: &str) -> Result<bool> {
    let file = std::fs::File::open("/proc/kallsyms")?;
    let reader = std::io::BufReader::new(file);

    for line in reader.lines() {
        for sym in line.unwrap().split_whitespace() {
            if ksym == sym {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

/// Returns the mount point for a filesystem type.
pub fn get_fs_mount(mount_type: &str) -> Result<Vec<std::path::PathBuf>> {
    let proc_mounts_path = std::path::Path::new(PROCFS_MOUNTS);

    let file = std::fs::File::open(proc_mounts_path)
        .with_context(|| format!("Failed to open {}", proc_mounts_path.display()))?;

    let reader = BufReader::new(file);

    let mut mounts = Vec::new();
    for line in reader.lines() {
        let line = line.context("Failed to read line from /proc/mounts")?;
        let mount_info: Vec<&str> = line.split_whitespace().collect();

        if mount_info.len() > 3 && mount_info[2] == mount_type {
            let mount_path = std::path::PathBuf::from(mount_info[1]);
            mounts.push(mount_path);
        }
    }

    Ok(mounts)
}

/// Returns the tracefs mount point.
pub fn tracefs_mount() -> Result<std::path::PathBuf> {
    let mounts = get_fs_mount(TRACEFS)?;
    mounts.into_iter().next().context("No tracefs mount found")
}

/// Returns the debugfs mount point.
pub fn debugfs_mount() -> Result<std::path::PathBuf> {
    let mounts = get_fs_mount(DEBUGFS)?;
    mounts.into_iter().next().context("No debugfs mount found")
}

pub fn tracer_available(tracer: &str) -> Result<bool> {
    let base_path = tracefs_mount().unwrap_or_else(|_| debugfs_mount().unwrap().join("tracing"));
    let file = match std::fs::File::open(base_path.join("available_tracers")) {
        Ok(f) => f,
        Err(_) => return Ok(false),
    };
    let reader = std::io::BufReader::new(file);

    for line in reader.lines() {
        for tc in line.unwrap().split_whitespace() {
            if tracer == tc {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

pub fn tracepoint_exists(tracepoint: &str) -> Result<bool> {
    let base_path = tracefs_mount().unwrap_or_else(|_| debugfs_mount().unwrap().join("tracing"));
    let file = match std::fs::File::open(base_path.join("available_events")) {
        Ok(f) => f,
        Err(_) => return Ok(false),
    };
    let reader = std::io::BufReader::new(file);

    for line in reader.lines() {
        for tp in line.unwrap().split_whitespace() {
            if tracepoint == tp {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

/// Whether the kernel supports function tracing (CONFIG_FUNCTION_TRACER),
/// needed for fentry/fexit BPF programs to load or attach.
/// `/proc/sys/kernel/ftrace_enabled` only exists when it's compiled in,
/// so its presence is a cheap proxy.
pub fn function_tracer_available() -> bool {
    std::path::Path::new("/proc/sys/kernel/ftrace_enabled").exists()
}

/// Whether common.bpf.h's scx_lib_init_probe affects scheduling. Only the
/// slow path of is_migration_disabled() reads its result, on pre-v6.18
/// kernels without CONFIG_PREEMPT_RCU. Answers true when the kernel can't
/// be inspected.
pub fn prolog_probe_needed() -> bool {
    match kernel_major_minor() {
        Some(ver) if ver >= (6, 18) => return false,
        Some(_) => {}
        None => return true,
    }
    // From v6.12, the first with sched_ext, through v6.17,
    // task_struct.rcu_read_lock_nesting exists only with CONFIG_PREEMPT_RCU.
    !matches!(
        struct_has_field("task_struct", "rcu_read_lock_nesting"),
        Ok(true)
    )
}

fn kernel_major_minor() -> Option<(u32, u32)> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let mut nums = release.trim().split(|c: char| !c.is_ascii_digit());
    let major = nums.next()?.parse().ok()?;
    let minor = nums.next()?.parse().ok()?;
    Some((major, minor))
}

pub fn cond_kprobe_enable<T>(sym: &str, prog_ptr: &OpenProgramImpl<T>) -> Result<bool> {
    if in_kallsyms(sym)? {
        unsafe {
            bpf_program__set_autoload(prog_ptr.as_libbpf_object().as_ptr(), true);
        }
        return Ok(true);
    } else {
        warn!("symbol {sym} is missing, kprobe not loaded");
    }

    Ok(false)
}

pub fn cond_kprobes_enable<T>(kprobes: Vec<(&str, &OpenProgramImpl<T>)>) -> Result<bool> {
    // Check if all the symbols exist.
    for (sym, _) in kprobes.iter() {
        if !in_kallsyms(sym)? {
            warn!("symbol {sym} is missing, kprobe not loaded");
            return Ok(false);
        }
    }

    // Enable all the tracepoints.
    for (_, ptr) in kprobes.iter() {
        unsafe {
            bpf_program__set_autoload(ptr.as_libbpf_object().as_ptr(), true);
        }
    }

    Ok(true)
}

pub fn cond_kprobe_load<T>(sym: &str, prog_ptr: &OpenProgramImpl<T>) -> Result<bool> {
    if in_kallsyms(sym)? {
        unsafe {
            bpf_program__set_autoload(prog_ptr.as_libbpf_object().as_ptr(), true);
            bpf_program__set_autoattach(prog_ptr.as_libbpf_object().as_ptr(), false);
        }
        return Ok(true);
    } else {
        warn!("symbol {sym} is missing, kprobe not loaded");
    }

    Ok(false)
}

pub fn cond_kprobe_attach<T>(sym: &str, prog_ptr: &ProgramImpl<T>) -> Result<bool> {
    if in_kallsyms(sym)? {
        unsafe {
            bpf_program__attach(prog_ptr.as_libbpf_object().as_ptr());
        }
        return Ok(true);
    } else {
        warn!("symbol {sym} is missing, kprobe not loaded");
    }

    Ok(false)
}

pub fn cond_tracepoint_enable<T>(tracepoint: &str, prog_ptr: &OpenProgramImpl<T>) -> Result<bool> {
    if tracepoint_exists(tracepoint)? {
        unsafe {
            bpf_program__set_autoload(prog_ptr.as_libbpf_object().as_ptr(), true);
        }
        return Ok(true);
    } else {
        warn!("tracepoint {tracepoint} is missing, tracepoint not loaded");
    }

    Ok(false)
}

pub fn cond_tracepoints_enable<T>(tracepoints: Vec<(&str, &OpenProgramImpl<T>)>) -> Result<bool> {
    // Check if all the tracepoints exist.
    for (tp, _) in tracepoints.iter() {
        if !tracepoint_exists(tp)? {
            warn!("tracepoint {tp} is missing, tracepoint not loaded");
            return Ok(false);
        }
    }

    // Enable all the tracepoints.
    for (_, ptr) in tracepoints.iter() {
        unsafe {
            bpf_program__set_autoload(ptr.as_libbpf_object().as_ptr(), true);
        }
    }

    Ok(true)
}

pub fn is_sched_ext_enabled() -> io::Result<bool> {
    let content = std::fs::read_to_string("/sys/kernel/sched_ext/state")?;

    match content.trim() {
        "enabled" => Ok(true),
        "disabled" => Ok(false),
        _ => {
            // Error if the content is neither "enabled" nor "disabled"
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected content in /sys/kernel/sched_ext/state",
            ))
        }
    }
}

#[macro_export]
macro_rules! unwrap_or_break {
    ($expr: expr, $label: lifetime) => {{
        match $expr {
            Ok(val) => val,
            Err(e) => break $label Err(e),
        }
    }};
}

pub fn check_min_requirements(ops_struct: &str) -> Result<()> {
    // ec7e3b0463e1 ("implement-ops") in https://github.com/sched-ext/sched_ext
    // is the current minimum required kernel version.
    if let Ok(false) | Err(_) = struct_has_field(ops_struct, "dump") {
        bail!("{}.dump() missing, kernel too old?", ops_struct);
    }
    Ok(())
}

#[doc(hidden)]
#[rustfmt::skip]
#[macro_export]
macro_rules! __scx_ops_open {
    ($builder: expr, $obj_ref: expr, $ops: ident, $ops_struct: literal, $open_opts: expr) => { 'block: {
        scx_utils::paste! {
        scx_utils::unwrap_or_break!(scx_utils::compat::check_min_requirements($ops_struct), 'block);
            use ::anyhow::Context;
            use ::libbpf_rs::skel::OpenSkel;
            use ::libbpf_rs::skel::SkelBuilder;

            let mut skel = match $open_opts {
                Some(opts_ref) => { // Match a reference directly
                    match $builder.open_opts(opts_ref, $obj_ref).context("Failed to open BPF program with options") {
                        Ok(val) => val,
                        Err(e) => break 'block Err(e),
                    }
                }
                None => {
                    match $builder.open($obj_ref).context("Failed to open BPF program") {
                        Ok(val) => val,
                        Err(e) => break 'block Err(e),
                    }
                }
            };

            if let Err(e) = scx_utils::compat::set_lib_features(skel.open_object_mut()) {
                break 'block Err(e);
            }

            let ops = skel.struct_ops.[<$ops _mut>]();
            let path = std::path::Path::new("/sys/kernel/sched_ext/hotplug_seq");

            let val = match std::fs::read_to_string(&path) {
                Ok(val) => val,
                Err(_) => {
                    break 'block Err(anyhow::anyhow!("Failed to open or read file {:?}", path));
                }
            };

            ops.hotplug_seq = match val.trim().parse::<u64>() {
                Ok(parsed) => parsed,
                Err(_) => {
                    break 'block Err(anyhow::anyhow!("Failed to parse hotplug seq {}", val));
                }
            };

            if let Ok(s) = ::std::env::var("SCX_TIMEOUT_MS") {
                skel.struct_ops.[<$ops _mut>]().timeout_ms = match s.parse::<u32>() {
                    Ok(ms) => {
                        ::scx_utils::info!("Setting timeout_ms to {} based on environment", ms);
                        ms
                    },
                    Err(e) => {
                        break 'block anyhow::Result::Err(e).context("SCX_TIMEOUT_MS has invalid value");
                    },
                };
            }

            {
                let ops = skel.struct_ops.[<$ops _mut>]();

                let name_field = &mut ops.name;

                let version_suffix = ::scx_utils::build_id::ops_version_suffix(env!("CARGO_PKG_VERSION"));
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

            $crate::import_enums!(skel);

            let result = ::anyhow::Result::Ok(skel);

            result
        }
    }};
}

/// struct sched_ext_ops can change over time. If compat.bpf.h::SCX_OPS_DEFINE()
/// is used to define ops, and scx_ops_open!(), scx_ops_load!(), and
/// scx_ops_attach!() are used to open, load and attach it, backward
/// compatibility is automatically maintained where reasonable.
#[macro_export]
macro_rules! scx_ops_open {
    ($builder: expr, $obj_ref: expr, $ops: ident, $open_opts: expr) => {
        $crate::__scx_ops_open!($builder, $obj_ref, $ops, "sched_ext_ops", $open_opts)
    };
}

/// BPF_PROG_LOAD flag under which a load or store through a plain scalar is an
/// arena access, from 4c651a91bdfc in bpf-next. Not yet in the uapi header
/// libbpf-sys 1.7 ships.
pub const BPF_F_ARENA_SCALAR: u32 = 1 << 8;

/// Open a cid-form (struct sched_ext_ops_cid) skeleton. Pair with
/// scx_ops_cid_load!(), which skips the fix-ups for the cpu-form-only cgroup
/// callbacks that don't exist in the cid form.
///
/// A cid-form scheduler registers through bpf_scx_reg_cid() rather than
/// bpf_scx_reg(), so common.bpf.h's prolog probe gets repointed at it. Both
/// the cid form and bpf_scx_reg_cid() appeared in v7.2, so a kernel that
/// accepts this skeleton always has the symbol.
///
/// An object built with SCX_ARENA_SCALAR carries the __SCX_MARKER_arena_scalar
/// rodata marker and is loaded with BPF_F_ARENA_SCALAR. One without the marker
/// loads as before. The flag is in bpf-next (4c651a91bdfc) and due in v7.4, so
/// a marked object needs a kernel that has it.
#[macro_export]
macro_rules! scx_ops_cid_open {
    ($builder: expr, $obj_ref: expr, $ops: ident, $open_opts: expr) => {
        $crate::__scx_ops_open!($builder, $obj_ref, $ops, "sched_ext_ops_cid", $open_opts).and_then(
            |mut skel| {
                skel.progs
                    .scx_lib_init_probe
                    .set_attach_target(0, Some("bpf_scx_reg_cid".to_string()))?;
                if $crate::compat::has_rodata_var(
                    ::libbpf_rs::skel::OpenSkel::open_object(&skel),
                    "__SCX_MARKER_arena_scalar",
                )? {
                    for mut prog in
                        ::libbpf_rs::skel::OpenSkel::open_object_mut(&mut skel).progs_mut()
                    {
                        // libbpf-rs has no flags getter on an open program
                        let ptr = ::libbpf_rs::AsRawLibbpf::as_libbpf_object(&prog).as_ptr();
                        let flags = unsafe { ::libbpf_rs::libbpf_sys::bpf_program__flags(ptr) };
                        prog.set_flags(flags | $crate::compat::BPF_F_ARENA_SCALAR);
                    }
                }
                ::anyhow::Result::Ok(skel)
            },
        )
    };
}

/// struct sched_ext_ops can change over time. If compat.bpf.h::SCX_OPS_DEFINE()
/// is used to define ops, and scx_ops_open!(), scx_ops_load!(), and
/// scx_ops_attach!() are used to open, load and attach it, backward
/// compatibility is automatically maintained where reasonable.
/*
 * Load-time fix-ups that only exist in the cpu ops form. The cid form renamed
 * the cgroup callbacks to cpuctl_*, so referencing these members would not
 * compile against a cid-form skeleton.
 */
#[doc(hidden)]
#[rustfmt::skip]
#[macro_export]
macro_rules! __scx_ops_form_fixups {
    (cpu, $ops_ref: expr) => {
        if !$ops_ref.cgroup_set_bandwidth.is_null() {
            if let Ok(false) | Err(_) = scx_utils::compat::struct_has_field("sched_ext_ops", "cgroup_set_bandwidth") {
                ::scx_utils::warn!("kernel doesn't support ops.cgroup_set_bandwidth()");
                $ops_ref.cgroup_set_bandwidth = std::ptr::null_mut();
            }
        }
        if !$ops_ref.cgroup_set_idle.is_null() {
            if let Ok(false) | Err(_) = scx_utils::compat::struct_has_field("sched_ext_ops", "cgroup_set_idle") {
                ::scx_utils::warn!("kernel doesn't support ops.cgroup_set_idle()");
                $ops_ref.cgroup_set_idle = std::ptr::null_mut();
            }
        }
    };
    (cid, $ops_ref: expr) => {};
}

#[doc(hidden)]
#[rustfmt::skip]
#[macro_export]
macro_rules! __scx_ops_load {
    ($skel: expr, $ops: ident, $uei: ident, $form: ident) => { 'block: {
        scx_utils::paste! {
            use ::anyhow::Context;
            use ::libbpf_rs::skel::OpenSkel;

            {
                let ops = $skel.struct_ops.[<$ops _mut>]();
                $crate::__scx_ops_form_fixups!($form, ops);
                if !ops.sub_attach.is_null() {
                    if let Ok(false) | Err(_) = scx_utils::compat::struct_has_field("sched_ext_ops", "sub_attach") {
                        ::scx_utils::warn!("kernel doesn't support ops.sub_attach()");
                        ops.sub_attach = std::ptr::null_mut();
                    }
                }
                if !ops.sub_detach.is_null() {
                    if let Ok(false) | Err(_) = scx_utils::compat::struct_has_field("sched_ext_ops", "sub_detach") {
                        ::scx_utils::warn!("kernel doesn't support ops.sub_detach()");
                        ops.sub_detach = std::ptr::null_mut();
                    }
                }
                if ops.sub_cgroup_id > 0 {
                    if let Ok(false) | Err(_) = scx_utils::compat::struct_has_field("sched_ext_ops", "sub_cgroup_id") {
                        ::scx_utils::warn!("kernel doesn't support ops.sub_cgroup_id");
                        ops.sub_cgroup_id = 0;
                    }
                }
                if ops.rescue_bandwidth_ppt > 0 {
                    if let Ok(false) | Err(_) = scx_utils::compat::struct_has_field("sched_ext_ops", "rescue_bandwidth_ppt") {
                        ::scx_utils::warn!("kernel doesn't support ops.rescue_bandwidth_ppt");
                        ops.rescue_bandwidth_ppt = 0;
                    }
                }
                if ops.rescue_quantum_us > 0 {
                    if let Ok(false) | Err(_) = scx_utils::compat::struct_has_field("sched_ext_ops", "rescue_quantum_us") {
                        ::scx_utils::warn!("kernel doesn't support ops.rescue_quantum_us");
                        ops.rescue_quantum_us = 0;
                    }
                }
            }

            if !scx_utils::compat::function_tracer_available() {
                if scx_utils::compat::prolog_probe_needed() {
                    break 'block Err(anyhow::anyhow!(
                        "kernel is missing CONFIG_FUNCTION_TRACER, which pre-v6.18 \
                         kernels without CONFIG_PREEMPT_RCU need for scx_lib_init_probe"
                    ));
                }
                ::scx_utils::info!(
                    "kernel is missing CONFIG_FUNCTION_TRACER; skipping scx_lib_init_probe, which it doesn't need"
                );
                $skel.progs.scx_lib_init_probe.set_autoload(false);
            }

            scx_utils::uei_set_size!($skel, $ops, $uei);
            $skel.load().context("Failed to load BPF program").map_err(|e| {
                let bad = scx_utils::compat::malformed_scx_kfuncs();
                if bad.is_empty() {
                    e
                } else {
                    e.context(format!(
                        "the running kernel's BTF has malformed scx kfunc prototype(s): {}.\n\
                         \n\
                         These kfuncs are KF_IMPLICIT_ARGS but their public BTF prototype\n\
                         still carries the implicit 'struct bpf_prog_aux *' argument, which\n\
                         makes BPF programs fail to load with 'func_proto incompatible with\n\
                         vmlinux'. This happens when the kernel was built with pahole < 1.26.\n\
                         \n\
                         Fix: boot a kernel whose BTF was generated with pahole >= 1.26.\n\
                         Affected distros include Ubuntu 24.04 LTS. See kernel commit\n\
                         9edd04c4189e (\"docs: Raise minimum pahole version to 1.26 for\n\
                         KF_IMPLICIT_ARGS kfuncs\").",
                        bad.join(", ")
                    ))
                }
            }).inspect(|skel| {
                use ::libbpf_rs::skel::Skel;
                use ::libbpf_rs::AsRawLibbpf;

                /*
                 * Associate non-struct_ops BPF programs with the scheduler's
                 * struct_ops map so that the kernel can determine which
                 * scheduler a BPF program belongs to. Association is required
                 * once a root scheduler declares ops.sub_attach(). Skip
                 * silently when the running kernel predates
                 * BPF_PROG_ASSOC_STRUCT_OPS; on supporting kernels, stop at
                 * the first failure to avoid warning for every program.
                 */
                if scx_utils::compat::read_enum("bpf_cmd", "BPF_PROG_ASSOC_STRUCT_OPS").is_ok() {
                    let map_ptr = skel.maps.$ops.as_libbpf_object().as_ptr();
                    for prog in skel.object().progs() {
                        if prog.prog_type() == ::libbpf_rs::ProgramType::StructOps || !prog.autoload() {
                            continue;
                        }
                        let ret = unsafe {
                            ::libbpf_rs::libbpf_sys::bpf_program__assoc_struct_ops(
                                prog.as_libbpf_object().as_ptr(), map_ptr, std::ptr::null_mut())
                        };
                        if ret < 0 {
                            ::scx_utils::warn!("Failed to associate {} with {}: {}",
                                               prog.name().to_string_lossy(), stringify!($ops), ret);
                            break;
                        }
                    }
                }
            })
        }
    }};
}

/// struct sched_ext_ops can change over time. If compat.bpf.h::SCX_OPS_DEFINE()
/// is used to define ops, and scx_ops_open!(), scx_ops_load!(), and
/// scx_ops_attach!() are used to open, load and attach it, backward
/// compatibility is automatically maintained where reasonable.
#[macro_export]
macro_rules! scx_ops_load {
    ($skel: expr, $ops: ident, $uei: ident) => {
        $crate::__scx_ops_load!($skel, $ops, $uei, cpu)
    };
}

/// Load a cid-form (struct sched_ext_ops_cid) skeleton opened with
/// scx_ops_cid_open!(). Skips the cpu-form-only cgroup callback fix-ups (the
/// cid form renamed them to cpuctl_*); the fix-ups for fields shared by both
/// forms still apply.
#[macro_export]
macro_rules! scx_ops_cid_load {
    ($skel: expr, $ops: ident, $uei: ident) => {
        $crate::__scx_ops_load!($skel, $ops, $uei, cid)
    };
}

/// Must be used together with scx_ops_load!(). See there.
#[rustfmt::skip]
#[macro_export]
macro_rules! scx_ops_attach {
    ($skel: expr, $ops: ident) => {
        scx_ops_attach!($skel, $ops, false)
    };
    ($skel: expr, $ops: ident, $is_subsched: expr) => { 'block: {
        use ::anyhow::Context;
        use ::libbpf_rs::skel::Skel;

        if !$is_subsched && scx_utils::compat::is_sched_ext_enabled().unwrap_or(false) {
            break 'block Err(anyhow::anyhow!(
                "another sched_ext scheduler is already running"
            ));
        }
        $skel
            .attach()
            .context("Failed to attach non-struct_ops BPF programs")
            .and_then(|_| {
                $skel
                    .maps
                    .$ops
                    .attach_struct_ops()
                    .context("Failed to attach struct_ops BPF programs")
            })
    }};
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_read_enum() {
        assert_eq!(super::read_enum("pid_type", "PIDTYPE_TGID").unwrap(), 1);
    }

    #[test]
    fn test_read_enum_any() {
        assert_eq!(
            super::read_enum_any(&["NO_SUCH_TYPE", "pid_type"], "PIDTYPE_TGID").unwrap(),
            1
        );
        assert!(super::read_enum_any(&["NO_SUCH_TYPE", "pid_type"], "NO_SUCH_ENUM").is_err());
    }

    #[test]
    fn test_recover_truncated_enum64() {
        let table: &[(&str, &str, u64)] = &[
            ("scx_dsq_id_flags", "SCX_DSQ_LOCAL", 0x8000000000000002),
            ("scx_enq_flags", "SCX_ENQ_PREEMPT", 0x100000000),
            ("scx_enq_flags", "SCX_ENQ_HEAD", 0x10000),
        ];

        // >32-bit values with matching low bits get substituted.
        assert_eq!(
            super::recover_truncated_enum64_from(table, "scx_dsq_id_flags", "SCX_DSQ_LOCAL", 2)
                .unwrap(),
            0x8000000000000002
        );
        assert_eq!(
            super::recover_truncated_enum64_from(table, "scx_enq_flags", "SCX_ENQ_PREEMPT", 0)
                .unwrap(),
            0x100000000
        );
        // Sub-32-bit values truncate losslessly, so the kernel's value stays
        // authoritative even when it disagrees with the table.
        assert_eq!(
            super::recover_truncated_enum64_from(table, "scx_enq_flags", "SCX_ENQ_HEAD", 0x20000)
                .unwrap(),
            0x20000
        );
        // A low-32 mismatch on a >32-bit value is ABI drift; refuse.
        assert!(
            super::recover_truncated_enum64_from(table, "scx_dsq_id_flags", "SCX_DSQ_LOCAL", 3)
                .is_err()
        );
        // Unknown enumerators fail pessimistically (stale autogen table).
        assert!(
            super::recover_truncated_enum64_from(table, "scx_enq_flags", "SCX_ENQ_NEW", 7).is_err()
        );
    }

    #[test]
    fn test_enum_abi_table() {
        // Spot-check the autogenerated table against ABI values that have
        // been stable on every kernel that ships sched_ext.
        let find = |t: &str, n: &str| {
            super::enums_abi::ENUM_ABI_VALUES
                .iter()
                .find(|(ty, na, _)| *ty == t && *na == n)
                .map(|&(_, _, v)| v)
        };
        assert_eq!(
            find("scx_dsq_id_flags", "SCX_DSQ_FLAG_BUILTIN"),
            Some(1 << 63)
        );
        assert_eq!(
            find("scx_dsq_id_flags", "SCX_DSQ_LOCAL"),
            Some((1 << 63) | 2)
        );
        assert_eq!(
            find("scx_dsq_id_flags", "SCX_DSQ_LOCAL_ON"),
            Some((1 << 63) | (1 << 62))
        );
        assert_eq!(find("scx_public_consts", "SCX_SLICE_INF"), Some(u64::MAX));
        assert_eq!(find("scx_enq_flags", "SCX_ENQ_PREEMPT"), Some(1 << 32));
    }

    #[test]
    fn test_struct_has_field() {
        assert!(super::struct_has_field("task_struct", "flags").unwrap());
        assert!(!super::struct_has_field("task_struct", "NO_SUCH_FIELD").unwrap());
        assert!(super::struct_has_field("NO_SUCH_STRUCT", "NO_SUCH_FIELD").is_err());
    }

    #[test]
    fn test_ksym_exists() {
        assert!(super::ksym_exists("bpf_task_acquire").unwrap());
        assert!(!super::ksym_exists("NO_SUCH_KFUNC").unwrap());
    }

    #[test]
    fn test_malformed_scx_kfuncs() {
        // Just exercise the BTF walk; a correctly built running kernel reports
        // no malformed kfuncs, but we don't assert emptiness since the test may
        // run on an affected kernel.
        let bad = super::malformed_scx_kfuncs();
        assert!(bad.iter().all(|n| !n.ends_with("_impl")));
    }
}
