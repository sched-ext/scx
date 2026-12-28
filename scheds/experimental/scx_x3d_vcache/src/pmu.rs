use crate::{bpf::ScxX3dVcacheMaps, topology::cpus};
use anyhow::{Context, Result, ensure};
use libbpf_rs::{MapCore, MapFlags};
use perf_event_open_sys::bindings::{
    PERF_COUNT_HW_INSTRUCTIONS, PERF_FLAG_FD_CLOEXEC, PERF_TYPE_HARDWARE, PERF_TYPE_RAW,
    perf_event_attr,
};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Event {
    kind: u32,
    config: u64,
}

// Linux perf's amdzen4/cache.json and amdzen5/load-store.json both list
// ls_any_fills_from_sys.local_ccx and .dram_io_near for event 0x44.
pub fn events(cpuinfo: &str, online: u64) -> Result<[Event; 3]> {
    let mut seen = 0u64;
    let mut family = None;
    for record in cpuinfo.split("\n\n").filter(|s| !s.trim().is_empty()) {
        let field = |name: &str| {
            record
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(key, _)| key.trim() == name)
                .map(|(_, value)| value.trim())
                .with_context(|| format!("missing {name} in /proc/cpuinfo"))
        };
        let cpu: u32 = field("processor")?.parse()?;
        ensure!(
            cpu < u64::BITS && seen & (1u64 << cpu) == 0,
            "invalid processor ID {cpu}"
        );
        ensure!(
            field("vendor_id")? == "AuthenticAMD",
            "cpu{cpu} requires AuthenticAMD"
        );
        let id: u32 = field("cpu family")?.parse()?;
        ensure!(
            matches!(id, 25 | 26),
            "unsupported AMD family {id}, expected Zen 4 (25) or Zen 5 (26)"
        );
        ensure!(*family.get_or_insert(id) == id, "mixed CPU families");
        seen |= 1u64 << cpu;
    }
    ensure!(
        seen != 0 && seen == online,
        "/proc/cpuinfo does not match online CPUs"
    );
    Ok([
        Event {
            kind: PERF_TYPE_RAW,
            config: 0x244,
        },
        Event {
            kind: PERF_TYPE_RAW,
            config: 0x844,
        },
        Event {
            kind: PERF_TYPE_HARDWARE,
            config: PERF_COUNT_HW_INSTRUCTIONS.into(),
        },
    ])
}

impl Event {
    fn attr(self) -> perf_event_attr {
        let mut attr = perf_event_attr {
            size: size_of::<perf_event_attr>() as u32,
            type_: self.kind,
            config: self.config,
            ..Default::default()
        };
        attr.set_exclude_kernel(1);
        attr.set_exclude_hv(1);
        attr
    }

    fn open(self, cpu: u32) -> io::Result<OwnedFd> {
        let mut attr = self.attr();
        // SAFETY: attr is an initialized Linux perf_event_attr valid for this
        // synchronous call. -1 selects all tasks and no perf group.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &mut attr,
                -1i32,
                cpu,
                -1i32,
                PERF_FLAG_FD_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the syscall returned a fresh descriptor with sole ownership.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
}

pub fn populate(
    maps: &ScxX3dVcacheMaps<'_>,
    events: [Event; 3],
    online: u64,
) -> Result<Vec<OwnedFd>> {
    let mut fds = Vec::with_capacity(events.len() * online.count_ones() as usize);
    for (event, map) in events
        .into_iter()
        .zip([&maps.pmu_l3, &maps.pmu_dram, &maps.pmu_inst])
    {
        for cpu in cpus(online) {
            let fd = event
                .open(cpu)
                .with_context(|| format!("perf_event_open {:?} cpu{cpu}", map.name()))?;
            map.update(
                &cpu.to_ne_bytes(),
                &fd.as_raw_fd().to_ne_bytes(),
                MapFlags::ANY,
            )
            .with_context(|| format!("populate {:?} cpu{cpu}", map.name()))?;
            fds.push(fd);
        }
    }
    Ok(fds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(cpu: u32, vendor: &str, family: u32) -> String {
        format!("processor\t: {cpu}\nvendor_id\t: {vendor}\ncpu family\t: {family}\n\n")
    }

    #[test]
    fn zen4_and_zen5_use_documented_user_events() {
        for family in [25, 26] {
            let events = events(&record(0, "AuthenticAMD", family), 1).unwrap();
            assert_eq!(
                events.map(|e| (e.kind, e.config)),
                [(4, 0x244), (4, 0x844), (0, 1)]
            );
            for e in events {
                let a = e.attr();
                assert_eq!((a.type_, a.config), (e.kind, e.config));
                assert_eq!(
                    (
                        a.disabled(),
                        a.exclude_kernel(),
                        a.exclude_hv(),
                        a.exclude_user()
                    ),
                    (0, 1, 1, 0)
                );
            }
        }
    }

    #[test]
    fn reject_incomplete_or_unsupported_cpu_records() {
        let first = record(0, "AuthenticAMD", 26);
        for second in [
            String::new(),
            record(0, "AuthenticAMD", 26),
            record(1, "GenuineIntel", 26),
            record(1, "AuthenticAMD", 24),
            record(1, "AuthenticAMD", 25),
        ] {
            assert!(events(&(first.clone() + &second), 3).is_err());
        }
        assert!(events(&record(0, "AuthenticAMD", 23), 1).is_err());
        assert!(events(&(first + &record(63, "AuthenticAMD", 26)), (1u64 << 63) | 1).is_ok());
    }
}
