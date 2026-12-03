// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.

//! Load-time composition. No provider table is ever populated: only the
//! final host table receives program FDs, once, before registration.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    path::PathBuf,
};

use anyhow::{Context, Result, bail, ensure};
use libbpf_rs::libbpf_sys as sys;
use libbpf_rs::{
    AsRawLibbpf, Btf, MapCore, MapFlags, MapType, Object, OpenObject, ProgramInput,
    btf::{
        BtfType, HasSize,
        types::{Composite, Ptr, Struct},
    },
};
use object::{Object as _, ObjectSection};

use crate::{
    RunOptions,
    config::{
        Callback, PLUGIN_ABI, PLUGIN_FORMAT, PLUGIN_HOST_SECTION, PLUGIN_INIT, PLUGIN_PROTECTED,
        PLUGIN_SECTION, PluginHeader,
    },
    member,
};

/// The syscall program that reads the CPUs' packing priorities.
const CPU_PRIORITY: &str = "rust_cpu_priority";

/// Check capabilities rather than uname so kernels with backports work too.
pub(crate) fn require_kernel(btf: &Btf<'_>) -> Result<()> {
    let check = || -> Result<()> {
        ensure!(
            crate::has_cid_form(btf),
            "missing sched_ext CID interface (sched_ext_ops_cid and scx_bpf_cid_topo)"
        );
        ensure!(
            crate::topology_is_sized(btf)?,
            "scx_bpf_cid_topo has the legacy two-argument prototype"
        );
        Ok(())
    };
    check().context(
        "plugins require Linux 7.3 or newer with the sched_ext CID interface \
         and scx_bpf_cid_topo(cid, out, out__sz)",
    )
}

/// The `PluginHeader` of an object, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Header {
    runtime: u32,
    contract: u32,
    host: String,
    name: String,
    callbacks: BTreeSet<Callback>,
}

impl Header {
    /// The header in `section` of the object `bytes`, None without one.
    fn read(bytes: &[u8], section: &str) -> Result<Option<Self>> {
        let elf = object::File::parse(bytes).context("read the ELF object")?;
        match elf.section_by_name(section) {
            Some(section) => Self::decode(section.data()?).map(Some),
            None => Ok(None),
        }
    }

    fn decode(data: &[u8]) -> Result<Self> {
        // The format comes first, so that another layout is named as such.
        let format = data
            .first_chunk()
            .map(|bytes| u32::from_ne_bytes(*bytes))
            .context("empty plugin header")?;
        ensure!(
            format == PLUGIN_FORMAT && data.len() == size_of::<PluginHeader>(),
            "the object was built for another version of the plugin format"
        );
        // SAFETY: the size matches, and every bit pattern is a valid
        // header, which has no padding.
        let header = unsafe { data.as_ptr().cast::<PluginHeader>().read_unaligned() };
        let text = |bytes: &[u8]| -> Result<String> {
            let end = bytes
                .iter()
                .position(|&byte| byte == 0)
                .context("unterminated name in the plugin header")?;
            Ok(std::str::from_utf8(&bytes[..end])?.to_owned())
        };
        ensure!(
            header.callbacks & !Callback::mask(Callback::ALL) == 0,
            "unknown callbacks in the plugin header"
        );
        Ok(Self {
            runtime: header.runtime,
            contract: header.contract,
            host: text(&header.host)?,
            name: text(&header.name)?,
            callbacks: Callback::ALL
                .iter()
                .copied()
                .filter(|callback| header.callbacks & callback.bit() != 0)
                .collect(),
        })
    }

    /// Was `plugin`, which replaces `callbacks`, built for this host?
    fn accepts(&self, plugin: &Self, callbacks: &BTreeSet<Callback>) -> Result<()> {
        ensure!(
            self.host == plugin.host,
            "plugin targets {}, host is {}",
            plugin.host,
            self.host
        );
        ensure!(
            self.contract == plugin.contract,
            "plugin was built for contract {} of {}, not {}",
            plugin.contract,
            self.host,
            self.contract
        );
        ensure!(
            self.runtime == PLUGIN_ABI && plugin.runtime == self.runtime,
            "plugin runtime ABI mismatch"
        );
        ensure!(!plugin.name.is_empty(), "plugin has no name");
        for callback in callbacks {
            ensure!(
                self.callbacks.contains(callback) && !PLUGIN_PROTECTED.contains(callback),
                "{} does not let plugins replace {}",
                self.host,
                callback.name()
            );
        }
        Ok(())
    }
}

/// The section prefixes of `scx_rustsched::plugin_params!`, which the type
/// follows, and of `plugin_counters!`.
const PARAM_PREFIX: &str = ".rodata.plugin.param.";
const COUNTER_PREFIX: &str = ".data.plugin.counter.";

/// The name and type of the plugin parameter `section` holds, if it does.
fn param_of(section: &str) -> Option<(&str, &str)> {
    section.strip_prefix(PARAM_PREFIX)?.rsplit_once('.')
}

/// What users call `item`, a parameter or a counter of `plugin`.
fn label(plugin: &str, item: &str) -> String {
    format!("{plugin}.{}", item.to_ascii_lowercase())
}

/// Does a map of a plugin belong to the plugin, rather than to the host
/// that has one of the same name?
fn private(name: &str, read_only: bool) -> Result<bool> {
    if name == ".rodata.config" || name.starts_with(crate::PARAM_PREFIX) {
        return Ok(false);
    }
    if [".data.plugin", ".bss.plugin", "plugin_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return Ok(true);
    }
    // The compiler's literals, and the plugin's own parameters.
    if name.starts_with(".rodata") || name.ends_with(".rodata") {
        ensure!(read_only, "{name} is not read-only");
        return Ok(true);
    }
    // Statics without a section of their own. The host may have such a
    // section too, with something else in it.
    ensure!(
        !name.ends_with(".data") && !name.ends_with(".bss"),
        "{name}: a plugin's state needs a section of its own, see shared!"
    );
    Ok(false)
}

/// The `NAME=VALUE` settings by name.
fn param_settings(settings: &[String]) -> Result<BTreeMap<&str, &str>> {
    let mut values = BTreeMap::new();
    for setting in settings {
        let (name, value) = setting
            .split_once('=')
            .with_context(|| format!("--plugin-param {setting}: needs NAME=VALUE"))?;
        ensure!(
            values.insert(name, value).is_none(),
            "--plugin-param sets {name} twice"
        );
    }
    Ok(values)
}

/// Show the value of a parameter of type `ty`, from its bytes.
fn param_text(ty: &str, data: &[u8]) -> String {
    let mut bytes = [0; 8];
    let signed = ty.starts_with('i') && data.last().is_some_and(|byte| byte & 0x80 != 0);
    if signed {
        bytes = [0xff; 8];
    }
    bytes[..data.len()].copy_from_slice(data);
    match (ty, u64::from_ne_bytes(bytes)) {
        ("bool", value) => (value != 0).to_string(),
        (_, value) if signed => (value as i64).to_string(),
        (_, value) => value.to_string(),
    }
}

fn kernel_member(callback: Callback, ops: Struct<'_>) -> String {
    let field = match callback {
        Callback::YieldTask => "yield",
        _ => callback.name(),
    };
    if let Some(suffix) = field.strip_prefix("cgroup_") {
        let renamed = format!("cpuctl_{suffix}");
        if Composite::from(ops)
            .iter()
            .any(|m| m.name == Some(OsStr::new(&renamed)))
        {
            return renamed;
        }
    }
    field.to_owned()
}

struct Pending {
    path: PathBuf,
    name: String,
    callbacks: BTreeSet<Callback>,
    object: OpenObject,
}

/// Validated objects, with no loaded programs or maps yet.
pub(crate) struct Plan {
    plugins: Vec<Pending>,
}

/// Objects stay alive with the host's Loaded handle, including its mmaped
/// arena and any statistics readers. The link is dropped first by run().
#[derive(Default)]
pub(crate) struct Providers {
    pub objects: Vec<Object>,
    pub callbacks: BTreeMap<Callback, usize>,
    pub counters: BTreeMap<String, (usize, String)>,
    /// The plugins' names, as `objects`.
    names: Vec<String>,
}

impl Providers {
    /// Run the `init()` of every plugin that has one. The scheduler is
    /// attached, so the host's state is there for it.
    pub fn init(&mut self) -> Result<()> {
        for (object, name) in self.objects.iter_mut().zip(&self.names) {
            let Some(program) = object
                .progs_mut()
                .find(|program| program.name() == OsStr::new(PLUGIN_INIT))
            else {
                continue;
            };
            let output = program
                .test_run(ProgramInput::default())
                .with_context(|| format!("run init() of plugin {name}"))?;
            match output.return_value as i32 {
                0 => {}
                errno => bail!(
                    "init() of plugin {name} failed: {}",
                    std::io::Error::from_raw_os_error(-errno)
                ),
            }
        }
        Ok(())
    }
}

/// Set the parameters of the plugin `name` that `settings` names, and take
/// them out of it.
fn set_params(
    object: &mut OpenObject,
    name: &str,
    settings: &mut BTreeMap<&str, &str>,
) -> Result<()> {
    for mut map in object.maps_mut() {
        let section = map.name().to_string_lossy().into_owned();
        let Some((tunable, ty)) = param_of(&section) else {
            continue;
        };
        let label = label(name, tunable);
        let data = map
            .initial_value_mut()
            .with_context(|| format!("parameter {label} has no value"))?;
        if let Some(text) = settings.remove(label.as_str()) {
            let value = crate::param_parse(ty, data.len(), text)
                .with_context(|| format!("parameter {label}: {text:?} is not a valid {ty}"))?;
            let size = data.len();
            data.copy_from_slice(&value.to_ne_bytes()[..size]);
        }
        log::info!("plugin param {label} = {}", param_text(ty, data));
    }
    Ok(())
}

/// The callbacks the programs of `object` replace.
fn callbacks_of(object: &OpenObject) -> Result<BTreeSet<Callback>> {
    let mut callbacks = BTreeSet::new();
    for program in object.progs() {
        let name = program.name().to_str().context("non-UTF8 plugin program")?;
        // The runtime emits this userspace topology probe even in a
        // plugin. Only the host loader runs it.
        if name == CPU_PRIORITY || name == PLUGIN_INIT {
            continue;
        }
        let callback = name
            .strip_prefix("scx_")
            .filter(|_| {
                program
                    .section()
                    .as_encoded_bytes()
                    .starts_with(b"struct_ops")
            })
            .and_then(|name| {
                Callback::ALL
                    .iter()
                    .find(|callback| callback.name() == name)
            })
            .with_context(|| format!("unexpected plugin program {name}"))?;
        callbacks.insert(*callback);
    }
    Ok(callbacks)
}

impl Plan {
    /// Open the plugins of `options` for the host object `host`.
    pub fn open(host: &[u8], options: &RunOptions) -> Result<Self> {
        let host = Header::read(host, PLUGIN_HOST_SECTION)?
            .context("this scheduler does not take plugins")?;
        let mut claimed = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut settings = param_settings(&options.plugin_params)?;
        let mut plugins = Vec::new();
        for path in &options.plugins {
            let bytes =
                std::fs::read(path).with_context(|| format!("read plugin {}", path.display()))?;
            let mut open = || -> Result<Pending> {
                let header = Header::read(&bytes, PLUGIN_SECTION)?
                    .context("the object is not a plugin: it has no .scx.plugin section")?;
                let mut object =
                    crate::open("scx_plugin", &bytes, &options.libbpf, options.verbose)?;
                let callbacks = callbacks_of(&object)?;
                host.accepts(&header, &callbacks)?;
                for &callback in &callbacks {
                    ensure!(
                        claimed.insert(callback),
                        "multiple plugins replace {}",
                        callback.name()
                    );
                }
                ensure!(
                    names.insert(header.name.clone()),
                    "multiple plugins are named {}",
                    header.name
                );
                set_params(&mut object, &header.name, &mut settings)?;
                Ok(Pending {
                    path: path.clone(),
                    name: header.name,
                    callbacks,
                    object,
                })
            };
            plugins.push(open().with_context(|| format!("plugin {}", path.display()))?);
        }
        ensure!(
            settings.is_empty(),
            "no plugin has the parameters: {}",
            settings.keys().copied().collect::<Vec<_>>().join(", ")
        );
        Ok(Self { plugins })
    }

    pub fn load(self, host: &Object) -> Result<Providers> {
        let mut providers = Providers::default();
        let kernel = Btf::from_vmlinux()?;
        let ops = kernel
            .type_by_name::<Struct<'_>>("sched_ext_ops_cid")
            .context("kernel has no CID struct_ops")?;
        for mut plugin in self.plugins {
            // libbpf uses the plugin's partial table to derive verifier
            // targets. That table is never populated or registered.
            for mut program in plugin.object.progs_mut() {
                if program.name() == OsStr::new(CPU_PRIORITY) {
                    program.set_autoload(false);
                }
            }
            for &callback in &plugin.callbacks {
                let field = kernel_member(callback, ops);
                ensure!(
                    Composite::from(ops)
                        .iter()
                        .any(|m| m.name == Some(OsStr::new(&field))),
                    "kernel lacks callback {}",
                    callback.name()
                );
            }
            // SAFETY: the object owns its BTF until after map validation.
            let plugin_btf =
                unsafe { sys::bpf_object__btf(plugin.object.as_libbpf_object().as_ptr()) };
            let host_btf = host.btf()?.context("host map BTF")?;
            for mut map in plugin.object.maps_mut() {
                let name = map
                    .name()
                    .to_str()
                    .context("non-UTF8 plugin map")?
                    .to_owned();
                if map.map_type() == MapType::StructOps {
                    continue;
                }
                let read_only = map.map_flags() & sys::BPF_F_RDONLY_PROG != 0;
                if private(&name, read_only)
                    .with_context(|| format!("plugin {}", plugin.path.display()))?
                {
                    continue;
                }
                let source = host
                    .maps()
                    .find(|m| m.name() == OsStr::new(&name))
                    .with_context(|| {
                        format!(
                            "plugin {}: the host has no map {name}, and a plugin's own \
                             starts with plugin_, .data.plugin or .bss.plugin",
                            plugin.path.display()
                        )
                    })?;
                // Resizable runtime maps get the host's final dimensions.
                map.set_max_entries(source.max_entries())?;
                if name == ".data.uei_dump" {
                    map.set_value_size(source.value_size())?;
                }
                validate_map(
                    &map,
                    &source,
                    plugin_btf,
                    host_btf.as_libbpf_object().as_ptr(),
                )?;
                map.reuse_fd(source.as_fd())
                    .with_context(|| format!("reuse plugin map {name}"))?;
            }
            let object = plugin
                .object
                .load()
                .with_context(|| format!("load plugin {}", plugin.path.display()))?;
            for map in object.maps() {
                let section = map.name().to_string_lossy().into_owned();
                let Some(counter) = section.strip_prefix(COUNTER_PREFIX) else {
                    continue;
                };
                let label = label(&plugin.name, counter);
                ensure!(
                    map.map_type() == MapType::Array
                        && map.key_size() == 4
                        && map.value_size() == 8
                        && map.max_entries() == 1,
                    "counter {label} must be a single u64 array value"
                );
                providers
                    .counters
                    .insert(label, (providers.objects.len(), section));
            }
            for callback in plugin.callbacks {
                log::info!("plugin {}: {}", plugin.path.display(), callback.name());
                providers
                    .callbacks
                    .insert(callback, providers.objects.len());
            }
            providers.names.push(plugin.name);
            providers.objects.push(object);
        }
        Ok(providers)
    }
}

fn validate_map(
    plugin: &libbpf_rs::OpenMapMut<'_>,
    host: &libbpf_rs::Map<'_>,
    plugin_btf: *const sys::btf,
    host_btf: *const sys::btf,
) -> Result<()> {
    let pp = plugin.as_libbpf_object().as_ptr();
    let hp = host.as_libbpf_object().as_ptr();
    // SAFETY: map handles remain alive throughout validation. Comparing
    // BTF as well as sizes rejects same-sized incompatible state layouts.
    unsafe {
        ensure!(
            plugin.map_type() == host.map_type()
                && plugin.key_size() == host.key_size()
                && plugin.value_size() == host.value_size()
                && plugin.map_flags() == sys::bpf_map__map_flags(hp)
                && sys::bpf_map__map_extra(pp) == sys::bpf_map__map_extra(hp),
            "incompatible imported map {:?}",
            plugin.name()
        );
        for (p, h) in [
            (
                sys::bpf_map__btf_key_type_id(pp),
                sys::bpf_map__btf_key_type_id(hp),
            ),
            (
                sys::bpf_map__btf_value_type_id(pp),
                sys::bpf_map__btf_value_type_id(hp),
            ),
        ] {
            ensure!(
                same_type(plugin_btf, p, host_btf, h, &mut BTreeSet::new())?,
                "imported map {:?} has a different BTF layout",
                plugin.name()
            );
        }
    }
    Ok(())
}

// BTF type IDs are local to an object. Compare the graph, including field
// names, offsets, integer encodings and array bounds, rather than IDs.
// Opaque arena contents are covered by the host contract version.
unsafe fn same_type(
    a: *const sys::btf,
    ai: u32,
    b: *const sys::btf,
    bi: u32,
    seen: &mut BTreeSet<(u32, u32)>,
) -> Result<bool> {
    if ai == 0 || bi == 0 {
        return Ok(ai == bi);
    }
    if !seen.insert((ai, bi)) {
        return Ok(true);
    }
    // SAFETY: libbpf validates the BTF when opening each object. Every
    // trailing record is bounded by the validated type's vlen and kind.
    unsafe {
        let at = sys::btf__type_by_id(a, ai)
            .as_ref()
            .context("invalid plugin BTF ID")?;
        let bt = sys::btf__type_by_id(b, bi)
            .as_ref()
            .context("invalid host BTF ID")?;
        let kind = |t: &sys::btf_type| (t.info >> 24) & 0x1f;
        let ak = kind(at);
        let bk = kind(bt);
        let modifier = |k| matches!(k, 8..=11 | 18);
        if modifier(ak) {
            return same_type(a, at.__bindgen_anon_1.type_, b, bi, seen);
        }
        if modifier(bk) {
            return same_type(a, ai, b, bt.__bindgen_anon_1.type_, seen);
        }
        if at.info != bt.info {
            return Ok(false);
        }
        let names_equal = |an, bn| -> Result<bool> {
            let ap = sys::btf__name_by_offset(a, an);
            let bp = sys::btf__name_by_offset(b, bn);
            ensure!(!ap.is_null() && !bp.is_null(), "invalid BTF name");
            Ok(std::ffi::CStr::from_ptr(ap) == std::ffi::CStr::from_ptr(bp))
        };
        if !names_equal(at.name_off, bt.name_off)? {
            return Ok(false);
        }
        let ap = (at as *const sys::btf_type).add(1).cast::<u32>();
        let bp = (bt as *const sys::btf_type).add(1).cast::<u32>();
        let count = (at.info & 0xffff) as usize;
        match ak {
            1 => Ok(at.__bindgen_anon_1.size == bt.__bindgen_anon_1.size && *ap == *bp),
            2 | 12 | 14 => {
                if ak == 14 && *ap != *bp {
                    return Ok(false);
                }
                same_type(
                    a,
                    at.__bindgen_anon_1.type_,
                    b,
                    bt.__bindgen_anon_1.type_,
                    seen,
                )
            }
            3 => Ok(*ap.add(2) == *bp.add(2)
                && same_type(a, *ap, b, *bp, seen)?
                && same_type(a, *ap.add(1), b, *bp.add(1), seen)?),
            4 | 5 | 15 => {
                if at.__bindgen_anon_1.size != bt.__bindgen_anon_1.size {
                    return Ok(false);
                }
                for i in 0..count {
                    let x = ap.add(3 * i);
                    let y = bp.add(3 * i);
                    if ak == 15 {
                        if *x.add(1) != *y.add(1)
                            || *x.add(2) != *y.add(2)
                            || !same_type(a, *x, b, *y, seen)?
                        {
                            return Ok(false);
                        }
                    } else if !names_equal(*x, *y)?
                        || *x.add(2) != *y.add(2)
                        || !same_type(a, *x.add(1), b, *y.add(1), seen)?
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            6 | 19 => {
                if at.__bindgen_anon_1.size != bt.__bindgen_anon_1.size {
                    return Ok(false);
                }
                let stride = if ak == 6 { 2 } else { 3 };
                for i in 0..count {
                    if !names_equal(*ap.add(stride * i), *bp.add(stride * i))? {
                        return Ok(false);
                    }
                    for j in 1..stride {
                        if *ap.add(stride * i + j) != *bp.add(stride * i + j) {
                            return Ok(false);
                        }
                    }
                }
                Ok(true)
            }
            7 | 16 => Ok(at.__bindgen_anon_1.size == bt.__bindgen_anon_1.size),
            _ => bail!("unsupported shared BTF kind {ak}"),
        }
    }
}

/// Save the host's shadow table before load. It contains libbpf program
/// pointers, not program FDs. Resolve them while the OpenObject is alive.
pub(crate) struct Table {
    fields: BTreeMap<String, Vec<u8>>,
    callbacks: BTreeMap<String, String>,
}

impl Table {
    pub fn capture(open: &mut OpenObject, bytes: &[u8], ops: &str) -> Result<Self> {
        let programs: BTreeMap<_, _> = open
            .progs()
            .map(|p| {
                (
                    p.as_libbpf_object().as_ptr() as usize as u64,
                    p.name().to_string_lossy().into_owned(),
                )
            })
            .collect();
        let btf = Btf::from_raw("host", bytes)?.context("host BTF")?;
        let structure = btf
            .type_by_name::<Struct<'_>>(crate::ops_type(ops))
            .context("host ops type")?;
        let map = open
            .maps_mut()
            .find(|m| m.name() == OsStr::new(ops))
            .context("host ops map")?;
        let data = map.initial_value().context("host shadow table")?;
        let mut fields = BTreeMap::new();
        let mut callbacks = BTreeMap::new();
        for entry in Composite::from(structure).iter() {
            let name = entry
                .name
                .context("anonymous ops field")?
                .to_str()
                .context("ops field name")?;
            let (ty, offset) = member(&btf, structure, name)?;
            let offset = offset as usize;
            if Ptr::try_from(ty).is_ok() {
                let pointer = u64::from_ne_bytes(
                    data.get(offset..offset + 8)
                        .context("callback outside shadow table")?
                        .try_into()?,
                );
                if pointer != 0 {
                    callbacks.insert(
                        name.to_owned(),
                        programs
                            .get(&pointer)
                            .context("unresolved host callback")?
                            .clone(),
                    );
                }
            } else {
                let size = type_size(&btf, ty)?;
                fields.insert(
                    name.to_owned(),
                    data.get(offset..offset + size)
                        .context("field outside shadow table")?
                        .to_vec(),
                );
            }
        }
        Ok(Self { fields, callbacks })
    }

    pub fn populate(&self, host: &Object, providers: &Providers, ops_name: &str) -> Result<()> {
        let kernel = Btf::from_vmlinux()?;
        let ops = kernel
            .type_by_name::<Struct<'_>>("sched_ext_ops_cid")
            .context("kernel ops")?;
        let wrapper = kernel
            .type_by_name::<Struct<'_>>("bpf_struct_ops_sched_ext_ops_cid")
            .context("kernel ops value")?;
        let (_, base) = member(&kernel, wrapper, "data")?;
        let mut value = vec![0_u8; wrapper.size()];
        for (name, bytes) in &self.fields {
            if let Ok((ty, offset)) = member(&kernel, ops, name) {
                ensure!(
                    type_size(&kernel, ty)? == bytes.len(),
                    "kernel ops field {name} changed size"
                );
                let start = (base + offset) as usize;
                value[start..start + bytes.len()].copy_from_slice(bytes);
            } else {
                ensure!(
                    bytes.iter().all(|b| *b == 0),
                    "kernel lacks nonzero ops field {name}"
                );
            }
        }
        let mut callbacks: BTreeMap<_, _> = self
            .callbacks
            .iter()
            .map(|(member, symbol)| (member.clone(), (symbol.clone(), None)))
            .collect();
        for (&callback, provider) in &providers.callbacks {
            callbacks.insert(
                kernel_member(callback, ops),
                (format!("scx_{}", callback.name()), Some(*provider)),
            );
        }
        for (callback, (symbol, provider)) in callbacks {
            let source = provider.map_or(host, |index| &providers.objects[index]);
            let program = source
                .progs()
                .find(|p| p.name() == OsStr::new(&symbol))
                .with_context(|| format!("missing program {symbol}"))?;
            let (_, offset) = member(&kernel, ops, &callback)?;
            let start = (base + offset) as usize;
            value[start..start + 8]
                .copy_from_slice(&(program.as_fd().as_raw_fd() as u64).to_ne_bytes());
        }
        let map = host
            .maps()
            .find(|m| m.name() == OsStr::new(ops_name))
            .context("host ops map")?;
        ensure!(
            map.value_size() as usize == value.len(),
            "kernel ops value size mismatch"
        );
        map.update(&0_u32.to_ne_bytes(), &value, MapFlags::ANY)
            .context("populate composed struct_ops")
    }
}

fn type_size(btf: &Btf<'_>, ty: BtfType<'_>) -> Result<usize> {
    // SAFETY: both the BTF pointer and its type ID are live and valid.
    let size =
        unsafe { sys::btf__resolve_size(btf.as_libbpf_object().as_ptr(), ty.type_id().into()) };
    ensure!(size >= 0, "cannot resolve BTF field size");
    Ok(size as usize)
}

pub(crate) fn attach(host: &Object, ops: &str) -> Result<OwnedFd> {
    ensure!(
        !crate::compat::is_sched_ext_enabled().unwrap_or(false),
        "another sched_ext scheduler is already running"
    );
    let map = host
        .maps()
        .find(|m| m.name() == OsStr::new(ops))
        .context("host ops map")?;
    // SAFETY: the populated map is live, opts may be NULL, and a successful
    // syscall returns a new FD owned by this function.
    let fd = unsafe {
        sys::bpf_link_create(
            map.as_fd().as_raw_fd(),
            0,
            sys::BPF_STRUCT_OPS,
            std::ptr::null(),
        )
    };
    ensure!(
        fd >= 0,
        "attach composed struct_ops: {}",
        std::io::Error::last_os_error()
    );
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bytes(header: &PluginHeader) -> &[u8] {
        // SAFETY: the header has no padding.
        unsafe {
            std::slice::from_raw_parts(std::ptr::from_ref(header).cast(), size_of::<PluginHeader>())
        }
    }

    /// Minimal kernel BTF, independent of the kernel running these tests.
    fn kernel_btf(cid: bool, arguments: Option<usize>, topology_size: u32) -> Btf<'static> {
        use std::ffi::CString;
        use std::io::Write;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        // SAFETY: all type IDs belong to this BTF. Copy the serialized data
        // before freeing it; no BTF references escape this block.
        let bytes = unsafe {
            let btf = sys::btf__new_empty();
            assert!(!btf.is_null());
            if cid {
                assert!(sys::btf__add_struct(btf, c"sched_ext_ops_cid".as_ptr(), 0) > 0);
            }
            let topology = sys::btf__add_struct(btf, c"scx_cid_topo".as_ptr(), topology_size);
            assert!(topology > 0);
            let pointer = sys::btf__add_ptr(btf, topology);
            assert!(pointer > 0);
            let int = sys::btf__add_int(btf, c"int".as_ptr(), 4, sys::BTF_INT_SIGNED as i32);
            assert!(int > 0);
            let size = sys::btf__add_int(btf, c"size_t".as_ptr(), 8, 0);
            assert!(size > 0);
            if let Some(arguments) = arguments {
                let proto = sys::btf__add_func_proto(btf, 0);
                assert!(proto > 0);
                for (index, ty) in [int, pointer, size, size]
                    .into_iter()
                    .take(arguments)
                    .enumerate()
                {
                    let name = CString::new(format!("p{index}")).unwrap();
                    assert_eq!(sys::btf__add_func_param(btf, name.as_ptr(), ty), 0);
                }
                assert!(
                    sys::btf__add_func(
                        btf,
                        c"scx_bpf_cid_topo".as_ptr(),
                        sys::BTF_FUNC_GLOBAL,
                        proto
                    ) > 0
                );
            }
            let mut len = 0;
            let data = sys::btf__raw_data(btf, &mut len);
            assert!(!data.is_null());
            let bytes = std::slice::from_raw_parts(data.cast::<u8>(), len as usize).to_vec();
            sys::btf__free(btf);
            bytes
        };
        let path = std::env::temp_dir().join(format!(
            "scx-plugin-kernel-{}-{}.btf",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = std::fs::File::create_new(&path).unwrap();
        file.write_all(&bytes).unwrap();
        let btf = Btf::from_path(&path);
        std::fs::remove_file(path).unwrap();
        btf.unwrap()
    }

    #[test]
    fn requires_sized_cid_topology_for_plugins() {
        for size in [24, 32, 40] {
            assert!(require_kernel(&kernel_btf(true, Some(3), size)).is_ok());
        }
        for (cid, arguments, size, reason) in [
            (false, Some(3), 40, "missing sched_ext CID interface"),
            (true, None, 40, "missing sched_ext CID interface"),
            (true, Some(2), 24, "legacy two-argument prototype"),
            (true, Some(2), 32, "legacy two-argument prototype"),
            (
                true,
                Some(4),
                40,
                "unsupported scx_bpf_cid_topo argument count",
            ),
            (true, Some(3), 48, "unexpected sized CID topology size"),
        ] {
            let error = require_kernel(&kernel_btf(cid, arguments, size)).unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("plugins require Linux 7.3"), "{message}");
            assert!(message.contains(reason), "{message}");
        }
        // The same legacy BTF remains usable without plugins.
        assert!(!crate::topology_is_sized(&kernel_btf(true, Some(2), 24)).unwrap());
    }

    #[test]
    fn reject_incompatible_plugins() {
        use Callback::{Dispatch, Enqueue, SelectCid, Tick};

        let offered = [SelectCid, Enqueue, Dispatch];
        let host = PluginHeader::new(1, "test", "", &offered);
        let host = Header::decode(bytes(&host)).unwrap();
        assert_eq!(host.callbacks, BTreeSet::from(offered));
        let fifo = PluginHeader::new(1, "test", "fifo", &[]);
        let accepts = |plugin: &PluginHeader, callbacks: &[Callback]| {
            let callbacks = callbacks.iter().copied().collect();
            host.accepts(&Header::decode(bytes(plugin)).unwrap(), &callbacks)
        };
        accepts(&fifo, &[SelectCid]).unwrap();
        accepts(&fifo, &[SelectCid, Enqueue]).unwrap();
        // Not offered, and offered although the runtime has work in it.
        assert!(accepts(&fifo, &[Tick]).is_err());
        assert!(accepts(&fifo, &[Dispatch]).is_err());
        for plugin in [
            PluginHeader::new(1, "other", "fifo", &[]),
            PluginHeader::new(2, "test", "fifo", &[]),
            PluginHeader::new(1, "test", "", &[]),
            PluginHeader {
                runtime: PLUGIN_ABI + 1,
                ..fifo
            },
        ] {
            assert!(accepts(&plugin, &[SelectCid]).is_err());
        }
    }

    #[test]
    fn reject_other_header_formats() {
        let header = PluginHeader::new(1, "test", "fifo", &[]);
        let data = bytes(&header);
        assert!(Header::decode(data).is_ok());
        assert!(Header::decode(&data[..data.len() - 1]).is_err());
        assert!(Header::decode(&[]).is_err());
        // The text an object carried before it had a header.
        let mut text = b"format=1\nhost=test\n".to_vec();
        text.resize(data.len(), b' ');
        assert!(Header::decode(&text).is_err());
        let unterminated = PluginHeader {
            name: [b'a'; 32],
            ..header
        };
        assert!(Header::decode(bytes(&unterminated)).is_err());
        let unknown = PluginHeader {
            callbacks: 1 << Callback::ALL.len(),
            ..header
        };
        assert!(Header::decode(bytes(&unknown)).is_err());
    }

    #[test]
    fn maps_are_shared_unless_the_name_says_otherwise() {
        for name in ["arena", "task_refs", ".data.packs", ".data.uei"] {
            assert!(!private(name, false).unwrap(), "{name}");
        }
        for name in [".rodata.config", ".rodata.param.SLICE_NS.u64"] {
            assert!(!private(name, true).unwrap(), "{name}");
        }
        for name in ["plugin_timers", ".data.plugin.counter.HITS", ".bss.plugin"] {
            assert!(private(name, false).unwrap(), "{name}");
        }
        for name in [
            ".rodata",
            "scx_plug.rodata",
            ".rodata.cst16",
            ".rodata.plugin.param.SIZE.u32",
        ] {
            assert!(private(name, true).unwrap(), "{name}");
            assert!(private(name, false).is_err(), "{name}");
        }
        for name in [".data", ".bss", "scx_plug.data", "scx_plug.bss"] {
            assert!(private(name, false).is_err(), "{name}");
        }
    }

    #[test]
    fn params_are_named_by_their_section() {
        assert_eq!(
            param_of(".rodata.plugin.param.SIZE.u32"),
            Some(("SIZE", "u32"))
        );
        // The host's tunables are shared, not set here.
        assert_eq!(param_of(".rodata.param.SIZE.u32"), None);
        assert_eq!(param_of(".rodata.plugin.literals"), None);
        assert_eq!(
            label("virtual_llc", "GROUP_CORES"),
            "virtual_llc.group_cores"
        );
    }

    #[test]
    fn param_settings_are_unique_pairs() {
        let settings = |list: &[&str]| {
            let list: Vec<_> = list.iter().map(|s| s.to_string()).collect();
            param_settings(&list).map(|found| found.len())
        };
        assert_eq!(settings(&["a.b=1", "a.c=0x10"]).unwrap(), 2);
        assert!(settings(&["a.b"]).is_err());
        assert!(settings(&["a.b=1", "a.b=2"]).is_err());
        assert_eq!(param_text("u32", &8_u32.to_ne_bytes()), "8");
        assert_eq!(param_text("i16", &(-3_i16).to_ne_bytes()), "-3");
        assert_eq!(param_text("bool", &[1]), "true");
    }

    #[test]
    fn shared_layout_checks_offsets_and_encodings() {
        // Construct BTFs without loading anything into the kernel. The
        // layouts deliberately have equal sizes but incompatible fields.
        unsafe {
            let a = sys::btf__new_empty();
            let b = sys::btf__new_empty();
            assert!(!a.is_null() && !b.is_null());
            let ai = sys::btf__add_int(a, c"word".as_ptr(), 4, 0);
            let bi = sys::btf__add_int(b, c"word".as_ptr(), 4, 0);
            let bs = sys::btf__add_int(b, c"word".as_ptr(), 4, 1);
            let state = |btf, word, offset| {
                let id = sys::btf__add_struct(btf, c"State".as_ptr(), 8);
                assert!(id > 0);
                assert_eq!(
                    sys::btf__add_field(btf, c"counter".as_ptr(), word, offset, 0),
                    0
                );
                id as u32
            };
            let original = state(a, ai, 0);
            let equivalent = state(b, bi, 0);
            let shifted = state(b, bi, 32);
            let signed = state(b, bs, 0);
            assert!(same_type(a, original, b, equivalent, &mut BTreeSet::new()).unwrap());
            assert!(!same_type(a, original, b, shifted, &mut BTreeSet::new()).unwrap());
            assert!(!same_type(a, original, b, signed, &mut BTreeSet::new()).unwrap());
            sys::btf__free(a);
            sys::btf__free(b);
        }
    }
}
