// SPDX-License-Identifier: GPL-2.0-only
//! Example registration belongs with the plugins, not the host policy.

use scx_rustsched_build::{Spec, build_plugin, export_plugin};

/// The crate of each plugin, which names its object, and its manifest.
const PLUGINS: [(&str, &str); 3] = [
    ("scx_reevdf_borrowing", "plugins/borrowing/Cargo.toml"),
    ("scx_reevdf_heartbeat", "plugins/heartbeat/Cargo.toml"),
    ("scx_reevdf_virtual_llc", "plugins/virtual_llc/Cargo.toml"),
];

pub fn build(host: &Spec<'_>) {
    for (name, manifest) in PLUGINS {
        let spec = Spec {
            package: name,
            manifest,
            crate_name: name,
            catalog: host.catalog,
            kfuncs: host.kfuncs.clone(),
            ksyms: host.ksyms,
            variants: &[("sized", true)],
        };
        // Both builds write the same file in OUT_DIR: export it at once.
        build_plugin(&spec, "bpf");
        export_plugin(&spec, "bpf", name);
    }
}
