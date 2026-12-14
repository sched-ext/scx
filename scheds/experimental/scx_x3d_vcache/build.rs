use libbpf_cargo::SkeletonBuilder;
use std::{env, path::PathBuf};

fn main() {
    const SOURCE: &str = "src/bpf/scx_x3d_vcache.bpf.c";
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let include =
        env::var_os("VMLINUX_DIR").map_or_else(|| PathBuf::from("../../vmlinux"), PathBuf::from);

    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-env-changed=VMLINUX_DIR");
    println!(
        "cargo:rerun-if-changed={}",
        include.join("vmlinux.h").display()
    );

    SkeletonBuilder::new()
        .source(SOURCE)
        .obj(out.join("scx_x3d_vcache.bpf.o"))
        .reference_obj(true)
        .clang_args([
            "-mcpu=v3".as_ref(),
            "-Werror".as_ref(),
            "-isystem".as_ref(),
            include.as_os_str(),
        ])
        .build_and_generate(out.join("scx_x3d_vcache.skel.rs"))
        .expect("compile X3D BPF policy and generate skeleton");
}
