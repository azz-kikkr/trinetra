fn main() {
    #[cfg(target_os = "linux")]
    {
        let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("connect.skel.rs");
        libbpf_cargo::SkeletonBuilder::new()
            .source("src/bpf/connect.bpf.c")
            .build_and_generate(&out)
            .expect("compile the eBPF program (needs clang)");
        println!("cargo:rerun-if-changed=src/bpf/connect.bpf.c");
    }
}
