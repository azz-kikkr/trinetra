//! `trinetra-ebpf`: reports which process opened each outgoing TCP connection (Linux).
//!
//! Privilege boundary. Installed `root:trinetra-capture 0750` with `cap_bpf,cap_perfmon=ep`:
//! the only capabilities needed to load its one embedded, read-only tracing program. It takes no
//! arguments, loads nothing else, drops all capabilities once the program is attached, and writes
//! one line per event to standard output for the unprivileged Trinetra app:
//!
//! - `ready` once attached;
//! - `C <pid> <closed 0|1> <source ip> <source port> <destination ip> <destination port> <comm>`;
//! - `L <lost events>` every 10 seconds (ring buffer overflow; never assumed to be zero).

#[cfg(target_os = "linux")]
mod linux;

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(e) = linux::run() {
        eprintln!("trinetra-ebpf: {e}");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("trinetra-ebpf: Linux only");
        std::process::exit(1);
    }
}
