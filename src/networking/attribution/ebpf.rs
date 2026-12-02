//! Linux collector: reads the `trinetra-ebpf` helper's reports of which process opened each
//! outgoing TCP connection (the helper alone holds the eBPF capabilities; see its crate docs).

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use listeners::Process;

use super::{FlowKey, FlowTable};

const HELPER: &str = "trinetra-ebpf";
const INSTALLED: [&str; 2] = ["/usr/lib/Trinetra/trinetra-ebpf", "/usr/lib/trinetra/trinetra-ebpf"];

/// Events the kernel-side ring buffer had to drop (reported by the helper).
pub static LOST: AtomicU64 = AtomicU64::new(0);

fn helper_path() -> Option<PathBuf> {
    let beside = std::env::current_exe().ok().map(|e| e.with_file_name(HELPER));
    beside.into_iter().chain(INSTALLED.iter().map(PathBuf::from)).find(|p| p.is_file())
}

/// Starts the helper and feeds `table` until it exits.
pub(super) fn start(table: Arc<FlowTable>) -> Result<(), String> {
    let path = helper_path().ok_or("the trinetra-ebpf helper isn't installed")?;
    let mut child = Command::new(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "kernel attribution needs membership of the trinetra-capture group".to_string()
            }
            _ => format!("can't start the eBPF helper: {e}"),
        })?;
    let stdout = child.stdout.take().ok_or("eBPF helper has no output")?;
    let (ready_tx, ready_rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("ebpf_attribution".to_string())
        .spawn(move || {
            let mut lines = BufReader::new(stdout).lines();
            let ready = matches!(lines.next(), Some(Ok(l)) if l == "ready");
            let _ = ready_tx.send(ready);
            if ready {
                for line in lines.map_while(Result::ok) {
                    handle(&table, &line);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        })
        .map_err(|e| e.to_string())?;
    match ready_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(true) => Ok(()),
        _ => Err("the eBPF helper couldn't attach (kernel BTF, CAP_BPF and CAP_PERFMON are required)".into()),
    }
}

fn handle(table: &FlowTable, line: &str) {
    let mut f = line.split(' ');
    match f.next() {
        Some("C") => {
            let parsed = (|| {
                let pid: u32 = f.next()?.parse().ok()?;
                let closed = f.next()? == "1";
                let source = SocketAddr::new(f.next()?.parse().ok()?, f.next()?.parse().ok()?);
                let destination = SocketAddr::new(f.next()?.parse().ok()?, f.next()?.parse().ok()?);
                let comm = f.next().unwrap_or_default().to_string();
                Some((pid, closed, source, destination, comm))
            })();
            if let Some((pid, closed, source, destination, comm)) = parsed {
                table.record(FlowKey::new(true, source, destination), process(pid, comm), closed);
            }
        }
        Some("L") => {
            if let Some(lost) = f.next().and_then(|n| n.parse().ok()) {
                LOST.store(lost, Ordering::Relaxed);
            }
        }
        _ => {}
    }
}

/// Name and path from /proc while the process runs (own processes); otherwise the kernel's
/// short command name, so even connections of processes that already exited keep a name.
fn process(pid: u32, comm: String) -> Process {
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned());
    let name = path
        .as_deref()
        .and_then(|p| std::path::Path::new(p).file_name())
        .map_or(comm, |n| n.to_string_lossy().into_owned());
    Process { pid, name, path: path.unwrap_or_default() }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn helper_lines_feed_the_flow_table() {
        let table = FlowTable::default();
        handle(&table, "C 4000000 0 192.0.2.10 50000 198.51.100.7 443 curl");
        handle(&table, "C garbage");
        handle(&table, "L 3");
        let key = FlowKey::new(true, "198.51.100.7:443".parse().unwrap(), "192.0.2.10:50000".parse().unwrap());
        let owner = table.lookup(&key, Instant::now()).unwrap();
        assert_eq!((owner.pid, owner.name.as_str()), (4_000_000, "curl"));
        assert_eq!(LOST.load(Ordering::Relaxed), 3);
    }
}
