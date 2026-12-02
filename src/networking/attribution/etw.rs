//! Windows collector: Microsoft-Windows-Kernel-Network via ETW (ferrisetw).
//!
//! Every TCP/UDP send, receive, connect, accept and disconnect carries the owning PID and both
//! socket endpoints, so even connections that close before a socket-table poll are captured.
//! Starting a real-time ETW session requires administrator rights (or membership of
//! "Performance Log Users"); otherwise `start` fails and the caller falls back.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{UserTrace, stop_trace_by_name};
use listeners::Process;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use super::{FlowKey, FlowTable};

const SESSION_NAME: &str = "Trinetra-KernelNetwork";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
/// TCP disconnect (IPv4 / IPv6).
const DISCONNECT_IDS: [u16; 2] = [13, 29];
/// Process image names are re-resolved after this long (PID reuse).
const PID_CACHE_TTL: Duration = Duration::from_secs(30);

pub(super) fn start(table: Arc<FlowTable>) -> Result<(), String> {
    // a session left over from a previous run would make the start fail
    let _ = stop_trace_by_name(SESSION_NAME);

    let mut names: HashMap<u32, (Process, Instant)> = HashMap::new();
    let mut system = System::new().map_err(|e| format!("process table unavailable: {e:?}"))?;
    let callback = move |record: &EventRecord, locator: &SchemaLocator| {
        let Ok(schema) = locator.event_schema(record) else {
            return;
        };
        let parser = Parser::create(record, &schema);
        let (Ok(pid), Ok(saddr), Ok(daddr), Ok(sport), Ok(dport)) = (
            parser.try_parse::<u32>("PID"),
            parser.try_parse::<IpAddr>("saddr"),
            parser.try_parse::<IpAddr>("daddr"),
            parser.try_parse::<u16>("sport"),
            parser.try_parse::<u16>("dport"),
        ) else {
            return;
        };
        if pid == 0 {
            return;
        }
        let id = record.event_id();
        // TCP events are 10..=34, UDP events 42..=59; ports are in network byte order
        let key = FlowKey::new(
            id < 40,
            SocketAddr::new(saddr, u16::from_be(sport)),
            SocketAddr::new(daddr, u16::from_be(dport)),
        );
        let process = match names.get(&pid) {
            Some((p, t)) if t.elapsed() < PID_CACHE_TTL => p.clone(),
            _ => {
                let p = process_info(&mut system, pid);
                names.insert(pid, (p.clone(), Instant::now()));
                p
            }
        };
        table.record(key, process, DISCONNECT_IDS.contains(&id));
    };

    let provider = Provider::by_guid(KERNEL_NETWORK)
        .add_callback(callback)
        .build();
    let trace = UserTrace::new()
        .named(SESSION_NAME.to_string())
        .enable(provider)
        .start_and_process()
        .map_err(|e| {
            let e = format!("{e:?}");
            if e.contains("Access is denied")
                || e.contains("-2147024891")
                || e.contains("AccessDenied")
            {
                "ETW needs administrator rights".to_string()
            } else {
                format!("ETW session failed: {e}")
            }
        })?;
    // the session must live for the whole process lifetime
    std::mem::forget(trace);
    Ok(())
}

/// Name and image path of a running process (falls back to the bare PID once it has exited).
fn process_info(system: &mut System, pid: u32) -> Process {
    let spid = Pid::from_u32(pid);
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[spid]),
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );
    let path = system
        .process(spid)
        .and_then(|p| p.exe())
        .map(|p| p.to_string_lossy().into_owned());
    let name = match (&path, pid) {
        (Some(p), _) => std::path::Path::new(p)
            .file_name()
            .map_or_else(|| p.clone(), |n| n.to_string_lossy().into_owned()),
        (None, 4) => "System".to_string(),
        (None, _) => format!("PID {pid}"),
    };
    Process {
        pid,
        name,
        path: path.unwrap_or_default(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::net::{TcpStream, UdpSocket};

    /// Live check (`cargo test -- --ignored etw_live`): short-lived TCP + UDP flows of this
    /// process must be attributed to its PID; without elevation the admin error must surface.
    #[test]
    #[ignore = "needs live network; elevation for the ETW path"]
    fn etw_live() {
        let table = Arc::new(FlowTable::default());
        if let Err(e) = start(table.clone()) {
            assert_eq!(e, "ETW needs administrator rights");
            println!("fallback verified: {e}");
            return;
        }
        std::thread::sleep(Duration::from_secs(2));
        let tcp = TcpStream::connect("1.1.1.1:443").unwrap();
        let tcp_key = FlowKey::new(true, tcp.local_addr().unwrap(), tcp.peer_addr().unwrap());
        drop(tcp);
        let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
        udp.connect("1.1.1.1:53").unwrap();
        udp.send(&[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1]).unwrap();
        let udp_key = FlowKey::new(false, udp.local_addr().unwrap(), udp.peer_addr().unwrap());
        drop(udp);
        std::thread::sleep(Duration::from_secs(4));
        let me = std::process::id();
        let mine: Vec<_> = table
            .flows
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, e)| e.process.pid == me)
            .map(|(k, e)| format!("{k:?} closed={}", e.closed))
            .collect();
        println!("own flows: {mine:#?}");
        for key in [tcp_key, udp_key] {
            let owner = table.lookup(&key, Instant::now()).map(|p| (p.pid, p.name));
            println!("{key:?} -> {owner:?}");
            assert_eq!(owner.map(|o| o.0), Some(me));
        }
    }
}
