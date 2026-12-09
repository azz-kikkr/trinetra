//! Network interface byte counters from the operating system (no packet capture, no privileges).
//!
//! - Windows: `GetIfTable2` (`MIB_IF_ROW2`, 64-bit octet counters). NDIS filter-module rows, which
//!   repeat their adapter's counters, are skipped so nothing is counted twice.
//! - Linux: `/sys/class/net/<if>/statistics/{rx,tx}_bytes` (the kernel's 64-bit counters, the same
//!   values rtnetlink reports).
//! - macOS: `sysctl(NET_RT_IFLIST2)` (`if_data64`, 64-bit counters; `getifaddrs` would wrap at 4 GiB).
//!
//! Counters are cumulative since the interface (or the machine) started; turning them into
//! traffic per interval is the caller's job (see `trinetra_core::backend::accounting`).

#![allow(unsafe_code)]

/// What kind of link an interface is. Only `Physical` interfaces carry traffic to the outside
/// world directly; tunnels and virtual adapters carry traffic that also crosses a physical one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Ethernet, Wi-Fi, cellular: hardware with a connector or radio
    Physical,
    /// VPN and tunnel adapters (WireGuard / Tailscale / Wintun, utun, tun/tap, PPP, IP-in-IP)
    Tunnel,
    /// Virtual switches, bridges, container and VM adapters
    Virtual,
    Loopback,
}

impl Kind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Physical => "physical",
            Kind::Tunnel => "tunnel",
            Kind::Virtual => "virtual",
            Kind::Loopback => "loopback",
        }
    }
}

/// One interface's counters at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfCounters {
    /// Stable identity across restarts (Windows: LUID; Linux and macOS: interface name)
    pub id: String,
    /// Short name (Windows alias such as "Wi-Fi"; Linux/macOS name such as "wlan0", "en0")
    pub name: String,
    /// Longer description where the OS has one (Windows adapter description)
    pub description: String,
    pub kind: Kind,
    pub up: bool,
    /// Changes when the OS recreates the interface (Linux/macOS ifindex; 0 on Windows, where the
    /// LUID already identifies an instance). A change means the counters restarted.
    pub instance: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Counters of every interface now.
///
/// # Errors
/// When the operating system call fails.
pub fn sample() -> Result<Vec<IfCounters>, String> {
    imp::sample()
}

/// When the machine booted (unix seconds, approximate to a few seconds). Counters restart at boot.
#[must_use]
pub fn boot_time() -> Option<u64> {
    imp::boot_time()
}

#[cfg(windows)]
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(windows)]
mod imp {
    use super::{IfCounters, Kind};
    use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use windows::Win32::System::SystemInformation::GetTickCount64;

    const IF_TYPE_PPP: u32 = 23;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    const IF_TYPE_TUNNEL: u32 = 131;
    const IF_OPER_STATUS_UP: i32 = 1;

    fn wide(s: &[u16]) -> String {
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        String::from_utf16_lossy(&s[..end])
    }

    pub fn sample() -> Result<Vec<IfCounters>, String> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        // SAFETY: GetIfTable2 allocates the table and writes its address to `table`; on success it
        // must be released with FreeMibTable, which happens below on every path.
        let status = unsafe { GetIfTable2(&raw mut table) };
        if status.is_err() || table.is_null() {
            return Err(format!("GetIfTable2 failed: {status:?}"));
        }
        let mut out = Vec::new();
        // SAFETY: on success `table` points to a MIB_IF_TABLE2 whose `Table` holds `NumEntries`
        // contiguous rows (a C flexible array); the slice lives until FreeMibTable.
        let rows = unsafe {
            let t = &*table;
            std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize)
        };
        for r in rows {
            let flags = r.InterfaceAndOperStatusFlags._bitfield;
            let hardware = flags & 0x01 != 0;
            let filter = flags & 0x02 != 0;
            // NDIS filter modules (WFP, QoS, VirtualBox...) repeat their adapter's counters
            if filter {
                continue;
            }
            let kind = match r.Type {
                IF_TYPE_SOFTWARE_LOOPBACK => Kind::Loopback,
                IF_TYPE_TUNNEL | IF_TYPE_PPP | IF_TYPE_PROP_VIRTUAL => Kind::Tunnel,
                _ if hardware => Kind::Physical,
                _ => Kind::Virtual,
            };
            // SAFETY: NET_LUID_LH is a union whose `Value` covers all 64 bits.
            let luid = unsafe { r.InterfaceLuid.Value };
            out.push(IfCounters {
                id: format!("luid:{luid:016x}"),
                name: wide(&r.Alias),
                description: wide(&r.Description),
                kind,
                up: r.OperStatus.0 == IF_OPER_STATUS_UP,
                instance: 0,
                rx_bytes: r.InOctets,
                tx_bytes: r.OutOctets,
            });
        }
        // SAFETY: `table` came from a successful GetIfTable2 and is freed exactly once.
        unsafe { FreeMibTable(table.cast()) };
        Ok(out)
    }

    pub fn boot_time() -> Option<u64> {
        // SAFETY: GetTickCount64 has no preconditions.
        let up = unsafe { GetTickCount64() } / 1000;
        Some(super::unix_now().saturating_sub(up))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{IfCounters, Kind};
    use std::fs;
    use std::path::Path;

    fn read_u64(p: &Path) -> Option<u64> {
        fs::read_to_string(p).ok()?.trim().parse().ok()
    }

    fn kind(dir: &Path, name: &str) -> Kind {
        let arphrd = read_u64(&dir.join("type")).unwrap_or(0);
        if arphrd == 772 || name == "lo" {
            return Kind::Loopback;
        }
        // tun/tap (tun_flags), WireGuard/IP tunnels (ARPHRD_NONE 65534, IPIP 768, SIT 776, GRE 778),
        // PPP (512)
        if dir.join("tun_flags").exists() || matches!(arphrd, 65534 | 768 | 776 | 778 | 512 | 823) {
            return Kind::Tunnel;
        }
        // enslaved to a physical interface (e.g. an accelerated-networking VF under Hyper-V's
        // netvsc): its traffic is also in the master's counters, so it must not be added again.
        // Members of bonds and bridges are unaffected: those masters have no backing device.
        if let Ok(master) = fs::read_link(dir.join("master"))
            && let Some(m) = master.file_name()
            && Path::new("/sys/class/net").join(m).join("device").exists()
        {
            return Kind::Virtual;
        }
        // a backing device (PCI, USB, SDIO...) means hardware; bridges, veth, docker have none
        if dir.join("device").exists() {
            Kind::Physical
        } else {
            Kind::Virtual
        }
    }

    pub fn sample() -> Result<Vec<IfCounters>, String> {
        let mut out = Vec::new();
        for entry in fs::read_dir("/sys/class/net").map_err(|e| e.to_string())? {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name().to_string_lossy().to_string();
            let dir = entry.path();
            let stats = dir.join("statistics");
            let (Some(rx), Some(tx)) = (read_u64(&stats.join("rx_bytes")), read_u64(&stats.join("tx_bytes"))) else {
                continue;
            };
            let state = fs::read_to_string(dir.join("operstate")).unwrap_or_default();
            out.push(IfCounters {
                id: name.clone(),
                description: String::new(),
                kind: kind(&dir, &name),
                up: matches!(state.trim(), "up" | "unknown"),
                instance: read_u64(&dir.join("ifindex")).unwrap_or(0),
                rx_bytes: rx,
                tx_bytes: tx,
                name,
            });
        }
        Ok(out)
    }

    pub fn boot_time() -> Option<u64> {
        let stat = fs::read_to_string("/proc/stat").ok()?;
        stat.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{IfCounters, Kind};

    fn kind(name: &str, ift: u8) -> Kind {
        const IFT_LOOP: u8 = 0x18;
        let p = |s: &str| name.starts_with(s);
        if ift == IFT_LOOP || p("lo") {
            Kind::Loopback
        } else if p("utun") || p("ipsec") || p("ppp") || p("gif") || p("stf") || p("tun") || p("tap") {
            Kind::Tunnel
        } else if p("bridge") || p("awdl") || p("llw") || p("ap") || p("anpi") || p("vmenet") || p("vnic") {
            Kind::Virtual
        } else if p("en") {
            Kind::Physical
        } else {
            Kind::Virtual
        }
    }

    pub fn sample() -> Result<Vec<IfCounters>, String> {
        let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0];
        let mut len: libc::size_t = 0;
        // SAFETY: a size query (null buffer) on a valid 6-element MIB.
        if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, std::ptr::null_mut(), &raw mut len, std::ptr::null_mut(), 0) } != 0 {
            return Err(format!("sysctl size: {}", std::io::Error::last_os_error()));
        }
        // room for interfaces appearing between the two calls
        len += len / 8 + 1024;
        let mut buf = vec![0u8; len];
        // SAFETY: `buf` has `len` writable bytes and `len` tells sysctl so.
        if unsafe { libc::sysctl(mib.as_mut_ptr(), 6, buf.as_mut_ptr().cast(), &raw mut len, std::ptr::null_mut(), 0) } != 0 {
            return Err(format!("sysctl: {}", std::io::Error::last_os_error()));
        }
        let mut out = Vec::new();
        let mut off = 0usize;
        let hdr = std::mem::size_of::<libc::if_msghdr2>();
        while off + 4 <= len {
            // every routing message starts with its u16 length; read it without alignment assumptions
            let msglen = usize::from(u16::from_ne_bytes([buf[off], buf[off + 1]]));
            if msglen == 0 || off + msglen > len {
                break;
            }
            let msgtype = buf[off + 3];
            if i32::from(msgtype) == libc::RTM_IFINFO2 && msglen >= hdr {
                // SAFETY: `msglen >= size_of::<if_msghdr2>()` bytes are in bounds; read_unaligned
                // copies the struct without requiring alignment.
                let m: libc::if_msghdr2 = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast()) };
                let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
                // SAFETY: `name` has IF_NAMESIZE bytes as if_indextoname requires.
                let ok = !unsafe { libc::if_indextoname(u32::from(m.ifm_index), name.as_mut_ptr()) }.is_null();
                if ok {
                    // SAFETY: if_indextoname wrote a NUL-terminated name into `name`.
                    let n = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_string_lossy().to_string();
                    let d = m.ifm_data;
                    out.push(IfCounters {
                        id: n.clone(),
                        description: String::new(),
                        kind: kind(&n, d.ifi_type),
                        up: m.ifm_flags & libc::IFF_UP != 0 && m.ifm_flags & libc::IFF_RUNNING != 0,
                        instance: u64::from(m.ifm_index),
                        rx_bytes: d.ifi_ibytes,
                        tx_bytes: d.ifi_obytes,
                        name: n,
                    });
                }
            }
            off += msglen;
        }
        Ok(out)
    }

    pub fn boot_time() -> Option<u64> {
        let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
        let mut size = std::mem::size_of::<libc::timeval>();
        let name = c"kern.boottime";
        // SAFETY: `tv` and `size` describe a writable timeval, as kern.boottime returns.
        let rc = unsafe { libc::sysctlbyname(name.as_ptr(), (&raw mut tv).cast(), &raw mut size, std::ptr::null_mut(), 0) };
        (rc == 0).then(|| u64::try_from(tv.tv_sec).unwrap_or(0))
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use super::IfCounters;
    pub fn sample() -> Result<Vec<IfCounters>, String> {
        Err("interface counters are not supported on this platform".into())
    }
    pub fn boot_time() -> Option<u64> {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn samples_this_machine() {
        let s = super::sample().expect("interface counters");
        assert!(!s.is_empty(), "at least one interface");
        for i in &s {
            assert!(!i.id.is_empty() && !i.name.is_empty(), "{i:?}");
        }
        let ids: std::collections::HashSet<_> = s.iter().map(|i| &i.id).collect();
        assert_eq!(ids.len(), s.len(), "interface identities are unique");
        assert!(super::boot_time().is_some_and(|b| b > 1_500_000_000));
    }
}
