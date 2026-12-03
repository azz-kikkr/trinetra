//! Packet Laboratory backend: packet tap, header investigation ring, protocol tree, TCP/UDP
//! flow analysis, rolling capture and optional Wireshark tools.
//! OWNER: Packet engineering workstream.

use pcap::PacketHeader;
use sniffnet_packet_parser::LinkType;
use std::path::PathBuf;

/// Called once at start-up with the app's data folder (captures live under it).
pub fn init(data_dir: Option<PathBuf>) {
    let _ = data_dir;
}

/// Called by the capture loop for every captured frame, on the capture thread. Must be cheap
/// and never block: copy what the active mode needs into bounded buffers and return.
pub fn tap(header: &PacketHeader, data: &[u8], link_type: LinkType) {
    let _ = (header, data, link_type);
}
