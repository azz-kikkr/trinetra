//! Per-second activity by app, service, network and protocol for Packet River and Glance.
//! OWNER: UX workstream. Fed from `record_history` (one `Sample` per connection per tick);
//! bounded ring; queries for River windows and interval breakdowns are `impl Monitor` here.

use std::net::IpAddr;

/// One connection's bytes during one monitor tick (about one second).
#[derive(Clone, Debug)]
pub struct Sample {
    pub unix: u64,
    pub app: String,
    /// Service key as recorded in history (`None` = not identified)
    pub service: Option<String>,
    pub asn: String,
    pub organisation: String,
    /// "TCP" / "UDP" / other transport label
    pub protocol: String,
    pub remote: IpAddr,
    pub remote_port: Option<u16>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// The service name was seen in the connection itself
    pub observed: bool,
}

/// Bounded activity store. The UX workstream implements retention and queries.
#[derive(Default)]
pub struct Activity {}

impl Activity {
    pub fn record(&mut self, sample: Sample) {
        let _ = sample;
    }
}
