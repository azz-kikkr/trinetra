//! Bounded in-memory ring of decoded packets (header investigation). Oldest packets are
//! evicted first when either cap is reached.

use std::collections::VecDeque;
use std::sync::Arc;

use super::decode::{Decoded, MAX_HEADER_BYTES};

/// Most packets kept in memory.
pub const MAX_PACKETS: usize = 50_000;
/// Most estimated bytes kept in memory (records, header bytes and decoded metadata).
pub const MAX_BYTES: usize = 64 * 1024 * 1024;

/// Application a packet was attributed to (memoised the first time a query resolves it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRef {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct Record {
    pub id: u64,
    /// Capture timestamp, microseconds since the Unix epoch
    pub ts_us: i64,
    pub wire_len: u32,
    pub cap_len: u32,
    pub link_type: i32,
    pub decoded: Decoded,
    /// Raw bytes of the headers only (up to the end of the transport header, at most 256)
    pub header_bytes: Box<[u8]>,
    pub app: Option<Arc<AppRef>>,
}

impl Record {
    /// Builds a record, keeping only header bytes: everything from `decoded.headers_end` on is
    /// payload and is dropped here.
    #[must_use]
    pub fn new(ts_us: i64, wire_len: u32, data: &[u8], link_type: i32, decoded: Decoded) -> Self {
        let keep = decoded.headers_end.min(MAX_HEADER_BYTES).min(data.len());
        Self {
            id: 0,
            ts_us,
            wire_len,
            cap_len: u32::try_from(data.len()).unwrap_or(u32::MAX),
            link_type,
            header_bytes: data[..keep].into(),
            decoded,
            app: None,
        }
    }

    fn size(&self) -> usize {
        std::mem::size_of::<Self>() + self.header_bytes.len() + self.decoded.heap_size()
    }
}

#[derive(Debug)]
pub struct Ring {
    records: VecDeque<Record>,
    bytes: usize,
    max_packets: usize,
    max_bytes: usize,
    next_id: u64,
    /// Packets evicted to stay within the caps since the ring was last cleared
    pub evicted: u64,
}

impl Default for Ring {
    fn default() -> Self {
        Self::with_caps(MAX_PACKETS, MAX_BYTES)
    }
}

impl Ring {
    #[must_use]
    pub fn with_caps(max_packets: usize, max_bytes: usize) -> Self {
        Self { records: VecDeque::new(), bytes: 0, max_packets: max_packets.max(1), max_bytes, next_id: 1, evicted: 0 }
    }

    pub fn push(&mut self, mut r: Record) {
        r.id = self.next_id;
        self.next_id += 1;
        self.bytes += r.size();
        self.records.push_back(r);
        while self.records.len() > self.max_packets || (self.bytes > self.max_bytes && self.records.len() > 1) {
            if let Some(old) = self.records.pop_front() {
                self.bytes = self.bytes.saturating_sub(old.size());
                self.evicted += 1;
            }
        }
    }

    pub fn clear(&mut self) {
        self.records.clear();
        self.bytes = 0;
        self.evicted = 0;
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Identity of the current contents (first id, next id), for caching derived analysis.
    #[must_use]
    pub fn generation(&self) -> (u64, u64) {
        (self.records.front().map_or(0, |r| r.id), self.next_id)
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Record> + ExactSizeIterator {
        self.records.iter()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Record> {
        self.records.iter_mut()
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<&Record> {
        let first = self.records.front()?.id;
        let idx = usize::try_from(id.checked_sub(first)?).ok()?;
        self.records.get(idx).filter(|r| r.id == id)
    }
}
