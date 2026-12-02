//! Native messaging host for the Trinetra browser companion.
//!
//! The browser starts this program and writes length-prefixed JSON messages to its stdin. Each
//! message is forwarded, as one line, to the Trinetra app over a local socket (a named
//! pipe on Windows). Nothing else is read, stored or sent anywhere. If the app isn't running,
//! messages are dropped.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{Read, Write};

use interprocess::local_socket::traits::Stream as _;
use interprocess::local_socket::{GenericNamespaced, Stream, ToNsName};

/// Must match `trinetra_core::backend::browser::SOCKET_NAME`.
const SOCKET_NAME: &str = "trinetra.browser";
/// Browsers cap messages to native hosts at 4 GB; the companion's are far smaller.
const MAX_MESSAGE: usize = 1 << 20;

fn connect() -> Option<Stream> {
    Stream::connect(SOCKET_NAME.to_ns_name::<GenericNamespaced>().ok()?).ok()
}

fn main() {
    let mut stdin = std::io::stdin().lock();
    let mut app: Option<Stream> = None;
    loop {
        let mut len = [0u8; 4];
        if stdin.read_exact(&mut len).is_err() {
            return; // browser closed the port
        }
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_MESSAGE {
            return;
        }
        let mut message = vec![0u8; len];
        if stdin.read_exact(&mut message).is_err() {
            return;
        }
        if message.contains(&b'\n') {
            continue; // serialized JSON never contains raw newlines
        }
        message.push(b'\n');
        if app.is_none() {
            app = connect();
        }
        if let Some(stream) = app.as_mut()
            && stream.write_all(&message).is_err()
        {
            app = None;
        }
    }
}
