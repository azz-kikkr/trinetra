# Packet Laboratory: capture modes and retention

Trinetra captures the network adapter that carries your default route. What it keeps depends on
the mode you choose in **Packets**. The current mode is always shown in the status bar.

| Mode | What is kept | Where | Default |
|---|---|---|---|
| **Everyday** | Flow and traffic totals only (per app, service, network). Nothing per packet. | Memory; totals in local history | Yes |
| **Header investigation** | Decoded headers of each packet (Ethernet/VLAN, IPv4/IPv6, TCP/UDP/ICMP, DNS, TLS and QUIC handshake metadata) and up to 256 header bytes. **Payload is parsed out and discarded before anything is stored.** | Memory only, up to 50,000 packets or 64 MiB, oldest dropped first | No |
| **Full packet capture** | Complete packets, written to Wireshark-compatible pcap files | `captures/` in the app's data folder (user-only on Linux/macOS) | No. Asks for consent every time, with a privacy warning |

Packets from before you start a mode can't be recovered: Trinetra never invents retroactive
packets. Pausing monitoring stops capture in every mode.

## Full capture limits (all enforced; nothing grows without bound)

| Limit | Default | Allowed range |
|---|---|---|
| Segment file size | 64 MiB | 1 MiB – 1 GiB |
| Segment duration | 300 s | 10 s – 1 h |
| Rolling ring (oldest segment deleted first) | 512 MiB | 2 MiB – 64 GiB |
| Saved ("protected") captures | 2 GiB | 1 MiB – 64 GiB; saving beyond it is refused, never silently trimmed |
| Recording duration | 1 h | 10 s – 7 days |
| Stop when free disk space falls below | 2 GiB | 256 MiB – 1 TiB |

- **Save recent activity** moves the current ring segments into `captures/saved/` (counted against
  the saved-captures limit).
- **Export** copies files to a folder you choose. Exported files are never deleted by Trinetra.
- **Delete capture history** removes ring and saved segments (not exports).
- Dropped packets are shown as reported by the capture driver (adapter / buffer) and by
  Trinetra's own bounded queue.

## Filters

- **Capture filter** (BPF syntax, e.g. `host 192.0.2.1 and tcp port 443`): applied to packets
  before they are kept, in user space. It doesn't change what monitoring sees.
- **Display filter** (Trinetra's own, e.g. `tcp and port 443`, `dns.name ~ example`,
  `note == retransmission`, `app == firefox`): filters the retained packets. The field list is
  shown under the filter box.

## Analysis

Raw header fields and derived analysis are shown separately. Derived analysis, only where the
retained packets contain the evidence:

- **TCP:** handshake timing, connection lifecycle (open, FIN, RST), retransmission and
  out-of-order indicators, sequence gaps, duplicate ACKs, zero windows.
- **UDP:** datagram counts, lengths and activity over time. Trinetra doesn't infer UDP packet
  loss.

Malformed, fragmented and truncated packets are flagged, never guessed.

## Wireshark interoperability (optional)

If you installed Wireshark yourself, Trinetra detects `tshark`, `dumpcap` and `wireshark` and
offers:

- dissection of a retained capture file with a Wireshark display filter (at most 500 packets);
- conversation statistics;
- **Open in Wireshark**.

They run as separate programs, with fixed argument lists, a 30-second timeout and capped output.
Trinetra doesn't bundle or link any Wireshark code (GPL), and needs none of it for normal use.
Its own decoding covers the common protocols; it is not a replacement for Wireshark's
dissectors.

## Boundaries

- Only the default-route adapter is captured. VPN, virtual and loopback interfaces are not
  captured separately.
- Checksum and segmentation offload: Windows (and some Linux drivers) hand the capture
  coalesced segments larger than the link MTU and may show unverified checksums. Sizes are as
  seen by the host.
- TLS and QUIC content is encrypted and stays that way. Trinetra reads only handshake metadata,
  such as the server name. It never intercepts TLS.
- A TLS ClientHello split across several packets isn't reassembled, so its server name may be
  missing.
- Captured files contain your real traffic. Treat them like any sensitive file before sharing.
