# Privacy

Trinetra is local-first. It has no account, no telemetry, no analytics, no crash reporting and
no advertising, and it sends nothing about your traffic to the project or to anyone else.

## What Trinetra reads

- **Packet headers and handshakes** on the network adapter that carries your default route:
  addresses, ports, byte counts, and the server names visible in DNS answers and in TLS and QUIC
  handshakes. Packet payloads (page content, messages, files) are not stored or analysed, except
  in a **full packet capture** that you start yourself (with a privacy warning each time). Those
  files stay in the app's data folder until you delete them. See [CAPTURE.md](CAPTURE.md).
- **Which app owns each connection**, from your operating system's list of open connections and,
  where available, kernel events (Windows ETW as administrator; Linux eBPF).

## What Trinetra stores

- **History**: traffic totals per app, service and network over time, in a local SQLite file
  (`history.sqlite` in the app's data folder). You choose how long it's kept, you can pause it,
  and *History → Delete all history* erases it.
  - Windows: `%LOCALAPPDATA%\app.trinetra.desktop`
  - Linux: `~/.local/share/app.trinetra.desktop`
  - macOS: `~/Library/Application Support/app.trinetra.desktop`
- **Bandwidth accounting** (`accounting.sqlite`): byte totals per network interface from the
  system's counters, per 5 minutes, hour, day and month. No addresses, sites or app names.
  Recording can be switched off in *History → Bandwidth → Recording settings*.
- **Settings**: the retention period is kept in the history file; interface preferences in the
  app's local web storage on this computer.
- Live connection details are kept in memory only while the app runs.
- **Responsiveness log** (`diag.log`, at most about 2 MB): only anomalies such as a lock held
  for more than 250 ms, a stalled window or a pause in capture updates, with internal code
  locations and times. It contains no addresses, names or traffic, and is never sent anywhere.
  It's there so you can attach it to a bug report if Trinetra ever stops responding.

The generative views (Bindu, Living Earth, Sigils) are drawn on your computer from the traffic data
Trinetra already keeps, and send nothing. The Earth imagery and country shapes are bundled with
the app.

## What leaves your computer

Only when you click for it:

| Action | Sent to | What is sent |
|---|---|---|
| Atlas *Look up on RIPEstat*, routing history, neighbours | RIPE NCC (`stat.ripe.net`) | The selected address, prefix or ASN |
| Atlas *Look up RDAP* | The authoritative registry's RDAP server (found offline from IANA bootstrap data) | The selected address, prefix, ASN or domain |
| Atlas *Look up WHOIS* | `whois.iana.org`, then at most three servers it refers to (plain text, port 43) | The same |
| Atlas DNS lookups | Your system's configured DNS resolvers | The domain, or the address for a reverse lookup |
| Atlas *Traceroute* / *Measure latency and path* | The selected address and routers on the way | TCP handshakes and traceroute probes |
| Atlas *Download City Lite* | DB-IP (`download.db-ip.com`) | An ordinary file download |

Private, loopback, link-local and other special addresses are never sent to these services.

Trinetra does not resolve host names over the network; it only reads DNS answers your computer
already received. IP-to-ASN and country information comes from the bundled offline DB-IP Lite
database.

**Windows:** the Microsoft Edge WebView2 runtime that draws the interface contacts Microsoft
servers on its own at startup
([WebView2Feedback#5760](https://github.com/MicrosoftEdge/WebView2Feedback/issues/5760)).
Trinetra does not request this, and shows that traffic like any other.

## Privileges

The app itself never runs as root or administrator. Capture runs through Npcap (Windows), two
small group-restricted helpers (Linux) or the `access_bpf` group (macOS). See
[Privacy and privileges](../README.md#privacy-and-privileges) and [ARCHITECTURE.md](ARCHITECTURE.md).

## Sharing screenshots and reports

Trinetra's pages show your addresses, the sites and services you use and your provider. Remove
them before sharing a screenshot or bug report.
