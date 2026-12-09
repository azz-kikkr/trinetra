# Internet Atlas: sources and what is sent

Atlas answers "who is this address, network or domain?" from several sources. They answer
different questions, and Trinetra keeps them apart:

| Question | Source | Leaves your computer? |
|---|---|---|
| What did *this computer* exchange with it? | Trinetra's own capture | No |
| Estimated country (and region/city if you added City Lite) | DB-IP Lite databases (offline) | No |
| Which network (ASN) owns the address? | DB-IP ASN Lite (offline) | No |
| Who registered it, and the published abuse contact | RDAP (authoritative registry, found via bundled IANA bootstrap data); WHOIS | Yes, on request |
| What does DNS say (A, AAAA, CNAME, MX, NS, TXT, PTR)? | Your system's configured DNS resolvers | Yes, on request |
| What do BGP route collectors see (prefix, origin, RPKI, AS paths, history, neighbours)? | RIPEstat (RIPE NCC) | Yes, on request |
| How does traffic get there from here? | Traceroute and a TCP handshake from your computer | Yes, on request (probes to the target) |

## Rules

- Nothing is sent until you press the button for that lookup. Each button says beforehand where
  the request goes and what it contains. Hovering never triggers a lookup.
- Private, loopback, link-local, CGNAT, multicast and documentation addresses are never sent to
  public services. The backend refuses them, not just the interface.
- All requests have a 15-second timeout and size limits. They use HTTPS, except WHOIS, which is
  plain text on TCP port 43 and labelled as such. Redirects are limited, and results are treated
  as untrusted text. Answers are cached in memory for a short time.

## Reading the results correctly

- **Registration country** is where the holder registered the resource. It is not where a
  server, network or person is.
- **Estimated geolocation** (DB-IP) is a statistical estimate of where an address is used, and
  can be wrong, especially for anycast and cloud addresses. Trinetra never infers a person's
  location.
- **BGP data is not your packets' path.** AS paths are what route collectors elsewhere on the
  internet observed. Only traceroute is measured from your computer, and it shows routers that
  answered, not the networks that carried the traffic.
- **Observed AS adjacencies** come from public AS paths seen by RIPE RIS peers, not from your
  traffic.

## Optional city-level database

DB-IP City Lite (about 120 MB compressed, CC BY 4.0) is not bundled. Atlas can download it into
the app's data folder when you ask. It checks the file before use. Without it, location is shown
at country level only.

Attribution: IP geolocation by [DB-IP](https://db-ip.com). Routing data: RIPEstat / RIPE RIS.
RDAP bootstrap: IANA.
