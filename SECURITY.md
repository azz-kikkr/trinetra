# Security policy

## Supported versions

Security fixes are made for the current public beta (v0.4.0-rc.1) and the latest stable release
(v0.2.0). Known advisories and their exposure are listed in
[docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md#security-limitations).

## Reporting a vulnerability

Please report privately through GitHub:
[**Report a vulnerability**](https://github.com/azz-kikkr/trinetra/security/advisories/new)
(Security tab → *Report a vulnerability*). Don't open a public issue for security problems.

Include the affected version and platform, what an attacker could do, and steps to reproduce.
You'll get an acknowledgement as soon as the report has been read. Please allow time for a fix
before disclosing publicly.

Especially relevant areas:

- the Linux helpers `trinetra-capture` and `trinetra-ebpf`, which hold capabilities;
- macOS capture access (`capture-access.sh`);
- the Windows capture path through Npcap, and anything that would let the interface gain
  privileges;
- the on-request lookups (RDAP, WHOIS, DNS, RIPEstat, traceroute), and their guard against
  private and special addresses;
- parsing of untrusted packet data.

## Packages

Release packages are not code-signed (the macOS app is also not notarized). Verify downloads against `SHA256SUMS.txt` on the release
page ([how](docs/INSTALL.md#verify-the-download)).
