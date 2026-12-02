# Security policy

## Supported versions

Security fixes are made for the latest release only.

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
- the browser companion, its native host, and the local socket or pipe to the app;
- parsing of untrusted packet data.

## Packages

Release packages are not code-signed. Verify downloads against `SHA256SUMS.txt` on the release
page ([how](docs/INSTALL.md#verify-the-download)).
