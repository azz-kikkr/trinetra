# Live-testing checklist (v0.4.0-rc.1)

About 20 minutes. Please report results in a
[test report](https://github.com/azz-kikkr/trinetra/issues/new?template=test_report.yml).
Remove addresses, host names and other private data from screenshots.

Tell us: OS and version, CPU, and on Linux the desktop environment and Wayland or X11.

## 1. Install
- [ ] Download for your platform and check it against `SHA256SUMS.txt` ([how](INSTALL.md#verify-the-download)).
- [ ] Install as in [INSTALL.md](INSTALL.md). Trinetra starts without root or administrator rights.

## 2. Glance (without opening the main window)
- [ ] The tray / menu-bar icon shows a small live graph (Linux: needs a tray host).
- [ ] The hotkey (Windows/Linux Ctrl+Alt+Shift+T, macOS Cmd+Option+Shift+T) opens the flyout:
      rates, the last minute, top apps, today's traffic.
- [ ] Pin the widget and show the HUD. Both stay on top, can be dragged, and keep their places.
- [ ] Close the main window. Trinetra keeps monitoring in the tray. Reopen it from the tray or flyout.

## 3. Network Metro (home)
- [ ] Apps → services → networks appear for your real traffic. Line styles distinguish
      observed, inferred and unknown.
- [ ] Clicking an app, service, network or line opens the right view.

## 4. Packet River
- [ ] Open a website. Its traffic scrolls through the app's lane (download above, upload below).
- [ ] Switch between 10 s, 60 s and 5 min. *Pause view* stops scrolling, but monitoring continues.
- [ ] Drag across a burst. The side panel lists that interval's connections, services and networks.

## 5. Internet Atlas
- [ ] The map and tables show your traffic by country and network.
- [ ] Search `1.1.1.1`, `AS13335`, `1.1.1.0/24` and `example.com`. The local information appears
      without any request.
- [ ] Press *Look up RDAP*, *Look up on RIPEstat* and a DNS lookup. Each button says what it
      sends before you press it.
- [ ] For a private address (e.g. `192.168.1.1`) Trinetra refuses external lookups and says why.

## 6. Copy, context menus, search
- [ ] Hover over an IP or ASN and click the copy icon. Exactly that value is copied.
- [ ] Right-click an IP. Only relevant actions are offered.
- [ ] Ctrl+K (macOS Cmd+K) finds local apps and networks, and offers *Investigate* for anything typed.

## 7. Packet Laboratory
- [ ] Switch to *Header investigation* and open a website. Packets appear with headers.
      There is a hex view of header bytes only.
- [ ] Filter with `dns`, then `tcp.syn`. Open a TCP flow's analysis.
- [ ] Start *Full packet capture* with small limits (for example 1 MiB segments, 3 MiB ring).
      Download something. Segments rotate and the ring stays within its limit.
- [ ] *Save recent activity*, *Export*, and (if Wireshark is installed) *Open in Wireshark*.
- [ ] *Delete capture history*, then return to *Everyday*.

## 8. Bindu, Sigils, Services, Living Earth (new in v0.4)
- [ ] **Bindu:** the eye opens with activity. Apps, services and networks sit on three orbits,
      and threads join them. Click a light to follow its paths. *Show as a table* gives the
      same data.
- [ ] **Apps:** each app has a sigil that differs from app to app and glows while the app is
      active. The app page explains how its sigil reads.
- [ ] **Services:** a field of stars sized by traffic, and the list below it. *Show all* lists
      the rest.
- [ ] **Networks → Planet:** the planet turns slowly, and traffic glows by estimated country.
      Traffic without a country is shown as *Not placed*, never drawn somewhere. *Lighter
      drawing* works.
- [ ] Minimize the window. CPU drops to near the tray level (Task Manager, Activity Monitor or
      `top`).

Release-gate checks (network switching, IPv6, sleep, reboot, accounting, battery):
[VALIDATION-v0.4.md](VALIDATION-v0.4.md).

## 9. What to note
- Anything shown as known that should be unknown, or the reverse.
- Freezes, high CPU (Task Manager / Activity Monitor / `top`), or drops shown in the Packets
  status bar.
- Anything confusing.
