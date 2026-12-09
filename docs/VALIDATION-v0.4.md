# Native validation checklist (v0.4.0-rc.1)

Release-gate checks on real machines: Windows, Ubuntu and macOS. Run each section on each
platform and note **pass, fail or not possible**, with the OS version, hardware and date.
Remove addresses and host names before sharing results. Open issues are listed in
[KNOWN-ISSUES.md](KNOWN-ISSUES.md).

| | Windows | Ubuntu | macOS |
|---|---|---|---|
| Data folder (`diag.log`, databases) | `%LOCALAPPDATA%\app.trinetra.desktop` | `~/.local/share/app.trinetra.desktop` | `~/Library/Application Support/app.trinetra.desktop` |
| Default route | `Get-NetRoute -DestinationPrefix 0.0.0.0/0` | `ip route get 1.1.1.1` | `route -n get default` |
| Interface byte counters | `Get-NetAdapterStatistics` | `cat /sys/class/net/<if>/statistics/{rx,tx}_bytes` | `netstat -ibn -I <if>` |

**Before you start:**
- Verify the download with `SHA256SUMS.txt`.
- Back up the data folder, with Trinetra quit.
- Note the version under *About* (`0.4.0-rc.1`).

## 1. Install and first run
- [ ] Installs as in [INSTALL.md](INSTALL.md); Trinetra starts without root or administrator rights.
- [ ] Monitoring starts, and Metro, River, Bindu, Apps, Services and Networks show real traffic.
- [ ] Ubuntu: the tray icon appears (stock GNOME needs the AppIndicator extension).
- [ ] macOS: the menu-bar icon appears, and capture works after `capture-access.sh install`
      and signing out and back in.
- [ ] Opening Trinetra again brings the existing window forward. There's never a second copy
      (check Task Manager, `pgrep -c trinetra` or Activity Monitor).

## 2. Network switching (the main open item)
Do each change while Trinetra is open on Metro. Wait 15 s after each step. Record the default
route before and after the change.
- [ ] **Wi-Fi → Ethernet:** plug in a cable while Wi-Fi is up, so the default route moves.
- [ ] **Ethernet → Wi-Fi:** unplug the cable.
- [ ] **Wi-Fi off, then on again.**
- [ ] **Full-tunnel VPN:** connect, then disconnect. This needs a VPN that takes the default
      route, such as a Tailscale exit node or WireGuard with `0.0.0.0/0`. Reconnecting a split
      tunnel doesn't test this.

For each change, expect:
- [ ] The sidebar shows *Not recording since …* while there's no route, then the time span,
      reason and the interface capture resumed on.
- [ ] `diag.log` has `recording gap:` and `recording resumed on <interface>` lines.
- [ ] New traffic appears in Metro and River after the change, and in Packets for the new
      interface.
- [ ] No false gap when the default route didn't change.
- [ ] *History → Bandwidth* keeps counting each interface. Nothing is counted twice across the
      switch.

If capture stays on the old interface, record how long you waited, then check that quitting
and reopening Trinetra recovers.

## 3. IPv6
Needs a network with a public IPv6 address:
- Windows: `Get-NetIPAddress -AddressFamily IPv6`
- Ubuntu: `ip -6 addr`
- macOS: `ifconfig`

Steps:
- [ ] `ping -6 2606:4700:4700::1111` (Windows: `ping -6 -n 4 …`; macOS: `ping6 -c 4 …`) shows
      up in River and Packets as IPv6 traffic.
- [ ] Browse an IPv6-capable site (`curl -6 -sI https://www.google.com`). Its service is named
      or marked inferred, and Networks places it by country or counts it as *Not placed*. A
      location must never be invented.
- [ ] Atlas: searching an IPv6 address and an IPv6 prefix gives local results without any
      request.
- [ ] An IPv6-only network, if available: capture starts, and section 2 behaves the same.

## 4. Sleep, wake and reboot
- [ ] **Sleep:** with Trinetra open, sleep for at least 10 minutes, then wake.
  - Monitoring resumes without a restart.
  - *History → Bandwidth* marks the sleep as recovered or not recorded, not as invented
    traffic.
  - The window still responds.
- [ ] **Sleep and change networks:** sleep on one network and wake on another, for example at
      a different place or after switching Wi-Fi. Then run section 2's expectations.
- [ ] **Reboot with start at login on:** Trinetra starts in the tray, and accounting recovers
      the traffic since boot.
- [ ] **Reboot with start at login off:** opening Trinetra later records the earlier session
      as not recorded.
- [ ] After each step, both databases pass an integrity check, with Trinetra quit:
      `sqlite3 accounting.sqlite "pragma integrity_check"`, and the same for `history.sqlite`.
      Expect `ok`. Ubuntu: `sudo apt install sqlite3` first. macOS includes `sqlite3`. Windows:
      use the `sqlite3.exe` from sqlite.org, or skip this step.

## 5. Bandwidth accounting accuracy
- [ ] Read the OS counters for the active interface, use the network normally for 30 minutes,
      then read them again. The difference should match *History → Bandwidth* for that
      interface over the same time, within a few percent. A partly covered period at either
      end explains small differences. Note any larger gap.
- [ ] Download a file of known size, 100 MB or more. Accounting, and River's total for the
      browser, are at least that size, because headers are counted too.
- [ ] Quit Trinetra, use the network for 10 minutes, then reopen it. That traffic appears as
      *Recovered*.

## 6. Resource use
With the window open, measure each view for 1 minute: Metro, Bindu, Apps, Services and
Networks. Then measure minimized, and closed to the tray. Note CPU and memory for Trinetra
plus its web view processes.
- **Windows:** Task Manager → Details, or `powershell -File desktop\test\perf.ps1 -Views
  "Apps,Services,Networks,Bindu"` from a checkout.
- **Ubuntu:** `top -b -d 60 -n 2 | grep -iE 'trinetra|webkit'`.
- **macOS:** Activity Monitor (CPU and Memory), or
  `top -l 2 -s 60 -stats pid,command,cpu,mem | grep -iE 'trinetra|webkit'`.

Reference, Windows laptop: tray about 1.3 s of CPU per minute (about 2% of one core) and
51 MB; views 2–16 s/min and 300–420 MB.
- [ ] Nothing grows steadily over a 30-minute session on Bindu, then on Networks.
- [ ] Minimized and tray CPU stays near the tray figure.
- [ ] *Lighter drawing* (Bindu, Networks) reduces CPU. With reduced motion turned on in the
      OS, the eye and the planet stop animating.

## 7. Battery (laptops on battery power)
Compare one hour with Trinetra closed to the tray against one hour without Trinetra running,
with the same screen brightness and workload.
- **Windows:** `powercfg /batteryreport /output battery.html`, recent usage section.
- **Ubuntu:** `upower -i $(upower -e | grep BAT)` (energy and rate) before and after.
  `sudo powertop` is optional.
- **macOS:** Activity Monitor → Energy (*12 hr Power* for Trinetra), and `pmset -g batt`
  before and after.
- [ ] Record the difference in percentage points per hour, and Trinetra's energy impact. Repeat
      with the window open on Bindu.

## 8. Shutdown and recovery
- [ ] *Quit* from the tray: no Trinetra or web view process remains.
- [ ] Forced stop (Task Manager → End task, or `kill -9`), then reopen. Recording resumes, and
      the databases pass the integrity check.
- [ ] Bindu and Networks with the window resized small (about 900×640) and maximized: labels
      don't overprint, and nothing is cut off.

## Reporting
Record results per platform as **pass, fail or not possible**. Attach `diag.log` lines, with
addresses removed, for every failure. File them as a
[test report](https://github.com/azz-kikkr/trinetra/issues/new?template=test_report.yml).
