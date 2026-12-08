# Bandwidth accounting

Trinetra reads the operating system's byte counters for each network interface every 15 seconds
(Windows `GetIfTable2`, Linux `/sys/class/net/<if>/statistics`, macOS `NET_RT_IFLIST2`; all
64-bit). It needs no packet capture and no administrator rights. It is shown in
**History → Bandwidth**.

It is separate from the detailed history (apps, services and networks), which comes from packet
capture and only while capture runs. The two are measured differently and never added together.
Pausing detailed capture does not stop bandwidth accounting.

## What is counted
Every byte an interface sent or received, whatever the app, including protocol headers as the
interface sees them.

## Measured, recovered, not recorded
Each period is labelled:
- **Measured:** at least 90 % of the period was sampled.
- **Partly measured:** some of the period was sampled.
- **Recovered:** the counters kept counting while Trinetra was closed or the computer slept. The
  next reading adds the difference. The amount is exact; *when* it happened within the gap is
  estimated (spread evenly).
  - After a **reboot** the counters restart at zero, and the traffic since boot is recovered.
  - If an interface's counters are **reset**, or the interface is recreated, only the traffic
    since then is counted. That is a lower bound.
- **Not recorded:** no reading and nothing recovered. Examples:
  - before Trinetra first saw the interface (earlier traffic is never back-filled);
  - while recording was switched off;
  - a session in which Trinetra never ran before the next reboot.

## Interfaces and the internet estimate
Interfaces are classified:
- **physical:** Ethernet, Wi-Fi, cellular;
- **VPN / tunnel;**
- **virtual:** virtual switches, containers, virtual machines;
- **loopback:** never recorded.

The default view, **Internet (estimate)**, adds physical interfaces only. VPN and virtual adapter
traffic also crosses a physical interface, so adding them would count it twice. Each interface can
be viewed on its own.

The estimate includes local-network traffic (for example to a NAS or printer), because the
interface counters do.

## Storage and retention
Totals are written to `accounting.sqlite` in the app's data folder every minute and when Trinetra
quits. By default, totals are kept:

| Resolution | Kept for | Configurable range |
|---|---|---|
| 5 minutes | 7 days | 1–31 days |
| Hourly | 90 days | 31–366 days |
| Daily | 2 years | 1–10 years |
| Monthly | Indefinitely | — |

Change these in *Recording settings*. Finer detail is removed only after it is already part of the
coarser totals. Days, weeks (starting Monday) and months follow the computer's local time zone,
including daylight saving.

Views: Today, Yesterday, 7 days, 30 days, 12 months, 5 years or custom dates, by 5 minutes, hour,
day, week, month or year. Each view shows download, upload, total and the busiest period, and can be
exported as CSV.

## In the background
Closing the window keeps Trinetra running in the tray. *Start Trinetra at login* (off by default)
starts it in the tray for your account only, using:
- a Windows Run registry entry;
- a macOS LaunchAgent;
- a Linux autostart entry.

No system service is installed. Recording can be switched off; nothing is counted while it is off,
or afterwards.

Only one Trinetra runs per user: opening it again brings the running one forward. Only the
process that holds the data folder's `writer.lock` records. Uninstalling removes the
start-at-login entry; upgrading keeps it.

Coverage (*measured* time) is stored only for interfaces that have carried traffic since the
system started. Adapters that never carry any (WAN miniports, Teredo and similar) add no rows.
An interface that has carried traffic keeps a coverage row while it is idle, so an idle hour
shows as measured zero, not *not recorded*. Old rows are removed by the retention settings above.

### Known issue in rc.3: two instances could record at once
rc.3 started a second complete copy every time it was opened again. While two copies ran, both
recorded, so some traffic in those 5-minute periods was counted twice. The double count also
reaches the hour, day and month containing them. rc.4 fixes this (one instance, one writer).
Trinetra doesn't change recorded data, so these periods stay as they were. To find them, look
for 5-minute periods with more than 300 measured seconds:

```sql
SELECT datetime(start, 'unixepoch', 'localtime'), series, value
FROM rollup WHERE tier = 0 AND metric = 'measured_s' AND value > 300;
```

Run it on a copy of `accounting.sqlite` (in the app's data folder) with Trinetra closed.

## Privacy
Only byte totals per interface are stored. No addresses, sites or app names are recorded, and
nothing leaves the computer.

## Limitations
- Counts are per interface, not per app. Per-app traffic is in the detailed history.
- Classification uses what the system reports. A VPN may appear as *virtual* rather than *VPN*;
  either way, it is kept out of the internet estimate.
- Recovered traffic has exact amounts but estimated timing.
