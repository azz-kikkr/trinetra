# Single-instance regression test for the installed Trinetra (Windows; bounded, ~4 minutes).
# Cold start, 20 relaunches, close/minimize + relaunch, login start (--background), 5 simultaneous
# cold starts, crash-stop and Quit + relaunch. Checks processes, main windows and the writer lock.
# Run after installing: powershell -ExecutionPolicy Bypass -File desktop	est\single-instance.ps1
$ErrorActionPreference = 'Stop'
$exe = Join-Path $env:LOCALAPPDATA 'Trinetra\trinetra.exe'
$data = Join-Path $env:LOCALAPPDATA 'app.trinetra.desktop'
. "$PSScriptRoot\win32-windows.ps1"
Add-Type '[DllImport("user32.dll")] public static extern bool IsIconic(System.IntPtr h); [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int c); [DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr h); [DllImport("user32.dll")] public static extern int GetWindowLong(System.IntPtr h, int i); [DllImport("user32.dll")] public static extern System.IntPtr GetWindow(System.IntPtr h, uint c); [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(System.IntPtr h, int a, out int v, int s); [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(System.IntPtr h, System.Text.StringBuilder s, int n);' -Name U -Namespace W3
$fail = 0
function Check($cond, $what) { if ($cond) { "  ok   $what" } else { "  FAIL $what"; $script:fail++ } }
function Procs { @(Get-Process trinetra -ErrorAction SilentlyContinue) }
function MainWindows {
  $out = @()
  foreach ($p in Procs) { foreach ($h in [WA]::Of([uint32]$p.Id)) { $sb = New-Object Text.StringBuilder 256; [WA]::GetWindowText($h, $sb, 256) | Out-Null; if ($sb.ToString() -eq 'Trinetra') { $out += $h } } }
  ,$out
}
# Windows a user can see: visible, unowned, not a tool window (or explicitly an app window) and
# not cloaked -- the rule Windows uses for taskbar buttons and Alt+Tab. Tao and the
# single-instance plugin also create visible top-level helper windows ("Tao Thread Event Target",
# "<id>-sic"), but as disabled, layered, click-through, no-activate tool windows without content:
# no pixels, no taskbar button, no Alt+Tab entry. Any visible window that is neither kind fails.
$HelperEx = 0x08000000 -bor 0x80000 -bor 0x80 -bor 0x20  # NOACTIVATE | LAYERED | TOOLWINDOW | TRANSPARENT
function Ex($h) { [W3.U]::GetWindowLong($h, -20) }
function UserVisible($h) {
  if (-not [W3.U]::IsWindowVisible($h)) { return $false }
  $ex = Ex $h; $cloaked = 0; [W3.U]::DwmGetWindowAttribute($h, 14, [ref]$cloaked, 4) | Out-Null
  ($cloaked -eq 0) -and ([W3.U]::GetWindow($h, 4) -eq [IntPtr]::Zero) -and ((($ex -band 0x80) -eq 0) -or (($ex -band 0x40000) -ne 0))
}
function VisibleWindows {
  $out = @()
  foreach ($p in Procs) { foreach ($h in [WA]::Of([uint32]$p.Id)) { if (UserVisible $h) { $out += $h } } }
  ,$out
}
# visible windows that are neither user-visible nor the known helper signature
function UnknownWindows {
  $out = @()
  foreach ($p in Procs) { foreach ($h in [WA]::Of([uint32]$p.Id)) {
    if ([W3.U]::IsWindowVisible($h) -and -not (UserVisible $h) -and ((Ex $h) -band $HelperEx) -ne $HelperEx) { $out += $h } } }
  ,$out
}
function Inventory {
  foreach ($p in Procs) { foreach ($h in [WA]::Of([uint32]$p.Id)) {
    $t = New-Object Text.StringBuilder 256; [WA]::GetWindowText($h, $t, 256) | Out-Null
    $c = New-Object Text.StringBuilder 256; [W3.U]::GetClassName($h, $c, 256) | Out-Null
    "    window: class='{0}' title='{1}' visible={2} user-visible={3} ex=0x{4:X8}" -f $c, $t, [W3.U]::IsWindowVisible($h), (UserVisible $h), (Ex $h) } }
}
function WaitFor($cond, $secs) { $end = (Get-Date).AddSeconds($secs); while ((Get-Date) -lt $end) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 250 }; return $false }
# hard stop (like a crash): also proves no stale lock remains
function WebViews { @(Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" | Where-Object { $_.CommandLine -like '*app.trinetra.desktop*' }) }
function Quit {
  Procs | Stop-Process -Force -ErrorAction SilentlyContinue
  WaitFor { (Procs).Count -eq 0 } 15 | Out-Null
  # WebView2 outlives a killed host for a few seconds; a new instance started meanwhile joins that
  # browser (and its arguments), so wait until it is gone
  if (-not (WaitFor { (WebViews).Count -eq 0 } 30)) { "  note: $((WebViews).Count) WebView2 process(es) still running 30 s after the stop" }
}
# Read through a shared handle: refused (lock violation) while the writer holds its byte-range
# lock. Takes nothing itself, so it can't make the app's own open or lock fail.
function WriterLocked {
  try { $f = [IO.File]::Open((Join-Path $data 'writer.lock'), 'Open', 'Read', 'ReadWrite, Delete') } catch { return $false }
  try { $b = New-Object byte[] 1; [void]$f.Read($b, 0, 1); $false } catch { $true } finally { $f.Close() }
}

"A. cold start"
Quit
Start-Process $exe
Check (WaitFor { (MainWindows).Count -eq 1 } 30) "one main window after a cold start"
Check ((Procs).Count -eq 1) "one process"
Check (WaitFor { WriterLocked } 15) "the running instance holds the writer lock"
$first = (Procs)[0].Id

"B. 20 sequential launches while running"
for ($i = 1; $i -le 20; $i++) {
  Start-Process $exe
  Start-Sleep -Milliseconds 700
}
WaitFor { (Procs).Count -eq 1 } 20 | Out-Null
Check ((Procs).Count -eq 1) "still one process after 20 launches (got $((Procs).Count))"
Check ((Procs)[0].Id -eq $first) "it is the original process"
Check ((MainWindows).Count -eq 1) "still one main window (got $((MainWindows).Count))"
Check ((VisibleWindows).Count -eq 1) "one user-visible window in total after 20 launches (got $((VisibleWindows).Count))"
Check ((UnknownWindows).Count -eq 0) "every other visible window is a hidden helper (unknown: $((UnknownWindows).Count))"
if ((VisibleWindows).Count -ne 1 -or (UnknownWindows).Count) { Inventory }

"C. close to tray, then launch again"
foreach ($h in (MainWindows)) { [WA]::PostMessage($h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
Check (WaitFor { (MainWindows).Count -eq 0 } 15) "closing removes the window"
Check ((Procs).Count -eq 1) "the process keeps running in the tray"
Start-Process $exe
Check (WaitFor { (MainWindows).Count -eq 1 } 20) "launching again restores one window"
Check ((Procs).Count -eq 1) "no second process"

"D. minimize, then launch again"
$h = (MainWindows)[0]
[W3.U]::ShowWindow($h, 6) | Out-Null  # SW_MINIMIZE
Check (WaitFor { [W3.U]::IsIconic($h) } 10) "minimized"
Start-Process $exe
Check (WaitFor { $w = MainWindows; $w.Count -ge 1 -and -not [W3.U]::IsIconic($w[0]) } 15) "launching again restores the minimized window"
Check ((MainWindows).Count -eq 1) "still one window"

"E. --background while running (login start) changes nothing"
foreach ($h in (MainWindows)) { [WA]::PostMessage($h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
WaitFor { (MainWindows).Count -eq 0 } 15 | Out-Null
Start-Process $exe -ArgumentList '--background'
Start-Sleep 5
Check ((MainWindows).Count -eq 0) "no window opened by a login start"
Check ((Procs).Count -eq 1) "no second process"

"F. 5 simultaneous cold starts"
Quit
Check ((Procs).Count -eq 0) "quit leaves no process"
Check (-not (WriterLocked)) "quit releases the writer lock"
1..5 | ForEach-Object { Start-Process $exe }
WaitFor { (MainWindows).Count -ge 1 } 30 | Out-Null
Start-Sleep 8
Check ((Procs).Count -eq 1) "one process survives 5 simultaneous launches (got $((Procs).Count))"
Check ((MainWindows).Count -eq 1) "one main window (got $((MainWindows).Count))"
Check ((VisibleWindows).Count -eq 1) "one user-visible window in total after 5 simultaneous cold starts (got $((VisibleWindows).Count))"
Check ((UnknownWindows).Count -eq 0) "every other visible window is a hidden helper (unknown: $((UnknownWindows).Count))"
if ((VisibleWindows).Count -ne 1 -or (UnknownWindows).Count) { Inventory }

"G. --background cold start opens no window"
Quit
Start-Process $exe -ArgumentList '--background'
Check (WaitFor { (Procs).Count -eq 1 } 20) "process running"
Start-Sleep 6
Check ((MainWindows).Count -eq 0) "no main window (tray only)"
Start-Process $exe
Check (WaitFor { (MainWindows).Count -eq 1 } 20) "a normal launch then opens the window"

"H. quit and relaunch normally"
Quit
Start-Process $exe
Check (WaitFor { (MainWindows).Count -eq 1 } 30) "relaunch after quit works"
Check ((Procs).Count -eq 1) "one process"

"I. explicit Quit (tray/flyout Quit command) and relaunch"
Quit
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = '--remote-debugging-port=9333 --remote-allow-origins=*'
Start-Process $exe
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = $null
WaitFor { (MainWindows).Count -eq 1 } 30 | Out-Null
# the page must be reachable over DevTools before the Quit command can be sent
$reachable = WaitFor { try { (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:9333/json -TimeoutSec 2).Content -match 'tauri.localhost/"' } catch { $false } } 45
$wv = WebViews
if (-not $reachable) {
  "  DevTools not reachable: $($wv.Count) WebView2 process(es) for Trinetra, $(@($wv | Where-Object { $_.CommandLine -like '*remote-debugging-port=9333*' }).Count) with the debugging port"
}
$withPort = @($wv | Where-Object { $_.CommandLine -like '*remote-debugging-port=9333*' }).Count
if (-not $reachable -and $withPort -eq 0) {
  # the harness could not enable DevTools (WebView2 ignored the variable; seen on CI runners), so
  # there is no way to send Quit: this step is not executed, which is reported, not passed
  "  NOT EXECUTED: Quit through the app page (WebView2 started without the debugging port here)"
  try { "  WebView2 policies: " + ((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\WebView2\*' -ErrorAction Stop | Out-String).Trim()) } catch { "  WebView2 policies: none" }
} else {
  Check $reachable "the app page is reachable to send Quit"
  $sent = $null
  $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'  # node's stderr must not abort the run
  WaitFor { $script:sent = & node "$PSScriptRoot\cdp-eval.mjs" 9333 "window.__TAURI_INTERNALS__.invoke('glance_quit').then(()=>'quit')" 2>&1 | Out-String; "$script:sent" -match '"quit"' } 20 | Out-Null
  $ErrorActionPreference = $eap
  Check ("$sent" -match '"quit"') "Quit command accepted"
  Check (WaitFor { (Procs).Count -eq 0 } 15) "Quit ends the process"
  Check (-not (WriterLocked)) "Quit releases the writer lock"
}
Quit
Start-Process $exe
Check (WaitFor { (MainWindows).Count -eq 1 } 30) "relaunch after Quit works"

"J. shell launches: Start menu / desktop shortcuts via ShellExecute (what a click or a pinned"
"   taskbar shortcut does) and the login-start command line, window open/closed/minimized"
$links = @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Trinetra.lnk", "$env:USERPROFILE\Desktop\Trinetra.lnk", "$env:PUBLIC\Desktop\Trinetra.lnk") | Where-Object { Test-Path $_ }
Check ($links.Count -ge 1) "the installer created a Start menu shortcut ($($links.Count) shortcut(s) found)"
$pid0 = (Procs)[0].Id
$round = 0
foreach ($state in 'open', 'closed', 'minimized') {
  foreach ($l in $links) {
    $round++
    if ($state -eq 'closed') { foreach ($h in (MainWindows)) { [WA]::PostMessage($h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }; WaitFor { (MainWindows).Count -eq 0 } 15 | Out-Null }
    if ($state -eq 'minimized') { foreach ($h in (MainWindows)) { [W3.U]::ShowWindow($h, 6) | Out-Null } }
    Start-Process $l  # ShellExecute on the shortcut, as the shell does for a click
    # the whole condition is waited for: right after the launch the redirected process still
    # exists for a moment (it hands over and exits), while the window may already be fine
    $okJ = WaitFor { $w = MainWindows; $p = Procs; $w.Count -eq 1 -and -not [W3.U]::IsIconic($w[0]) -and $p.Count -eq 1 -and $p[0].Id -eq $pid0 } 20
    Check $okJ "$state window + $(Split-Path (Split-Path $l) -Leaf)\$(Split-Path $l -Leaf): one process, one restored window"
    if (-not $okJ) {
      "    original pid $pid0; now: " + ((Procs | ForEach-Object { "$($_.Id) started $($_.StartTime.ToString('HH:mm:ss.fff'))" }) -join '; ') + "; at $((Get-Date).ToString('HH:mm:ss.fff'))"
      foreach ($h in (MainWindows)) { "    main window iconic=$([W3.U]::IsIconic($h)) visible=$([W3.U]::IsWindowVisible($h))" }
      if ((MainWindows).Count -eq 0) { "    no main window" }
    }
  }
}
# login start while running, exactly as the Run entry is written: "<exe>" --background
foreach ($h in (MainWindows)) { [WA]::PostMessage($h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
WaitFor { (MainWindows).Count -eq 0 } 15 | Out-Null
for ($i = 0; $i -lt 3; $i++) { Start-Process cmd.exe -ArgumentList "/c start `"`" `"$exe`" --background" -WindowStyle Hidden; Start-Sleep 2 }
Start-Sleep 3
Check ((Procs).Count -eq 1 -and (MainWindows).Count -eq 0) "3 login-start command lines while running: no window, no second process"
Check (WriterLocked) "the original instance still holds the writer lock"
Check ((VisibleWindows).Count -eq 0 -and (UnknownWindows).Count -eq 0) "closed to the tray: no user-visible window, only hidden helpers"
"  window inventory (helpers must all be hidden):"
Inventory

"RESULT: $fail failure(s)"
if ($fail -gt 0) { exit 1 }
