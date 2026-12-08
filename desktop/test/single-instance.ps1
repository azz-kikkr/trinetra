# Single-instance regression test for the installed Trinetra (Windows; bounded, ~4 minutes).
# Cold start, 20 relaunches, close/minimize + relaunch, login start (--background), 5 simultaneous
# cold starts, crash-stop and Quit + relaunch. Checks processes, main windows and the writer lock.
# Run after installing: powershell -ExecutionPolicy Bypass -File desktop	est\single-instance.ps1
$ErrorActionPreference = 'Stop'
$exe = Join-Path $env:LOCALAPPDATA 'Trinetra\trinetra.exe'
$data = Join-Path $env:LOCALAPPDATA 'app.trinetra.desktop'
. "$PSScriptRoot\win32-windows.ps1"
Add-Type '[DllImport("user32.dll")] public static extern bool IsIconic(System.IntPtr h); [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int c);' -Name U -Namespace W3
$fail = 0
function Check($cond, $what) { if ($cond) { "  ok   $what" } else { "  FAIL $what"; $script:fail++ } }
function Procs { @(Get-Process trinetra -ErrorAction SilentlyContinue) }
function MainWindows {
  $out = @()
  foreach ($p in Procs) { foreach ($h in [WA]::Of([uint32]$p.Id)) { $sb = New-Object Text.StringBuilder 256; [WA]::GetWindowText($h, $sb, 256) | Out-Null; if ($sb.ToString() -eq 'Trinetra') { $out += $h } } }
  ,$out
}
function WaitFor($cond, $secs) { $end = (Get-Date).AddSeconds($secs); while ((Get-Date) -lt $end) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 250 }; return $false }
# hard stop (like a crash): also proves no stale lock remains
function Quit {
  Procs | Stop-Process -Force -ErrorAction SilentlyContinue
  WaitFor { (Procs).Count -eq 0 } 15 | Out-Null
}
function WriterLocked { try { $f = [IO.File]::Open((Join-Path $data 'writer.lock'), 'Open', 'ReadWrite', 'None'); $f.Close(); $false } catch { $true } }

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
Check (WaitFor { -not [W3.U]::IsIconic((MainWindows)[0]) } 15) "launching again restores the minimized window"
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
Check (WaitFor { try { (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:9333/json -TimeoutSec 2).Content -match 'tauri.localhost/"' } catch { $false } } 45) "the app page is reachable to send Quit"
$sent = $null
WaitFor { $script:sent = & node "$PSScriptRoot\cdp-eval.mjs" 9333 "window.__TAURI_INTERNALS__.invoke('glance_quit').then(()=>'quit')" 2>$null; "$script:sent" -match 'quit' } 20 | Out-Null
Check ("$sent" -match 'quit') "Quit command accepted"
Check (WaitFor { (Procs).Count -eq 0 } 15) "Quit ends the process"
Check (-not (WriterLocked)) "Quit releases the writer lock"
Start-Process $exe
Check (WaitFor { (MainWindows).Count -eq 1 } 30) "relaunch after Quit works"

"RESULT: $fail failure(s)"
if ($fail -gt 0) { exit 1 }
