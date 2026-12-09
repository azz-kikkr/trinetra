# Resource use of the installed Trinetra (Windows; bounded, about 4 minutes).
# Starts the app, then measures CPU seconds per minute, private memory and GPU utilisation of
# trinetra.exe plus its WebView2 processes: with the window open on its start view, then closed
# to the tray. Stops the app at the end (as the single-instance test does).
# powershell -ExecutionPolicy Bypass -File desktop\test\perf.ps1 [-Exe path] [-Seconds 60] [-Label name] [-Views Bindu,Networks]
param(
  [string]$Exe = (Join-Path $env:LOCALAPPDATA 'Trinetra\trinetra.exe'),
  [int]$Seconds = 60,
  [string]$Label = 'installed',
  # sidebar sections to measure after the start view, clicked through UI Automation
  [string[]]$Views = @()
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\win32-windows.ps1"
Add-Type '[DllImport("user32.dll")] public static extern System.IntPtr SendMessageTimeout(System.IntPtr h, uint m, System.IntPtr w, System.IntPtr l, uint f, uint t, out System.IntPtr r);' -Name P -Namespace Perf

function Procs { @(Get-Process trinetra -ErrorAction SilentlyContinue) }
function Tree {
  $ids = @((Procs).Id)
  $web = @(Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" | Where-Object { $_.CommandLine -like '*app.trinetra.desktop*' })
  @($ids + @($web.ProcessId) | Where-Object { $_ })
}
function WaitFor($cond, $secs) { $end = (Get-Date).AddSeconds($secs); while ((Get-Date) -lt $end) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 250 }; $false }
function MainWindow {
  foreach ($p in Procs) { foreach ($h in [WA]::Of([uint32]$p.Id)) { $sb = New-Object Text.StringBuilder 256; [WA]::GetWindowText($h, $sb, 256) | Out-Null; if ($sb.ToString() -eq 'Trinetra') { return $h } } }
  [IntPtr]::Zero
}
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
function Open-View($name) {
  $root = [Windows.Automation.AutomationElement]::FromHandle((MainWindow))
  $cond = New-Object Windows.Automation.AndCondition(
    (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::NameProperty, $name)),
    (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Button)))
  $el = $null
  $end = (Get-Date).AddSeconds(15)
  while (-not $el -and (Get-Date) -lt $end) { $el = $root.FindFirst([Windows.Automation.TreeScope]::Descendants, $cond); if (-not $el) { Start-Sleep -Milliseconds 500 } }
  if (-not $el) { throw "no '$name' button in the window" }
  $el.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
}
function Gpu($ids) {
  try {
    $s = (Get-Counter '\GPU Engine(*)\Utilization Percentage' -ErrorAction Stop).CounterSamples
    $sum = 0.0
    foreach ($c in $s) { foreach ($id in $ids) { if ($c.InstanceName -like "pid_${id}_*") { $sum += $c.CookedValue } } }
    [math]::Round($sum, 1)
  } catch { 'n/a' }
}
function Get-Usage($phase) {
  $ids = Tree
  $cpu0 = (Get-Process -Id $ids -ErrorAction SilentlyContinue | Measure-Object -Property CPU -Sum).Sum
  $gpu = @()
  $end = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $end) { $gpu += Gpu $ids; Start-Sleep -Seconds 5 }
  $ids = Tree
  $ps = @(Get-Process -Id $ids -ErrorAction SilentlyContinue)
  $cpu1 = ($ps | Measure-Object -Property CPU -Sum).Sum
  $priv = [math]::Round((($ps | Measure-Object -Property PrivateMemorySize64 -Sum).Sum) / 1MB, 0)
  $host1 = [math]::Round(((Procs | Measure-Object -Property PrivateMemorySize64 -Sum).Sum) / 1MB, 0)
  $g = @($gpu | Where-Object { $_ -ne 'n/a' })
  $gpuAvg = if ($g.Count) { [math]::Round(($g | Measure-Object -Average).Average, 1) } else { 'n/a' }
  [pscustomobject]@{
    build = $Label; phase = $phase; processes = $ps.Count
    'cpu s/min' = [math]::Round(($cpu1 - $cpu0) * 60 / $Seconds, 2)
    'private MB (all)' = $priv; 'private MB (host)' = $host1; 'gpu % avg' = $gpuAvg
  }
}

if ((Procs).Count) { throw 'Trinetra is already running; quit it first' }
if (-not (Test-Path $Exe)) { throw "not found: $Exe" }
Start-Process $Exe | Out-Null
if (-not (WaitFor { (MainWindow) -ne [IntPtr]::Zero } 30)) { throw 'no main window within 30 s' }
Start-Sleep -Seconds 40 # warm-up: first ticks, icons, history load
$rows = @()
$rows += Get-Usage 'window open (start view)'
foreach ($v in ($Views -split ",")) { Open-View $v; Start-Sleep -Seconds 10; $rows += Get-Usage "window open: $v" }
$h = MainWindow
$r = [IntPtr]::Zero
[Perf.P]::SendMessageTimeout($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero, 2, 5000, [ref]$r) | Out-Null # WM_CLOSE
Start-Sleep -Seconds 20
$rows += Get-Usage 'closed to tray'
$rows | Format-Table -AutoSize | Out-String -Width 200
Procs | Stop-Process -Force -ErrorAction SilentlyContinue
WaitFor { (Procs).Count -eq 0 } 15 | Out-Null
