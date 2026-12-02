# Assembles loadable/signable extension folders from the shared companion source:
#   browser\dist\firefox  (Firefox, Manifest V2)   browser\dist\chromium (Chrome, Edge, Brave, Manifest V3)
$root = $PSScriptRoot
foreach ($b in 'firefox', 'chromium') {
    $out = Join-Path $root "dist\$b"
    New-Item -ItemType Directory -Force $out | Out-Null
    Copy-Item (Join-Path $root "$b\manifest.json"), (Join-Path $root 'companion.js'), (Join-Path $root 'icon-48.png'), (Join-Path $root 'icon-96.png') $out -Force
    "Built $out"
}
