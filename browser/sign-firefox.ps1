# Signs the Firefox companion for permanent installation (self-distributed, "unlisted" on AMO).
# Needs your addons.mozilla.org API credentials (Developer Hub > Manage API Keys) in the
# environment; they are never stored in this repository:
#   $env:AMO_JWT_ISSUER = "user:..."; $env:AMO_JWT_SECRET = "..."
#   powershell -ExecutionPolicy Bypass -File sign-firefox.ps1
# The signed .xpi lands in browser\web-ext-artifacts; install it from about:addons (gear >
# Install Add-on From File). Bump "version" in firefox\manifest.json before signing again.
if (-not $env:AMO_JWT_ISSUER -or -not $env:AMO_JWT_SECRET) { throw "Set AMO_JWT_ISSUER and AMO_JWT_SECRET first." }
& powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build.ps1')
npx -y web-ext@latest sign --channel=unlisted --source-dir (Join-Path $PSScriptRoot 'dist\firefox') `
    --artifacts-dir (Join-Path $PSScriptRoot 'web-ext-artifacts') `
    --api-key $env:AMO_JWT_ISSUER --api-secret $env:AMO_JWT_SECRET
