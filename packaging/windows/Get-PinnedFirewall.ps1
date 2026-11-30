#Requires -Version 7
# Downloads the on-device firewall release pinned in firewall-version: its
# amd64 and arm64 zips with their .sha256 and .sha256.sig, into OutDir. It
# only fetches and checks names; the release workflow then verifies the
# checksums, signatures and exes. It writes found, and when found also tag,
# version, build, zip_amd64 and zip_arm64, as key=value lines to OutputFile
# (the step's GITHUB_OUTPUT).
#
# No tag in the pin file: found=false (the release ships without the
# firewall). A pinned tag that is malformed, missing, a draft or prerelease,
# or whose assets do not match it, is an error (exit 1): the release fails.
#
# gh is whatever `gh` resolves to, so tests/Test-GetPinnedFirewall.ps1 can
# stand one in.
[CmdletBinding()]
param(
    [string]$PinFile = (Join-Path $PSScriptRoot 'firewall-version'),
    [string]$Repo = 'step-security/on-device-firewall-releases',
    [Parameter(Mandatory)][string]$OutDir,
    [Parameter(Mandatory)][string]$OutputFile
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

function Out-Kv([string]$Key, [string]$Value) {
    "$Key=$Value" | Out-File -FilePath $OutputFile -Append -Encoding utf8
}
function Fail([string]$Message) {
    Write-Host "::error::$Message"
    exit 1
}

if (-not (Test-Path -LiteralPath $PinFile)) { Fail "the firewall pin file $PinFile is missing" }
$lines = @(Get-Content -LiteralPath $PinFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
if ($lines.Count -eq 0) {
    Write-Host "No on-device firewall release is pinned in $PinFile; this release ships without the on-device firewall (no zip in the MSIs, no firewall assets)."
    Out-Kv found false
    exit 0
}
if ($lines.Count -gt 1) { Fail "$PinFile pins more than one tag: $($lines -join ', ')" }
$tag = $lines[0]
if ($tag -cnotmatch '^v(\d+\.\d+\.\d+)-win$') { Fail "$PinFile pins '$tag', not a Windows firewall release tag (v<x.y.z>-win)" }
$fwver = $Matches[1]

# A native command's failure does not throw under $ErrorActionPreference:
# check its exit code, so an API error (missing tag, authentication, rate
# limit, network) fails the release.
$json = gh release view $tag -R $Repo --json 'tagName,isDraft,isPrerelease,assets'
if ($LASTEXITCODE -ne 0) { Fail "the pinned firewall release $tag was not found in $Repo (gh exit $LASTEXITCODE)" }
$rel = ($json | Out-String) | ConvertFrom-Json
if ($rel.tagName -cne $tag) { Fail "asked $Repo for $tag, got $($rel.tagName)" }
if ($rel.isDraft -or $rel.isPrerelease) { Fail "the pinned firewall release $tag is a draft or prerelease" }

# Every firewall zip in the release must be of the pinned version, and there
# must be exactly one per arch, both of one build.
$assetNames = @($rel.assets | ForEach-Object { $_.name })
$zips = @($assetNames | Where-Object { $_ -clike 'StepSecurityOnDeviceFirewall-*.zip' })
foreach ($z in $zips) {
    if ($z -cnotmatch "^StepSecurityOnDeviceFirewall-$([regex]::Escape($fwver))-\d+-(amd64|arm64)\.zip$") {
        Fail "$tag carries $z, which is not a $fwver amd64 or arm64 firewall zip"
    }
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$build = ''
$paths = @{}
foreach ($arch in 'amd64', 'arm64') {
    $mine = @($zips | Where-Object { $_ -cmatch "-$arch\.zip$" })
    if ($mine.Count -ne 1) { Fail "$tag must carry exactly one $arch zip (has $($mine.Count))" }
    $name = $mine[0]
    $b = [regex]::Match($name, "-(\d+)-$arch\.zip$").Groups[1].Value
    if ($build -and $b -ne $build) { Fail "${tag}: the amd64 and arm64 zips carry different builds ($build, $b)" }
    $build = $b
    foreach ($f in @("$name.sha256", "$name.sha256.sig")) {
        if ($assetNames -cnotcontains $f) { Fail "$tag lacks $f" }
    }
    gh release download $tag -R $Repo -p $name -p "$name.sha256" -p "$name.sha256.sig" -D $OutDir
    if ($LASTEXITCODE -ne 0) { Fail "downloading $name from $tag failed (gh exit $LASTEXITCODE)" }
    foreach ($f in @($name, "$name.sha256", "$name.sha256.sig")) {
        if (-not (Test-Path -LiteralPath (Join-Path $OutDir $f))) { Fail "the download of $tag lacks $f" }
    }
    $paths[$arch] = (Get-Item -LiteralPath (Join-Path $OutDir $name)).FullName
}
Write-Host "On-device firewall: $tag ($fwver, build $build), pinned in $PinFile"
Out-Kv found true
Out-Kv tag $tag
Out-Kv version $fwver
Out-Kv build $build
Out-Kv zip_amd64 $paths['amd64']
Out-Kv zip_arm64 $paths['arm64']
