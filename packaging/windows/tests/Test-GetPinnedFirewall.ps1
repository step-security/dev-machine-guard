#Requires -Version 7
# Tests Get-PinnedFirewall.ps1 against a stand-in gh (a function, which the
# script's `gh` resolves to). No network. Run: pwsh ./packaging/windows/tests/Test-GetPinnedFirewall.ps1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
$script:Under = Join-Path $PSScriptRoot '..\Get-PinnedFirewall.ps1'
$script:Passed = 0
$script:Failed = 0
$script:Scratch = Join-Path ([IO.Path]::GetTempPath()) ('dmg-fw-pin-tests-' + [guid]::NewGuid().ToString('N'))

# The stand-in release: tag, flags and asset names; gh calls are recorded.
# Globals: the stand-in runs in the script under test's scope.
$global:FwRelease = $null
$global:FwCalls = @()
function gh {
    $global:FwCalls += , ($args -join ' ')
    if ($args[0] -ne 'release') { $global:LASTEXITCODE = 2; return }
    $r = $global:FwRelease
    if (-not $r -or $args[2] -cne $r.tag) { [Console]::Error.WriteLine('release not found'); $global:LASTEXITCODE = 1; return }
    switch ($args[1]) {
        'view' {
            $global:LASTEXITCODE = 0
            return (@{ tagName = $r.tag; isDraft = $r.draft; isPrerelease = $r.pre
                    assets = @($r.assets | ForEach-Object { @{ name = $_ } }) } | ConvertTo-Json -Depth 4)
        }
        'download' {
            $dir = $args[$args.IndexOf('-D') + 1]
            for ($i = 0; $i -lt $args.Count; $i++) {
                if ($args[$i] -eq '-p' -and $r.assets -ccontains $args[$i + 1] -and -not $r['failDownload']) {
                    Set-Content -LiteralPath (Join-Path $dir $args[$i + 1]) -Value $args[$i + 1] -NoNewline
                }
            }
            $global:LASTEXITCODE = if ($r['failDownload']) { 1 } else { 0 }
        }
    }
}
function Assets([string]$Ver, [string]$Build = '42', [string[]]$Arches = @('amd64', 'arm64')) {
    foreach ($a in $Arches) {
        $z = "StepSecurityOnDeviceFirewall-$Ver-$Build-$a.zip"
        $z; "$z.sha256"; "$z.sha256.sig"
    }
}
function Run([string]$Pin) {
    $dir = Join-Path $script:Scratch ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $pinFile = Join-Path $dir 'firewall-version'
    Set-Content -LiteralPath $pinFile -Value $Pin
    $out = Join-Path $dir 'out.txt'
    $global:FwCalls = @()
    $log = & $script:Under -PinFile $pinFile -OutDir (Join-Path $dir 'fw') -OutputFile $out 6>&1 | Out-String
    $kv = @{}
    if (Test-Path $out) { Get-Content $out | ForEach-Object { $k, $v = $_ -split '=', 2; $kv[$k] = $v } }
    [PSCustomObject]@{ Exit = $LASTEXITCODE; Out = $kv; Log = $log; Dir = $dir }
}
function Assert([bool]$Ok, [string]$Why) { if (-not $Ok) { throw $Why } }
function Test-Case([string]$Title, [scriptblock]$Body) {
    try { & $Body; $script:Passed++; Write-Output "PASS $Title" }
    catch { $script:Failed++; Write-Output "FAIL $Title : $($_.Exception.Message)" }
}
function Fails([string]$Pin, [string]$Want) {
    $r = Run $Pin
    Assert ($r.Exit -eq 1) "exit $($r.Exit), want 1 ($($r.Log))"
    Assert ($r.Out['found'] -ne 'true') 'found=true on a failure'
    Assert ($r.Log -match [regex]::Escape($Want)) "log lacks '$Want': $($r.Log)"
}
$header = "# comment`n# v9.9.9-win in a comment is not a pin`n"

Test-Case 'no tag line: release without the firewall, no gh call' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0') }
    foreach ($pin in @('', $header, "$header`n   `n")) {
        $r = Run $pin
        Assert ($r.Exit -eq 0 -and $r.Out['found'] -eq 'false') "exit $($r.Exit), found $($r.Out['found'])"
        Assert ($r.Log -match 'ships without the on-device firewall') "no clear log line: $($r.Log)"
        Assert ($global:FwCalls.Count -eq 0) "gh called: $($global:FwCalls -join '; ')"
    }
}
Test-Case 'the pinned tag is fetched exactly' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0') }
    $r = Run "${header}v0.1.0-win"
    Assert ($r.Exit -eq 0) "exit $($r.Exit): $($r.Log)"
    Assert ($r.Out['found'] -eq 'true' -and $r.Out['tag'] -eq 'v0.1.0-win' -and $r.Out['version'] -eq '0.1.0' -and $r.Out['build'] -eq '42') ($r.Out | ConvertTo-Json)
    foreach ($a in 'amd64', 'arm64') {
        $z = $r.Out["zip_$a"]
        Assert ((Split-Path $z -Leaf) -ceq "StepSecurityOnDeviceFirewall-0.1.0-42-$a.zip") "zip_$a = $z"
        Assert ((Test-Path $z) -and (Test-Path "$z.sha256") -and (Test-Path "$z.sha256.sig")) "zip_$a or its sidecars missing"
    }
    Assert (-not ($global:FwCalls | Where-Object { $_ -match 'api|list' })) "listed releases: $($global:FwCalls -join '; ')"
}
Test-Case 'malformed or extra pins fail' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0') }
    Fails 'v0.1.0' 'not a Windows firewall release tag'
    Fails 'latest' 'not a Windows firewall release tag'
    Fails 'v0.1-win' 'not a Windows firewall release tag'
    Fails "v0.1.0-win`nv0.2.0-win" 'more than one tag'
}
Test-Case 'a pinned tag that does not exist fails' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0') }
    Fails 'v0.2.0-win' 'was not found'
}
Test-Case 'a draft or prerelease fails' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $true; assets = @(Assets '0.1.0') }
    Fails 'v0.1.0-win' 'draft or prerelease'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $true; pre = $false; assets = @(Assets '0.1.0') }
    Fails 'v0.1.0-win' 'draft or prerelease'
}
Test-Case 'assets must match the tag' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.2.0') }
    Fails 'v0.1.0-win' 'not a 0.1.0 amd64 or arm64 firewall zip'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @((Assets '0.1.0' '42' @('amd64')) + (Assets '0.1.0' '43' @('arm64'))) }
    Fails 'v0.1.0-win' 'different builds'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0' '42' @('amd64')) }
    Fails 'v0.1.0-win' 'exactly one arm64 zip'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0' '42' @('amd64', 'amd64', 'arm64')) }
    Fails 'v0.1.0-win' 'exactly one amd64 zip'
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0' | Where-Object { $_ -notlike '*arm64.zip.sha256.sig' }) }
    Fails 'v0.1.0-win' 'lacks StepSecurityOnDeviceFirewall-0.1.0-42-arm64.zip.sha256.sig'
}
Test-Case 'a failed download fails' {
    $global:FwRelease = @{ tag = 'v0.1.0-win'; draft = $false; pre = $false; assets = @(Assets '0.1.0'); failDownload = $true }
    Fails 'v0.1.0-win' 'downloading'
}
Test-Case 'the committed pin file parses' {
    # The stand-in serves the committed tag (if any) as a published release, so
    # this checks the committed file itself, pinned or not, without the network.
    $committed = Join-Path $PSScriptRoot '..\firewall-version'
    $pins = @(Get-Content -LiteralPath $committed | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
    $global:FwRelease = $null
    if ($pins.Count -eq 1 -and $pins[0] -cmatch '^v(\d+\.\d+\.\d+)-win$') {
        $global:FwRelease = @{ tag = $pins[0]; draft = $false; pre = $false; assets = @(Assets $Matches[1]) }
    }
    $dir = Join-Path $script:Scratch 'committed'
    $out = Join-Path $dir 'out.txt'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $null = & $script:Under -OutDir (Join-Path $dir 'fw') -OutputFile $out 6>&1
    Assert ($LASTEXITCODE -eq 0 -or $null -eq $LASTEXITCODE) "exit $LASTEXITCODE"
    $found = (Get-Content $out | Where-Object { $_ -like 'found=*' }) -replace '^found=', ''
    Assert ($found -eq $(if ($pins.Count) { 'true' } else { 'false' })) "found=$found with $($pins.Count) pin(s)"
}

Remove-Item -Recurse -Force $script:Scratch -ErrorAction SilentlyContinue
Write-Output "$script:Passed passed, $script:Failed failed"
if ($script:Failed -gt 0) { exit 1 }
