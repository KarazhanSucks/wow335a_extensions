param(
    # Path to a Lua 5.1 interpreter. Defaults to "lua" on PATH.
    [string]$Lua = "lua"
)

$ErrorActionPreference = "Stop"
$failed = @()

Write-Host "== check-tocs.ps1"
& (Join-Path $PSScriptRoot "check-tocs.ps1")

Get-ChildItem -Path $PSScriptRoot -Filter "*_spec.lua" | Sort-Object Name | ForEach-Object {
    Write-Host "== $($_.Name)"
    & $Lua $_.FullName
    if ($LASTEXITCODE -ne 0) {
        $failed += $_.Name
    }
}

if ($failed.Count -gt 0) {
    throw "Failed spec file(s): $($failed -join ', ')"
}

Write-Host "All specs passed."
