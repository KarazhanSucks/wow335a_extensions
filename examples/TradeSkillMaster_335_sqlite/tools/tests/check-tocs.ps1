# Verifies that every file listed in each addon TOC exists in this tree.
# A missing file makes the WoW client print "failed to load" at login.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

$problems = @()

Get-ChildItem -Path $root -Directory | Where-Object {
    $_.Name -like "TradeSkillMaster*" -or $_.Name -eq "Ludwig"
} | ForEach-Object {
    $addonDir = $_.FullName
    Get-ChildItem -Path $addonDir -Filter "*.toc" | ForEach-Object {
        $tocPath = $_.FullName
        $lineNo = 0
        foreach ($rawLine in Get-Content -LiteralPath $tocPath) {
            $lineNo++
            $line = $rawLine.Trim()
            if ($line -eq "" -or $line.StartsWith("#")) { continue }
            if (-not $line.ToLower().EndsWith(".lua")) { continue }
            $relative = $line.Replace("\", "/")
            $fullPath = Join-Path $addonDir $relative
            if (-not (Test-Path -LiteralPath $fullPath)) {
                $problems += "${tocPath}:${lineNo}: missing $line"
            }
        }
    }
}

if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Host "MISSING $_" }
    throw "$($problems.Count) missing TOC reference(s)."
}

Write-Host "TOC references OK."
