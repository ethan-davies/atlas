param(
    [int]$Seconds = 30
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Get-Content (Join-Path $root "targets.txt") | ForEach-Object {
    $target = $_.Trim()
    if (-not $target) { return }
    New-Item -ItemType Directory -Force -Path (Join-Path $root "corpus\$target") | Out-Null
    cargo fuzz run $target -- "-max_total_time=$Seconds" "-print_final_stats=1"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
