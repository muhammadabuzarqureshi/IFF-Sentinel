param (
    [Parameter(Mandatory=$true)]
    [string]$TargetConfig,

    [Parameter(Mandatory=$false)]
    [string]$Snippets = "",

    [Parameter(Mandatory=$false)]
    [string]$OutDir = "./run-output",

    [switch]$ShowDetails,
    [switch]$Json
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir

if (-not (Test-Path $TargetConfig)) {
    Write-Error "[ERROR] Target config not found: $TargetConfig"
    exit 1
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$ProbeResultsPath = Join-Path $OutDir "probe_results.json"
$ReportPath = Join-Path $OutDir "report.json"

Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "            IFF Sentinel - Auth Security Pipeline       " -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host " Target Config : $TargetConfig"
Write-Host " Output Dir    : $OutDir"
if ($Snippets) { Write-Host " Snippet Map   : $Snippets" }
Write-Host ""

# 1. Execute Probe Engine
Write-Host "[1/3] Running Probe Engine against target..." -ForegroundColor Yellow
$ProbeEngineExe = Join-Path $RootDir "probe-engine\target\release\probe-engine.exe"
if (-not (Test-Path $ProbeEngineExe)) {
    $ProbeEngineExe = Join-Path $RootDir "probe-engine\target\debug\probe-engine.exe"
}

if (Test-Path $ProbeEngineExe) {
    & $ProbeEngineExe --config $TargetConfig --out $ProbeResultsPath
} else {
    & cargo run --release --manifest-path "$RootDir/probe-engine/Cargo.toml" -- --config $TargetConfig --out $ProbeResultsPath
}

if (-not (Test-Path $ProbeResultsPath)) {
    Write-Error "[ERROR] Probe engine failed to generate $ProbeResultsPath"
    exit 1
}

# 2. Execute AI Analysis Layer
Write-Host "[2/3] Running AI Analysis Layer..." -ForegroundColor Yellow
$AnalyzePy = Join-Path $RootDir "analysis-layer\analyze.py"
$AnalyzeArgs = @($AnalyzePy, "--probes", $ProbeResultsPath, "--out", $ReportPath)
if ($Snippets -and (Test-Path $Snippets)) {
    $AnalyzeArgs += @("--snippets", $Snippets)
}

python @AnalyzeArgs

if (-not (Test-Path $ReportPath)) {
    Write-Error "[ERROR] Analysis layer failed to generate $ReportPath"
    exit 1
}

# 3. Output Summary
$ReportContent = Get-Content $ReportPath -Raw | ConvertFrom-Json
Write-Host ""
Write-Host "========================================================" -ForegroundColor Green
Write-Host "                 EXECUTION SUMMARY                      " -ForegroundColor Green
Write-Host "========================================================" -ForegroundColor Green
Write-Host " Target      : $($ReportContent.target)"
Write-Host " Git Ref     : $($ReportContent.git_ref)"
Write-Host " Total Probes: $($ReportContent.summary.total_probes)"
Write-Host " Passed      : $($ReportContent.summary.passed)" -ForegroundColor Green
Write-Host " Failed      : $($ReportContent.summary.failed)" -ForegroundColor Red
Write-Host " Errors      : $($ReportContent.summary.errors)" -ForegroundColor Yellow
Write-Host " Findings    : $($ReportContent.findings.Count)"
Write-Host "========================================================" -ForegroundColor Green
Write-Host ""

if ($ReportContent.findings.Count -gt 0) {
    Write-Host "Key Findings Identified:" -ForegroundColor Red
    foreach ($f in $ReportContent.findings) {
        $expSnippet = $f.explanation
        if ($expSnippet.Length -gt 120) { $expSnippet = $expSnippet.Substring(0, 120) + "..." }
        Write-Host " - [$($f.severity)] $($f.title)" -ForegroundColor White
        Write-Host "   Why: $expSnippet" -ForegroundColor Gray
    }
    Write-Host ""
}

$VisualizerPath = (Join-Path $RootDir "visualizer\index.html") -replace "\\", "/"
Write-Host "[3/3] Report Ready!" -ForegroundColor Cyan
Write-Host " Visualizer  : file:///$VisualizerPath" -ForegroundColor White
Write-Host " JSON Report : $ReportPath" -ForegroundColor White

if ($Json) {
    Write-Host ""
    Write-Host "=== JSON OUTPUT ===" -ForegroundColor DarkGray
    Get-Content $ReportPath
}
