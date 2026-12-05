<#
.SYNOPSIS
  Zero-friction setup helper for Roshi's Google Chat MCP Antigravity Plugin & CLI (Windows).
.PARAMETER InstallPlugin
  Copy this plugin into ~/.gemini/config/plugins/roshi-google-chat-mcp for Antigravity auto-discovery.
.PARAMETER InstallChromium
  Download Playwright's bundled Chromium (only needed if Chrome/Edge is not installed on this machine).
#>
param(
    [switch]$InstallPlugin,
    [switch]$InstallChromium
)

$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot

Write-Host "==> Checking Python..." -ForegroundColor Cyan
$py = Get-Command python -ErrorAction Stop
Write-Host "    Found: $($py.Source)"

Write-Host "==> Checking installed browsers (Chrome / Edge) for zero-GCP web session mode..." -ForegroundColor Cyan
$chrome = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LocalAppData\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($chrome) {
    Write-Host "    Found system browser: $chrome (Playwright will reuse this directly!)" -ForegroundColor Green
} else {
    Write-Host "    No system Chrome/Edge detected — consider running with -InstallChromium if using web session mode." -ForegroundColor Yellow
}

Write-Host "==> Pre-warming Python environment (mcp, httpx, cryptography, playwright)..." -ForegroundColor Cyan
$VenvDir = Join-Path $env:USERPROFILE ".cache\roshi-google-chat-mcp\venv"
if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
    python -m venv $VenvDir
}
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
& $VenvPy -m pip install --quiet --upgrade pip
& $VenvPy -m pip install --quiet "mcp>=2.0.0" "httpx>=0.27.0" "cryptography>=42.0.0" "playwright>=1.48.0"
if ($LASTEXITCODE -ne 0) {
    throw "pip install failed with exit code $LASTEXITCODE"
}
"ok" | Set-Content -Path (Join-Path $VenvDir ".deps_ready_v1") -Encoding ASCII
Write-Host "    Python environment ready at $VenvDir" -ForegroundColor Green

if ($InstallChromium) {
    Write-Host "==> Installing Playwright Chromium..." -ForegroundColor Cyan
    & $VenvPy -m playwright install chromium
}

if ($InstallPlugin) {
    $Target = Join-Path $env:USERPROFILE ".gemini\config\plugins\roshi-google-chat-mcp"
    Write-Host "==> Installing Roshi's Google Chat MCP plugin to $Target ..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    $Items = @(
        "plugin.json",
        "mcp_config.json",
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "bootstrap_mcp.py",
        "run_mcp.py",
        "setup.ps1",
        "setup.sh",
        "gchat-tool.ps1",
        "assets",
        "rules",
        "skills",
        "gchat_mcp"
    )
    foreach ($item in $Items) {
        $src = Join-Path $RepoRoot $item
        $dst = Join-Path $Target $item
        if (Test-Path $src) {
            if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
            Copy-Item -Recurse -Force $src $dst
        }
    }
    Get-ChildItem -Path $Target -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "    Plugin installed!" -ForegroundColor Green
}

Write-Host ""
Write-Host "All set! Next steps:" -ForegroundColor Green
Write-Host "  - In Antigravity, ask: 'Run chat doctor and connect my Google Chat account'"
Write-Host "  - Zero-GCP web session login: .\gchat-tool.ps1 auth login --alias personal --mode web"
Write-Host "  - Workspace OAuth login:      .\gchat-tool.ps1 auth login --alias work --mode oauth --credentials path\to\credentials.json"
Write-Host "  - Lock privacy policy:        .\gchat-tool.ps1 policy lock"
