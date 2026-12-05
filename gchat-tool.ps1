<#
.SYNOPSIS
  Standalone CLI wrapper for Roshi's Google Chat MCP (no AI client required).
.EXAMPLE
  .\gchat-tool.ps1 doctor
  .\gchat-tool.ps1 auth login --alias personal --mode web
  .\gchat-tool.ps1 spaces
  .\gchat-tool.ps1 sync --all
  .\gchat-tool.ps1 search "sprint review" --context 2
  .\gchat-tool.ps1 export "Engineering" --output "$HOME\GoogleChatExports\Engineering"
  .\gchat-tool.ps1 digest
  .\gchat-tool.ps1 policy lock
#>
$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot
$VenvPy = Join-Path $env:USERPROFILE ".cache\roshi-google-chat-mcp\venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    $LocalVenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (Test-Path $LocalVenvPy) {
        $VenvPy = $LocalVenvPy
    } else {
        Write-Host "[roshi-google-chat-mcp] Bootstrapping Python environment first..." -ForegroundColor Cyan
        & (Join-Path $RepoRoot "setup.ps1")
    }
}
$env:PYTHONPATH = $RepoRoot
& $VenvPy -m gchat_mcp.cli @args
exit $LASTEXITCODE
