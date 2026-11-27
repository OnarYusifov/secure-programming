# Run the checks of the CI pipeline on this machine, before a commit or a push.
#
# Usage, from the repository root, after the install steps of the README:
#     .\scripts\check.ps1
#
# It stops at the first check that fails. gitleaks runs only if it is installed.

# Each check is judged by its exit code only. (With "Stop", Windows PowerShell
# would treat any text a tool writes to stderr as a failure.)
$ErrorActionPreference = "Continue"
$python = Join-Path ".venv" "Scripts\python.exe"
if (-not (Test-Path $python)) { $python = Join-Path ".venv" "bin/python" }

function Invoke-Check([string]$Name, [string[]]$Arguments) {
    Write-Host "== $Name"
    & $python @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Name failed" }
}

Invoke-Check "lint (ruff)" @("-m", "ruff", "check", ".")
Invoke-Check "format (ruff)" @("-m", "ruff", "format", "--check", ".")
Invoke-Check "types (mypy)" @("-m", "mypy")
Invoke-Check "security scan (bandit)" @("-m", "bandit", "-q", "-r", "src", "scripts")
Invoke-Check "dependency audit (pip-audit)" @("-m", "pip_audit", "-r", "requirements.txt")
Invoke-Check "tests with coverage (pytest)" @("-m", "pytest", "-q", "--cov", "--cov-fail-under=80")

if (Get-Command gitleaks -ErrorAction SilentlyContinue) {
    Write-Host "== secret scan (gitleaks)"
    gitleaks git --redact --no-banner .
    if ($LASTEXITCODE -ne 0) { throw "secret scan (gitleaks) failed" }
} else {
    Write-Host "== secret scan (gitleaks): not installed, skipped"
}
Write-Host "All checks passed."
