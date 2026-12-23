Set-Location $PSScriptRoot
$python = ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { Write-Host "Lance d'abord .\installer.ps1"; exit 1 }
foreach ($etape in @(@("-m", "pytest", "-q"), @("-m", "scripts.validate_dataset"), @("-m", "scripts.demo_tickets"), @("-m", "agentguard.evaluate"))) {
    & $python $etape
    if ($LASTEXITCODE -ne 0) { Write-Host "Echec : python $etape"; exit 1 }
}
Write-Host "Toutes les verifications sont passees."
