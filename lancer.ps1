Set-Location $PSScriptRoot
if (-not (Test-Path ".venv\Scripts\python.exe")) { Write-Host "Lance d'abord .\installer.ps1"; exit 1 }
try { Invoke-RestMethod "http://localhost:11434/api/tags" -TimeoutSec 5 | Out-Null } catch { Write-Host "Ollama ne repond pas. Ouvre l'application Ollama, puis relance ce script."; exit 1 }
Write-Host "Application : http://127.0.0.1:8000   (Ctrl+C pour arreter)"
& ".venv\Scripts\python.exe" -m uvicorn agentguard.api:app --port 8000
