Set-Location $PSScriptRoot
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { Write-Host "Python est absent. Installe Python 3.13 : https://www.python.org/downloads/"; exit 1 }
if (-not (Test-Path ".venv\Scripts\python.exe")) { python -m venv .venv }
& ".venv\Scripts\python.exe" -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { Write-Host "Installation interrompue."; exit 1 }
if (Get-Command ollama -ErrorAction SilentlyContinue) { ollama pull llama3.2 } else { Write-Host "Ollama est absent. Lance : winget install Ollama.Ollama, puis relance ce script." ; exit 1 }
if ($LASTEXITCODE -ne 0) { Write-Host "llama3.2 n'a pas pu etre telecharge. Verifie qu'Ollama est lance."; exit 1 }
Write-Host "Installation terminee. Lance maintenant : .\lancer.ps1"
