param([ValidateSet('all','tests','demo','experiments','git')][string]$Mode='all')
$ErrorActionPreference='Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$pr9Dir=Join-Path $env:LOCALAPPDATA 'ProtectedSoftwareLab\pass-issuance-and-control-system\pr9'
$pr9Key=Join-Path $pr9Dir 'data-key.hex'
if (-not (Test-Path $pr9Key)) { throw 'Сначала подготовьте ключ по README' }
$previousKey=$env:PR9_DATA_KEY_HEX
try {
 $env:PR9_DATA_KEY_HEX=[IO.File]::ReadAllText($pr9Key).Trim()
 $env:PYTHONIOENCODING='utf-8'
 $runDir=Join-Path 'pr9-runs' ([DateTime]::Now.ToString('yyyyMMdd-HHmmss-ffff'))
 New-Item -ItemType Directory $runDir | Out-Null
 if ($Mode -in 'all','tests') {
  & .\.venv\Scripts\python.exe -m pytest tests/test_v09.py -v 2>&1 | Tee-Object "$runDir\new-tests.txt"
  if ($LASTEXITCODE) { throw 'New tests failed' }
  & .\.venv\Scripts\python.exe -m pytest tests -v 2>&1 | Tee-Object "$runDir\full-tests.txt"
  if ($LASTEXITCODE) { throw 'Full tests failed' }
 }
 if ($Mode -in 'all','demo') {
  & .\.venv\Scripts\python.exe demo_v09.py 2>&1 | Tee-Object "$runDir\demo.txt"
  if ($LASTEXITCODE) { throw 'Demo failed' }
 }
 if ($Mode -in 'all','experiments') {
  & .\.venv\Scripts\python.exe experiment_pr9.py | Set-Content -Encoding utf8 "$runDir\pr9-observations.csv"
  if ($LASTEXITCODE) { throw 'Experiments failed' }
 }
 if ($Mode -in 'all','git') { git status --short --branch; git log -1 --oneline; git tag --list; git ls-remote origin refs/heads/main 'refs/tags/v0.9*' }
 Write-Output "Saved: $runDir"
} finally { $env:PR9_DATA_KEY_HEX=$previousKey }
