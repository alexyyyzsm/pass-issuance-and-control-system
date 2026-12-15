param(
    [ValidateSet('all','experiments','demo','tests','git')][string]$Mode='all',
    [string]$OutputRoot
)
$ErrorActionPreference='Stop'
$previousDir=$env:PR10_AUDIT_DIR
$previousEncoding=$env:PYTHONIOENCODING
$previousKey=$env:PR9_DATA_KEY_HEX
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    if (!$OutputRoot) {
        $OutputRoot=Join-Path $env:LOCALAPPDATA 'ProtectedSoftwareLab\pass-issuance-and-control-system\pr10\runs'
    }
    $dir=Join-Path $OutputRoot ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    $dir=(Resolve-Path $dir).Path
    Write-Output "Results: $dir"
    $env:PR10_AUDIT_DIR=Join-Path $dir 'test-audit'
    $env:PYTHONIOENCODING='utf-8'
    Remove-Item Env:PR9_DATA_KEY_HEX -ErrorAction SilentlyContinue
    $python='.\.venv\Scripts\python.exe'
    if ($Mode -in 'all','experiments') {
        & $python experiment_pr10.py "$dir\experiment" > "$dir\experiment.txt" 2> "$dir\experiment-stderr.txt"
        if ($LASTEXITCODE) {throw 'Experiment failed'}
        Get-Content "$dir\experiment.txt"
    }
    if ($Mode -in 'all','demo') {
        & $python demo_v10.py "$dir\demo" > "$dir\demo.txt"
        if ($LASTEXITCODE) {throw 'Demo failed'}
        Get-Content "$dir\demo.txt"
    }
    if ($Mode -in 'all','tests') {
        & $python -m pytest tests/test_v10.py -v -rs *> "$dir\new-tests.txt"
        if ($LASTEXITCODE) {throw 'New tests failed'}
        & $python -m pytest tests -v -rs *> "$dir\full-tests.txt"
        if ($LASTEXITCODE) {throw 'Full suite failed'}
        Get-Content "$dir\new-tests.txt","$dir\full-tests.txt" -Tail 1
    }
    if ($Mode -in 'all','git') {
        & { git status -sb; git log -3 --oneline; git tag --list; git ls-remote origin refs/heads/main 'refs/tags/v1.0*' } |
            Tee-Object "$dir\git.txt"
    }
} finally {
    $env:PR10_AUDIT_DIR=$previousDir
    $env:PYTHONIOENCODING=$previousEncoding
    $env:PR9_DATA_KEY_HEX=$previousKey
    Pop-Location
}
