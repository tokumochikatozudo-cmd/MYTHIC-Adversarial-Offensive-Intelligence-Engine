param(
    [string]$PythonExecutable = "python",
    [string]$BenchmarkOutput = ""
)

$ErrorActionPreference = "Stop"
$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepositoryRoot

function Invoke-Checked {
    param([string]$Description, [scriptblock]$Command)
    Write-Host "--- $Description ---"
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE"
    }
}

$PythonVersion = & $PythonExecutable -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($LASTEXITCODE -ne 0 -or $PythonVersion.Trim() -ne "3.12") {
    throw "MYTHIC validation requires Python 3.12; selected interpreter reported '$PythonVersion'."
}

Write-Host "MYTHIC Windows validation"
Write-Host "Repository: $RepositoryRoot"
Write-Host "Python: $(& $PythonExecutable --version 2>&1)"

Invoke-Checked "Apply pinned OpenMythos local patch" {
    & $PythonExecutable scripts/apply_openmythos_local_patch.py
}
Invoke-Checked "Compile Python sources" {
    & $PythonExecutable -m compileall -q mythic.py mythic_brain mythic_defense tests_defensive
}
Invoke-Checked "Ruff first-party lint" {
    & $PythonExecutable -m ruff check `
        mythic_brain/ctf_router_web_firmware.py `
        mythic_brain/ctf_router_web_workflow.py `
        mythic_brain/task_registry.py `
        mythic_brain/adapter_dispatch.py `
        mythic_brain/workflow_runtime.py `
        mythic_brain/workflow_supervisor.py `
        mythic_brain/ollama_client.py `
        mythic_brain/ctf_crypto_blessed.py `
        mythic_brain/solver_generalization.py `
        mythic_defense/ast_scanner.py `
        scripts/run_solver_generalization_benchmark.py `
        tests_defensive/test_python_ast_scanner_bounds.py `
        tests_defensive/test_solver_generalization_benchmark.py `
        tests_defensive/test_ctf_router_web_firmware.py `
        tests_defensive/test_ctf_router_web_workflow.py `
        tests_defensive/test_adapter_dispatch.py `
        tests_defensive/test_task_registry.py `
        tests_defensive/test_artex_sync.py `
        tests_defensive/test_defensive_pipeline.py `
        tests_defensive/test_mythic_brain.py `
        tests_defensive/test_ctf_crypto_blessed.py
}
Invoke-Checked "Full MYTHIC regression suite" {
    & $PythonExecutable -m pytest tests_defensive -q
}

if (-not $BenchmarkOutput) {
    $BenchmarkOutput = Join-Path $env:TEMP "mythic-solver-generalization-windows.json"
}
Invoke-Checked "Held-out solver-generalization benchmark" {
    & $PythonExecutable scripts/run_solver_generalization_benchmark.py --output $BenchmarkOutput
}
Write-Host "Benchmark output: $BenchmarkOutput"
