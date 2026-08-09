$ErrorActionPreference = "Stop"

$RepositoryRoot = Split-Path -Parent $PSScriptRoot
$VirtualEnvironment = Join-Path $RepositoryRoot ".venv"
$PythonExecutable = Join-Path $VirtualEnvironment "Scripts\python.exe"

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Executable,
        [Parameter(ValueFromRemainingArguments = $true)]
        [string[]]$CommandArguments
    )

    & $Executable @CommandArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code ${LASTEXITCODE}: $Executable $CommandArguments"
    }
}

if (-not (Test-Path -LiteralPath $PythonExecutable)) {
    python -m venv $VirtualEnvironment
}

Invoke-Checked -Executable $PythonExecutable -CommandArguments @("-m", "pip", "install", "--upgrade", "pip")
Invoke-Checked -Executable $PythonExecutable -CommandArguments @(
    "-m",
    "pip",
    "install",
    "-e",
    "$RepositoryRoot[dev]"
)
& $PythonExecutable -m dmoft doctor
$DoctorExitCode = $LASTEXITCODE
if ($DoctorExitCode -notin @(0, 2)) {
    throw "DMOFT doctor failed with exit code ${DoctorExitCode}"
}
if ($DoctorExitCode -eq 2) {
    Write-Warning "DMOFT is installed in optical-only mode; secure commands remain unavailable."
}
