$ErrorActionPreference = "Stop"

$RepositoryRoot = Split-Path -Parent $PSScriptRoot
$PythonExecutable = Join-Path $RepositoryRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $PythonExecutable)) {
    throw "Missing .venv. Run .\scripts\bootstrap.ps1 first."
}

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

Push-Location $RepositoryRoot
try {
    $ExpectedPackageRoot = (Resolve-Path (Join-Path $RepositoryRoot "src\dmoft")).Path
    Invoke-Checked -Executable $PythonExecutable -CommandArguments @(
        "-c",
        "import pathlib, sys; import dmoft; actual = pathlib.Path(dmoft.__file__).resolve().parent; expected = pathlib.Path(sys.argv[1]).resolve(); assert actual == expected, f'wrong dmoft checkout: {actual} (expected {expected})'",
        $ExpectedPackageRoot
    )
    Invoke-Checked -Executable $PythonExecutable -CommandArguments @(
        "-m", "ruff", "format", "--check", "."
    )
    Invoke-Checked -Executable $PythonExecutable -CommandArguments @("-m", "ruff", "check", ".")
    Invoke-Checked -Executable $PythonExecutable -CommandArguments @("-m", "mypy", "-p", "dmoft")
    Invoke-Checked -Executable $PythonExecutable -CommandArguments @(
        "-m", "pytest", "--cov=dmoft", "--cov-report=term-missing"
    )
}
finally {
    Pop-Location
}
