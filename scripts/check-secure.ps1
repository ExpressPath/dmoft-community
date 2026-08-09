$ErrorActionPreference = "Stop"

$RepositoryRoot = Split-Path -Parent $PSScriptRoot
$PythonExecutable = Join-Path $RepositoryRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $PythonExecutable)) {
    throw "Missing .venv. Run .\scripts\bootstrap.ps1 first."
}

Push-Location $RepositoryRoot
try {
    $ExpectedPackageRoot = (Resolve-Path (Join-Path $RepositoryRoot "src\dmoft")).Path
    & $PythonExecutable -c `
        "import pathlib, sys; import dmoft; actual = pathlib.Path(dmoft.__file__).resolve().parent; expected = pathlib.Path(sys.argv[1]).resolve(); assert actual == expected, f'wrong dmoft checkout: {actual} (expected {expected})'" `
        $ExpectedPackageRoot
    if ($LASTEXITCODE -ne 0) {
        throw "The virtual environment imports dmoft from another checkout. Rerun bootstrap.ps1."
    }

    & $PythonExecutable -c `
        "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey; X25519PrivateKey.generate()"
    if ($LASTEXITCODE -ne 0) {
        throw "Native cryptography backend is unavailable; secure release checks cannot run."
    }

    & $PythonExecutable -m pytest `
        tests/test_hpke.py `
        tests/test_receiver_request.py `
        tests/test_secure_container.py `
        tests/test_identity_io.py `
        tests/test_workflow.py
    if ($LASTEXITCODE -ne 0) {
        throw "Secure protocol tests failed."
    }
}
finally {
    Pop-Location
}
