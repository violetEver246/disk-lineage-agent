# Windows x64 local release. Run from PowerShell with uv installed.
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    uv run --frozen python -X utf8 -m unittest discover -b
    if ($LASTEXITCODE -ne 0) { throw "Regression tests failed" }
    $version = uv run --frozen python -c "import tomllib; print(tomllib.load(open('pyproject.toml','rb'))['project']['version'])"
    if ($LASTEXITCODE -ne 0) { throw "Missing version" }
    uv run --frozen --with pyinstaller pyinstaller --noconfirm --onefile --name DiskLineageAgent --specpath . --add-data "src/static;src/static" --distpath "dist/$version" --workpath "build/$version" main.py
    if ($LASTEXITCODE -ne 0) { throw "Build failed" }
    uv run --frozen python tools/package_release.py
    if ($LASTEXITCODE -ne 0) { throw "Packaging failed" }
    uv run --frozen python tools/smoke_release.py
    if ($LASTEXITCODE -ne 0) { throw "Executable check failed" }
} finally {
    Pop-Location
}
