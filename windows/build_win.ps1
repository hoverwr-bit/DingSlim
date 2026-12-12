<#
.SYNOPSIS
    Build a portable Windows 10/11 distribution (and optional PyInstaller executable) for DingSlim.

.DESCRIPTION
    Packages DingSlim (pure Python 3.9+ stdlib, zero pip dependencies, zero Electron) into a clean
    portable folder and ZIP archive with launcher scripts (`DingSlim.bat`, `Start-DingSlim.ps1`,
    `dingslim-cli.bat`), optional bundled embeddable Python directory, or optional PyInstaller build.

.EXAMPLE
    .\windows\build_win.ps1 -Version 0.2.1
    .\windows\build_win.ps1 -Version 0.2.1 -UsePyInstaller
    .\windows\build_win.ps1 -Version 0.2.1 -EmbeddedPythonDir .\vendor\python-3.12-embed-amd64
#>

[CmdletBinding()]
param(
    [string]$Version = "0.2.1",
    [string]$OutputDir = "dist\windows",
    [int]$DefaultPort = 18875,
    [string]$EmbeddedPythonDir = "",
    [switch]$UsePyInstaller,
    [switch]$SkipZip
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$OutRoot = if ([System.IO.Path]::IsPathRooted($OutputDir)) { $OutputDir } else { Join-Path $ProjectRoot $OutputDir }
$PackageName = "DingSlim-$Version-win64"
$StageDir = Join-Path $OutRoot $PackageName

if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

# 1. Copy Python package & WebUI assets (strip __pycache__)
$AppStage = Join-Path $StageDir "app"
New-Item -ItemType Directory -Path $AppStage -Force | Out-Null
Copy-Item -Recurse -Force (Join-Path $ProjectRoot "dingslim") (Join-Path $AppStage "dingslim")
Get-ChildItem -Path (Join-Path $AppStage "dingslim") -Directory -Recurse -Filter "__pycache__" |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

$WebStage = Join-Path $StageDir "web"
New-Item -ItemType Directory -Path $WebStage -Force | Out-Null
foreach ($asset in @("index.html", "styles.css", "app.js", "icon.svg")) {
    Copy-Item -Force (Join-Path $ProjectRoot "web\$asset") (Join-Path $WebStage $asset)
}

Copy-Item -Force (Join-Path $ProjectRoot "LICENSE") (Join-Path $StageDir "LICENSE")
Copy-Item -Force (Join-Path $ProjectRoot "README.md") (Join-Path $StageDir "README.md")

# 2. Optionally bundle an embeddable Python 3.9+ runtime
if (-not [string]::IsNullOrWhiteSpace($EmbeddedPythonDir)) {
    if (-not (Test-Path $EmbeddedPythonDir)) {
        throw "EmbeddedPythonDir not found: $EmbeddedPythonDir"
    }
    Copy-Item -Recurse -Force $EmbeddedPythonDir (Join-Path $StageDir "python")
}

# 3. Optional PyInstaller standalone build (if explicitly requested)
if ($UsePyInstaller) {
    $pyInstaller = Get-Command pyinstaller -ErrorAction SilentlyContinue
    if (-not $pyInstaller) {
        throw "PyInstaller not found on PATH. Install with `pip install pyinstaller` or omit -UsePyInstaller for pure-Python portable mode."
    }
    $PyBuildTmp = Join-Path $OutRoot ".pyinstaller-tmp"
    & $pyInstaller.Source `
        --noconfirm `
        --clean `
        --onedir `
        --name "DingSlim" `
        --distpath $StageDir `
        --workpath (Join-Path $PyBuildTmp "build") `
        --specpath $PyBuildTmp `
        --add-data "$(Join-Path $ProjectRoot 'web');web" `
        (Join-Path $ProjectRoot "dingslim\__main__.py")
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed with exit code $LASTEXITCODE"
    }
    if (Test-Path $PyBuildTmp) {
        Remove-Item -Recurse -Force $PyBuildTmp
    }
}

# 4. Generate portable Windows launchers (zero dependencies beyond Python 3.9+)
$BatLauncher = @"
@echo off
setlocal
set "ROOT=%~dp0"
set "PYTHONPATH=%ROOT%app"
set "DINGSLIM_WEB_DIR=%ROOT%web"
set "PORT=$DefaultPort"
if not "%DINGSLIM_PORT%"=="" set "PORT=%DINGSLIM_PORT%"

if exist "%ROOT%python\python.exe" (
    "%ROOT%python\python.exe" -m dingslim serve --port %PORT% --auto-port --open %*
    exit /b %ERRORLEVEL%
)

where py >nul 2>nul
if %ERRORLEVEL%==0 (
    py -3 -m dingslim serve --port %PORT% --auto-port --open %*
    exit /b %ERRORLEVEL%
)

where python >nul 2>nul
if %ERRORLEVEL%==0 (
    python -m dingslim serve --port %PORT% --auto-port --open %*
    exit /b %ERRORLEVEL%
)

echo [DingSlim] Python 3.9+ is required (zero pip packages needed).
echo Install Python from https://www.python.org/downloads/windows/ or: winget install Python.Python.3.12
pause
exit /b 1
"@
Set-Content -Path (Join-Path $StageDir "DingSlim.bat") -Value $BatLauncher -Encoding ASCII

$CliLauncher = @"
@echo off
setlocal
set "ROOT=%~dp0"
set "PYTHONPATH=%ROOT%app"
set "DINGSLIM_WEB_DIR=%ROOT%web"

if exist "%ROOT%python\python.exe" (
    "%ROOT%python\python.exe" -m dingslim %*
    exit /b %ERRORLEVEL%
)
where py >nul 2>nul
if %ERRORLEVEL%==0 (
    py -3 -m dingslim %*
    exit /b %ERRORLEVEL%
)
python -m dingslim %*
"@
Set-Content -Path (Join-Path $StageDir "dingslim-cli.bat") -Value $CliLauncher -Encoding ASCII

$PsLauncher = @"
param(
    [int]`$Port = $DefaultPort,
    [switch]`$NoOpen
)
`$Root = `$PSScriptRoot
`$env:PYTHONPATH = Join-Path `$Root "app"
`$env:DINGSLIM_WEB_DIR = Join-Path `$Root "web"
`$ArgsList = @("-m", "dingslim", "serve", "--port", `$Port, "--auto-port")
if (-not `$NoOpen) { `$ArgsList += "--open" }

`$EmbeddedPy = Join-Path `$Root "python\python.exe"
if (Test-Path `$EmbeddedPy) {
    & `$EmbeddedPy @ArgsList
    exit `$LASTEXITCODE
}
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 @ArgsList
    exit `$LASTEXITCODE
}
& python @ArgsList
exit `$LASTEXITCODE
"@
Set-Content -Path (Join-Path $StageDir "Start-DingSlim.ps1") -Value $PsLauncher -Encoding UTF8

# 5. Archive as portable ZIP + SHA-256 digest
if (-not $SkipZip) {
    $ZipPath = Join-Path $OutRoot "$PackageName-portable.zip"
    if (Test-Path $ZipPath) {
        Remove-Item -Force $ZipPath
    }
    Compress-Archive -Path $StageDir -DestinationPath $ZipPath -CompressionLevel Optimal
    $Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash
    Set-Content -Path "$ZipPath.sha256" -Value "$Hash  $(Split-Path -Leaf $ZipPath)" -Encoding ASCII
    Write-Host "[DingSlim] Built portable archive: $ZipPath"
    Write-Host "[DingSlim] SHA-256: $Hash"
} else {
    Write-Host "[DingSlim] Staged portable directory: $StageDir"
}
