param(
  [string]$DshHome = "",
  [string]$Profile = "desktop",
  [string]$PythonExe = "",
  [switch]$SetDefault,
  [switch]$InstallDeps,
  [switch]$Yes
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallPy = Join-Path $ScriptDir "install.py"
if (-not (Test-Path $InstallPy)) {
  Write-Error "未找到 install.py：$InstallPy"
  exit 1
}

function Find-Python {
  if ($PythonExe -and (Test-Path $PythonExe)) { return $PythonExe }
  foreach ($cmd in @("python", "python3", "py")) {
    $found = Get-Command $cmd -ErrorAction SilentlyContinue
    if ($found) {
      if ($cmd -eq "py") {
        & py -3 -c "import sys; assert sys.version_info >= (3,10)" 2>$null
        if ($LASTEXITCODE -eq 0) { return "py -3" }
      } else {
        & $found.Source -c "import sys; assert sys.version_info >= (3,10)" 2>$null
        if ($LASTEXITCODE -eq 0) { return $found.Source }
      }
    }
  }
  return $null
}

$py = Find-Python
if (-not $py) {
  Write-Error "未检测到 Python 3.10+。请先安装 Python 3.10 及以上版本并勾选 Add to PATH，然后重试。"
  exit 1
}

$pyArgs = @("-X", "utf8", $InstallPy, "--profile", $Profile)
if ($DshHome) { $pyArgs += @("--dsh-home", $DshHome) }
if ($PythonExe) { $pyArgs += @("--python", $PythonExe) }
if ($SetDefault) { $pyArgs += "--set-default" }
if ($InstallDeps) { $pyArgs += "--install-deps" }
if ($Yes) { $pyArgs += "--yes" }

if ($py -eq "py -3") {
  & py -3 @pyArgs
} else {
  & $py @pyArgs
}
exit $LASTEXITCODE
