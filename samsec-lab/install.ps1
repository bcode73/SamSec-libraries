# samsec-lab installer for Windows (PowerShell).
#
# Usage:
#   irm https://get.samsec.com.ng/lab.ps1 | iex
#
# Override the install directory with the SAMSEC_LAB_INSTALL environment variable.
#
# samsec-lab is an offline training lab for LLM/AI security. It runs entirely
# on your machine and probes nothing external.

$ErrorActionPreference = 'Stop'
$base = 'https://get.samsec.com.ng'

switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default {
        Write-Error "samsec-lab: unsupported architecture: $($env:PROCESSOR_ARCHITECTURE)"
        return
    }
}

$dest = if ($env:SAMSEC_LAB_INSTALL) { $env:SAMSEC_LAB_INSTALL } else { Join-Path $env:LOCALAPPDATA 'samsec-lab' }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$target = Join-Path $dest 'samsec-lab.exe'

Write-Host "samsec-lab: downloading windows/$arch build..."
Invoke-WebRequest -Uri "$base/bin/samsec-lab-windows-$arch.exe" -OutFile $target

# Add the install directory to the user PATH so "samsec-lab" works in new shells.
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $userPath) { $userPath = '' }
if ($userPath -notlike "*$dest*") {
    $newPath = if ($userPath) { "$userPath;$dest" } else { $dest }
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    $env:Path = "$env:Path;$dest"
    Write-Host "samsec-lab: added $dest to your PATH (open a new terminal to use 'samsec-lab')"
}

Write-Host "samsec-lab: installed at $target"
& $target --version
Write-Host "samsec-lab: run 'samsec-lab start' and open http://127.0.0.1:8080"
