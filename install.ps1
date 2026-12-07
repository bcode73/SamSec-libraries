# SamSec installer for Windows (PowerShell).
#
# Usage:
#   irm https://get.samsec.com.ng/install.ps1 | iex
#
# Override the install directory with the SAMSEC_INSTALL environment variable.
#
# Run this only to install tooling you intend to use for authorized testing.

$ErrorActionPreference = 'Stop'
$base = 'https://get.samsec.com.ng'

switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default {
        Write-Error "samsec: unsupported architecture: $($env:PROCESSOR_ARCHITECTURE)"
        return
    }
}

$dest = if ($env:SAMSEC_INSTALL) { $env:SAMSEC_INSTALL } else { Join-Path $env:LOCALAPPDATA 'samsec' }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$target = Join-Path $dest 'samsec.exe'

Write-Host "samsec: downloading windows/$arch build..."
Invoke-WebRequest -Uri "$base/bin/samsec-windows-$arch.exe" -OutFile $target

# Add the install directory to the user PATH so "samsec" works in new shells.
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $userPath) { $userPath = '' }
if ($userPath -notlike "*$dest*") {
    $newPath = if ($userPath) { "$userPath;$dest" } else { $dest }
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    $env:Path = "$env:Path;$dest"
    Write-Host "samsec: added $dest to your PATH (open a new terminal to use 'samsec')"
}

Write-Host "samsec: installed at $target"
& $target --version
