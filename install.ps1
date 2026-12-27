#Requires -Version 5.1
<#
.SYNOPSIS
  Copy-Sync installer for shareable Antigravity plugins (Windows PowerShell).
.DESCRIPTION
  Copies plugins/<name> into %USERPROFILE%\.gemini\config\plugins\<name> as
  real files (no symlinks) tracked via .antigravity-plugins-manifest.
#>
[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Force,
    [string]$Target = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$TargetDir = if ($Target) { $Target } else { Join-Path $env:USERPROFILE ".gemini\config" }
$ManifestFile = Join-Path $TargetDir ".antigravity-plugins-manifest"

$ManifestEntries = @()
if (Test-Path $ManifestFile) {
    $ManifestEntries = Get-Content -Path $ManifestFile | Where-Object { $_ -and -not $_.StartsWith("#") }
}

$PluginsRoot = Join-Path $RepoDir "plugins"
$Desired = @()
if (Test-Path $PluginsRoot) {
    Get-ChildItem -Path $PluginsRoot -Directory | ForEach-Object {
        if (Test-Path (Join-Path $_.FullName "plugin.json")) {
            $Desired += "plugins/$($_.Name)"
        }
    }
}

if ($Status) {
    Write-Host "Repo:     $RepoDir"
    Write-Host "Target:   $TargetDir"
    Write-Host "Manifest: $ManifestFile`n"
    foreach ($entry in $Desired) {
        $dst = Join-Path $TargetDir ($entry -replace "/", "\")
        if (-not (Test-Path $dst)) {
            Write-Host "  [MISSING]               $entry"
        } elseif ($ManifestEntries -notcontains $entry) {
            Write-Host "  [COLLISION (unmanaged)] $entry"
        } else {
            Write-Host "  [INSTALLED]             $entry"
        }
    }
    exit 0
}

New-Item -ItemType Directory -Force -Path (Join-Path $TargetDir "plugins") | Out-Null

foreach ($entry in $Desired) {
    $dst = Join-Path $TargetDir ($entry -replace "/", "\")
    if ((Test-Path $dst) -and ($ManifestEntries -notcontains $entry) -and (-not $Force)) {
        throw "Unmanaged collision at $dst (re-run with -Force to overwrite)."
    }
}

foreach ($entry in $Desired) {
    $src = Join-Path $RepoDir ($entry -replace "/", "\")
    $dst = Join-Path $TargetDir ($entry -replace "/", "\")
    Write-Host "[sync] $entry"
    if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
    Copy-Item -Recurse -Force $src $dst
    Get-ChildItem -Path $dst -Recurse -Force -Include "__pycache__","*.pyc",".DS_Store","Thumbs.db" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

foreach ($old in $ManifestEntries) {
    if ($Desired -notcontains $old) {
        $oldPath = Join-Path $TargetDir ($old -replace "/", "\")
        if (Test-Path $oldPath) {
            Write-Host "[prune] $old"
            Remove-Item -Recurse -Force $oldPath
        }
    }
}

$lines = @("# Managed by antigravity-plugins Copy-Sync (do not edit manually)") + ($Desired | Sort-Object -Unique)
Set-Content -Path $ManifestFile -Value $lines -Encoding UTF8
Write-Host "Done. Synced $($Desired.Count) plugin(s) to $TargetDir."
