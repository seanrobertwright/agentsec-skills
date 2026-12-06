# Copy the agentsec-* skills into ~/.claude/skills (personal) or .\.claude\skills (-Project).
param([switch]$Project)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $PSScriptRoot
$dest = if ($Project) { Join-Path (Get-Location) '.claude\skills' } else { Join-Path $HOME '.claude\skills' }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Get-ChildItem -Directory (Join-Path $here 'skills') | ForEach-Object {
  $target = Join-Path $dest $_.Name
  New-Item -ItemType Directory -Force -Path $target | Out-Null
  Copy-Item -Recurse -Force (Join-Path $_.FullName '*') $target
  Write-Output "installed $($_.Name) -> $target"
}
