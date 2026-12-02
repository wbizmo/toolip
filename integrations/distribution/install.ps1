# MIT, Copyright (c) 2026 Zivora Logic Ventures.
# Local archive only; expected SHA256 must be authenticated independently.
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$Archive,
  [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$Sha256,
  [Parameter(Mandatory=$true)][ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$Version,
  [Parameter(Mandatory=$true)][string]$Destination
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$dest = [IO.Path]::GetFullPath($Destination)
$parent = [IO.Path]::GetDirectoryName($dest)
if (-not [IO.Path]::IsPathRooted($Destination) -or -not [IO.Directory]::Exists($parent) -or (Test-Path -LiteralPath $dest)) { throw 'Choose a new absolute destination under an existing private directory.' }
# Reject reparse-point ancestors; use only a user-controlled installation parent.
$p = [IO.DirectoryInfo]::new($parent)
while ($null -ne $p) {
  if (($p.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse-point destination ancestor refused.' }
  $p = $p.Parent
}
$stage = Join-Path $parent ('.toolip-stage-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($stage) | Out-Null
try {
  $local = Join-Path $stage 'archive.zip'
  $source = Get-Item -LiteralPath $Archive
  if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $source.Length -gt 2GB) { throw 'Invalid archive.' }
  [IO.File]::Copy($source.FullName,$local,$false)
  if ((Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha256) { throw 'Authenticated archive checksum mismatch.' }
  $tree = Join-Path $stage 'tree'
  [IO.Directory]::CreateDirectory($tree) | Out-Null
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  $total = [long]0
  $zip = [IO.Compression.ZipFile]::OpenRead($local)
  try {
    foreach ($entry in $zip.Entries) {
      $name = $entry.FullName.TrimEnd('/')
      $parts = $name.Split('/')
      if ($seen.Count -ge 100000 -or $name.Length -gt 4096 -or -not $seen.Add($name)) { throw 'Duplicate or oversized archive path.' }
      foreach ($part in $parts) {
        if ($part -in @('','.','..') -or $part -match '[\x00-\x1f\\:<>|?*"]' -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') { throw 'Unsafe archive path.' }
      }
      $kind = ($entry.ExternalAttributes -shr 16) -band 0xF000
      if ($kind -notin @(0,0x4000,0x8000) -or ($entry.ExternalAttributes -band 0x400)) { throw 'Unsupported archive entry.' }
      $target = [IO.Path]::GetFullPath((Join-Path $tree ($parts -join [IO.Path]::DirectorySeparatorChar)))
      if (-not $target.StartsWith($tree + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'Archive traversal refused.' }
      if ($entry.FullName.EndsWith('/')) { [IO.Directory]::CreateDirectory($target) | Out-Null; continue }
      $total += $entry.Length
      if ($entry.Length -lt 0 -or $total -gt 4GB) { throw 'Expanded archive exceeds limit.' }
      [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
      $inputStream = $entry.Open()
      try {
        $output = [IO.File]::Open($target,[IO.FileMode]::CreateNew)
        try {
          $buffer = [byte[]]::new(65536)
          $written = [long]0
          while (($n = $inputStream.Read($buffer,0,$buffer.Length)) -gt 0) {
            $written += $n
            if ($written -gt $entry.Length) { throw 'Expanded entry exceeds declared size.' }
            $output.Write($buffer,0,$n)
          }
          if ($written -ne $entry.Length) { throw 'Archive entry length mismatch.' }
        } finally { $output.Dispose() }
      } finally { $inputStream.Dispose() }
    }
  } finally { $zip.Dispose() }
  foreach ($required in @('toolip.cmd','runtime/node.exe','app/package.json','manifest.json')) {
    if (-not [IO.File]::Exists((Join-Path $tree $required))) { throw 'Incomplete runtime bundle.' }
  }
  $pkg = Get-Content -LiteralPath (Join-Path $tree 'app/package.json') -Raw | ConvertFrom-Json
  if ($pkg.name -cne 'toolip' -or $pkg.version -cne $Version) { throw 'Package identity mismatch.' }
  [IO.Directory]::Move($tree,$dest)
  Write-Output "Verified Toolip archive installed to $dest. No PATH changes or executable launch."
} finally {
  if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
