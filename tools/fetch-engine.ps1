<#
.SYNOPSIS  Fetch the llama.cpp server binaries used by ThreatPulse (Windows x64 CPU + Vulkan backends).
.EXAMPLE   pwsh tools/fetch-engine.ps1 [-Tag b1234] [-Out path] [-Linux]
Recent llama.cpp releases ship ggml backends as separate dynamically loaded DLLs; the Vulkan zip is a superset of
the CPU zip, so we extract the CPU zip and add ggml-vulkan.dll next to it.
#>
param([string]$Tag = "", [string]$Out = "", [switch]$Linux)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Repo = "ggml-org/llama.cpp"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Out) { $Out = if ($Linux) { "/tmp/llama-linux" } else { Join-Path $Root "src/ThreatPulse.App/engine" } }
$assets = if ($Linux) { @("ubuntu-x64.tar.gz") } else { @("win-cpu-x64.zip", "win-vulkan-x64.zip") }
function Get-AssetUrl($t, $a) { "https://github.com/$Repo/releases/download/$t/llama-$t-bin-$a" }
function Test-Assets($t) {
  foreach ($a in $assets) {
    try { Invoke-WebRequest -Method Head -Uri (Get-AssetUrl $t $a) -UseBasicParsing | Out-Null } catch { return $false }
  }
  return $true
}
if (-not $Tag) {
  try { $Tag = (Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest").tag_name } catch { $Tag = "" }
  if (-not $Tag -or -not (Test-Assets $Tag)) {
    $Tag = ""
    $tags = git ls-remote --tags --sort=-v:refname "https://github.com/$Repo" "refs/tags/b[0-9]*" | ForEach-Object { ($_ -split "`t")[1] -replace "refs/tags/", "" } | Select-Object -First 20
    foreach ($t in $tags) { if (Test-Assets $t) { $Tag = $t; break } }
  }
}
if (-not $Tag) { throw "Could not determine a llama.cpp release tag" }
Write-Host "llama.cpp release: $Tag"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("tp-engine-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
  New-Item -ItemType Directory -Path $Out | Out-Null
  if ($Linux) {
    Invoke-WebRequest (Get-AssetUrl $Tag "ubuntu-x64.tar.gz") -OutFile "$tmp/a.tgz"
    tar xzf "$tmp/a.tgz" -C $Out --strip-components=1
  } else {
    Invoke-WebRequest (Get-AssetUrl $Tag "win-cpu-x64.zip") -OutFile "$tmp/cpu.zip"
    Invoke-WebRequest (Get-AssetUrl $Tag "win-vulkan-x64.zip") -OutFile "$tmp/vk.zip"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    function Expand-Matching($zip, [scriptblock]$want) {
      $z = [IO.Compression.ZipFile]::OpenRead($zip)
      try {
        foreach ($e in $z.Entries) {
          if ($e.Name -and (& $want $e.Name)) {
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e, (Join-Path $Out $e.Name), $true)
          }
        }
      } finally { $z.Dispose() }
    }
    Expand-Matching "$tmp/cpu.zip" { param($n) ($n -like "llama-server*") -or ($n -in @("llama.dll","llama-common.dll","mtmd.dll","libomp.dll")) -or (($n -like "ggml*.dll")) -or ($n -like "LICENSE*") }
    Expand-Matching "$tmp/vk.zip" { param($n) $n -eq "ggml-vulkan.dll" }
  }
  Set-Content -Path (Join-Path $Out "VERSION.txt") -Value $Tag
  Write-Host "Installed to $Out"
} finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
