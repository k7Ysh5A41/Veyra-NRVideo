param([Parameter(Mandatory=$true)][string]$Prefix)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
# Match the public headers and import ABI of the FFmpeg DLLs installed by the two 2.2.3 portable releases.
$commit = '946fcce07b6dcd0331c8cc609192aeff5e1924f8'
$src = Join-Path $env:RUNNER_TEMP 'portable-ffmpeg-src'
git init -q $src
git -C $src fetch -q --depth 1 https://github.com/FFmpeg/FFmpeg.git $commit
git -C $src -c advice.detachedHead=false checkout -q FETCH_HEAD
if ((git -C $src rev-parse HEAD).Trim() -ne $commit) { throw 'FFmpeg version mismatch' }
$include = Join-Path $Prefix 'include'
$lib = Join-Path $Prefix 'lib'
$module = Join-Path $Prefix 'share/ffmpeg'
New-Item -ItemType Directory -Force $include,$lib,$module | Out-Null
foreach ($def in Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.def') {
  $target = Join-Path $include "lib$($def.BaseName)"
  New-Item -ItemType Directory -Force $target | Out-Null
  Copy-Item -Path "$src/lib$($def.BaseName)/*.h" -Destination $target
  & lib.exe /nologo /machine:x64 "/def:$($def.FullName)" "/out:$lib/$($def.BaseName).lib"
}
@'
#pragma once
#define AV_HAVE_BIGENDIAN 0
#define AV_HAVE_FAST_UNALIGNED 1
'@ | Set-Content -LiteralPath "$include/libavutil/avconfig.h" -Encoding ascii
Copy-Item "$PSScriptRoot/FindFFMPEG.cmake" $module
