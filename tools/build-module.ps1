# 打包 KernelSU/Magisk 模块 zip
# 关键点：.NET 的 ZipFile.CreateFromDirectory 在 Windows 上会写反斜杠分隔符，
# Android 的 busybox unzip 不认，解出来是一堆带 \ 的平文件，WebUI 直接挂掉。
# 所以这里手工建 entry，名字统一用 / 分隔（不带 ./ 前缀）。
param(
  [string]$ModuleDir = (Join-Path $PSScriptRoot '..\module'),
  [string]$OutZip    = (Join-Path $PSScriptRoot '..\dist\AccountHub-KernelSU.zip')
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$ModuleDir = (Resolve-Path $ModuleDir).Path
$OutDir = Split-Path -Parent $OutZip
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
if (Test-Path $OutZip) { Remove-Item $OutZip -Force }

# 排除构建机中间目录（run/ 已封进 webroot/rt.enc）
$files = Get-ChildItem $ModuleDir -Recurse -File | Where-Object { $_.FullName.Substring($ModuleDir.Length) -notmatch '[\\/]run[\\/]' } | Sort-Object FullName
$fs = [System.IO.File]::Open($OutZip, [System.IO.FileMode]::CreateNew)
try {
  $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
  try {
    foreach ($f in $files) {
      $rel = $f.FullName.Substring($ModuleDir.Length).TrimStart('\', '/') -replace '\\', '/'
      $entry = $zip.CreateEntry($rel, [System.IO.Compression.CompressionLevel]::Optimal)
      $entry.LastWriteTime = $f.LastWriteTime
      $es = $entry.Open()
      try { $bytes = [System.IO.File]::ReadAllBytes($f.FullName); $es.Write($bytes, 0, $bytes.Length) }
      finally { $es.Dispose() }
    }
  } finally { $zip.Dispose() }
} finally { $fs.Dispose() }

Write-Host "打包完成: $OutZip ($((Get-Item $OutZip).Length) 字节, $($files.Count) 个文件)"
$check = [System.IO.Compression.ZipFile]::OpenRead($OutZip)
try {
  $bad = $check.Entries | Where-Object { $_.FullName -match '\\' }
  if ($bad) { throw "存在反斜杠 entry: $($bad.FullName -join ', ')" }
  $check.Entries | ForEach-Object { "  {0,8}  {1}" -f $_.Length, $_.FullName }
} finally { $check.Dispose() }
