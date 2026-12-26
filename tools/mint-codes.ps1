# Account Hub 产线发码脚本（curl 版：workers.dev 国内需走本地代理）
# 用法:
#   powershell -ExecutionPolicy Bypass -File mint-codes.ps1 -BaseUrl https://account-hub.musy-hub.workers.dev -AdminToken <ADMIN_TOKEN> [-Codes 5] [-PoolFile pool-accounts.txt] [-Proxy http://127.0.0.1:7890]
# 注意: 请求体走临时文件（-d @file），规避 Windows PowerShell 5.1 向原生 exe 传参时丢失内嵌双引号的问题。
param(
  [Parameter(Mandatory = $true)][string]$BaseUrl,
  [Parameter(Mandatory = $true)][string]$AdminToken,
  [int]$Codes = 5,
  [string]$PoolFile = (Join-Path $PSScriptRoot '..\pool-accounts.txt'),
  [string]$Proxy = 'http://127.0.0.1:7890'
)
$ErrorActionPreference = 'Stop'
$BaseUrl = $BaseUrl.TrimEnd('/')

function Invoke-Api([string]$Method, [string]$Url, [string]$Body) {
  $curlArgs = @('-sS', '--proxy', $Proxy, '--max-time', '60', '--retry', '4', '--retry-all-errors',
    '-X', $Method, '-H', "x-admin-token: $AdminToken", '-H', 'Content-Type: application/json')
  if ($Body) {
    $tmp = [System.IO.Path]::GetTempFileName()
    [System.IO.File]::WriteAllText($tmp, $Body, [System.Text.UTF8Encoding]::new($false))
    $curlArgs += @('--data-binary', "@$tmp")
  }
  $curlArgs += $Url
  $raw = & curl.exe @curlArgs
  if ($LASTEXITCODE -ne 0) { throw "curl exit $LASTEXITCODE" }
  if ($tmp) { Remove-Item $tmp -ErrorAction SilentlyContinue }
  $json = $raw | ConvertFrom-Json
  if ($json.success -eq $false) { throw "API error: $raw" }
  return $json
}

$accounts = Get-Content $PoolFile | Where-Object { $_.Trim() } | ForEach-Object {
  $p = $_ -split '----'
  [pscustomobject]@{ username = $p[0].Trim(); password = $p[1].Trim() }
}
$impBody = @{ accounts = @($accounts) } | ConvertTo-Json -Depth 4

$imp = Invoke-Api 'POST' "$BaseUrl/api/admin/import" $impBody
Write-Host "导入账号: 成功 $($imp.imported) 个, 跳过 $($imp.skipped.Count) 个"

$inv = Invoke-Api 'POST' "$BaseUrl/api/admin/invites" (@{ count = $Codes; ttl_hours = 0 } | ConvertTo-Json)

Write-Host "`n邀请码（永久，只显示这一次，立刻保存！）:"
$inv.codes | ForEach-Object { Write-Host "  $_" }

$st = Invoke-Api 'GET' "$BaseUrl/api/status" $null
Write-Host "`n当前库存: 可用 $($st.inventory.available) / 未用邀请码 $($st.inventory.invites_unused)"
