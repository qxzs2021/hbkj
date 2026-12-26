# Account Hub 产线发码脚本
# 用法（在 server 目录或仓库根目录）:
#   ..\tools\mint-codes.ps1 -BaseUrl https://account-hub.xxx.workers.dev -AdminToken <ADMIN_TOKEN> [-Codes 5] [-PoolFile ..\pool-accounts.txt]
param(
  [Parameter(Mandatory = $true)][string]$BaseUrl,
  [Parameter(Mandatory = $true)][string]$AdminToken,
  [int]$Codes = 5,
  [string]$PoolFile = "$PSScriptRoot\..\pool-accounts.txt"
)
$ErrorActionPreference = 'Stop'
$BaseUrl = $BaseUrl.TrimEnd('/')

$lines = Get-Content $PoolFile | Where-Object { $_.Trim() }
$accounts = $lines | ForEach-Object {
  $p = $_ -split '----'
  [pscustomobject]@{ username = $p[0].Trim(); password = $p[1].Trim() }
}

$imp = Invoke-RestMethod -Uri "$BaseUrl/api/admin/import" -Method Post `
  -Headers @{ 'x-admin-token' = $AdminToken } -ContentType 'application/json' `
  -Body (@{ accounts = $accounts } | ConvertTo-Json)
Write-Host "导入账号: 成功 $($imp.imported) 个, 跳过 $($imp.skipped.Count) 个"

$inv = Invoke-RestMethod -Uri "$BaseUrl/api/admin/invites" -Method Post `
  -Headers @{ 'x-admin-token' = $AdminToken } -ContentType 'application/json' `
  -Body (@{ count = $Codes; ttl_hours = 0 } | ConvertTo-Json)

Write-Host "`n邀请码（永久，只显示这一次，立刻保存！）:"
$inv.codes | ForEach-Object { Write-Host "  $_" }

$st = Invoke-RestMethod -Uri "$BaseUrl/api/status"
Write-Host "`n当前库存: 可用 $($st.inventory.available) / 未用邀请码 $($st.inventory.invites_unused)"
