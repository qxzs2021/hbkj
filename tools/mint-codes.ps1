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
  $curlArgs = @('-sS', '--max-time', '60', '--retry', '4', '--retry-all-errors')
  if ($Proxy) { $curlArgs += @('--proxy', $Proxy) }   # 本机 127.0.0.1 直连时传 -Proxy ''
  $curlArgs += @('-X', $Method, '-H', "x-admin-token: $AdminToken", '-H', 'Content-Type: application/json')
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

# 支持三种分隔：账号----密码 / 账号|密码 / 账号<TAB>密码；# 开头视为注释
$accounts = Get-Content $PoolFile -Encoding UTF8 |
  Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') } |
  ForEach-Object {
    $p = $_ -split '\s*----\s*|\s*\|\s*|\t+' | Where-Object { $_ -ne '' }
    if ($p.Count -lt 2) { Write-Warning "跳过格式不对的行: $_"; return }
    [pscustomobject]@{ username = $p[0].Trim(); password = $p[1].Trim() }
  }

$before = Invoke-Api 'GET' "$BaseUrl/api/status" $null
Write-Host "导入前: 可用 $($before.inventory.available) / 未用邀请码 $($before.inventory.invites_unused)"

if ($accounts -and $accounts.Count -gt 0) {
  $impBody = @{ accounts = @($accounts) } | ConvertTo-Json -Depth 4
  $imp = Invoke-Api 'POST' "$BaseUrl/api/admin/import" $impBody
  Write-Host "导入账号: 成功 $($imp.imported) 个, 跳过 $(@($imp.skipped).Count) 个"
} else {
  Write-Host "没有可导入的账号（池文件为空或全是注释）"
}

$inv = Invoke-Api 'POST' "$BaseUrl/api/admin/invites" (@{ count = $Codes; ttl_hours = 0 } | ConvertTo-Json)

Write-Host "`n邀请码（永久，只显示这一次，立刻保存！）:"
$inv.codes | ForEach-Object { Write-Host "  $_" }

$st = Invoke-Api 'GET' "$BaseUrl/api/status" $null
Write-Host "`n当前库存: 可用 $($st.inventory.available) / 未用邀请码 $($st.inventory.invites_unused)"
if ($st.inventory.available -le 2) {
  Write-Warning "库存告急：只剩 $($st.inventory.available) 个号，尽快补货，否则领号会返回 no_inventory"
}
if ($st.inventory.invites_unused -le 2) {
  Write-Warning "邀请码告急：只剩 $($st.inventory.invites_unused) 个未用"
}
