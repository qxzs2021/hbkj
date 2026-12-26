#!/system/bin/sh
# ============================================================
# Account Hub 启动入口（KernelSU late_start）
#
# 核心规则（用户要求）：
#   - 未用邀请码登录授权 → 什么都不做，运行时保持加密状态，模块不可用
#   - 已授权 → 解封加密运行时 → 拉起 Dr.COM 守护（凭据解密自本地保险库）
#
# 授权状态完全由本地加密保险库 vault.dat 决定（AES-256-GCM），
# 运行时 rt.enc 的解封也只在授权有效时进行。
# ============================================================
MOD=/data/adb/modules/campus_auto_login
VAULT="$MOD/vault.sh"
RT="$MOD/webroot/rt"
AUTO=/data/adb/campus_auto_login.autostart
LOG=/data/local/tmp/accounthub.log

log() { printf '[%s] [svc] %s\n' "$(date '+%m-%d %H:%M:%S')" "$1" >> "$LOG" 2>/dev/null; }

[ -f "$VAULT" ] || exit 0

# ---- 等待开机完成（超时 180 秒）----
i=0
while [ "$i" -lt 180 ]; do
    [ "$(getprop sys.boot_completed)" = "1" ] && break
    sleep 1
    i=$((i+1))
done

# ---- 授权检查：未授权不解封、不启动 ----
status=$(sh "$VAULT" status 2>/dev/null)
echo "$status" | grep -q '^authorized=1$' || { log "Not authorized, skipping startup"; exit 0; }

# ---- 授权有效：解封运行时 ----
sh "$VAULT" unseal >/dev/null 2>&1
if [ ! -f "$RT/service.sh" ] || [ ! -f "$RT/drcom.sh" ]; then
    log "Runtime unseal failed, skipping startup"
    exit 0
fi
chmod 700 "$RT/drcom.sh" "$RT/service.sh" 2>/dev/null

# ---- 拉起运行时看护（rt/service.sh 自带单实例 + while 重拉）----
running=0
for p in $(pgrep -f 'webroot/rt/service[.]sh' 2>/dev/null); do
    running=1
    break
done
if [ "$running" = "1" ]; then
    log "Runtime supervisor already running"
    exit 0
fi

# 先清掉可能残留的旧路径看护/守护
for p in $(pgrep -f 'campus_auto_login/service[.]sh' 2>/dev/null); do
    [ "$p" = "$$" ] && continue
    kill "$p" 2>/dev/null
done

if command -v setsid >/dev/null 2>&1; then
    setsid sh "$RT/service.sh" </dev/null >/dev/null 2>&1 &
else
    sh "$RT/service.sh" </dev/null >/dev/null 2>&1 &
fi
log "Runtime unsealed and supervisor started"

# ---- 免登录静默续期（每 6 小时一次，设备绑定，无需再次输入邀请码）----
RLOOP=/data/adb/accounthub/renew-loop.pid
if [ -f "$RLOOP" ] && kill -0 "$(cat "$RLOOP" 2>/dev/null)" 2>/dev/null; then
    :
elif command -v setsid >/dev/null 2>&1; then
    setsid sh -c 'while :; do sh "$1" renew >/dev/null 2>&1; sleep 21600; done' _ "$VAULT" </dev/null >/dev/null 2>&1 &
    echo $! > "$RLOOP" 2>/dev/null
fi
exit 0
