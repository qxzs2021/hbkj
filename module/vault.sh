#!/system/bin/sh# ============================================================
# Account Hub 保险库 - 模块侧入口（全部以 root 执行）
#
# 目录约定：
#   $MOD=/data/adb/modules/campus_auto_login
#   $MOD/vault/classes.dex       加解密内核（root 才可读）
#   $MOD/webroot/rt.enc          加密的运行时包（核心业务全部在里面）
#   $STATE=/data/adb/accounthub  700，root only
#       key.enc    设备绑定密钥包裹的模块主密钥 Kd
#       vault.dat  加密状态（授权令牌 + 下发账号）
#       device.id  设备唯一标识
#   $MOD/webroot/rt/             登录后才解封出来的运行时（退出即删）
#
# 子命令：
#   init            自检 + 解封运行时（登录成功后调用）
#   status          授权状态（不输出密码）
#   pubkey          设备 P-256 公钥（服务端用它端到端加密凭据）
#   state-get       脱敏后的授权元数据（不含账号密码）
#   state-seal ...  解封服务端下发的密文凭据并写入加密保险库
#   state-put <b64> 写入并加密状态（内部维护用）
#   creds           自动登录用：输出 base64 的 u=/p=（仅内存）
#   device-id       设备 ID
#   seal-runtime    把目录打成 zip 并用模块密钥加密成 rt.enc
#   unseal          解封运行时到 webroot/rt
#   logout          清除本机授权与运行时（不联网）
# ============================================================


MOD="${AH_MOD:-/data/adb/modules/campus_auto_login}"
STATE="/data/adb/accounthub"
DEX="$MOD/vault/classes.dex"
VAULT_FILE="$STATE/vault.dat"
RTPKG="$MOD/webroot/rt"
RTSTAMP="$RTPKG/.ready"
LOG="/data/local/tmp/accounthub.log"

log() { printf '[%s] [vault] %s\n' "$(date '+%m-%d %H:%M:%S')" "$1" >> "$LOG" 2>/dev/null; }

if [ "$(id -u)" != "0" ]; then
    exec su -c "sh $0 $*"
fi

jv() { CLASSPATH="$DEX" app_process /system/bin com.hbkj.vault.Main "$@"; }

ensure_dirs() {
    mkdir -p "$STATE" 2>/dev/null
    chmod 700 "$STATE" 2>/dev/null
}

is_authorized() {
    [ -f "$VAULT_FILE" ] || return 1
    jv status 2>/dev/null | grep -q '^authorized=1$'
}

unseal_runtime() {
    [ -f "$MOD/webroot/rt.enc" ] || { echo "err=rt.enc missing"; return 1; }
    if [ -d "$RTPKG" ] && [ -f "$RTSTAMP" ] && [ -f "$RTPKG/index.html" ]; then
        src_t=$(stat -c %Y "$MOD/webroot/rt.enc" 2>/dev/null || echo 0)
        dst_t=$(stat -c %Y "$RTSTAMP" 2>/dev/null || echo 0)
        [ "$src_t" -le "$dst_t" ] && return 0
    fi
    rm -rf "$RTPKG" 2>/dev/null
    jv runtime-unseal "$MOD/webroot/rt.enc" "$RTPKG" >/dev/null 2>&1 || return 1
    chmod 700 "$RTPKG" 2>/dev/null
    chmod 700 "$RTPKG"/*.sh 2>/dev/null
    chmod 700 "$RTPKG/net/classes.dex" 2>/dev/null
    chmod 644 "$RTPKG"/*.html "$RTPKG"/*.js "$RTPKG"/*.css 2>/dev/null
    chmod 644 "$RTPKG"/assets/* 2>/dev/null
    return 0
}

case "${1:-}" in
    init)
        ensure_dirs
        jv selftest >/dev/null 2>&1 || { log "selftest failed"; echo "res=err"; echo "err=Self-test failed"; exit 1; }
        if ! is_authorized; then echo "res=err"; echo "err=Not authorized"; exit 1; fi
        unseal_runtime || { log "Runtime unseal failed"; echo "res=err"; echo "err=Runtime unseal failed"; exit 1; }
        log "Init complete"
        echo "res=ok"
        ;;
    unseal)
        if ! is_authorized; then echo "res=err"; echo "err=Not authorized"; exit 1; fi
        unseal_runtime && echo "res=ok" || { echo "res=err"; echo "err=Unseal failed"; exit 1; }
        ;;
    status) jv status ;;
    selftest) jv selftest ;;
    renew) jv renew ;;
    pubkey) jv pubkey ;;
    state-get) jv state-load 2>/dev/null || echo "{}" ;;
    state-set-session)
        ensure_dirs
        jv state-set-session "$2" "$3" >/dev/null 2>&1 && echo "res=ok" || { echo "res=err"; echo "err=Session write failed"; exit 1; }
        ;;
    state-clear) jv state-clear ;;
    state-seal)
        ensure_dirs
        jv state-seal "$2" "$3" "$4" "$5" "$6" "$7" "$8" >/dev/null 2>&1 && echo "res=ok" || { echo "res=err"; echo "err=Credential unseal/write failed"; exit 1; }
        ;;
    state-put)
        ensure_dirs
        jv state-put "$2" >/dev/null 2>&1 && echo "res=ok" || { echo "res=err"; echo "err=Write failed"; exit 1; }
        ;;
    creds) jv creds 2>/dev/null ;;
    device-id) jv device-id ;;
    logout)
        rm -f "$VAULT_FILE" 2>/dev/null
        rm -rf "$RTPKG" 2>/dev/null
        rm -f /data/adb/campus_auto_login.autostart 2>/dev/null
        # 停守护
        for pid in $(pgrep -f 'campus_auto_login/service[.]sh' 2>/dev/null); do kill "$pid" 2>/dev/null; done
        for pid in $(pgrep -f 'drcom[.]sh daemon' 2>/dev/null); do kill "$pid" 2>/dev/null; done
        sleep 1
        for pid in $(pgrep -f 'campus_auto_login/service[.]sh' 2>/dev/null); do kill -9 "$pid" 2>/dev/null; done
        for pid in $(pgrep -f 'drcom[.]sh daemon' 2>/dev/null); do kill -9 "$pid" 2>/dev/null; done
        rm -f /data/local/tmp/drcom.lock /data/local/tmp/drcom.hb /data/local/tmp/drcom.svc
        log "Signed out; runtime cleared"
        echo "res=ok"
        ;;
    *)
        echo "res=err"
        echo "err=Unknown command"
        ;;
esac
