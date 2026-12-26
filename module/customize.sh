#!/system/bin/sh# ============ Account Hub 一体模块 安装脚本 ============
# 解压
SKIPUNZIP=0
ui_print "- HBKJ Net v0.4 installing..."
MODDIR=${0%/*}
[ -z "$MODDIR" ] && MODDIR=$MODPATH

# WebUI 权限
unzip -o "$ZIPFILE" -d "$MODPATH" >/dev/null 2>&1
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/module.prop" 0 0 0644
for f in vault.sh service.sh post-fs-data.sh; do
    [ -f "$MODPATH/$f" ] && set_perm "$MODPATH/$f" 0 0 0755
done
chmod 644 "$MODPATH/webroot"/*.html "$MODPATH/webroot"/*.js "$MODPATH/webroot"/*.css 2>/dev/null

# 预置配置（API 地址 + 验签公钥）
if [ -d "$MODPATH/webroot" ]; then
    set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644
    ui_print "- WebUI sign-in ready"
else
    ui_print "! Warning: webroot missing, WebUI unavailable"
fi

# 保险库状态目录（root only）
CONF="$MODPATH/webroot/config.json"
if [ ! -f "$CONF" ]; then
    cat > "$CONF" <<EOF
{
  "api_base": "https://account-hub.musy-hub.workers.dev",
  "public_key_hex": "2d84b36e73ea12c4c53dba78e0dafe8a4552bae638e93ab6868e850cd7fbc5d4"
}
EOF
    chmod 0644 "$CONF" 2>/dev/null
    ui_print "- Default config written"
fi

# 清理明文字段：conf.txt 里不再保留账号密码
mkdir -p /data/adb/accounthub 2>/dev/null
chmod 700 /data/adb/accounthub 2>/dev/null
[ -d "$MODPATH/vault" ] && chmod 700 "$MODPATH/vault" 2>/dev/null
[ -f "$MODPATH/vault/classes.dex" ] && chmod 600 "$MODPATH/vault/classes.dex" 2>/dev/null

# 清掉安装临时脚本
if [ -f "$MODPATH/conf.txt" ]; then
    sed -i 's/^STU=.*/STU=""/; s/^PASS=.*/PASS=""/' "$MODPATH/conf.txt" 2>/dev/null
    chmod 600 "$MODPATH/conf.txt" 2>/dev/null
fi


rm -f "$MODPATH/customize.sh" 2>/dev/null

ui_print "- Installed. Open module WebUI, enter invite code. Credentials are encrypted on device."
ui_print "- Auto-login stays off until signed in."
