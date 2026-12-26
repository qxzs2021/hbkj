#!/system/bin/sh
# ============================================================
# 开机早期：只补权限，不动状态（不再自动拉起登录）
# 授权校验在 service.sh 里，未登录时整个运行时不会解封。
# ============================================================
MOD=/data/adb/modules/campus_auto_login
STATE=/data/adb/accounthub

# 保险库目录权限（root only）
[ -d "$STATE" ] && chmod 700 "$STATE" 2>/dev/null
[ -d "$MOD/vault" ] && chmod 700 "$MOD/vault" 2>/dev/null
for f in "$MOD/vault.sh" "$MOD/drcom-unlock.sh" "$MOD/service.sh"; do
    [ -f "$f" ] && chmod 755 "$f" 2>/dev/null
done
[ -f "$MOD/vault/classes.dex" ] && chmod 600 "$MOD/vault/classes.dex" 2>/dev/null

# 标记文件：只修权限，不创建
for f in /data/adb/campus_auto_login.autostart /data/adb/campus_auto_login.probe; do
    [ -f "$f" ] && chmod 600 "$f" 2>/dev/null
done

# 从更老版本迁标记
OLD=/data/local/tmp/campus_autostart
if [ ! -s /data/adb/campus_auto_login.autostart ] && [ -s "$OLD" ]; then
    if cp -f "$OLD" /data/adb/campus_auto_login.autostart 2>/dev/null \
       && [ -s /data/adb/campus_auto_login.autostart ]; then
        chmod 600 /data/adb/campus_auto_login.autostart 2>/dev/null
        rm -f "$OLD" 2>/dev/null
    fi
fi
exit 0
