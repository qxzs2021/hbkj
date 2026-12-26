#!/system/bin/sh
# ============ Account Hub 安装脚本 ============
# KernelSU: 解压本文件后由 ksud 直接执行（source 进 shell）
# Magisk:   由 update-binary source 本文件
# 职责：把 webroot/ 装进模块目录，写入首次运行配置

SKIPUNZIP=0

ui_print "- Account Hub v0.2 安装中..."

# ---------- 基础目录 ----------
MODDIR=${0%/*}
[ -z "$MODDIR" ] && MODDIR=$MODPATH
ui_print "- 模块目录: $MODPATH"

# ---------- 解压模块内容 ----------
unzip -o "$ZIPFILE" -d "$MODPATH" >/dev/null 2>&1
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/module.prop" 0 0 0644

# ---------- WebUI 权限 ----------
if [ -d "$MODPATH/webroot" ]; then
  set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644
  ui_print "- WebUI 文件就绪 ($(ls "$MODPATH/webroot" | tr '\n' ' '))"
else
  ui_print "! 警告: webroot 缺失，WebUI 将不可用"
fi

# ---------- 清理安装残留 ----------
rm -f "$MODPATH/customize.sh" 2>/dev/null

# ---------- 首次运行配置 ----------
# 写进 webroot/ 才能被 WebUI 用 fetch('config.json') 读到，装机即用不用手填
CONF="$MODPATH/webroot/config.json"
if [ ! -f "$CONF" ]; then
  cat > "$CONF" <<EOF
{
  "api_base": "https://account-hub.musy-hub.workers.dev",
  "public_key_hex": "2d84b36e73ea12c4c53dba78e0dafe8a4552bae638e93ab6868e850cd7fbc5d4"
}
EOF
  chmod 0644 "$CONF" 2>/dev/null
  ui_print "- 已写入预置配置（API 地址 + 验签公钥），装机即用"
fi

ui_print "- 安装完成。打开 KernelSU 管理器 → 模块 → Account Hub → WebUI"
ui_print "- 首次使用：直接输入邀请码领取账号（配置已预置，可在设置里改）"
