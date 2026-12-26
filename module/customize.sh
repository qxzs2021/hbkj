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
CONF="$MODPATH/config.json"
if [ ! -f "$CONF" ]; then
  # API 地址先留占位，用户在 WebUI 设置里改；公钥占位同理
  cat > "$CONF" <<EOF
{
  "api_base": "https://account-hub.<你的子域>.workers.dev",
  "public_key_hex": "",
  "request_id": ""
}
EOF
  ui_print "- 已生成默认配置 config.json"
fi

ui_print "- 安装完成。打开 KernelSU 管理器 → 模块 → Account Hub → WebUI"
ui_print "- 首次使用：设置里填 API 地址，再输入邀请码领取账号"
