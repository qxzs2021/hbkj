#!/system/bin/sh
# Account Hub 卸载清理（可选：保留用户配置副本）
MODDIR=${0%/*}
if [ -f "$MODDIR/config.json" ]; then
  cp "$MODDIR/config.json" "/sdcard/AccountHub-config-backup.json" 2>/dev/null
fi
rm -rf "$MODDIR" 2>/dev/null
