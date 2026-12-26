#!/system/bin/sh
# Account Hub 一体模块 卸载清理
# 停守护（运行时 + 旧路径）
for pid in $(pgrep -f 'webroot/rt/drcom[.]sh daemon' 2>/dev/null); do kill "$pid" 2>/dev/null; done
for pid in $(pgrep -f 'webroot/rt/service[.]sh' 2>/dev/null); do kill "$pid" 2>/dev/null; done
for pid in $(pgrep -f 'campus_auto_login/service[.]sh' 2>/dev/null); do kill "$pid" 2>/dev/null; done
for pid in $(pgrep -f 'drcom[.]sh daemon' 2>/dev/null); do kill "$pid" 2>/dev/null; done
sleep 1
for pid in $(pgrep -f 'webroot/rt/drcom[.]sh daemon' 2>/dev/null); do kill -9 "$pid" 2>/dev/null; done
for pid in $(pgrep -f 'webroot/rt/service[.]sh' 2>/dev/null); do kill -9 "$pid" 2>/dev/null; done
for pid in $(pgrep -f 'drcom[.]sh daemon' 2>/dev/null); do kill -9 "$pid" 2>/dev/null; done

# 清标记与锁
rm -f /data/adb/campus_auto_login.autostart /data/adb/campus_auto_login.probe
rm -f /data/local/tmp/drcom.lock /data/local/tmp/drcom.hb /data/local/tmp/drcom.svc /data/local/tmp/accounthub.log
rm -f /data/local/tmp/drcom_boot.sh /data/local/tmp/drcom_q_progress
rm -rf /data/local/tmp/drcom_stage /data/local/tmp/drcom_bak

# 清保险库状态（授权令牌、加密凭据、设备密钥）
rm -rf /data/adb/accounthub

# 清模块目录（含解封出来的运行时）
rm -rf /data/adb/modules/campus_auto_login /data/adb/modules_update/campus_auto_login 2>/dev/null
