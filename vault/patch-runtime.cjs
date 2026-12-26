// 给运行时 service.sh / drcom.sh 打补丁：
//  - 运行目录 -> /data/adb/modules/campus_auto_login/webroot/rt
//  - 看护用模块根的 watchdog（不暴露在 webroot，放在 /data/adb/accounthub 下）
const fs = require('fs');
const dir = process.argv[2];
const svcPath = dir + '/service.sh';
const dcPath = dir + '/drcom.sh';

// ---------- service.sh ----------
let svc = fs.readFileSync(svcPath, 'utf8');
const RT = '/data/adb/modules/campus_auto_login/webroot/rt';
const OLD_MOD = 'MOD=/data/adb/modules/campus_auto_login';
if (svc.includes(OLD_MOD)) svc = svc.replace(OLD_MOD, 'MOD=' + RT);
// 看护进程从模块根启动（watchdog 在 accounthub 状态目录里，或直接用 rt/service.sh）
const WATCH = '/data/adb/modules/campus_auto_login/.watchdog.sh';
// 原有 pgrep 匹配 campus_auto_login/service[.]sh：我们让 watchdog 也以 service.sh 名义存在
fs.writeFileSync(svcPath, svc, 'utf8');

// ---------- drcom.sh ----------
let dc = fs.readFileSync(dcPath, 'utf8');
// 反向看护：启动模块根的 .watchdog.sh（不叫 service.sh，避免和运行时自检冲突）
const anchor = 'if ! pgrep -f "campus_auto_login/service[.]sh" >/dev/null 2>&1; then';
if (dc.includes(anchor)) {
  dc = dc.replace(anchor, 'if ! pgrep -f "campus_auto_login[.]watchdog" >/dev/null 2>&1 && [ -x "' + WATCH + '" ]; then');
}
// daemon 里拉起 watchdog 的路径
dc = dc.replace(/setsid sh "\$MOD\/service\.sh" <\/dev\/null >\/dev\/null 2>&1 &/g, 'setsid sh "' + WATCH + '" </dev/null >/dev/null 2>&1 &');
dc = dc.replace(/sh "\$MOD\/service\.sh" <\/dev\/null >\/dev\/null 2>&1 &/g, 'sh "' + WATCH + '" </dev/null >/dev/null 2>&1 &');
// snap 的 dsvc 检测
dc = dc.replace(/if pgrep -f "campus_auto_login\/service\[\.\]sh" >\/dev\/null 2>&1; then/g, 'if pgrep -f "campus_auto_login[.]watchdog" >/dev/null 2>&1; then');
// cmd_start 里的 entrance 判断
dc = dc.replace(/if \[ -f "\$MOD\/service\.sh" \]; then/, 'if [ -x "' + WATCH + '" ]; then');
dc = dc.replace(/if alive_guard && pgrep -f "campus_auto_login\/service\[\.\]sh" >\/dev\/null 2>&1; then/g, 'if alive_guard && pgrep -f "campus_auto_login[.]watchdog" >/dev/null 2>&1; then');
// 其余 service[.]sh pgrep（stop 等）统一指向 watchdog
dc = dc.replace(/campus_auto_login\/service\[\.\]sh/g, 'campus_auto_login[.]watchdog');
fs.writeFileSync(dcPath, dc, 'utf8');

// ---------- watchdog.sh ----------
let wd = svc;
wd = wd.replace(/^#!\/system\/bin\/sh[\s\S]*?MOD=/m, '#!/system/bin/sh\nMOD=');
fs.writeFileSync(dir + '/watchdog.sh', wd, 'utf8');
console.log('runtime patched');
