// 给运行时 service.sh / drcom.sh 打补丁（幂等）：
//  - 运行目录 -> /data/adb/modules/campus_auto_login/webroot/rt
//  - 看护脚本在运行时目录内 watchdog.sh，与 drcom.sh 互为看护
const fs = require('fs');
const dir = process.argv[2];
const svcPath = dir + '/service.sh';
const dcPath = dir + '/drcom.sh';
const RT = '/data/adb/modules/campus_auto_login/webroot/rt';

// ---------- service.sh ----------
let svc = fs.readFileSync(svcPath, 'utf8');
svc = svc.replace(/^MOD=\/data\/adb\/modules\/campus_auto_login$/m, 'MOD=' + RT);
svc = svc.replace(/^MOD=\/data\/adb\/modules\/campus_auto_login\/webroot\/rt\/webroot\/rt$/m, 'MOD=' + RT);
fs.writeFileSync(svcPath, svc, 'utf8');

// ---------- drcom.sh ----------
let dc = fs.readFileSync(dcPath, 'utf8');
dc = dc.replace(/webroot\/rt\/(service|watchdog)\[\.\]sh/g, 'webroot/rt/(service|watchdog)[.]sh');
dc = dc.replace(/campus_auto_login\/service\[\.\]sh/g, 'webroot/rt/(service|watchdog)[.]sh');
dc = dc.replace(/"\/data\/adb\/modules\/campus_auto_login\/\.watchdog\.sh"/g, '"$MOD/watchdog.sh"');
fs.writeFileSync(dcPath, dc, 'utf8');

// ---------- watchdog.sh ----------
let wd = svc;
wd = wd.replace(/^#!\/system\/bin\/sh[\s\S]*?MOD=/m, '#!/system/bin/sh\nMOD=');
fs.writeFileSync(dir + '/watchdog.sh', wd, 'utf8');
console.log('runtime patched');
