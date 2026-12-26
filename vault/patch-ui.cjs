// 把 Dr.COM 主界面改造成运行时面板 panel.html（放进加密运行时包）
// 用法：node patch-ui.cjs <merged index.html> <out panel.html>
const fs = require('fs');
const src = process.argv[2];
const dst = process.argv[3];
let s = fs.readFileSync(src, 'utf8');

// 1) 运行时目录
const a1 = 'var MODDIR = "/data/adb/modules/campus_auto_login";';
if (!s.includes(a1)) throw new Error('MODDIR anchor missing');
s = s.replace(a1, 'var MODDIR = "/data/adb/modules/campus_auto_login/webroot/rt";');

// 2) 账号池不再本地编辑：隐藏「账号选择 / 编辑账号列表」，空列表时给出说明
const a2 = 'if(!accs.length){\n    box.innerHTML = \'<div class="qnote">还没有账号。点下面「编辑账号列表」添加。</div>\';\n    return;\n  }';
const idx2 = s.indexOf(a2);
if (idx2 >= 0) {
  s = s.replace(a2, 'if(!accs.length){\n    box.innerHTML = \'<div class="qnote">账号由邀请码授权下发，已在本机加密保存</div>\';\n    return;\n  }');
} else {
  console.warn('renderAccounts empty-state anchor not found (skipped)');
}

// 3) 去掉之前加的账号中心按钮跳转（新流程由登录门承担）
s = s.replace('/* 账号中心：跳到 Account Hub 领取页（hub.html，同目录同源） */', '/* 账号中心入口已由登录门替代 */');
if (s.includes('location.href = "hub.html"')) {
  s = s.replace('if (hubBtn) hubBtn.onclick = function(){ location.href = "hub.html"; };', 'if (hubBtn) hubBtn.style.display = "none";');
}

// 4) DOM 就绪后隐藏本地账号池编辑入口
const tail = '\n<script>\n(function(){\n  var hideIds = ["accEdit","accList","accMsg","btnHub","accEditor","accMask"];\n  function hideOld(){ for (var i=0;i<hideIds.length;i++){ var el=document.getElementById(hideIds[i]); if(el) el.style.display="none"; } }\n  if(document.readyState === "loading") document.addEventListener("DOMContentLoaded", hideOld); else hideOld();\n})();\n</script>\n</body>';
if (s.includes('</body>')) s = s.replace('</body>', tail);
else s += tail;

fs.writeFileSync(dst, s, 'utf8');
console.log('panel.html written, len=' + s.length);
