// 给运行时 drcom.sh 打补丁：运行目录改为 webroot/rt，凭据从加密保险库解密
const fs = require('fs');
const p = process.argv[2];
let s = fs.readFileSync(p, 'utf8');

const A = 'MOD="${DRCOM_MOD:-/data/adb/modules/campus_auto_login}"';
const B = 'MOD="${DRCOM_MOD:-/data/adb/modules/campus_auto_login/webroot/rt}"';
if (!s.includes(A)) throw new Error('MOD anchor missing');
s = s.replace(A, B);

const AUTO = 'AUTO="/data/adb/campus_auto_login.autostart"';
if (!s.includes(AUTO)) throw new Error('AUTO anchor missing');
s = s.replace(AUTO, AUTO + '\nVAULT_SH="/data/adb/modules/campus_auto_login/vault.sh"');

const OLD = '    [ -f "$CONF" ] && . "$CONF"';
if (!s.includes(OLD)) throw new Error('load_conf anchor missing');
const NEW = [
  '    [ -f "$CONF" ] && . "$CONF"',
  '    # 凭据不再从 conf.txt 明文读取：登录时从加密保险库解密到内存',
  '    STU=""; PASS=""',
  '    if [ -f "$VAULT_SH" ]; then',
  '        _cu=$(sh "$VAULT_SH" creds 2>/dev/null | sed -n "s/^u=//p" | head -1)',
  '        _cp=$(sh "$VAULT_SH" creds 2>/dev/null | sed -n "s/^p=//p" | head -1)',
  '        [ -n "$_cu" ] && STU=$(printf "%s" "$_cu" | base64 -d 2>/dev/null)',
  '        [ -n "$_cp" ] && PASS=$(printf "%s" "$_cp" | base64 -d 2>/dev/null)',
  '    fi',
].join('\n');
s = s.replace(OLD, NEW);
fs.writeFileSync(p, s, 'utf8');
console.log('patched ' + p + ' len=' + s.length);
