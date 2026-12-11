#!/usr/bin/env python3
"""Compress + encrypt DocForensics output so it can live in a git repo.

Container format "DFX1" (used for every encrypted file, and as the payload of the locked HTML):
    magic 'DFX1' | PBKDF2 iterations u32-BE | salt 16 | iv 12 | AES-256-GCM(gzip(plaintext)) + 16-byte tag
    key = PBKDF2-HMAC-SHA256(password, salt, iterations); the 36-byte header is the GCM associated data.

Password sources (never argv): --password-file FILE, env DFX_PASSWORD, or an interactive prompt.

Commands
    build SRC_DIR OUT_DIR    lock the HTML report, seal the other files, write SHA256SUMS-original.txt
    verify OUT_DIR           check original sums, using modified sums for HTML when present
    unlock-html IN [OUT]     recover the encrypted HTML report byte-for-byte
    extract-json IN [OUT]    recover the original collector JSON byte-for-byte (from the locked HTML or a .dfx)
    seal IN [OUT]            encrypt one file to OUT (default IN.dfx)
    unseal IN [OUT]          decrypt one .dfx file
Requires: python3 and `pip install cryptography`.
"""
import argparse, base64, getpass, gzip, hashlib, os, re, struct, sys
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC, ITERATIONS = b'DFX1', 2_000_000
SUMS = 'SHA256SUMS-original.txt'
MODIFIED_SUMS = 'SHA256SUMS-modified.txt'
DATA_OPEN, DATA_CLOSE = b'<script id="dfx-data" type="application/json">', b'</script>'
PAYLOAD_RE = re.compile(rb'<script id="dfx-payload" type="text/plain">([A-Za-z0-9+/=\s]+)</script>')

SHELL = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Protected report</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--mut:#8b949e;--acc:#58a6ff;--hi:#f85149}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
form{width:min(380px,92vw);background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:26px}
h1{font-size:18px;margin:0 0 6px}
p{margin:0 0 16px;color:var(--mut);font-size:12.5px}
input[type=password]{width:100%;padding:9px 10px;background:#1c2330;border:1px solid var(--border);border-radius:6px;color:var(--fg);font-size:14px}
input[type=password]:focus{outline:none;border-color:var(--acc)}
button{width:100%;margin-top:12px;padding:9px;background:#1f6feb;border:1px solid #1f6feb;border-radius:6px;color:#fff;font-size:14px;cursor:pointer}
button:disabled{opacity:.6;cursor:wait}
#m{min-height:20px;margin-top:10px;color:var(--hi);font-size:12.5px}
#m.ok{color:var(--mut)}
</style>
</head>
<body>
<form id="f">
<h1>Protected report</h1>
<p>This report is encrypted (AES-256-GCM). Enter the password to unlock it. Nothing leaves your browser.</p>
<input type="text" autocomplete="username" value="report" hidden>
<input id="p" type="password" autocomplete="current-password" placeholder="Password" required autofocus>
<button id="b" type="submit">Unlock</button>
<div id="m" role="alert"></div>
<noscript>JavaScript is required to unlock this report.</noscript>
</form>
<script>
(function () {
var $ = function (i) { return document.getElementById(i); };
function bytes(b64) { var r = atob(b64), u = new Uint8Array(r.length); for (var i = 0; i < r.length; i++) u[i] = r.charCodeAt(i); return u; }
function say(t, ok) { var m = $('m'); m.textContent = t; m.className = ok ? 'ok' : ''; }
async function decrypt(pw) {
  var d = bytes($('dfx-payload').textContent.replace(/\s+/g, ''));
  var dv = new DataView(d.buffer);
  if (dv.getUint32(0) !== 0x44465831) throw new Error('Unrecognised file format.');
  var km = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  var key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: d.subarray(8, 24), iterations: dv.getUint32(4) },
    km, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  var pt;
  try { pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: d.subarray(24, 36), additionalData: d.subarray(0, 36) }, key, d.subarray(36)); }
  catch (e) { var w = new Error('Incorrect password.'); w.wrong = true; throw w; }
  return new Response(new Blob([pt]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
}
$('f').onsubmit = async function (e) {
  e.preventDefault();
  if (!window.crypto || !crypto.subtle || typeof DecompressionStream === 'undefined') { say('This browser lacks WebCrypto / DecompressionStream. Use a current Chrome, Edge, Firefox or Safari.'); return; }
  var b = $('b'); b.disabled = true; say('Unlocking...', true);
  await new Promise(function (r) { setTimeout(r, 30); });
  try {
    var html = await decrypt($('p').value);
    document.open(); document.write(html); document.close();
  } catch (err) { say(err.wrong ? err.message : 'Failed: ' + err.message); b.disabled = false; $('p').select(); }
};
})();
</script>
<script id="dfx-payload" type="text/plain">%PAYLOAD%</script>
</body>
</html>
'''


def kdf(pw, salt, it):
    return hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, it, 32)


def seal_bytes(data, pw, it=ITERATIONS):
    salt, iv = os.urandom(16), os.urandom(12)
    hdr = MAGIC + struct.pack('>I', it) + salt + iv
    return hdr + AESGCM(kdf(pw, salt, it)).encrypt(iv, gzip.compress(data, 9, mtime=0), hdr)


def open_bytes(blob, pw):
    if blob[:4] != MAGIC:
        sys.exit('not a DFX1 container')
    it = struct.unpack('>I', blob[4:8])[0]
    try:
        return gzip.decompress(AESGCM(kdf(pw, blob[8:24], it)).decrypt(blob[24:36], blob[36:], blob[:36]))
    except InvalidTag:
        sys.exit('wrong password, or the file was modified')


def lock_html(html, pw):
    payload = base64.b64encode(seal_bytes(html, pw)).decode()
    return SHELL.replace('%PAYLOAD%', payload).encode()


def payload_of(locked):
    m = PAYLOAD_RE.search(locked)
    if not m:
        sys.exit('no dfx-payload found - is this a locked report?')
    return base64.b64decode(re.sub(rb'\s+', b'', m.group(1)))


def json_of(html):
    a = html.index(DATA_OPEN) + len(DATA_OPEN)
    return html[a:html.index(DATA_CLOSE, a)]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def get_password(args, confirm=False):
    pw = None
    if args.password_file:
        pw = Path(args.password_file).read_text(encoding='utf-8').rstrip('\r\n')
    elif os.environ.get('DFX_PASSWORD'):
        pw = os.environ['DFX_PASSWORD']
    else:
        pw = getpass.getpass('Password: ')
        if confirm and getpass.getpass('Repeat: ') != pw:
            sys.exit('passwords differ')
    if not pw:
        sys.exit('empty password')
    if confirm and len(pw) < 12:
        print('WARNING: password is short (%d chars). The ciphertext can be attacked offline by anyone who gets a copy; '
              'prefer 16+ random characters.' % len(pw), file=sys.stderr)
    return pw


def cmd_build(a):
    pw = get_password(a, True)
    src, out = Path(a.src), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    sums, files = [], sorted(p for p in src.iterdir() if p.is_file())
    htmls = {p: p.read_bytes() for p in files if p.suffix == '.html'}
    for p in files:
        data = htmls.get(p) if p in htmls else p.read_bytes()
        sums.append('%s  %s' % (sha(data), p.name))
        if p in htmls:
            dest = out / (p.stem + '.locked.html')
            dest.write_bytes(lock_html(data, pw))
        elif any(data in h for h in htmls.values()):
            print('  %-60s embedded in the locked report (byte-identical), not stored twice' % p.name)
            continue
        else:
            dest = out / (p.name + '.dfx')
            dest.write_bytes(seal_bytes(data, pw))
        print('  %-60s %11s -> %-62s %10s' % (p.name, format(len(data), ','), dest.name, format(dest.stat().st_size, ',')))
    (out / SUMS).write_text('\n'.join(sums) + '\n')


def cmd_verify(a):
    pw, out, bad = get_password(a), Path(a.out), 0
    entries = [line.split('  ', 1) for line in (out / SUMS).read_text().splitlines()]
    modified = None
    modified_path = out / MODIFIED_SUMS
    if modified_path.exists():
        modified_entries = [line.split('  ', 1) for line in modified_path.read_text().splitlines()]
        modified = {name: digest for digest, name in modified_entries}
        html_names = {name for _, name in entries if Path(name).suffix == '.html'}
        if len(modified_entries) != len(modified) or set(modified) != html_names:
            sys.exit('modified sums must contain exactly one entry for each original HTML file')
    htmls = {}

    def get_html(name):
        if name not in htmls:
            p = Path(name)
            htmls[name] = open_bytes(payload_of((out / (p.stem + '.locked.html')).read_bytes()), pw)
        return htmls[name]

    for want, name in entries:
        p = Path(name)
        if p.suffix == '.html':
            if modified is not None:
                want = modified[name]
            got = get_html(name)
        elif (out / (name + '.dfx')).exists():
            got = open_bytes((out / (name + '.dfx')).read_bytes(), pw)
        elif p.suffix == '.json':
            candidates = [json_of(get_html(html_name)) for _, html_name in entries
                          if Path(html_name).suffix == '.html']
            got = next((data for data in candidates if sha(data) == want), None)
        else:
            got = None
        ok = got is not None and sha(got) == want
        bad += not ok
        label = ' [modified]' if p.suffix == '.html' and modified is not None else ''
        print('  %-4s %s  %s%s' % ('OK' if ok else 'FAIL', want, name, label))
    sys.exit(1 if bad else 0)


def write_or_stdout(data, dest):
    if dest:
        Path(dest).write_bytes(data)
        print('wrote %s (%s bytes, sha256 %s)' % (dest, format(len(data), ','), sha(data)))
    else:
        sys.stdout.buffer.write(data)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--password-file')
    sub = ap.add_subparsers(dest='cmd', required=True)
    build = sub.add_parser('build')
    build.add_argument('src')
    build.add_argument('out')
    verify = sub.add_parser('verify')
    verify.add_argument('out')
    for name in ('unlock-html', 'extract-json', 'seal', 'unseal'):
        sp = sub.add_parser(name)
        sp.add_argument('inp')
        sp.add_argument('dest', nargs='?')
    a = ap.parse_args()
    if a.cmd == 'build':
        return cmd_build(a)
    if a.cmd == 'verify':
        return cmd_verify(a)
    inp = Path(a.inp).read_bytes()
    pw = get_password(a, a.cmd == 'seal')
    if a.cmd == 'seal':
        write_or_stdout(seal_bytes(inp, pw), a.dest or a.inp + '.dfx')
    elif a.cmd == 'unseal':
        write_or_stdout(open_bytes(inp, pw), a.dest)
    else:
        html = open_bytes(payload_of(inp), pw) if inp.lstrip()[:1] == b'<' else open_bytes(inp, pw)
        write_or_stdout(html if a.cmd == 'unlock-html' else json_of(html) if inp.lstrip()[:1] == b'<' else html, a.dest)


if __name__ == '__main__':
    main()
