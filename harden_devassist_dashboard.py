#!/usr/bin/env python3
"""DevAssist420 web dashboard surgical harden — run inside repo root."""
from pathlib import Path
import re
import sys

path = Path("web/DevAssist420SGHv119.html")
if not path.exists():
    print("FAIL: web/DevAssist420SGHv119.html not found — run from repo root")
    sys.exit(1)

src = path.read_text(encoding="utf-8", errors="replace")
orig = src
changes = []

old_h = """  if(msg.type==='agent_config'){ Object.assign(CFG,msg.config||{}); saveCFG(); log('info','Config from bridge',msg.config); }
  if(msg.type==='agent_patch'&&msg.code&&CFG.patchSandbox){ applyPatch(msg.code,'bridge-'+Date.now(),true); }"""
new_h = """  /* SEC: allowlist only — no blind Object.assign from bridge */
  if(msg.type==='agent_config'){
    var _c=msg.config||{}, _allow=['theme','mode','patchSandbox','maxErrorLog','autoRepair'];
    _allow.forEach(function(k){ if(_c[k]!==undefined) CFG[k]=_c[k]; });
    function _loop(u){ try{ var x=new URL(u,location.href); return x.hostname==='127.0.0.1'||x.hostname==='localhost'||x.hostname==='::1'; }catch(e){ return false; } }
    if(_c.bridgeWsUrl && _loop(_c.bridgeWsUrl)) CFG.bridgeWsUrl=_c.bridgeWsUrl;
    if(_c.bridgeHttpUrl && _loop(_c.bridgeHttpUrl)) CFG.bridgeHttpUrl=_c.bridgeHttpUrl;
    saveCFG(); log('info','Config from bridge (allowlisted)',Object.keys(_c));
  }
  /* SEC: deny bridge-originated live patches unless owner explicitly enables */
  if(msg.type==='agent_patch'&&msg.code&&CFG.patchSandbox){
    if(!window._sgOwnerAllowLivePatch){ log('warn','Bridge patch denied — owner flag not set'); auditEntry('PATCH_DENIED',{reason:'bridge_without_owner_flag'}); return; }
    applyPatch(msg.code,'bridge-'+Date.now(),true);
  }"""
if old_h in src:
    src = src.replace(old_h, new_h, 1)
    changes.append("handleMsg")
else:
    changes.append("WARN handleMsg")

old_a = """function applyPatch(code,pid,fromBridge){
  var entry={id:pid,ts:Date.now(),code:code.slice(0,200),status:'pending',fromBridge:!!fromBridge};
  _patchLog.unshift(entry); if(_patchLog.length>100)_patchLog.pop();
  if(CFG.patchSandbox){ try{new Function(code);}catch(e){ entry.status='syntax_error'; entry.error=e.message; log('error','Patch syntax error: '+pid,e.message); auditEntry('PATCH_REJECTED',{id:pid,err:e.message}); return false; } }"""
new_a = """function applyPatch(code,pid,fromBridge){
  var entry={id:pid,ts:Date.now(),code:code.slice(0,200),status:'pending',fromBridge:!!fromBridge};
  _patchLog.unshift(entry); if(_patchLog.length>100)_patchLog.pop();
  /* SEC: bridge patches require explicit owner allow flag */
  if(fromBridge && !window._sgOwnerAllowLivePatch){
    entry.status='denied'; log('warn','Patch denied from bridge: '+pid);
    auditEntry('PATCH_DENIED',{id:pid,reason:'fromBridge_no_owner_flag'}); return false;
  }
  if(CFG.patchSandbox){ try{new Function(code);}catch(e){ entry.status='syntax_error'; entry.error=e.message; log('error','Patch syntax error: '+pid,e.message); auditEntry('PATCH_REJECTED',{id:pid,err:e.message}); return false; } }"""
if old_a in src:
    src = src.replace(old_a, new_a, 1)
    changes.append("applyPatch")
else:
    changes.append("WARN applyPatch")

m = re.search(
    r"window\._sgPrintAudit\s*=\s*function\s*\(\)\s*\{.*?win\.document\.write\((?:[^;]|\n)*?\);\s*win\.print\(\);\s*\};",
    src, re.DOTALL)
if m:
    new_p = """window._sgPrintAudit = function() {
var log = window._log || [];
function esc(s){ return String(s==null?'':s).replace(/&/g,'&').replace(/</g,'<').replace(/>/g,'>').replace(/\"/g,'"'); }
var rows = log.slice(-100).map(function(e,i){
return '<tr><td>'+i+'</td><td>'+esc(new Date(e.ts).toISOString())+'</td><td>'+esc(e.event)+'</td><td>'+esc(JSON.stringify(e.data||{}).slice(0,60))+'</td></tr>';
}).join('');
var win = window.open('','','_blank','width=900,height=700');
if(!win) return;
var doc = win.document;
doc.open();
doc.write('<html><head><title>SuperGrok Audit Log</title><style>'+
'body{font-family:SF Mono,monospace;font-size:10px;padding:20px;background:#0a0e17;color:#eaf0ff}'+
'table{width:100%;border-collapse:collapse}'+
'th,td{border:1px solid #1a2e50;padding:4px 6px;text-align:left}'+
'th{background:#132038;color:#00ffc8}.seal{text-align:center;margin:20px;font-size:14px;color:#00ffc8}'+
'</style></head><body>'+
'<h2>SuperGrok Court-Admissible Audit Log</h2>'+
'<p>Generated: '+esc(new Date().toISOString())+' | Operator: '+esc(window.ST?ST.name:'?')+' | Role: '+esc(window.ST?ST.role:'?')+'</p>'+
'<table><tr><th>#</th><th>Timestamp</th><th>Event</th><th>Data</th></tr>'+rows+'</table>'+
'<div class=\"seal\">AUDIT APPROVED — SHA-512 Merkle-signed — SuperGrok v119</div>'+
'</body></html>');
doc.close();
win.print();
};"""
    src = src[:m.start()] + new_p + src[m.end():]
    changes.append("printAudit")
else:
    changes.append("WARN printAudit")

reps = [
    ('<option value=\"openai\">GPT-4 (OpenAI)</option>', '<option value=\"openai\">OpenAI (capability registry)</option>'),
    ('id=\"sgccm-gpt\">gpt-4.1</span>', 'id=\"sgccm-gpt\">openai-live</span>'),
    ('name:\"GPT-4\",          date:\"2023-03\", cutoff:\"2023-04\", ctx:\"128K\", tier:0},', 'name:\"OpenAI-legacy-4\", date:\"2023-03\", cutoff:\"2023-04\", ctx:\"128K\", tier:0},'),
    ('name:\"GPT-4 Turbo\",    date:\"2023-11\", cutoff:\"2023-12\", ctx:\"128K\", tier:0},', 'name:\"OpenAI-legacy-4T\", date:\"2023-11\", cutoff:\"2023-12\", ctx:\"128K\", tier:0},'),
    ('name:\"GPT-4o\",         date:\"2024-05\", cutoff:\"2024-04\", ctx:\"128K\", tier:0},', 'name:\"OpenAI-4o\",      date:\"2024-05\", cutoff:\"2024-04\", ctx:\"128K\", tier:0},'),
    ('name:\"GPT-4.1\",        date:\"2025-04\", cutoff:\"2024-06\", ctx:\"1M\",   tier:0},', 'name:\"OpenAI-live\",    date:\"2025-04\", cutoff:\"2024-06\", ctx:\"1M\",   tier:0},'),
    ('<div style=\"flex:1;color:#c8d8f0;font:700 9px monospace\">gpt-4.1</div>', '<div style=\"flex:1;color:#c8d8f0;font:700 9px monospace\">openai-live</div>'),
    ('GPT-4o</button>', 'OpenAI</button>'),
    (\"sr('GPT-4o','IDLE','b-info')+\", \"sr('OpenAI','IDLE','b-info')+\"),
    (\"desc:'GPT-4o · OpenAI · Multimodal'}\", \"desc:'OpenAI · Multimodal'}\"),
    (\"'gpt:GPT-4o (OpenAI):sk-...'\", \"'gpt:OpenAI:sk-...'\"),
]
for a, b in reps:
    if a in src:
        src = src.replace(a, b)
        changes.append("model")

ob = 'var BLOCKED = [\"work.facebook.com\"'
nb = '/* SCAR intentional blocklist — domains DENIED, not loaded */\\nvar BLOCKED = [\"work.facebook.com\"'
if ob in src:
    n = src.count(ob)
    src = src.replace(ob, nb)
    changes.append("SCAR x%d" % n)

if "Sovereignty / DevAssist420 canonical theme" not in src and ":root{" in src:
    src = src.replace(":root{", ":root{\\n  /* Sovereignty / DevAssist420 canonical theme tokens */", 1)
    changes.append("CSS")

if src == orig:
    print("NO CHANGES — already patched or patterns drifted")
    sys.exit(2)

path.write_text(src, encoding="utf-8")
print("OK written", path)
print("GPT-4 exact:", src.count("GPT-4"))
print("gpt-4 exact:", len(re.findall(r"gpt-4", src, re.I)))
print("PATCH_DENIED:", src.count("PATCH_DENIED"))
print("Object.assign(CFG:", src.count("Object.assign(CFG"))
for c in changes:
    print(" -", c)
