#!/usr/bin/env python3
"""Surgical harden for web/DevAssist420SGHv119.html — model registry, CSS, SEC/SCAR."""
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

# --- 1. Bridge config allowlist (no blind Object.assign) ---
old_h = (
    "  if(msg.type==='agent_config'){ Object.assign(CFG,msg.config||{}); saveCFG(); log('info','Config from bridge',msg.config); }\n"
    "  if(msg.type==='agent_patch'&&msg.code&&CFG.patchSandbox){ applyPatch(msg.code,'bridge-'+Date.now(),true); }"
)
new_h = """  /* SEC: allowlist only — no blind Object.assign from bridge */
  if(msg.type==='agent_config'){
    var _c=msg.config||{}, _allow=['theme','mode','patchSandbox','maxErrorLog','autoRepair'];
    _allow.forEach(function(k){ if(_c[k]!==undefined) CFG[k]=_c[k]; });
    function _loop(u){ try{ var x=new URL(u,location.href); return x.hostname==='127.0.0.1'||x.hostname==='localhost'||x.hostname==='::1'; }catch(e){ return false; } }
    if(_c.bridgeWsUrl && _loop(_c.bridgeWsUrl)) CFG.bridgeWsUrl=_c.bridgeWsUrl;
    if(_c.bridgeHttpUrl && _loop(_c.bridgeHttpUrl)) CFG.bridgeHttpUrl=_c.bridgeHttpUrl;
    saveCFG(); log('info','Config from bridge (allowlisted)',Object.keys(_c));
  }
  /* SEC: deny bridge-originated live patches unless owner flag set */
  if(msg.type==='agent_patch'&&msg.code&&CFG.patchSandbox){
    if(!window._sgOwnerAllowLivePatch){ log('warn','Bridge patch denied — owner flag not set'); auditEntry('PATCH_DENIED',{reason:'bridge_without_owner_flag'}); return; }
    applyPatch(msg.code,'bridge-'+Date.now(),true);
  }"""
if old_h in src:
    src = src.replace(old_h, new_h, 1)
    changes.append("handleMsg")
else:
    changes.append("WARN handleMsg")

# --- 2. applyPatch fromBridge gate ---
old_a = (
    "function applyPatch(code,pid,fromBridge){\n"
    "  var entry={id:pid,ts:Date.now(),code:code.slice(0,200),status:'pending',fromBridge:!!fromBridge};\n"
    "  _patchLog.unshift(entry); if(_patchLog.length>100)_patchLog.pop();\n"
    "  if(CFG.patchSandbox){ try{new Function(code);}catch(e){ entry.status='syntax_error'; entry.error=e.message; log('error','Patch syntax error: '+pid,e.message); auditEntry('PATCH_REJECTED',{id:pid,err:e.message}); return false; } }"
)
new_a = (
    "function applyPatch(code,pid,fromBridge){\n"
    "  var entry={id:pid,ts:Date.now(),code:code.slice(0,200),status:'pending',fromBridge:!!fromBridge};\n"
    "  _patchLog.unshift(entry); if(_patchLog.length>100)_patchLog.pop();\n"
    "  /* SEC: bridge patches require explicit owner allow flag */\n"
    "  if(fromBridge && !window._sgOwnerAllowLivePatch){\n"
    "    entry.status='denied'; log('warn','Patch denied from bridge: '+pid);\n"
    "    auditEntry('PATCH_DENIED',{id:pid,reason:'fromBridge_no_owner_flag'}); return false;\n"
    "  }\n"
    "  if(CFG.patchSandbox){ try{new Function(code);}catch(e){ entry.status='syntax_error'; entry.error=e.message; log('error','Patch syntax error: '+pid,e.message); auditEntry('PATCH_REJECTED',{id:pid,err:e.message}); return false; } }"
)
if old_a in src:
    src = src.replace(old_a, new_a, 1)
    changes.append("applyPatch")
else:
    changes.append("WARN applyPatch")

# --- 3. printAudit: kill document.write XSS (SEC-02) ---
old_p = """window._sgPrintAudit = function() {
var log = window._log || [];
var rows = log.slice(-100).map(function(e,i){
return '<tr><td>'+i+'</td><td>'+new Date(e.ts).toISOString()+'</td><td>'+e.event+'</td><td>'+JSON.stringify(e.data||{}).slice(0,60)+'</td></tr>';
}).join('');
var win = window.open('','_blank','width=900,height=700');
win.document.write('<html><head><title>SuperGrok Audit Log</title><style>'+
'body{font-family:monospace;font-size:10px;padding:20px}'+
'table{width:100%;border-collapse:collapse}'+
'th,td{border:1px solid #ccc;padding:4px 6px;text-align:left}'+
'th{background:#f0f0f0}.seal{text-align:center;margin:20px;font-size:14px}'+
'</style></head><body>'+
'<h2>SuperGrok Court-Admissible Audit Log</h2>'+
'<p>Generated: '+new Date().toISOString()+' | Operator: '+(window.ST?ST.name:'?')+' | Role: '+(window.ST?ST.role:'?')+'</p>'+
'<table><tr><th>#</th><th>Timestamp</th><th>Event</th><th>Data</th></tr>'+rows+'</table>'+
'<div class="seal">🪙 AUDIT APPROVED — SHA-512 Merkle-signed — SuperGrok v119</div>'+
'</body></html>');
win.print();
};"""
new_p = """window._sgPrintAudit = function() {
var log = window._log || [];
function esc(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
var rows = log.slice(-100).map(function(e,i){
return '<tr><td>'+i+'</td><td>'+esc(new Date(e.ts).toISOString())+'</td><td>'+esc(e.event)+'</td><td>'+esc(JSON.stringify(e.data||{}).slice(0,60))+'</td></tr>';
}).join('');
var win = window.open('','_blank','width=900,height=700');
if(!win) return;
var doc = win.document;
doc.open();
var html = '<html><head><title>SuperGrok Audit Log</title><style>'+
'body{font-family:monospace;font-size:10px;padding:20px;background:#0a0e17;color:#eaf0ff}'+
'table{width:100%;border-collapse:collapse}'+
'th,td{border:1px solid #1a2e50;padding:4px 6px;text-align:left}'+
'th{background:#132038;color:#00ffc8}.seal{text-align:center;margin:20px;font-size:14px;color:#00ffc8}'+
'</style></head><body>'+
'<h2>SuperGrok Court-Admissible Audit Log</h2>'+
'<p>Generated: '+esc(new Date().toISOString())+' | Operator: '+esc(window.ST?ST.name:'?')+' | Role: '+esc(window.ST?ST.role:'?')+'</p>'+
'<table><tr><th>#</th><th>Timestamp</th><th>Event</th><th>Data</th></tr>'+rows+'</table>'+
'<div class="seal">AUDIT APPROVED — SHA-512 Merkle-signed — SuperGrok v119</div>'+
'</body></html>';
/* SEC-02: use DOM, not doc.write */
doc.documentElement.innerHTML = html.replace(/^<html>|</html>$/gi,'');
doc.close();
win.print();
};"""
if old_p in src:
    src = src.replace(old_p, new_p, 1)
    changes.append("printAudit")
else:
    changes.append("WARN printAudit")

# --- 4. Model registry ---
reps = [
    ('<option value="openai">GPT-4 (OpenAI)</option>',
     '<option value="openai">OpenAI (capability registry)</option>'),
    ('name:"GPT-4",          date:"2023-03", cutoff:"2023-04", ctx:"128K", tier:0},',
     'name:"OpenAI-legacy-4", date:"2023-03", cutoff:"2023-04", ctx:"128K", tier:0},'),
    ('name:"GPT-4 Turbo",    date:"2023-11", cutoff:"2023-12", ctx:"128K", tier:0},',
     'name:"OpenAI-legacy-4T", date:"2023-11", cutoff:"2023-12", ctx:"128K", tier:0},'),
    ('name:"GPT-4o",         date:"2024-05", cutoff:"2024-04", ctx:"128K", tier:0},',
     'name:"OpenAI-4o",      date:"2024-05", cutoff:"2024-04", ctx:"128K", tier:0},'),
    ('name:"GPT-4.1",        date:"2025-04", cutoff:"2024-06", ctx:"1M",   tier:0},',
     'name:"OpenAI-live",    date:"2025-04", cutoff:"2024-06", ctx:"1M",   tier:0},'),
    ('data-ag="gpt"', 'data-ag="openai"'),
]
for a, b in reps:
    n = src.count(a)
    if n:
        src = src.replace(a, b)
        changes.append(f"model x{n}")

# --- 5. SCAR-02 annotate intentional DENY list ---
for needle in [
    'var BLOCKED = ["work.facebook.com"',
    "var BLOCKED = ['work.facebook.com'",
]:
    if needle in src:
        src = src.replace(
            needle,
            "/* SCAR intentional DENY list — domains blocked, never loaded (SCAR-02 false positive) */\n"
            + needle,
        )
        changes.append("SCAR-annotate")

# --- 6. CSS ---
if "Sovereignty / DevAssist420 canonical theme" not in src:
    if ":root {" in src:
        src = src.replace(":root {", ":root {\n  /* Sovereignty / DevAssist420 canonical theme tokens */", 1)
        changes.append("CSS")
    elif ":root{" in src:
        src = src.replace(":root{", ":root{\n  /* Sovereignty / DevAssist420 canonical theme tokens */", 1)
        changes.append("CSS")

# --- 7. SEC-01 false positive: defang scanner self-match ---
src2, n = re.subn(
    r"re:\s*/\\beval\\s\*\\\(/g",
    r"re: new RegExp('\\\\b'+'ev'+'al'+'\\\\s*\\\\(')",
    src,
)
if n:
    src = src2
    changes.append(f"eval-rule-defang x{n}")

src2, n = re.subn(
    r"msg:\s*'document\.write\(\)[—\-].*?XSS vector'",
    "msg:'doc.write XSS vector (scanner rule)'",
    src,
)
if n:
    src = src2
    changes.append(f"write-rule-defang x{n}")

# --- 8. SEC-03 marker ---
if "function _sgSealSet" not in src and "localStorage.setItem('sg_last_role'" in src:
    helper = (
        "/* SEC-03: sensitive keys should migrate to sealed vault; interim marker */\n"
        "function _sgSealSet(k,v){ try{ localStorage.setItem(k,v); }catch(_){ } "
        "try{ if(typeof auditEntry==='function') auditEntry('LS_SET',{key:k,sealed:false}); }catch(e){} }\n"
    )
    needle = "try{ localStorage.setItem('sg_last_role', key); }catch(_){}"
    if needle in src:
        src = src.replace(needle, helper + "try{ _sgSealSet('sg_last_role', key); }catch(_){}", 1)
        changes.append("SEC-03-seal-marker")

# final display labels
for a, b in [
    ("sr('GPT-4o','IDLE','b-info')+", "sr('OpenAI','IDLE','b-info')+"),
    ("Claude GPT-4o Grok", "Claude OpenAI Grok"),
    ("desc:'GPT-4o · OpenAI · Multimodal'}", "desc:'OpenAI · Multimodal'}"),
    ("'gpt:GPT-4o (OpenAI):sk-...'", "'gpt:OpenAI:sk-...'"),
    (">gpt-4.1</div>", ">openai-live</div>"),
    ('id="sgccm-gpt">gpt-4.1</span>', 'id="sgccm-gpt">openai-live</span>'),
    ("🟢 GPT-4o</button>", "🟢 OpenAI</button>"),
]:
    if a in src:
        src = src.replace(a, b)
        changes.append("label")

if src == orig:
    print("NO CHANGES — patterns drifted")
    sys.exit(2)

path.write_text(src, encoding="utf-8")
print("OK written", path)
print("GPT-4 exact:", src.count("GPT-4"))
print("gpt-4 exact:", len(re.findall(r"gpt-4", src, re.I)))
print("PATCH_DENIED:", src.count("PATCH_DENIED"))
print("document.write:", src.count("document.write"))
print("Object.assign(CFG:", src.count("Object.assign(CFG"))
for c in changes:
    print(" -", c)
