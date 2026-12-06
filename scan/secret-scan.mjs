#!/usr/bin/env node
/** New4 secret scanner (B3). Prints only `file:line type first4` per finding, never a secret value.
 *   secret-scan.sh [--repo DIR] [--history] [--tree] [--staged] [--fixtures] [--apk FILE.apk]... [--logs FILE_OR_DIR]...
 *                  [--values-from GATE_ROOT]... [--privacy FILE] [--allow FILE]
 * Exit 0 = clean, 1 = findings, 2 = usage. Live values (--values-from) are read here and matched in memory:
 * they never pass through argv or a child process. Privacy terms (hostnames, names) come from an untracked file. */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const HERE=path.dirname(fileURLToPath(import.meta.url));
const SECRET=[
 ['pem-private-key',/-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
 ['bearer',/Bearer [A-Za-z0-9._-]{20,}/g],
 ['query-token',/[?&](?:t|token|access_token|api_key|key|secret)=/g],
 ['long-secret',/(?:token|key|secret)["'\s:=]{1,6}[A-Za-z0-9_\-+/]{40,}={0,2}/gi],
 ['github-token',/\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g],
 ['aws-key',/\bAKIA[0-9A-Z]{16}\b/g],
];
const PRIVACY=[
 ['privacy-home',/\/home\/[a-z_][a-z0-9_-]*/g],
 ['privacy-tailnet',/\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b/g],
 ['privacy-lan',/\b192\.168\.\d{1,3}\.\d{1,3}\b/g],
];
const PRIVACY_ALLOWED=/^fabric\//;
function usage(m){console.error(m);process.exit(2)}
const o={repo:process.cwd(),apk:[],logs:[],values:[],modes:new Set()};
for(let i=2;i<process.argv.length;i++){const a=process.argv[i];
 if(['--history','--tree','--staged','--fixtures'].includes(a))o.modes.add(a.slice(2));
 else if(a==='--apk')o.apk.push(process.argv[++i]);else if(a==='--logs')o.logs.push(process.argv[++i]);
 else if(a==='--values-from')o.values.push(process.argv[++i]);else if(a==='--repo')o.repo=process.argv[++i];
 else if(a==='--privacy')o.privacy=process.argv[++i];else if(a==='--allow')o.allow=process.argv[++i];
 else usage('unknown option: '+a);}
if(!o.modes.size&&!o.apk.length&&!o.logs.length)usage('nothing to scan: give --tree, --history, --staged, --fixtures, --apk or --logs');
const git=(...args)=>execFileSync('git',['-C',o.repo,...args],{encoding:'utf8',maxBuffer:1<<30,stdio:['ignore','pipe','ignore']});
const privacy=[...PRIVACY];
if(o.privacy){for(const l of fs.readFileSync(o.privacy,'utf8').split('\n').map(s=>s.trim()).filter(s=>s&&!s.startsWith('#')))privacy.push(['privacy-term',new RegExp(l,'gi')])}
/* Live values, matched by value. Read here, kept in memory, never printed. */
const values=[];
for(const root of o.values){
 const add=f=>{try{const v=fs.readFileSync(f,'utf8').trim();if(v.length>=16){values.push(v);for(const l of v.split('\n'))if(l.length>=40&&!l.startsWith('-----'))values.push(l)}}catch{}};
 add(path.join(root,'config','node.token'));
 try{for(const f of fs.readdirSync(path.join(root,'clients')))if(f.endsWith('.key'))add(path.join(root,'clients',f))}catch{}
}
/* allow.txt: path:line:sha256(match). Not globs: an entry cannot hide another secret on the same path. */
const allow=new Set();
for(const f of [o.allow||path.join(HERE,'allow.txt')]){try{for(const l of fs.readFileSync(f,'utf8').split('\n'))if(l.trim()&&!l.startsWith('#'))allow.add(l.trim())}catch{}}
const findings=[];
function report(file,line,type,match,allowPath=file){
 const id=`${allowPath}:${line}:${crypto.createHash('sha256').update(match).digest('hex')}`;
 if(allow.has(id))return;
 findings.push(`${file}:${line} ${type} ${JSON.stringify(match.slice(0,4)).slice(1,-1)}`);
}
function scanLine(file,line,text,{privacyPath=file,allowPath=file}={}){
 for(const [type,re] of SECRET){re.lastIndex=0;for(const m of text.matchAll(re))report(file,line,type,m[0],allowPath)}
 if(!PRIVACY_ALLOWED.test(privacyPath))for(const [type,re] of privacy){re.lastIndex=0;for(const m of text.matchAll(re))report(file,line,type,m[0],allowPath)}
 for(const v of values)if(text.includes(v))report(file,line,'live-value',v,allowPath);
}
function scanText(file,text,opts){const lines=text.split('\n');for(let i=0;i<lines.length;i++)if(lines[i].length<100000)scanLine(file,i+1,lines[i],opts)}
const isBinary=b=>b.subarray(0,8000).includes(0);
function scanFile(abs,rel){let b;try{const s=fs.statSync(abs);if(!s.isFile()||s.size>8<<20)return;b=fs.readFileSync(abs)}catch{return}if(isBinary(b))return scanStrings(rel,b);scanText(rel,b.toString('utf8'))}
function walk(dir,fn){let es;try{es=fs.readdirSync(dir,{withFileTypes:true})}catch{return}for(const e of es){const p=path.join(dir,e.name);if(e.isDirectory())walk(p,fn);else if(e.isFile())fn(p)}}

/* ---- binary strings (like `strings -n 8`: ASCII and UTF-16LE runs) with an entropy rule ---- */
function entropy(s){const f={};for(const c of s)f[c]=(f[c]||0)+1;let h=0;for(const k in f){const p=f[k]/s.length;h-=p*Math.log2(p)}return h}
function* runs(buf){
 let cur='';for(const b of buf){if(b>=0x20&&b<0x7f)cur+=String.fromCharCode(b);else{if(cur.length>=8)yield cur;cur=''}}if(cur.length>=8)yield cur;
 for(const off of [0,1]){cur='';for(let i=off;i+1<buf.length;i+=2){const b=buf[i],z=buf[i+1];if(z===0&&b>=0x20&&b<0x7f)cur+=String.fromCharCode(b);else{if(cur.length>=8)yield cur;cur=''}}if(cur.length>=8)yield cur}
}
const NAMED=/(token|key|secret|password)/i;
function scanStrings(file,buf){
 let i=0;const seen=new Set();
 for(const s of runs(buf)){i++;if(seen.has(s))continue;seen.add(s);
  scanLine(file,i,s);
  for(const m of s.matchAll(/[A-Za-z0-9_-]{20,}/g)){const t=m[0];if(/\d/.test(t)&&/[A-Za-z]/.test(t)&&entropy(t)>=3.5&&!/^[a-z_]+$/i.test(t))report(file,i,'bearer-like',t)}
 }
}
/* ---- minimal zip reader (stored and deflated entries) for --apk ---- */
function unzip(buf){
 const out=[];let eocd=-1;for(let i=buf.length-22;i>=Math.max(0,buf.length-65557);i--)if(buf.readUInt32LE(i)===0x06054b50){eocd=i;break}
 if(eocd<0)throw Error('not a zip');let p=buf.readUInt32LE(eocd+16);const n=buf.readUInt16LE(eocd+10);
 for(let k=0;k<n;k++){if(buf.readUInt32LE(p)!==0x02014b50)break;const method=buf.readUInt16LE(p+10),csize=buf.readUInt32LE(p+20),nlen=buf.readUInt16LE(p+28),elen=buf.readUInt16LE(p+30),clen=buf.readUInt16LE(p+32),lho=buf.readUInt32LE(p+42);const name=buf.subarray(p+46,p+46+nlen).toString('utf8');p+=46+nlen+elen+clen;
  const ln=buf.readUInt16LE(lho+26),le=buf.readUInt16LE(lho+28),data=buf.subarray(lho+30+ln+le,lho+30+ln+le+csize);
  try{out.push({name,data:method===0?data:method===8?zlib.inflateRawSync(data):null})}catch{out.push({name,data:null})}}
 return out;
}
function scanApk(file){
 let entries;try{entries=unzip(fs.readFileSync(file))}catch(e){findings.push(`${file}:0 apk-unreadable ----`);return}
 for(const e of entries){if(!e.data)continue;const rel=`${path.basename(file)}!${e.name}`;
  if(/^res\/values[^/]*\/[^/]+\.xml$/.test(e.name)&&!isBinary(e.data)){const t=e.data.toString('utf8');scanText(rel,t);
   for(const m of t.matchAll(/<string\s+name="([^"]*)"[^>]*>([^<]{8,})<\/string>/g))if(NAMED.test(m[1]))report(rel,t.slice(0,m.index).split('\n').length,'bearer-like',m[2])}
  else if(e.name==='resources.arsc'||/^classes\d*\.dex$/.test(e.name)||isBinary(e.data))scanStrings(rel,e.data);
  else scanText(rel,e.data.toString('utf8'));
 }
}
/* ---- git modes ---- */
function scanDiff(text,prefix=''){
 let file=null,line=0,commit='';
 for(const l of text.split('\n')){
  if(l.startsWith('commit ')&&/^commit [0-9a-f]{40}/.test(l)){commit=l.slice(7,14);continue}
  if(l.startsWith('+++ ')){file=l==='+++ /dev/null'?null:l.slice(4).replace(/^b\//,'');continue}
  const h=/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(l);if(h){line=Number(h[1]);continue}
  if(!file)continue;
  if(l.startsWith('+')&&!l.startsWith('+++')){
   const displayPath=(commit?commit+':':prefix)+file;
   // staged findings display their source while allow entries use the same path as the tree scan.
   scanLine(displayPath,line,l.slice(1),{privacyPath:file,allowPath:commit?displayPath:file});line++;
  }
  else if(l.startsWith(' '))line++;
 }
}
if(o.modes.has('tree'))for(const f of git('ls-files','-co','--exclude-standard','-z').split('\0').filter(Boolean))scanFile(path.join(o.repo,f),f);
if(o.modes.has('staged'))scanDiff(git('diff','--cached','-U0','--no-color','--no-ext-diff'),'staged:');
if(o.modes.has('history'))scanDiff(git('log','-p','--all','-U0','--no-color','--no-ext-diff','--format=commit %H'));
if(o.modes.has('fixtures')){
 /* fixtures_have_no_static_keys: no private key or credential key file under realmdoor/test, tests/, lab/ (lab/.runtime is git-ignored and skipped) */
 const files=git('ls-files','-co','--exclude-standard','-z','--','realmdoor/test','tests','lab').split('\0').filter(Boolean);
 for(const f of files){
  if(/(^|\/)c_[a-z2-7]{20}\.key(\.json)?$/.test(f))report(f,0,'credential-key-file',path.basename(f));
  let t='';try{t=fs.readFileSync(path.join(o.repo,f),'utf8')}catch{continue}
  const lines=t.split('\n');for(let i=0;i<lines.length;i++){const m=/-----BEGIN [A-Z ]*PRIVATE KEY-----/.exec(lines[i]);if(m)report(f,i+1,'fixture-private-key',m[0])}
 }
 for(const f of git('ls-files','-z','--','lab/.runtime').split('\0').filter(Boolean))report(f,0,'tracked-runtime',path.basename(f));
}
for(const a of o.apk)scanApk(a);
// acceptance passes individual log files as well as directories.
for(const logPath of o.logs){
 let info;
 try{info=fs.statSync(logPath)}catch{usage('cannot inspect log path: '+logPath)}
 if(info.isDirectory())walk(logPath,f=>scanFile(f,f));
 else if(info.isFile())scanFile(logPath,logPath);
 else usage('log path must be a file or directory: '+logPath);
}
for(const f of findings)console.log(f);
console.error(findings.length?`secret-scan: ${findings.length} finding(s)`:'secret-scan: clean');
process.exitCode=findings.length?1:0;
