/** B3: per-node scoped credentials for Realmdoor. A credential (cred_id) is its own record, separate from
 * principal, role, provider and lease. It is bound to one audience (node_id) and one realm, it expires, and it
 * can be rotated and revoked; revocations live in a hash-chained log that wins over credentials.json.
 * Shell effects need a scoped capability or a single-use owner ask (ASKO). No secret is ever printed here. */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import {json,hash,verifyLines,fail,atomic} from './chain.mjs';

export const SHELL_EFFECTS=new Set(['new4_shell_exec','new4_process_start']);
export const FUTURE_SKEW_MS=5000,MAX_AGE_MS=60000;
export const LOOPBACK=new Set(['127.0.0.1','::1','::ffff:127.0.0.1']);
const DEFAULT_TTL=24*3600e3,MAX_TTL=30*24*3600e3,ASKO_MAX_TTL=120e3,LOCK_STALE_MS=30000;
/* No shell expansion through a regex capability: these characters are refused unless the record says allow_meta. */
const META=/[;|&`$()<>\\\n\r*?[\]{}~!#'"]/;
/* argv-exact capabilities may not start a shell, an interpreter or a privilege/exec wrapper. */
const SHELLS=new Set(['sh','bash','dash','zsh','fish','ksh','mksh','csh','tcsh','busybox','env','sudo','su','doas','pkexec','xargs','nohup','setsid','script','nice','timeout','python','python3','perl','ruby','node','php','lua','awk','gawk','mawk','tclsh','expect','ssh']);
/* A --shell-cmd regex that matches any of these generic commands is an unconstrained shell and is not issuable. */
const PROBES=['id','sh','bash -i','cat /etc/passwd','rm -rf /','curl http://example.invalid/x','new4-gate --call new4_node'];
const SAFE_OP=/^[a-zA-Z0-9._-]{8,100}$/;
const CRED_ID=/^[A-Za-z0-9._-]{1,100}$/;
const B32='abcdefghijklmnopqrstuvwxyz234567';
function base32(buf){let bits=0,val=0,out='';for(const b of buf){val=(val<<8)|b;bits+=8;while(bits>=5){out+=B32[(val>>>(bits-5))&31];bits-=5}val&=(1<<bits)-1}if(bits>0)out+=B32[(val<<(5-bits))&31];return out}
export const newCredId=()=>'c_'+base32(crypto.randomBytes(12));
export const isStrict=c=>c?.credentials_strict===true;
export const files=g=>({creds:path.join(g.root,'config','credentials.json'),revoked:path.join(g.root,'config','revoked.jsonl'),lock:path.join(g.root,'config','credentials.lock'),asko:path.join(g.root,'state','realmdoor','asko'),clients:path.join(g.root,'clients')});
const statKey=f=>{try{const s=fs.statSync(f);return `${s.ino}:${s.mtimeMs}:${s.size}`}catch(e){return e.code==='ENOENT'?'none':'err:'+e.code}};

/* Reads both files without caching. A line without its trailing newline is not yet written and is ignored. */
export function readStore(f){
 const out={creds:new Map(),revoked:new Map(),degraded:false,reason:null,n:0,m:0,head:null};
 const bad=reason=>({...out,creds:new Map(),revoked:new Map(),degraded:true,reason});
 let doc=null;
 try{doc=JSON.parse(fs.readFileSync(f.creds,'utf8'))}catch(e){if(e.code!=='ENOENT')return bad('credentials_unreadable')}
 if(doc!==null){
  if(!doc||typeof doc!=='object'||!doc.credentials||typeof doc.credentials!=='object'||Array.isArray(doc.credentials))return bad('credentials_malformed');
  for(const [id,r] of Object.entries(doc.credentials)){if(!r||typeof r!=='object'||Array.isArray(r))return bad('credentials_malformed');out.creds.set(id,{...r,cred_id:id})}
  out.head=doc.revocations_head||null;
 }
 let text='';try{text=fs.readFileSync(f.revoked,'utf8')}catch(e){if(e.code!=='ENOENT')return bad('revocations_unreadable')}
 const parts=text.split('\n');parts.pop();const lines=parts.filter(Boolean);
 if(verifyLines(lines))return bad('revocations_broken');
 const rows=lines.map(l=>JSON.parse(l));
 for(const r of rows)if(r.event==='revoke'&&typeof r.cred_id==='string')out.revoked.set(r.cred_id,r.reason||'revoke');
 if(out.head){const h=rows[out.head.seq-1];if(!Number.isInteger(out.head.seq)||!h||h.hash!==out.head.hash)return bad('revocations_truncated')}
 out.n=out.creds.size;out.m=rows.length;return out;
}
/* The store the gateway checks on every request: cached on (inode, mtime, size) of both files, stat'ed each time.
 * Legacy trusted_clients entries are mapped in memory only; node.json is never rewritten. */
export function loadStore(g){
 const f=files(g),key=statKey(f.creds)+'|'+statKey(f.revoked);
 if(g._credCache?.key!==key)g._credCache={key,base:readStore(f)};
 const base=g._credCache.base,strict=isStrict(g.c),creds=new Map(base.creds);
 if(!base.degraded)for(const [id,k] of Object.entries(g.c.trusted_clients||{}))if(!creds.has(id))creds.set(id,{cred_id:id,legacy:true,kind:'client',public_key:k?.public_key,principal:id,role:null,provider:null,audience:g.c.node_id,realm:g.c.realm,not_before:null,expires_at:null,tools:Array.isArray(k?.tools)?k.tools:[],shell:null,status:'active'});
 return {...base,creds,strict};
}
/* Every reason here becomes the same external 401 (store_degraded becomes the one fixed 503). */
export function resolveCred(store,credId,now,g){
 if(store.degraded)return {ok:false,reason:'store_degraded'};
 const cred=typeof credId==='string'&&credId?store.creds.get(credId):undefined;
 if(!cred)return {ok:false,reason:'unknown'};
 if(store.revoked.has(credId)||cred.status==='revoked')return {ok:false,reason:'revoked',cred};
 if(cred.legacy&&store.strict)return {ok:false,reason:'legacy_in_strict',cred};
 if(store.strict&&!Number.isFinite(cred.expires_at))return {ok:false,reason:'no_expiry_in_strict',cred};
 if(Number.isFinite(cred.not_before)&&now<cred.not_before)return {ok:false,reason:'not_yet_valid',cred};
 if(Number.isFinite(cred.expires_at)&&now>=cred.expires_at)return {ok:false,reason:'expired',cred};
 if(cred.audience!==g.c.node_id)return {ok:false,reason:'wrong_audience',cred};
 if(cred.realm!==g.c.realm)return {ok:false,reason:'wrong_realm',cred};
 if(!Array.isArray(cred.tools))return {ok:false,reason:'malformed',cred};
 return {ok:true,cred};
}
/* The effect an ASKO approves. Field order is fixed: tool, node_id, command|argv, timeout_ms. */
export function effectOf(tool,args){return tool==='new4_shell_exec'?{tool,node_id:args.node_id,command:args.command,timeout_ms:args.timeout_ms??10000}:{tool,node_id:args.node_id,argv:[args.executable,...(args.args||[])],timeout_ms:null}}
export const effectHash=(tool,args)=>hash(json(effectOf(tool,args)));
function compile(src){if(typeof src!=='string'||!src.startsWith('^')||!src.endsWith('$')||src.endsWith('\\$'))return null;try{return new RegExp('^(?:'+src.slice(1,-1)+')$')}catch{return null}}
export function shellAllowed(cred,name,args){
 const s=cred?.shell;if(!s||cred.legacy||typeof s!=='object')return false;
 const max=Number.isInteger(s.max_timeout_ms)?s.max_timeout_ms:10000;
 if(name==='new4_shell_exec'){
  if((args.timeout_ms??10000)>max||typeof args.command!=='string')return false;
  if(s.allow_meta!==true&&META.test(args.command))return false;
  return (s.commands||[]).some(src=>compile(src)?.test(args.command)===true);
 }
 if(name==='new4_process_start'){
  const argv=[args.executable,...(args.args||[])];
  return (s.argv||[]).some(a=>Array.isArray(a)&&a.length===argv.length&&a.every((x,i)=>x===argv[i]));
 }
 return false;
}
/* Claim-first consume: the ASKO file is renamed to a unique claim name (only one request can win the rename),
 * then checked. A valid claim becomes <op>.used; an invalid one is put back untouched for its rightful caller. */
export async function consumeAsko(g,ctx,name,args){
 const op=args.operation_id;if(typeof op!=='string'||!SAFE_OP.test(op))return false;
 const dir=files(g).asko,file=path.join(dir,op+'.json'),claim=path.join(dir,`${op}.${crypto.randomUUID()}.claim`);
 try{await fsp.rename(file,claim)}catch{return false}
 let a=null;try{a=JSON.parse(await fsp.readFile(claim,'utf8'))}catch{}
 const ok=!!a&&a.op===op&&a.principal===ctx.principal&&a.tool===name&&a.effect_sha256===effectHash(name,args)&&a.node_id===g.c.node_id&&a.realm===g.c.realm&&Number.isFinite(a.expires_at)&&Date.now()<a.expires_at;
 if(ok){await fsp.rename(claim,path.join(dir,op+'.used'));return true}
 const expired=!!a&&!(Date.now()<a.expires_at);
 if(!expired)await fsp.link(claim,file).catch(()=>{});
 await fsp.unlink(claim).catch(()=>{});return false;
}
export const nodeAllowed=(cred,nodeId)=>{const list=Array.isArray(cred?.nodes)&&cred.nodes.length?cred.nodes:[cred?.audience];return list.includes(nodeId)};
function targetNodes(args){
 const targets=new Set();
 if(typeof args?.node_id==='string'&&args.node_id)targets.add(args.node_id);
 if(typeof args?.uri==='string'&&args.uri){
  try{const u=new URL(args.uri);if(u.protocol==='new4:'){const seg=u.pathname.split('/').filter(Boolean).map(x=>decodeURIComponent(x))[0];if(seg)targets.add(seg)}}catch{}
 }
 return targets;
}
/* Runs in Gateway.execute() for every effect that arrives with a caller context, before routing or forwarding. */
export async function authorize(ctx,name,args,g){
 if(ctx.kind==='owner-local'&&isStrict(g.c)&&!LOOPBACK.has(ctx.remote||''))fail('unauthorized','unauthorized',401);
 // H2/H3 — re-verify credential state from live store and enforce per-node scope before routing or execution.
 let cred=ctx.cred;
 if(cred){
  const st=loadStore(g),r=resolveCred(st,cred.cred_id,Date.now(),g);
  if(r.reason==='store_degraded')fail('unavailable','unavailable',503);
  if(!r.ok||(ctx.kind==='act_as'&&r.cred.kind!=='peer'))fail('unauthorized','unauthorized',401);
  cred=r.cred;
 }
 if(cred&&!(Array.isArray(cred.tools)&&cred.tools.includes(name)))fail('capability_denied','Credential does not grant this tool',403);
 if(cred)for(const target of targetNodes(args))if(!nodeAllowed(cred,target))fail('capability_denied','Credential does not grant access to this node',403);
 if(!SHELL_EFFECTS.has(name))return 'scope';
 if(shellAllowed(cred,name,args))return 'capability';
 if(!isStrict(g.c)&&(ctx.kind==='owner-local'||cred?.legacy===true))return 'legacy';
 if(await consumeAsko(g,ctx,name,args))return 'asko';
 fail('shell_denied','owner ask required',403);
}
const SECRET_KEYS=/^(authorization|x-new4-signature|x-new4-nonce|x-new4-act-as|private_key|token|secret|password)$/i;
export function redact(v,secrets=[]){
 if(typeof v==='string')return v.includes('-----BEGIN')||secrets.some(s=>s&&v.includes(s))?'[redacted]':v;
 if(Array.isArray(v))return v.map(x=>redact(x,secrets));
 if(v&&typeof v==='object'){const o={};for(const [k,x] of Object.entries(v))if(!SECRET_KEYS.test(k))o[k]=redact(x,secrets);return o}
 return v;
}
export const auditCtx=ctx=>ctx?{cred_id:ctx.cred?.cred_id??null,role:ctx.cred?.role??null,provider:ctx.cred?.provider??null,auth:ctx.auth}:{};

/* ---- owner CLI: --cred issue|rotate|revoke|list|verify, --asko approve. Local filesystem access is the owner's proof. ---- */
export async function withLock(g,fn){
 const lock=files(g).lock;await fsp.mkdir(path.dirname(lock),{recursive:true,mode:0o700});
 const until=Date.now()+30000;let fh;
 for(;;){
  try{fh=await fsp.open(lock,'wx',0o600);break}catch(e){if(e.code!=='EEXIST')throw e}
  try{const s1=await fsp.stat(lock);if(Date.now()-s1.mtimeMs>LOCK_STALE_MS){
   /* steal by rename to a unique name, then re-check that what we took is the stale lock and not a fresh one */
   const aside=`${lock}.${crypto.randomUUID()}.stale`;await fsp.rename(lock,aside);const s2=await fsp.stat(aside);
   if(s2.ino!==s1.ino||s2.mtimeMs!==s1.mtimeMs)await fsp.link(aside,lock).catch(()=>{});
   await fsp.unlink(aside).catch(()=>{});continue;}}catch{}
  if(Date.now()>until)fail('lock_timeout','Credential store is locked',503);
  await new Promise(r=>setTimeout(r,5+Math.random()*25));
 }
 try{return await fn()}finally{await fh.close().catch(()=>{});await fsp.unlink(lock).catch(()=>{})}
}
async function readDoc(g){
 const f=files(g);
 // preserve the revocation checkpoint when a write encounters a damaged store.
 if(readStore(f).degraded)fail('store_degraded','Credential store is damaged; repair it before writing',503);
 try{const d=JSON.parse(await fsp.readFile(f.creds,'utf8'));if(!d||!d.credentials||typeof d.credentials!=='object'||Array.isArray(d.credentials))throw Error('malformed');return d}
 catch(e){if(e.code==='ENOENT')return {schema:'new4.credentials/1',node_id:g.c.node_id,realm:g.c.realm,credentials:{}};fail('store_degraded','credentials.json is unreadable; repair it before writing',503)}
}
const writeDoc=(g,d)=>atomic(files(g).creds,JSON.stringify(d,null,1)+'\n');
async function appendRevocation(g,credId,reason){
 const f=files(g).revoked;let text='';
 try{text=await fsp.readFile(f,'utf8')}catch(e){if(e.code!=='ENOENT')throw e}
 // an unfinished final record must not be joined to a new revocation.
 if(text&&!text.endsWith('\n'))fail('store_degraded','revoked.jsonl has an unfinished record; refusing to append',503);
 const lines=text.split('\n').filter(Boolean);
 if(verifyLines(lines))fail('store_degraded','revoked.jsonl chain is broken; refusing to append',503);
 const last=lines.length?JSON.parse(lines.at(-1)):null;
 const entry={seq:(last?.seq||0)+1,at:new Date().toISOString(),event:'revoke',cred_id:credId,reason,previous:last?.hash||'0'.repeat(64)};
 const row={...entry,hash:hash(json(entry))};
 const fh=await fsp.open(f,'a',0o600);try{await fh.write(json(row)+'\n');await fh.sync()}finally{await fh.close()}
 return row;
}
function parseArgs(argv){
 const o={_:[]},flags=new Set(['allow-meta','json']),multi=new Set(['shell-cmd','shell-argv']);
 for(let i=0;i<argv.length;i++){const a=argv[i];
  if(a.startsWith('--')){const k=a.slice(2);if(flags.has(k)){o[k]=true;continue}const v=argv[++i];if(v===undefined)fail('usage','Missing value for '+a);if(multi.has(k))(o[k]??=[]).push(v);else o[k]=v}
  else o._.push(a)}
 return o;
}
function parseTTL(s,unit='s'){const m=/^(\d+)(ms|s|m|h|d)?$/.exec(String(s));if(!m)fail('usage','Use a TTL like 90s, 30m, 24h or 7d');return Number(m[1])*{ms:1,s:1e3,m:60e3,h:3600e3,d:86400e3}[m[2]||unit]}
function checkOut(out){
 const parts=out.split(path.sep);if(parts.includes('.git')||parts.includes('assets'))fail('unsafe_out','A key file may not be written under .git or an assets/ directory');
 for(let d=path.dirname(out);;d=path.dirname(d)){if(fs.existsSync(path.join(d,'.git')))fail('unsafe_out','A key file may not be written inside a git work tree');if(path.dirname(d)===d)break}
}
function readPub(file){
 let k;try{k=crypto.createPublicKey(fs.readFileSync(file,'utf8'))}catch{fail('usage','--public-key must be an ed25519 public key (PEM)')}
 if(k.asymmetricKeyType!=='ed25519')fail('usage','--public-key must be ed25519');return k.export({type:'spki',format:'pem'});
}
/* For kind client: either the caller's own public key, or a fresh pair whose private half goes to a 0600 file created with 'wx'. */
async function mintKey(g,o,id){
 if(o['public-key'])return {public_key:readPub(o['public-key']),key_file:null};
 const out=path.resolve(o.out||path.join(files(g).clients,id+'.key'));checkOut(out);
 await fsp.mkdir(path.dirname(out),{recursive:true,mode:0o700});
 const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');
 const fh=await fsp.open(out,'wx',0o600);try{await fh.writeFile(privateKey.export({type:'pkcs8',format:'pem'}))}finally{await fh.close()}
 await fsp.writeFile(out+'.json',json({cred_id:id,audience:g.c.node_id,realm:g.c.realm,base:o.base||`http://127.0.0.1:${g.c.port||47847}`})+'\n',{mode:0o600,flag:'wx'});
 return {public_key:publicKey.export({type:'spki',format:'pem'}),key_file:out};
}
function buildShell(o,tools){
 const cmds=o['shell-cmd']||[];
 const argvs=(o['shell-argv']||[]).map(s=>{let a;try{a=JSON.parse(s)}catch{fail('usage','--shell-argv must be a JSON array')}if(!Array.isArray(a)||!a.length||a.some(x=>typeof x!=='string'))fail('usage','--shell-argv must be a non-empty JSON array of strings');return a});
 if(tools.includes('new4_shell_exec')&&!cmds.length)fail('unconstrained','new4_shell_exec needs at least one --shell-cmd');
 if(tools.includes('new4_process_start')&&!argvs.length)fail('unconstrained','new4_process_start needs at least one --shell-argv');
 if(cmds.length&&!tools.includes('new4_shell_exec')||argvs.length&&!tools.includes('new4_process_start'))fail('usage','A --shell-* option needs its shell tool in --tools');
 for(const c of cmds){const re=compile(c);if(!re)fail('unanchored','--shell-cmd must be a valid regex anchored with ^ and $');if(PROBES.some(p=>re.test(p)))fail('unconstrained','--shell-cmd matches generic commands; narrow it')}
 for(const a of argvs){if(!path.isAbsolute(a[0]))fail('usage','--shell-argv: the executable must be an absolute path');if(SHELLS.has(path.basename(a[0]).toLowerCase()))fail('unconstrained','--shell-argv may not start a shell, interpreter or exec wrapper')}
 const max=o['max-timeout-ms']===undefined?10000:Number(o['max-timeout-ms']);if(!Number.isInteger(max)||max<100||max>60000)fail('usage','--max-timeout-ms must be 100..60000');
 return cmds.length||argvs.length?{commands:cmds,argv:argvs,allow_meta:o['allow-meta']===true,max_timeout_ms:max}:null;
}
async function issue(g,o,known){
 const kind=o.kind||'client';if(!['client','peer'].includes(kind))fail('usage','--kind client|peer');
 if(!o.principal)fail('usage','--principal is required');
 const tools=String(o.tools||'').split(',').map(s=>s.trim()).filter(Boolean);
 if(!tools.length)fail('usage','--tools is required');
 if(tools.some(t=>t.includes('*')))fail('unconstrained','Wildcard tools cannot be issued');
 const unknown=tools.filter(t=>!known.includes(t));if(unknown.length)fail('unknown_tool','Unknown tool: '+unknown.join(','));
 // H3 — optional --nodes n1,n2 grant; defaults to [audience] when omitted.
 let nodes=null;
 if(o.nodes!==undefined){
  nodes=String(o.nodes).split(',').map(s=>s.trim()).filter(Boolean);
  if(!nodes.length)fail('usage','--nodes cannot be empty');
  for(const nd of nodes)if(!/^[A-Za-z0-9._-]{1,64}$/.test(nd))fail('usage','Invalid node id in --nodes: '+nd);
 }
 const shell=buildShell(o,tools),ttl=parseTTL(o.ttl||'24h');if(ttl<1000||ttl>MAX_TTL)fail('usage','--ttl must be 1s..30d');
 if(kind==='peer'&&(o['public-key']||o.out))fail('usage','Peer credentials carry no key material; they are used only through --stdio --as');
 return withLock(g,async()=>{
  const doc=await readDoc(g);let id;do id=newCredId();while(doc.credentials[id]);
  const {public_key,key_file}=kind==='client'?await mintKey(g,o,id):{public_key:null,key_file:null};
  const now=Date.now();
  doc.credentials[id]={public_key,kind,principal:String(o.principal),role:o.role||null,provider:o.provider||null,audience:g.c.node_id,realm:g.c.realm,...(nodes?{nodes}:{}),tools,shell,not_before:now,expires_at:now+ttl,issued_at:now,issued_by:'owner-cli',rotated_from:null,status:'active'};
  await writeDoc(g,doc);
  return {ok:true,cred_id:id,kind,expires_at:new Date(now+ttl).toISOString(),key_file,...(key_file?{note:'the key file holds a private key: hand it and its .json sidecar over, then delete both from this node'}:{})};
 });
}
async function rotate(g,o){
 const id=o._[0];if(!id||!CRED_ID.test(id))fail('usage','--cred rotate <cred_id>');
 for(const k of ['tools','nodes','shell-cmd','shell-argv','allow-meta','max-timeout-ms','principal','role','provider','kind','ttl'])if(o[k]!==undefined)fail('cannot_widen','Rotation keeps the exact scope; issue a new credential to change it');
 const grace=o.grace===undefined?300:Number(o.grace);if(!Number.isInteger(grace)||grace<0||grace>86400)fail('usage','--grace must be 0..86400 seconds');
 return withLock(g,async()=>{
  const doc=await readDoc(g),old=doc.credentials[id];if(!old)fail('unknown_credential','No such credential in credentials.json');
  const st=readStore(files(g));if(st.degraded)fail('store_degraded','Credential store is degraded: '+st.reason,503);
  const now=Date.now();
  if(st.revoked.has(id)||old.status!=='active'||!(now<old.expires_at))fail('not_active','Only an active, unexpired credential can be rotated');
  let nid;do nid=newCredId();while(doc.credentials[nid]);
  const {public_key,key_file}=old.kind==='client'?await mintKey(g,o,nid):{public_key:null,key_file:null};
  const life=Math.min(MAX_TTL,Math.max(1000,old.expires_at-old.issued_at));
  doc.credentials[nid]={...old,public_key,not_before:now,expires_at:now+life,issued_at:now,issued_by:'owner-cli',rotated_from:id,status:'active'};
  old.rotated_to=nid;old.expires_at=Math.min(old.expires_at,now+grace*1000);
  if(grace===0){const row=await appendRevocation(g,id,'rotate');old.status='revoked';doc.revocations_head={seq:row.seq,hash:row.hash}}
  await writeDoc(g,doc);
  return {ok:true,cred_id:nid,rotated_from:id,old_expires_at:new Date(old.expires_at).toISOString(),expires_at:new Date(now+life).toISOString(),key_file};
 });
}
async function revoke(g,o){
 const id=o._[0];if(!id||!CRED_ID.test(id))fail('usage','--cred revoke <cred_id>');
 const reason=o.reason||'revoke';if(!['rotate','revoke','compromise'].includes(reason))fail('usage','--reason rotate|revoke|compromise');
 return withLock(g,async()=>{
  const doc=await readDoc(g);if(!doc.credentials[id]&&!g.c.trusted_clients?.[id])fail('unknown_credential','No such credential');
  const row=await appendRevocation(g,id,reason);
  if(doc.credentials[id])doc.credentials[id].status='revoked';
  doc.revocations_head={seq:row.seq,hash:row.hash};await writeDoc(g,doc);
  return {ok:true,revoked:true,cred_id:id,seq:row.seq};
 });
}
function list(g){
 const st=loadStore(g),now=Date.now();
 const rows=[...st.creds.values()].map(c=>({cred_id:c.cred_id,principal:c.principal,role:c.role,kind:c.kind,audience:c.audience,realm:c.realm,tools:c.tools,expires_at:Number.isFinite(c.expires_at)?new Date(c.expires_at).toISOString():null,status:st.revoked.has(c.cred_id)?'revoked':c.legacy?'LEGACY no-expiry':now>=c.expires_at?'expired':c.status}));
 return {ok:!st.degraded,strict:st.strict,degraded:st.degraded,reason:st.reason,credentials:rows,revocations:st.m};
}
function verify(g){const st=readStore(files(g));return {ok:!st.degraded,reason:st.reason,credentials:st.n,revocations:st.m}}
export async function writeAsko(g,{op,principal,tool,args,ttlMs=ASKO_MAX_TTL}){
 if(!SAFE_OP.test(String(op)))fail('usage','operation_id must be 8..100 safe characters');
 if(!SHELL_EFFECTS.has(tool))fail('usage','An owner ask covers only shell effects');
 const dir=files(g).asko;await fsp.mkdir(dir,{recursive:true,mode:0o700});await fsp.chmod(dir,0o700).catch(()=>{});
 const rec={op,principal,tool,effect_sha256:effectHash(tool,args),node_id:g.c.node_id,realm:g.c.realm,expires_at:Date.now()+Math.max(1000,Math.min(ttlMs,ASKO_MAX_TTL))};
 await atomic(path.join(dir,op+'.json'),rec);return rec;
}
async function askoApprove(g,o){
 const principal=o.principal;if(principal!=='owner-local'&&!/^cred:[A-Za-z0-9._-]{1,100}$/.test(String(principal)))fail('usage','--principal owner-local|cred:<cred_id>');
 if((o.command===undefined)===(o.argv===undefined))fail('usage','Give exactly one of --command or --argv');
 const node_id=o['node-id']||g.c.node_id;let tool,args;
 if(o.command!==undefined){tool='new4_shell_exec';args={node_id,command:o.command,...(o['timeout-ms']!==undefined?{timeout_ms:Number(o['timeout-ms'])}:{})}}
 else{let a;try{a=JSON.parse(o.argv)}catch{fail('usage','--argv must be a JSON array')}if(!Array.isArray(a)||!a.length||a.some(x=>typeof x!=='string'))fail('usage','--argv must be a JSON array of strings');tool='new4_process_start';args={node_id,executable:a[0],args:a.slice(1)}}
 const rec=await writeAsko(g,{op:o.op,principal,tool,args,ttlMs:parseTTL(o.ttl||'120')});
 return {ok:true,op:rec.op,tool,principal,effect_sha256:rec.effect_sha256,expires_at:new Date(rec.expires_at).toISOString()};
}
/* argv starts with --cred or --asko. Returns {code,out}; out never holds key material. */
export async function cli(argv,g,known=[]){
 const [group,sub,...rest]=argv;const o=parseArgs(rest);
 try{
  let out;
  if(group==='--cred'&&sub==='issue')out=await issue(g,o,known);
  else if(group==='--cred'&&sub==='rotate')out=await rotate(g,o);
  else if(group==='--cred'&&sub==='revoke')out=await revoke(g,o);
  else if(group==='--cred'&&sub==='list')out=list(g);
  else if(group==='--cred'&&sub==='verify')out=verify(g);
  else if(group==='--asko'&&sub==='approve')out=await askoApprove(g,o);
  else fail('usage','Use --cred issue|rotate|revoke|list|verify or --asko approve');
  return {code:out.ok?0:1,out};
 }catch(e){return {code:e.code==='usage'?2:1,out:{ok:false,error:e.code||'failed',message:e.code?e.message:'operation failed'}}}
}
