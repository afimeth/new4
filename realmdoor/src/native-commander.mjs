/** Native Commander capabilities inside the existing authenticated New4 Realmdoor. */
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import net from 'node:net';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {SHELL_EFFECTS,nodeAllowed} from './credentials.mjs';
export {SHELL_EFFECTS};
const HERE=path.dirname(fileURLToPath(import.meta.url));
const text={type:'string'}, node={type:'string',maxLength:64}, op={type:'string',maxLength:100};
const ann={readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false};
const spec=(name,description,properties,required=[],write=false)=>({name,description,inputSchema:{type:'object',properties,required,additionalProperties:false},annotations:write?{...ann,readOnlyHint:false,idempotentHint:false}:ann});
const visual={node_id:node,uri:text,sight_id:text,lease_id:text,operation_id:op};
const driverProperties={...visual,action:{enum:['status','pointer','move','click','scroll','type','key']},x:{type:'integer'},y:{type:'integer'},button:{enum:['left','right']},amount:{type:'integer',minimum:-10,maximum:10},text:{type:'string',maxLength:2000},key:{enum:['enter','tab','escape','backspace','left','right','up','down','f11','ctrl+l','ctrl+a']}};
const driverNames=['new4_xdotool','new4_ydotool'];
export const nativeTools=[
 spec('new4_xdotool','Use xdotool on an explicitly named X11 surface. Status/pointer are read-only; move/click/scroll/key/type require a fresh sight, exclusive lease and operation_id. Native Wayland input is rejected.',driverProperties,['node_id','uri','action'],true),
 spec('new4_ydotool','Use the existing ydotool user socket on an explicitly named configured Wayland surface. Status is read-only; input requires a fresh sight, exclusive lease and operation_id. Unicode text uses clipboard-preserving paste with ydotool.',driverProperties,['node_id','uri','action'],true),
 spec('new4_node_list','Discover configured New4 devices and transport paths.',{}),
 spec('new4_node_status','Probe a configured device and report only live verified capabilities.',{node_id:node},['node_id']),
 spec('new4_shell_exec','Execute a bounded native shell command; shell is independent of desktop input. Remote execution uses strict authenticated SSH.',{node_id:node,command:{type:'string',maxLength:16000},timeout_ms:{type:'integer',minimum:100,maximum:60000},operation_id:op},['node_id','command','operation_id'],true),
 spec('new4_file_read','Read a UTF-8 file within a configured file root (maximum 1 MiB).',{node_id:node,uri:text},['node_id','uri']),
 spec('new4_file_write','Atomically write UTF-8 within a configured file root, backing up existing files (32 KiB maximum).',{node_id:node,uri:text,content:{type:'string',maxLength:32768},operation_id:op},['node_id','uri','content','operation_id'],true),
 spec('new4_process_list','List native process identifiers and names; command lines are excluded.',{node_id:node},['node_id']),
 spec('new4_process_start','Start a managed native process with an argument array in the scoped work directory.',{node_id:node,executable:{type:'string',maxLength:4096},args:{type:'array',items:text,maxItems:100},operation_id:op},['node_id','executable','operation_id'],true),
 spec('new4_process_stop','Stop only a process started and still owned by this gateway instance.',{node_id:node,process_id:text,operation_id:op},['node_id','process_id','operation_id'],true),
 spec('new4_screen_capture','Capture a desktop using the existing New4 native adapter and return a timestamp and sight.',{node_id:node,uri:text},['node_id','uri']),
 spec('new4_input_mouse','One bounded mouse movement, click, or scroll. Requires a fresh capture and an exclusive lease.',{...visual,action:{enum:['move','click','scroll']},x:{type:'integer'},y:{type:'integer'},button:{enum:['left','right','middle']},amount:{type:'integer',minimum:-10,maximum:10}},['node_id','uri','sight_id','lease_id','operation_id','action'],true),
 spec('new4_input_keyboard','One bounded key or text action. Requires a fresh capture and an exclusive lease.',{...visual,action:{enum:['type','key']},text:{type:'string',maxLength:2000},key:{enum:['enter','tab','escape','backspace','left','right','up','down','f11','ctrl+l','ctrl+a']}},['node_id','uri','sight_id','lease_id','operation_id','action'],true),
 spec('new4_operation_receipt','Read a completed native operation result and its intent/result receipts.',{node_id:node,operation_id:op},['node_id','operation_id'])
];
// M1 — strict allowlist for shell/process child environments so DATABASE_URL, *PASSWORD*, GITHUB_PAT, SSH_AUTH_SOCK, etc. never leak.
const SAFE_CHILD_ENV=new Set(['PATH','HOME','USER','LOGNAME','SHELL','TERM','LANG','TZ','TMPDIR','TMP','TEMP','XDG_RUNTIME_DIR','SYSTEMROOT','COMSPEC','PATHEXT','WINDIR']);
export const childEnv=(env=process.env)=>Object.fromEntries(Object.entries(env).filter(([k])=>{const u=k.toUpperCase();return SAFE_CHILD_ENV.has(u)||/^LC_[A-Z0-9_]+$/.test(u);}));
const digest=x=>crypto.createHash('sha256').update(typeof x==='string'?x:JSON.stringify(x)).digest('hex');
const error=(code,message,status=400)=>{throw Object.assign(new Error(message),{code,status})};
async function terminate(child){
 if(!child.pid)return;
 if(process.platform==='win32'){if(child.exitCode!==null||child.signalCode!==null)return;await new Promise(resolve=>{const t=spawn('taskkill.exe',['/PID',String(child.pid),'/T','/F'],{windowsHide:true,stdio:'ignore'});t.on('error',resolve);t.on('close',resolve)});}
 else {try{process.kill(-child.pid,'SIGKILL')}catch{child.kill('SIGKILL')}}
}
export function bounded(executable,args,{input,timeout=10000,cwd,limit=1048576,env=process.env}={}){
 return new Promise((resolve,reject)=>{
  const started_at=new Date().toISOString();let out=[],err=[],size=0,timed_out=false,output_limited=false,done=false;
  const child=spawn(executable,args,{cwd,env,windowsHide:true,detached:process.platform!=='win32',stdio:['pipe','pipe','pipe']});
  const timer=setTimeout(()=>{timed_out=true;void terminate(child)},timeout);
  const collect=(dest,b)=>{const left=limit-size;if(left>0)dest.push(b.subarray(0,left));size+=b.length;if(size>limit&&!output_limited){output_limited=true;void terminate(child)}};
  child.stdout.on('data',b=>collect(out,b));child.stderr.on('data',b=>collect(err,b));
  child.on('error',e=>{if(done)return;done=true;clearTimeout(timer);reject(Object.assign(new Error('Executable unavailable: '+e.code),{code:'executable_unavailable'}))});
  child.on('close',(code,signal)=>{if(done)return;done=true;clearTimeout(timer);resolve({stdout:Buffer.concat(out).toString('utf8'),stderr:Buffer.concat(err).toString('utf8'),exit_code:timed_out?124:output_limited?125:code??128,signal,timed_out,output_limited,started_at,finished_at:new Date().toISOString()})});
  child.stdin.on('error',()=>{});child.stdin.end(input);
 });
}
async function peer(g,n,name,args){
 if(n.route!=='ssh'||!n.ssh_config||!n.ssh_alias||!n.command)error('route_unavailable','No authenticated SSH route is configured for this node');
 const req={jsonrpc:'2.0',id:crypto.randomUUID(),method:'tools/call',params:{name,arguments:args}};
 const r=await bounded('ssh',['-T','-F',n.ssh_config,'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=6','-o','ServerAliveInterval=10','-o','ServerAliveCountMax=2',n.ssh_alias,n.command],{input:JSON.stringify(req)+'\n',timeout:Math.min(85000,(args.timeout_ms||45000)+15000),limit:20*1024*1024});
 if(r.exit_code!==0)error('ssh_failed',`SSH transport did not complete (exit ${r.exit_code})`);
 let rpc;try{rpc=r.stdout.split('\n').filter(Boolean).map(x=>JSON.parse(x)).find(x=>x.id===req.id)}catch{error('peer_protocol','Peer returned invalid MCP data')}
 if(rpc?.error)error(rpc.error.code===-32001?'peer_refused':'peer_failed',String(rpc.error.message||'Peer refused the call').slice(0,200));
 if(!rpc?.result||rpc.result.isError)error('peer_failed',rpc?.result?.content?.find(c=>c.type==='text')?.text||'Peer MCP failure');
 const result=JSON.parse(rpc.result.content.find(c=>c.type==='text').text);
 const picture=rpc.result.content.find(c=>c.type==='image');
 if(picture&&result.data?.sight_id){const file=path.join(g.captures||path.join(g.state,'artifacts'),'peer-'+result.data.sight_id+(picture.mimeType==='image/jpeg'?'.jpg':'.png'));await fs.writeFile(file,Buffer.from(picture.data,'base64'),{mode:0o600});result.data.source_artifact_path=result.data.artifact_path;result.data.artifact_path=file;}
 const receipt=await g.receipt({phase:'forward',operation:name,ok:result.ok===true,node_target:n.node_id,transport:'authenticated-ssh',peer_receipt:result.receipt?.hash||null,duration_ms:Date.parse(r.finished_at)-Date.parse(r.started_at)});
 return {...result,route_receipt:receipt,via:g.c.node_id};
}
export async function routeNative(g,name,args,ctx=null){
 if(!args.uri)return null;
 let target;try{const u=new URL(args.uri);if(u.protocol!=='new4:'||u.hostname!==g.c.realm)return null;target=u.pathname.split('/').filter(Boolean).map(decodeURIComponent)[0]}catch{return null}
 if(target===g.c.node_id)return null;
 const n=g.c.native_nodes?.find(n=>n.node_id===target);if(!n)return null;
 // H3 — defense-in-depth node scope check before forwarding via SSH.
 if(ctx?.cred&&!nodeAllowed(ctx.cred,n.node_id))error('capability_denied','Credential does not grant access to this node',403);
 return peer(g,n,name,args);
}
const safeId=id=>typeof id==='string'&&/^[a-zA-Z0-9._-]{8,100}$/.test(id);
async function scoped(g,uri,write=false){
 const u=new URL(uri);const p=u.pathname.split('/').filter(Boolean).map(decodeURIComponent);
 if(u.protocol!=='new4:'||u.hostname!==g.c.realm||p[0]!==g.c.node_id||p[1]!=='file'||p.length<4||u.search||u.hash||u.username||u.password)error('invalid_uri','Expected a file URI for this node');
 const parts=p.slice(3);const sensitive=/(^|\/)(\.ssh|\.git|\.config|\.aws|\.azure|\.gnupg|\.env(?:\.[^/]*)?)(\/|$)|token|credential|secret|private.key|cookies|revoked\.jsonl|(^|\/)asko(\/|$)|(^|\/)clients(\/|$)|\.key$/i;
 if(parts.some(p=>!p||p==='.'||p==='..'||/[\\\0/:]/.test(p))||sensitive.test(parts.join('/')))error('path_denied','Sensitive or unsafe path');
 const root=g.c.file_roots?.[p[2]];if(!root)error('root_denied','File root is not configured');
 const base=await fs.realpath(root);let current=base;
 for(let i=0;i<parts.length;i++){
  current=path.join(current,parts[i]);
  try{const s=await fs.lstat(current);if(s.isSymbolicLink())error('symlink_denied','Symlinks are excluded from native file operations');if(i<parts.length-1&&!s.isDirectory())error('path_denied','Parent is not a directory')}
  catch(e){if(e.code!=='ENOENT'||!write)throw e;if(i<parts.length-1)error('parent_missing','Create parent directories explicitly through shell')}
 }
 const rel=path.relative(base,current);if(rel.startsWith('..')||path.isAbsolute(rel))error('path_escape','Path escaped configured root');return current;
}
async function atomic(file,value){const temp=file+'.'+crypto.randomUUID()+'.tmp';await fs.writeFile(temp,JSON.stringify(value),{mode:0o600});await fs.rename(temp,file)}
export async function nativeExecute(g,name,args,principal,context={}){
 const mutation=nativeTools.find(t=>t.name===name)?.annotations.readOnlyHint===false;
 if(!mutation||name==='new4_input_mouse'||name==='new4_input_keyboard'||driverNames.includes(name))return executeNative(g,name,args,principal,context);
 g.nativeInFlight??=new Set();
 if(g.nativeInFlight.has(args.operation_id))error('operation_busy','This operation identifier is already in flight');
 g.nativeInFlight.add(args.operation_id);
 try{return await executeNative(g,name,args,principal,context)}finally{g.nativeInFlight.delete(args.operation_id)}
}
async function executeNative(g,name,args,principal,context){
 const nodes=[{node_id:g.c.node_id,route:'local'},...(g.c.native_nodes||[])];
 if(name==='new4_node_list'){
  let observed=[],discovery_error=null;
  try{const r=await bounded(process.platform==='win32'?'C:/Program Files/Tailscale/tailscale.exe':'tailscale',['status','--json'],{timeout:4000});if(r.exit_code!==0)throw Error('tailscale_status_failed');const t=JSON.parse(r.stdout);observed=[t.Self,...Object.values(t.Peer||{})].filter(Boolean).map(p=>({hostname:p.HostName,addresses:p.TailscaleIPs,online:p.Online===true,configured:nodes.some(n=>n.node_id===p.HostName||n.address&&p.TailscaleIPs?.includes(n.address))}));}catch(e){discovery_error=e.code||e.message}
  return {ok:true,data:{nodes,observed,discovery_error,observed_at:new Date().toISOString(),discovery:'configured execution targets plus live Tailscale inventory; availability requires node_status'},receipt:await g.receipt({phase:'read',operation:name,ok:true})};
 }
 const n=nodes.find(x=>x.node_id===args.node_id);if(!n)error('unknown_node','Node is not registered');
 if(n.route==='probe-only'&&name==='new4_node_status'){
  const tcp_reachable=await new Promise(resolve=>{const s=net.createConnection({host:n.address,port:n.port||22});s.setTimeout(4000);const done=v=>{s.destroy();resolve(v)};s.once('connect',()=>done(true));s.once('timeout',()=>done(false));s.once('error',()=>done(false));});
  return {ok:true,data:{node_id:n.node_id,connected:false,tcp_reachable,capabilities:[],blocker:n.blocker||'Authenticated route unavailable',observed_at:new Date().toISOString()},receipt:await g.receipt({phase:'read',operation:name,ok:true,node_target:n.node_id,tcp_reachable})};
 }
 // H3 — verify credential grants target peer before SSH forwarding.
 if(n.route!=='local'){if(context.ctx?.cred&&!nodeAllowed(context.ctx.cred,n.node_id))error('capability_denied','Credential does not grant access to this node',403);return peer(g,n,name,args);}
 if(driverNames.includes(name)){
  const backend=name==='new4_xdotool'?'xdotool':'ydotool';
  const {surface}=g.surface(args.uri);
  if(args.action==='status'){
   const compatible=process.platform==='linux'&&surface.backend===(backend==='xdotool'?'x11':'wayland');
   const env=process.platform==='linux'?await context.linuxEnv(surface):process.env;
   let version=null,utility_present=false,diagnostic=null;
   if(process.platform==='linux')try{const r=await bounded(backend,[backend==='xdotool'?'--version':'--help'],{env,timeout:3000,limit:8192});utility_present=r.exit_code===0;version=(r.stdout||r.stderr).trim().slice(0,400)}catch(e){diagnostic=e.code||e.name}
   const socket=backend==='ydotool'?(env.YDOTOOL_SOCKET||path.join(env.XDG_RUNTIME_DIR||'/run/user/'+os.userInfo().uid,'.ydotool_socket')):null;
   let socket_present=false;if(socket)try{socket_present=(await fs.stat(socket)).isSocket()}catch{}
   let pointer=null;if(compatible&&utility_present&&backend==='xdotool')try{const r=await bounded('xdotool',['getmouselocation','--shell'],{env,timeout:3000,limit:4096});if(r.exit_code===0){const fields=Object.fromEntries(r.stdout.trim().split('\n').map(x=>x.split('=')));pointer={x:Number(fields.X),y:Number(fields.Y)}}else diagnostic='X11 session query failed'}catch(e){diagnostic=e.code||e.name}
   const data={node_id:g.c.node_id,uri:args.uri,driver:backend,utility_present,version_or_usage:version,configured_surface_backend:surface.backend,native_input_compatible:compatible,ready:compatible&&utility_present&&(backend==='xdotool'?pointer!==null:socket_present),daemon_socket:socket,socket_present:backend==='ydotool'?socket_present:null,pointer,diagnostic,verification:backend==='xdotool'&&pointer?'live X11 pointer query':'readiness inventory only; input requires a separate fenced acceptance test',observed_at:new Date().toISOString()};
   return {ok:true,data,receipt:await g.receipt({phase:'read',operation:name,ok:true,driver:backend,uri:args.uri})};
  }
  // L2 — propagate caller ctx through internal wrapper dispatch so authorize() runs on underlying effects.
  if(args.action==='pointer')return g.execute('new4_pointer',{uri:args.uri,input_backend:backend},principal,context.ctx??null);
  for(const field of ['sight_id','lease_id','operation_id'])if(typeof args[field]!=='string'||!args[field])error('input_fence_required','Input requires a fresh sight_id, lease_id and unique operation_id');
  const a={...args,input_backend:backend};delete a.node_id;
  const result=await g.execute('new4_input',a,principal,context.ctx??null);return {...result,data:{...result.data,selected_driver:backend}};
 }
 if(name==='new4_node_status')return {ok:true,data:{node_id:g.c.node_id,connected:true,runtime:g.c.runtime,platform:process.platform,hostname:os.hostname(),observed_at:new Date().toISOString(),capabilities:[...nativeTools.map(t=>t.name),'new4_capture','new4_lease','new4_input'],surfaces:g.c.surfaces.map(s=>({id:s.id,input_enabled:s.input_enabled,backend:s.backend}))},receipt:await g.receipt({phase:'read',operation:name,ok:true})};
 if(name==='new4_screen_capture')return g.execute('new4_capture',{uri:args.uri},principal,context.ctx??null);
 if(name==='new4_input_mouse'||name==='new4_input_keyboard'){
  const a={...args};delete a.node_id;
  if(name==='new4_input_mouse'&&a.action==='click'&&a.button==='middle')error('unsupported_button','Middle click not configured');
  return g.execute('new4_input',a,principal,context.ctx??null);
 }
 const state=path.join(g.state,'native');await fs.mkdir(state,{recursive:true,mode:0o700});
 if(name==='new4_operation_receipt'){
  if(!safeId(args.operation_id))error('operation_id','Invalid operation identifier');
  let result;
  try{result=JSON.parse(await fs.readFile(path.join(state,args.operation_id+'.json'),'utf8'))}catch(e){if(e.code!=='ENOENT')throw e;const rows=(await fs.readFile(path.join(g.state,'receipts.jsonl'),'utf8')).trim().split('\n').filter(Boolean).map(JSON.parse).filter(r=>r.operation_id===args.operation_id);if(!rows.length)error('receipt_missing','Operation receipt not found');const intent=rows.find(r=>r.phase==='intent'),end=rows.findLast(r=>r.phase==='result');result={phase:end?'result':'unknown',principal:intent?.principal??rows.find(r=>r.principal)?.principal??null,intent,result:end?.result,receipts:rows,started_at:intent?.at,finished_at:end?.at};}
  // M2 — forbid non-owner principals from reading another principal's operation result/receipts.
  const owner=result.principal??result.intent?.principal??null;
  if(principal!=='owner-local'&&owner!==principal)error('capability_denied','Operation receipt belongs to another principal',403);
  return {ok:true,data:result,receipt:await g.receipt({phase:'read',operation:name,ok:true,operation_ref:args.operation_id})};
 }
 const write=nativeTools.find(t=>t.name===name).annotations.readOnlyHint===false;
 const id=args.operation_id;let fingerprint,receiptFile,intent;
 if(write){
  if(!safeId(id))error('operation_id','Use a unique 8..100 character operation identifier');
  fingerprint=digest({name,args,principal});receiptFile=path.join(state,id+'.json');
  try{const old=JSON.parse(await fs.readFile(receiptFile,'utf8'));if(old.fingerprint!==fingerprint)error('id_conflict','Identifier already used with other arguments');if(old.phase!=='result')error('outcome_unknown','Prior intent has no result; inspect before another operation');return {...old.result,replayed:true}}catch(e){if(e.code!=='ENOENT')throw e}
  intent=await g.receipt({phase:'intent',operation:name,operation_id:id,fingerprint,principal});
  await atomic(receiptFile,{phase:'intent',operation:name,principal,fingerprint,intent});
 }
 const started_at=new Date().toISOString();let data;
 try{
  if(name==='new4_shell_exec'){
   const win=process.platform==='win32';data=await bounded(win?'powershell.exe':'/bin/bash',win?['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(HERE,'windows-shell.ps1')]:['-lc',args.command],{input:win?args.command:undefined,timeout:args.timeout_ms||10000,cwd:g.c.file_roots.work,env:childEnv()});
  }else if(name==='new4_file_read'){
   const file=await scoped(g,args.uri);const s=await fs.stat(file);if(!s.isFile()||s.size>1048576)error('file_limit','Expected a file at most 1 MiB');const content=await fs.readFile(file,'utf8');data={uri:args.uri,content,bytes:s.size,sha256:digest(content)};
  }else if(name==='new4_file_write'){
   const file=await scoped(g,args.uri,true);if(Buffer.byteLength(args.content)>32768)error('file_limit','Content exceeds 32 KiB');let backup=null;
   try{const s=await fs.stat(file);if(!s.isFile())error('path_denied','Target is not a regular file');backup=path.join(state,'backup-'+id);await fs.copyFile(file,backup)}catch(e){if(e.code!=='ENOENT')throw e}
   const temp=file+'.'+crypto.randomUUID()+'.tmp';await fs.writeFile(temp,args.content,{mode:0o600});await fs.rename(temp,file);const content=await fs.readFile(file,'utf8');data={uri:args.uri,bytes:Buffer.byteLength(content),sha256:digest(content),verified:content===args.content,backup};
  }else if(name==='new4_process_list'){
   const win=process.platform==='win32';const r=await bounded(win?'powershell.exe':'ps',win?['-NoProfile','-NonInteractive','-Command','Get-Process | Select-Object Id,ProcessName | ConvertTo-Json -Compress']:['-eo','pid=,comm='],{timeout:10000});data={...r,managed:[...(g.nativeProcesses?.entries()||[])].map(([process_id,p])=>({process_id,pid:p.pid,running:p.child.exitCode===null&&p.child.signalCode===null}))};
  }else if(name==='new4_process_start'){
   if(args.args&&(!Array.isArray(args.args)||args.args.length>100||args.args.some(a=>typeof a!=='string'||a.length>4096)))error('arguments','Invalid process arguments');
   const child=spawn(args.executable,args.args||[],{cwd:g.c.file_roots.work,env:childEnv(),windowsHide:true,detached:process.platform!=='win32',stdio:['ignore','pipe','pipe']});
   await new Promise((resolve,reject)=>{child.once('spawn',resolve);child.once('error',reject)});
   const process_id=crypto.randomUUID();g.nativeProcesses??=new Map();g.nativeProcesses.set(process_id,{pid:child.pid,child});
   let bytes=0;for(const s of [child.stdout,child.stderr])s.on('data',b=>{bytes+=b.length;if(bytes>1048576)void terminate(child)});
   child.on('error',()=>{});data={process_id,pid:child.pid,started:true,ownership:'this gateway instance only',output_policy:'discarded; terminate at 1 MiB'};
  }else if(name==='new4_process_stop'){
   const p=g.nativeProcesses?.get(args.process_id);if(!p)error('process_denied','Process was not started by this gateway instance');await terminate(p.child);
   await Promise.race([new Promise(resolve=>{if(p.child.exitCode!==null||p.child.signalCode!==null)resolve();else p.child.once('close',resolve)}),new Promise((_,reject)=>{const t=setTimeout(()=>reject(Object.assign(new Error('Process termination not confirmed'),{code:'stop_timeout'})),4000);t.unref()})]);
   data={process_id:args.process_id,pid:p.pid,stopped:p.child.exitCode!==null||p.child.signalCode!==null};g.nativeProcesses.delete(args.process_id);
  }else error('unknown_tool','Unknown native operation');
  const finished_at=new Date().toISOString();const receipt=await g.receipt({phase:write?'result':'read',operation:name,...(write?{operation_id:id,fingerprint}:{}),ok:true,started_at,finished_at,...(name==='new4_shell_exec'?{command_sha256:digest(args.command)}:{}),verification:name==='new4_shell_exec'?{exit_code:data.exit_code,timed_out:data.timed_out,output_limited:data.output_limited,stdout_sha256:digest(data.stdout),stderr_sha256:digest(data.stderr)}:{result_sha256:digest(data)}});
  const result={ok:true,data:{...data,started_at,finished_at},receipt};
  // M1 — never persist raw shell stdout/stderr to the disk replay file; store digests + metadata only.
  const storedResult=name==='new4_shell_exec'?{...result,data:{exit_code:data.exit_code,timed_out:data.timed_out,output_limited:data.output_limited,started_at,finished_at,stdout_sha256:digest(data.stdout),stderr_sha256:digest(data.stderr),output_omitted_at_rest:true}}:result;
  if(write)await atomic(receiptFile,{phase:'result',operation:name,principal,fingerprint,intent,result:storedResult});return result;
 }catch(e){if(write){const receipt=await g.receipt({phase:'result',operation:name,operation_id:id,fingerprint,ok:false,error:e.code||e.name,started_at,finished_at:new Date().toISOString()});await atomic(receiptFile,{phase:'result',operation:name,principal,fingerprint,intent,result:{ok:false,error:e.code||e.name,message:(e.syscall||e.path)?(e.code||e.name):e.message,receipt}})}throw e}
}
