import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
/* v1 (legacy trusted_clients): METHOD, path, sha256(body), time, nonce. v2 (B3) adds the gateway's audience
 * (node_id) and realm and the header X-New4-Sig-Ver: 2. A URL with a query or fragment is refused: no tokens in URLs. */
export function signedHeaders(method,url,raw,key,keyId,{audience,realm}={}){
 const u=new URL(url);if(u.search||u.hash||String(url).includes('?')||String(url).includes('#'))throw Error('query_not_allowed: signed URLs carry no query or fragment');
 const time=String(Date.now()),nonce=crypto.randomBytes(24).toString('base64url');
 const digest=crypto.createHash('sha256').update(raw).digest('hex');
 const v2=audience!==undefined&&realm!==undefined;
 const parts=[method,u.pathname,digest,time,nonce,...(v2?[audience,realm]:[])];
 const sig=crypto.sign(null,Buffer.from(parts.join('\n')),key).toString('base64url');
 return {'Content-Type':'application/json','X-New4-Key':keyId,'X-New4-Time':time,'X-New4-Nonce':nonce,'X-New4-Signature':sig,...(v2?{'X-New4-Sig-Ver':'2'}:{})};
}
/* Reads the sidecar <keyfile>.json ({cred_id,audience,realm,base}) when it exists, else NEW4_CLIENT_ID, NEW4_AUDIENCE, NEW4_REALM. */
export async function sidecar(keyFile){
 let s={};try{s=JSON.parse(await fs.readFile(keyFile+'.json','utf8'))}catch(e){if(e.code!=='ENOENT')throw Error('sidecar_unreadable')}
 return {cred_id:s.cred_id||process.env.NEW4_CLIENT_ID,audience:s.audience??process.env.NEW4_AUDIENCE,realm:s.realm??process.env.NEW4_REALM,base:s.base};
}
export async function call(base,keyFile,keyId,name,args={}){
 const side=await sidecar(keyFile);base=base||side.base;keyId=keyId||side.cred_id;
 const url=new URL('/v1/call',base).href,raw=JSON.stringify({name,arguments:args});
 const key=await fs.readFile(keyFile,'utf8');
 const r=await fetch(url,{method:'POST',headers:signedHeaders('POST',url,raw,key,keyId,{audience:side.audience,realm:side.realm}),body:raw,signal:AbortSignal.timeout(65000)});
 const result=await r.json();if(!r.ok)throw Error(JSON.stringify({status:r.status,...result}));return result;
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===path.resolve(process.argv[1])){
 try{console.log(JSON.stringify(await call(process.argv[2]||undefined,process.env.NEW4_SIGNING_KEY_FILE,undefined,process.argv[3]||'new4_node',JSON.parse(process.argv[4]||'{}')),null,2))}catch(e){console.error(e.message);process.exitCode=1}
}
