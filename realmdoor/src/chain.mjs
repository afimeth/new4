/** Shared primitives for the gateway and the credential store: hashing, the receipt-style hash chain, errors, atomic writes. */
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
export const json=x=>JSON.stringify(x);
export const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
export class GateError extends Error { constructor(code,message,status=400){super(message);this.code=code;this.status=status;} }
export const fail=(code,message,status)=>{throw new GateError(code,message,status)};
/* Returns null when every row parses, links to the previous hash and hashes to its own hash; else {row, reason}. */
export function verifyLines(lines){let prev='0'.repeat(64),seq=0;for(let i=0;i<lines.length;i++){let row;try{row=JSON.parse(lines[i])}catch{return {row:i+1,reason:'malformed_row'}}if(!row||typeof row!=='object'||Array.isArray(row))return {row:i+1,reason:'malformed_row'};const {hash:h,...rest}=row;if(rest.previous!==prev)return {row:i+1,reason:'previous_mismatch'};if(rest.seq!==seq+1)return {row:i+1,reason:'seq_gap'};if(hash(json(rest))!==h)return {row:i+1,reason:'row_hash_mismatch'};prev=h;seq=rest.seq}return null}
export async function atomic(file,value,mode=0o600){await fsp.mkdir(path.dirname(file),{recursive:true,mode:0o700});const t=file+'.'+crypto.randomUUID()+'.tmp';await fsp.writeFile(t,typeof value==='string'?value:json(value),{mode});await fsp.rename(t,file);}
