import {createPrivateKey,createPublicKey,sign,randomBytes,createHash} from 'node:crypto';
import {raw,b58,SYSTEM,MAGIC} from '../src/chain.mjs';
export const SPACE=1152;
export const COMPUTE='ComputeBudget111111111111111111111111111111';
export const u64=n=>{const b=Buffer.alloc(8);b.writeBigUInt64LE(BigInt(n));return b;};
export const sha=(...items)=>createHash('sha256').update(Buffer.concat(items)).digest();
export const meta=(id,signer=false,writable=false)=>({id,signer,writable});
export const ix=(program,accounts,data)=>({program,accounts,data:Buffer.from(data)});
export function keypair(secret=randomBytes(32)){
  const bytes=Buffer.from(secret);if(bytes.length!==32&&bytes.length!==64)throw Error('Invalid test keypair');
  const key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),bytes.subarray(0,32)]),format:'der',type:'pkcs8'});
  const pub=createPublicKey(key).export({format:'der',type:'spki'}).subarray(-32);
  if(bytes.length===64&&!bytes.subarray(32).equals(pub))throw Error('Keypair public key mismatch');
  return {id:b58(pub),key,secret:Buffer.concat([bytes.subarray(0,32),pub])};
}
function short(n){if(!Number.isSafeInteger(n)||n<0||n>65535)throw Error('Invalid compact length');const a=[];do{let v=n&127;n>>>=7;a.push(n?v|128:v);}while(n);return Buffer.from(a);}
export function transaction(instructions,payer,others,blockhash){
  const keys=new Map();function add(k){const old=keys.get(k.id);if(old){old.signer||=k.signer;old.writable||=k.writable;}else keys.set(k.id,{...k});}
  add(meta(payer.id,true,true));
  for(const ins of instructions){for(const k of ins.accounts)add(k);add(meta(ins.program));}
  const rank=k=>(k.signer?0:2)+(k.writable?0:1);
  const entries=[...keys.values()].sort((a,b)=>rank(a)-rank(b));
  if(entries.length>255)throw Error('Too many transaction accounts');
  const index=id=>entries.findIndex(k=>k.id===id),required=entries.filter(k=>k.signer),priv=new Map([payer,...others].map(k=>[k.id,k.key]));
  const msg=Buffer.concat([Buffer.from([required.length,required.filter(k=>!k.writable).length,entries.filter(k=>!k.signer&&!k.writable).length]),short(entries.length),...entries.map(k=>raw(k.id)),raw(blockhash),short(instructions.length),...instructions.flatMap(i=>[Buffer.from([index(i.program)]),short(i.accounts.length),Buffer.from(i.accounts.map(k=>index(k.id))),short(i.data.length),i.data])]);
  const signatures=required.map(k=>{if(!priv.has(k.id))throw Error('Missing outer signer');return sign(null,msg,priv.get(k.id));});
  const wire=Buffer.concat([short(signatures.length),...signatures,msg]);
  if(wire.length>1232)throw Error('Legacy transaction exceeds packet limit: '+wire.length);
  return {wire,signature:b58(signatures[0])};
}
export function createState(program,payer,state,rent,app){
  const data=Buffer.concat([Buffer.alloc(4),u64(rent),u64(SPACE),raw(program)]);
  return [ix(SYSTEM,[meta(payer,true,true),meta(state,true,true)],data),
    ix(program,[meta(state,true,true),meta(payer,true)],Buffer.concat([Buffer.from([0]),app]))];
}
export function compute(){const b=Buffer.alloc(5);b[0]=2;b.writeUInt32LE(550000,1);return ix(COMPUTE,[],b);}
export function parseState(bytes){
  if(bytes.length!==SPACE||!bytes.subarray(0,8).equals(MAGIC)||![0,1,2].includes(bytes[8]))throw Error('Invalid fixture state');
  return {mode:bytes[8],authority:b58(bytes.subarray(9,41)),application:bytes.subarray(41,73).toString('hex'),
    value:bytes.readBigUInt64LE(73).toString(),nonce:bytes.readBigUInt64LE(81).toString(),candidate:bytes.subarray(96,128).toString('hex')};
}
export function authorization(program,state,snapshot,op,expiry){
  const prefix=Buffer.concat([Buffer.from([op]),u64(snapshot.nonce),u64(expiry)]);
  const digest=sha(Buffer.from('AUTHSHIFT/Falcon/v1'),raw(program),raw(state),Buffer.from(snapshot.application,'hex'),Buffer.from(snapshot.candidate,'hex'),u64(snapshot.value),prefix);
  return {digest,prefix};
}
