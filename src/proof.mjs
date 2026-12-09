import {createHash,createPublicKey,generateKeyPairSync,randomBytes,sign,verify} from 'node:crypto';
const domain=Buffer.from('AUTHSHIFT/local-rehearsal/v1\0');
const hex=b=>Buffer.from(b).toString('hex');
const hash=b=>createHash('sha256').update(b).digest();
const spki=key=>key.export({format:'der',type:'spki'}).toString('base64');
function decodeHex(s,len){if(typeof s!=='string'||s.length!==len*2||!/^[a-f0-9]+$/.test(s))throw Error('Invalid fixed-length field');return Buffer.from(s,'hex');}
function exact(obj,fields){if(!obj||Object.keys(obj).sort().join('|')!==fields.split(' ').sort().join('|'))throw Error('Unexpected proof fields');}
function decode64(s,max){if(typeof s!=='string'||s.length>max*2||!s.length)throw Error('Invalid binary field');const b=Buffer.from(s,'base64');if(b.length>max||b.toString('base64')!==s)throw Error('Noncanonical base64');return b;}
function counter(n){if(!Number.isSafeInteger(n)||n<0)throw Error('Invalid counter');const b=Buffer.alloc(8);b.writeBigUInt64LE(BigInt(n));return b;}
function readKey(s,kind){const key=createPublicKey({key:decode64(s,2048),format:'der',type:'spki'});if(key.asymmetricKeyType!==kind)throw Error('Unexpected signature algorithm');return key;}
function message(r,role,nonce){
  return Buffer.concat([domain,decodeHex(r.session,32),decodeHex(r.application,32),
    hash(decode64(r.legacy,128)),hash(decode64(r.destination,2048)),counter(r.initialCounter),
    Buffer.from([role]),counter(nonce)]);
}
const signed=(key,bytes)=>sign(null,bytes,key).toString('base64');
export function localRun(){
  const start=performance.now(),old=generateKeyPairSync('ed25519'),pq=generateKeyPairSync('ml-dsa-44');
  const r={schema:'authshift/local-v1',network:'local',session:hex(randomBytes(32)),application:hex(randomBytes(32)),
    legacy:spki(old.publicKey),destination:spki(pq.publicKey),initialCounter:42,
    oldApproval:'',destinationApproval:'',legacyAttempt:'',pqOperation:''};
  r.oldApproval=signed(old.privateKey,message(r,1,0));
  r.destinationApproval=signed(pq.privateKey,message(r,2,0));
  r.legacyAttempt=signed(old.privateKey,message(r,3,1));
  r.pqOperation=signed(pq.privateKey,message(r,3,1));
  return {proof:r,result:verifyLocal(r),elapsedMs:Math.round((performance.now()-start)*100)/100};
}
export function verifyLocal(r){
  exact(r,'schema network session application legacy destination initialCounter oldApproval destinationApproval legacyAttempt pqOperation');
  if(r.schema!=='authshift/local-v1'||r.network!=='local'||r.initialCounter>=Number.MAX_SAFE_INTEGER)throw Error('Unsupported proof');
  const legacy=readKey(r.legacy,'ed25519'),pq=readKey(r.destination,'ml-dsa-44');
  function validate(key,role,nonce,sig){return verify(null,message(r,role,nonce),key,decode64(sig,2500));}
  if(!validate(legacy,1,0,r.oldApproval)||!validate(pq,2,0,r.destinationApproval))throw Error('Handover signatures invalid');
  let owner=legacy,sequence=0,value=r.initialCounter;
  const initialValue=value;
  owner=pq;sequence++;
  function apply(key,nonce,sig){
    if(nonce!==sequence)return 'stale nonce';
    if(!validate(key,3,nonce,sig))throw Error('Invalid operation signature');
    if(key!==owner)return 'legacy authority rejected';
    value++;sequence++;return 'accepted';
  }
  const rejected=apply(legacy,1,r.legacyAttempt);
  if(rejected!=='legacy authority rejected'||value!==initialValue)throw Error('Legacy rejection invariant failed');
  if(apply(pq,1,r.pqOperation)!=='accepted'||apply(pq,1,r.pqOperation)!=='stale nonce')throw Error('Continuity invariant failed');
  return {mode:'local',scheme:'ML-DSA-44',application:r.application,before:initialValue,atHandover:initialValue,after:value,
    checks:['Legacy owner approved','Destination proved control','Application value preserved','Legacy operation rejected','PQ operation accepted','Replay rejected']};
}
