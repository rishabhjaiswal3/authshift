// Synthetic RPC records test the independently replayed evidence filter. Never publish these as transactions.
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {b58,raw,GENESIS,LOADER,SYSTEM} from '../src/chain.mjs';
import {verifyChain} from '../src/chain-proof.mjs';
import {keypair,createState,ix,meta,compute,SPACE,sha} from '../operator/wire.mjs';
function sample(){
  const program=keypair().id,state=keypair().id,legacy=keypair().id,pd=keypair().id,app=randomBytes(32),pub=randomBytes(897);
  const candidate=sha(pub),hand=Buffer.alloc(683),op=Buffer.alloc(683);
  hand[0]=2;hand.writeBigUInt64LE(1n,1);op[0]=4;op.writeBigUInt64LE(2n,1);
  const s=meta(state,false,true),old=meta(legacy,true),fn=(acc,bytes)=>ix(program,acc,bytes);
  const sequences=[createState(program,legacy,state,1000,app),[compute(),fn([s,old],Buffer.concat([Buffer.from([1]),pub]))],
    [compute(),fn([s,old],hand)],[fn([s,old],[3])],[compute(),fn([s],op)],[compute(),fn([s],op)]];
  const txs=[],names=['initialize','register','handover','legacy-rejected','pq-operation','replay-rejected'];
  const steps=sequences.map((ins,i)=>{
    const signature=b58(randomBytes(64)),accountKeys=[...new Set([legacy,state,...ins.flatMap(x=>[x.program,...x.accounts.map(a=>a.id)])])];
    const instructions=ins.map(x=>({programIdIndex:accountKeys.indexOf(x.program),accounts:x.accounts.map(a=>accountKeys.indexOf(a.id)),data:b58(x.data)}));
    txs.push({slot:10+i,meta:{err:i===3?{InstructionError:[0,{Custom:6001}]}:i===5?{InstructionError:[1,{Custom:6003}]}:null,computeUnitsConsumed:100},
      transaction:{signatures:[signature],message:{header:{numRequiredSignatures:i===0?2:1},accountKeys,instructions}}});
    return {name:names[i],signature};
  });
  const stateBytes=Buffer.alloc(SPACE);stateBytes.write('ASCTRL01');stateBytes[8]=1;candidate.copy(stateBytes,9);app.copy(stateBytes,41);stateBytes.writeBigUInt64LE(43n,73);stateBytes.writeBigUInt64LE(3n,81);candidate.copy(stateBytes,96);
  const bin=Buffer.alloc(49);bin[0]=3;bin.writeBigUInt64LE(8n,4);const programBytes=Buffer.concat([Buffer.from([2,0,0,0]),raw(pd)]);
  const call=async(method,args)=>{
    if(method==='getGenesisHash')return GENESIS;
    if(method==='getTransaction')return txs[steps.findIndex(x=>x.signature===args[0])];
    const id=args[0];return {context:{slot:25},value:{owner:id===state?program:LOADER,executable:id===program,data:[(id===state?stateBytes:id===pd?bin:programBytes).toString('base64'),'base64']}};
  };
  const report={schema:'authshift/chain-v1',program,state,legacy,genesis:GENESIS,application:app.toString('hex'),candidate:candidate.toString('hex'),steps};
  return {report,call,program,txs,bin,stateBytes};
}
test('accepted modeled RPC history with complete independently inspected instructions',async()=>{
  const {report,call,program}=sample();const x=await verifyChain(report,call,program);assert.equal(x.receipts.length,6);assert.equal(x.current.value,'43');assert.equal(x.upgradeAuthority,null);
});
for(const [label,edit] of [
  ['ordinary RPC failure instead of legacy rejection',x=>{x.txs[3].meta.err='BlockhashNotFound';}],
  ['unexpected program',x=>{x.txs[2].transaction.message.instructions.at(-1).programIdIndex=0;}],
  ['mismatched target',x=>{x.txs[4].transaction.message.instructions.at(-1).accounts=[0];}],
  ['wrong registered public key',x=>{x.report.candidate='14'.repeat(32);}],
  ['observed value changed',x=>{x.stateBytes[73]=100;}],
  ['program was upgraded after the run',x=>{x.bin.writeBigUInt64LE(13n,4);}],
  ['unrelated replay failure',x=>{const a=x.txs[5].transaction.message.instructions.at(-1);const b=Buffer.alloc(683);b[0]=4;b[2]=1;a.data=b58(b);}],
  ['extra instruction',x=>{x.txs[4].transaction.message.instructions.unshift({});}]
]) test(label,async()=>{const x=sample();edit(x);await assert.rejects(verifyChain(x.report,x.call,x.program));});
