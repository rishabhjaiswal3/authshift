import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {rpc,raw,b58,GENESIS,SYSTEM,LOADER} from './chain.mjs';
import {COMPUTE,parseState,SPACE} from '../operator/wire.mjs';
const alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function instructionBytes(s){
  if(typeof s!=='string'||s.length>1800)throw Error('Invalid instruction data');
  let n=0n;for(const c of s){const v=alphabet.indexOf(c);if(v<0)throw Error('Bad instruction encoding');n=n*58n+BigInt(v);}
  let h=n.toString(16);if(h.length%2)h='0'+h;
  return Buffer.concat([Buffer.alloc(s.match(/^1*/)[0].length),n?Buffer.from(h,'hex'):Buffer.alloc(0)]);
}
export async function verifyChain(report,call=rpc,expectedProgram=process.env.FIXTURE_PROGRAM){
  const require=(ok,msg)=>{if(!ok)throw Error(msg);};
  const {program,state,legacy,application,candidate}=report;
  require(expectedProgram && program===expectedProgram,'Configure the independently expected fixture program');
  [program,state,legacy].forEach(x=>raw(x));
  require(new Set([program,state,legacy]).size===3,'Duplicate identity');
  require(report.schema==='authshift/chain-v1' && /^[a-f0-9]{64}$/.test(application) && /^[a-f0-9]{64}$/.test(candidate),'Invalid schema');
  const genesis=await call('getGenesisHash');
  require(genesis===report.genesis && (genesis===GENESIS || genesis===process.env.AUTHSHIFT_VALIDATOR_GENESIS),'Cluster mismatch');
  const names=['initialize','register','handover','legacy-rejected','pq-operation','replay-rejected'];
  require(report.steps?.length===6 && new Set(report.steps.map(x=>x.signature)).size===6,'Six distinct receipts required');
  const receipts=[];let last=-1,pqData;
  for(const [i,name] of names.entries()){
    const entry=report.steps[i];require(entry.name===name,'Unexpected step order');raw(entry.signature,64);
    const tx=await call('getTransaction',[entry.signature,{encoding:'json',commitment:'finalized',maxSupportedTransactionVersion:0}]);
    require(tx?.meta && tx.transaction.signatures[0]===entry.signature && tx.slot>=last,'Missing finalized transaction or unexpected order');
    last=tx.slot;
    const msg=tx.transaction.message,keys=msg.accountKeys,ins=msg.instructions;
    const error=i===3?{InstructionError:[0,{Custom:6001}]}:i===5?{InstructionError:[1,{Custom:6003}]}:null;
    require(JSON.stringify(tx.meta.err)===JSON.stringify(error),'Unexpected chain outcome');
    require(keys[0]===legacy && (msg.header.numRequiredSignatures===(i===0?2:1)),'Unexpected outer signers');
    require(ins.length===(i===3?1:2),'Unexpected transaction shape');
    const op=ins.at(-1),data=instructionBytes(op.data),accounts=op.accounts.map(j=>keys[j]);
    const expectAccounts=i<4?[state,legacy]:[state];
    require(keys[op.programIdIndex]===program && JSON.stringify(accounts)===JSON.stringify(expectAccounts),'Wrong program or authority');
    require(data[0]===[0,1,2,3,4,4][i] && data.length===[33,898,683,1,683,683][i],'Wrong fixture instruction');
    if(i===0){
      const create=ins[0],alloc=instructionBytes(create.data);
      require(keys[1]===state && keys[create.programIdIndex]===SYSTEM && JSON.stringify(create.accounts.map(j=>keys[j]))===JSON.stringify([legacy,state]) &&
        alloc.length===52 && alloc.readUInt32LE(0)===0 && alloc.readBigUInt64LE(12)===BigInt(SPACE) && b58(alloc.subarray(20))===program && data.subarray(1).toString('hex')===application,'Fixture initialization mismatch');
    }else if(i!==3){
      const pre=ins[0],budget=instructionBytes(pre.data);
      require(keys[pre.programIdIndex]===COMPUTE && pre.accounts.length===0 && budget.length===5 && budget[0]===2,'Unexpected pre-instruction');
    }
    if(i===1)require(createHash('sha256').update(data.subarray(1)).digest('hex')===candidate,'Registered key differs');
    if(i===2 || i===4)require(data.readBigUInt64LE(1)===BigInt(i===2?1:2),'Unexpected authorization sequence');
    if(i===4)pqData=data;
    if(i===5)require(data.equals(pqData),'Replay evidence refers to a different authorization');
    receipts.push({name,signature:entry.signature,slot:tx.slot,outcome:error?'rejected':'accepted',computeUnits:tx.meta.computeUnitsConsumed??null});
  }
  const result=await call('getAccountInfo',[state,{encoding:'base64',commitment:'finalized',minContextSlot:last}]);
  require(result.value?.owner===program,'Unexpected fixture owner');
  const current=parseState(Buffer.from(result.value.data[0],'base64'));
  require(current.mode===1 && current.application===application && current.authority===b58(Buffer.from(candidate,'hex')) &&
    current.candidate===candidate && current.value==='43' && current.nonce==='3','Final state differs from the documented run');
  const deployed=await call('getAccountInfo',[program,{encoding:'base64',commitment:'finalized',minContextSlot:last}]);
  const pb=Buffer.from(deployed.value?.data?.[0]||'','base64');
  require(deployed.value?.executable && deployed.value.owner===LOADER && pb.length===36 && pb.readUInt32LE(0)===2,'Unsupported fixture loader');
  const programData=b58(pb.subarray(4));
  const binary=await call('getAccountInfo',[programData,{encoding:'base64',commitment:'finalized',minContextSlot:last}]);
  const bytes=Buffer.from(binary.value?.data?.[0]||'','base64');
  require(binary.value?.owner===LOADER && bytes.length>45 && bytes.readUInt32LE(0)===3 && bytes[12]<=1,'Invalid ProgramData');
  require(bytes.readBigUInt64LE(4)<BigInt(receipts[0].slot),'Program changed during or after this run; review historic bytecode');
  let buildMatches=null;
  if(process.env.FIXTURE_ELF){
    const elf=await readFile(process.env.FIXTURE_ELF),deployedBytes=bytes.subarray(45);
    require(elf.length>=4 && elf.subarray(0,4).equals(Buffer.from([127,69,76,70])) &&
      deployedBytes.length>=elf.length && deployedBytes.subarray(0,elf.length).equals(elf) &&
      deployedBytes.subarray(elf.length).every(byte=>byte===0),'Build bytes differ from the deployed program');
    buildMatches=true;
  }
  return {buildMatches,mode:genesis===GENESIS?'devnet':'validator',genesis,program,state,current,receipts,programData,
    deployedBytesSha256:createHash('sha256').update(bytes.subarray(45)).digest('hex'),
    upgradeAuthority:bytes[12]?b58(bytes.subarray(13,45)):null,scope:'RPC-confirmed fixture behavior; code identity requires independent comparison to the deployment build.'};
}
