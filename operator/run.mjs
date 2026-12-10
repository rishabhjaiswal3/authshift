// A new run owns one new, valueless fixture account. This command never accepts an existing target.
import {readFile,writeFile,mkdir,rename} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {rpc,raw,GENESIS,b58,scan} from '../src/chain.mjs';
import {keypair,transaction,ix,meta,compute,createState,SPACE,parseState,authorization,sha} from './wire.mjs';
const wait=ms=>new Promise(r=>setTimeout(r,ms));
export async function target(url){
  const host=new URL(url).hostname;
  const genesis=await rpc('getGenesisHash',[],url);
  const isLocal=['localhost','127.0.0.1','[::1]'].includes(host);
  if(genesis!==GENESIS && !(isLocal && genesis===process.env.AUTHSHIFT_VALIDATOR_GENESIS))throw Error('Cluster must be Devnet or a pinned local validator');
  return {genesis,network:genesis===GENESIS?'devnet':'validator'};
}
export async function run(program,payerFile,dir){
  raw(program);const url=process.env.SOLANA_RPC||'https://api.devnet.solana.com';
  const cluster=await target(url);
  const call=(m,p)=>rpc(m,p,url);
  const installed=(await call('getAccountInfo',[program,{encoding:'base64',commitment:'finalized'}])).value;
  if(!installed?.executable)throw Error('Deploy the fixture program first');
  const payer=keypair(JSON.parse(await readFile(payerFile,'utf8'))),account=keypair();
  await mkdir(dir,{mode:0o700}); // exclusive. Preserve old runs and their pending submissions.
  const falconFile=path.join(dir,'falcon.private.json'), signer=fileURLToPath(new URL('./falcon.py',import.meta.url));
  function falcon(op,input){return Buffer.from(execFileSync(process.env.PYTHON||'python3',[signer,op,falconFile,...(input?[input.toString('hex')]:[])],{encoding:'utf8'}).trim(),'base64');}
  const pk=falcon('create');
  if(pk.length!==897)throw Error('Wrong Falcon key size');
  const app=randomBytes(32),journal={schema:'authshift/chain-v1',...cluster,program,state:account.id,legacy:payer.id,
    application:app.toString('hex'),candidate:sha(pk).toString('hex'),steps:[],snapshots:[]};
  async function save(){const out=path.join(dir,'proof.json');await writeFile(out+'.tmp',JSON.stringify(journal,null,2)+'\n',{mode:0o600});await rename(out+'.tmp',out);}
  async function snapshot(name){
    const {context,value}=await call('getAccountInfo',[account.id,{encoding:'base64',commitment:'finalized'}]);
    if(value?.owner!==program)throw Error('Fixture owner mismatch');
    const result=parseState(Buffer.from(value.data[0],'base64'));
    journal.snapshots.push({name,slot:context.slot,...result});await save();return result;
  }
  async function submit(name,instructions,others=[],rejection=null){
    const latest=await call('getLatestBlockhash',[{commitment:'confirmed'}]);
    const t=transaction(instructions,payer,others,latest.value.blockhash);
    const entry={name,signature:t.signature,bytes:t.wire.length,status:'prepared',wire:t.wire.toString('base64')};
    journal.steps.push(entry);await save();
    const submitted=await call('sendTransaction',[entry.wire,{encoding:'base64',skipPreflight:!!rejection,preflightCommitment:'confirmed',maxRetries:3}]);
    if(submitted!==t.signature)throw Error('RPC signature mismatch');
    for(let n=0;n<120;n++){
      let tx;
      try{tx=await call('getTransaction',[t.signature,{encoding:'json',commitment:'finalized',maxSupportedTransactionVersion:0}]);}
      catch(err){if(!String(err?.message||'').startsWith('RPC unavailable'))throw err;await wait(5000);continue;}
      if(tx?.meta){
        const err=tx.meta.err;
        entry.status=err?'finalized-error':'finalized';entry.error=err;entry.slot=tx.slot;entry.computeUnits=tx.meta.computeUnitsConsumed??null;await save();
        if(JSON.stringify(err)!==JSON.stringify(rejection))throw Error('Unexpected execution result for '+name);
        return;
      }
      await wait(3000);
    }
    throw Error('Finality unavailable. Recover this signature before another run: '+t.signature);
  }
  const rent=await call('getMinimumBalanceForRentExemption',[SPACE]);
  await submit('initialize',createState(program,payer.id,account.id,rent,app),[account]);await snapshot('initial');
  journal.policyBefore=await scan(account.id,call,program);await save();
  const state=meta(account.id,false,true),old=meta(payer.id,true);
  await submit('register',[compute(),ix(program,[state,old],Buffer.concat([Buffer.from([1]),pk]))]);
  const pre=await snapshot('registered');
  async function signedIx(op,s){
    const slot=await call('getSlot',[{commitment:'confirmed'}]);
    const {prefix,digest}=authorization(program,account.id,s,op,slot+240);
    return ix(program,op===2?[state,old]:[state],Buffer.concat([prefix,falcon('sign',digest)]));
  }
  await submit('handover',[compute(),await signedIx(2,pre)]);
  const post=await snapshot('handed-over');
  if(post.mode!==1||post.value!==pre.value||post.authority!==b58(sha(pk)))throw Error('Handover state mismatch');
  await submit('legacy-rejected',[ix(program,[state,old],[3])],[],{InstructionError:[0,{Custom:6001}]});
  const operation=await signedIx(4,post);
  await submit('pq-operation',[compute(),operation]);
  const final=await snapshot('continued');
  if(BigInt(final.value)!==BigInt(pre.value)+1n || final.application!==pre.application)throw Error('Continuity mismatch');
  // A distinct outer transaction (different compute budget) exercises program-level replay protection.
  const budget=compute();budget.data.writeUInt32LE(551000,1);
  await submit('replay-rejected',[budget,operation],[],{InstructionError:[1,{Custom:6003}]});
  journal.policyAfter=await scan(account.id,call,program);await save();
  if(process.env.REQUIRE_CLOSED_CONTROL==='1' && journal.policyAfter.status!=='pq')throw Error('A modeled authority path still needs review');
  return path.join(dir,'proof.json');
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
  try{const [program,payer,dir]=process.argv.slice(2);if(!dir)throw Error('Usage: node operator/run.mjs PROGRAM DISPOSABLE_PAYER_JSON NEW_RUN_DIR');
    console.log(await run(program,payer,dir));}catch(e){console.error(e.message);process.exitCode=1;}
}
