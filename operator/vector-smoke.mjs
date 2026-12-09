// Operator-only smoke against an already deployed, disposable legacy-mode fixture.
// Use an unshared local validator. The direct Falcon runner is the self-contained default.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {VECTOR} from '../src/chain.mjs';
import {parseState} from './wire.mjs';
import {vectorTransaction} from './vector.mjs';
import {target} from './run.mjs';
export async function runVector(programStr,stateStr,payerFile,dir){
  const url=process.env.SOLANA_RPC||'http://127.0.0.1:8899';
  const cluster=await target(url);
  if(cluster.network!=='validator')throw Error('The optional SDK adapter currently targets local validator validation');
  const sdk=await import('@blueshift-gg/vector'),web3=await import('@solana/web3.js');
  const payer=web3.Keypair.fromSecretKey(Uint8Array.from(JSON.parse(await readFile(payerFile,'utf8'))));
  const conn=new web3.Connection(url,'finalized'),program=new web3.PublicKey(programStr),state=new web3.PublicKey(stateStr);
  const deployed=await conn.getAccountInfo(new web3.PublicKey(VECTOR),'finalized');
  if(!deployed?.executable)throw Error('Load the combined Vector program at its documented ID on the local validator');
  async function fixture(){
    const a=await conn.getAccountInfo(state,'finalized');
    if(!a||!a.owner.equals(program))throw Error('Fixture owner mismatch');
    return parseState(a.data);
  }
  const before=await fixture();
  if(before.mode!==0 || before.authority!==payer.publicKey.toBase58())throw Error('Expected a disposable legacy fixture controlled by this payer');
  await mkdir(dir,{mode:0o700});
  const key=await sdk.falcon512Keygen();
  // Preserve raw typed arrays for this disposable key in a private operator directory.
  await writeFile(dir+'/falcon.private.json',JSON.stringify(key,(_k,v)=>ArrayBuffer.isView(v)?[...v]:v),{mode:0o600,flag:'wx'});
  const pk=sdk.falcon512PublicKey(key);
  const init=sdk.createInitializeFalcon512(payer.publicKey,pk);
  if(init.programId.toBase58()!==VECTOR)throw Error('SDK program ID mismatch');
  const receipts=[];
  async function record(name,signature){
    const tx=await conn.getTransaction(signature,{commitment:'finalized',maxSupportedTransactionVersion:0});
    if(!tx?.meta||tx.meta.err)throw Error('Unverified '+name);
    receipts.push({name,signature,slot:tx.slot,computeUnits:tx.meta.computeUnitsConsumed??null});
    await writeFile(dir+'/vector-observations.json',JSON.stringify({...cluster,program:programStr,state:stateStr,receipts},null,2));
  }
  const initTx=new web3.Transaction().add(web3.ComputeBudgetProgram.setComputeUnitLimit({units:550000}),init);
  await record('register-vector',await web3.sendAndConfirmTransaction(conn,initTx,[payer],{commitment:'finalized'}));
  for(const operation of ['handover','increment']){
    const {tx,vector}=await vectorTransaction({sdk,web3,connection:conn,payer,program,state,falconKeypair:key,operation});
    await record(operation,await web3.sendAndConfirmRawTransaction(conn,tx.serialize(),{commitment:'finalized'}));
    const got=await fixture();
    if(got.mode!==2||got.authority!==vector.toBase58()||got.application!==before.application||
      BigInt(got.value)!==BigInt(before.value)+(operation==='increment'?1n:0n))throw Error('Vector continuity mismatch');
  }
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
  try{if(process.argv.length!==6)throw Error('Expected program, fixture, payer JSON and new output directory');await runVector(...process.argv.slice(2));}
  catch(e){console.error(e.message);process.exitCode=1;}
}
