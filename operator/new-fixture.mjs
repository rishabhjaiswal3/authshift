import {readFile} from 'node:fs/promises';
import {randomBytes} from 'node:crypto';
import {target} from './run.mjs';
import {keypair,transaction,createState,SPACE} from './wire.mjs';
import {rpc,raw} from '../src/chain.mjs';
try{
  const [program,payerFile]=process.argv.slice(2);raw(program);
  const url=process.env.SOLANA_RPC||'http://127.0.0.1:8899';
  if((await target(url)).network!=='validator')throw Error('Fresh Vector fixture setup is validator-only');
  const payer=keypair(JSON.parse(await readFile(payerFile,'utf8'))),state=keypair();
  const call=(m,p)=>rpc(m,p,url);
  const rent=await call('getMinimumBalanceForRentExemption',[SPACE]);
  const recent=await call('getLatestBlockhash',[{commitment:'confirmed'}]);
  const tx=transaction(createState(program,payer.id,state.id,rent,randomBytes(32)),payer,[state],recent.value.blockhash);
  const sig=await call('sendTransaction',[tx.wire.toString('base64'),{encoding:'base64'}]);
  if(sig!==tx.signature)throw Error('Signature mismatch');
  let landed=false;
  for(let n=0;n<100;n++){
    const v=(await call('getSignatureStatuses',[[sig],{searchTransactionHistory:true}])).value[0];
    if(v?.err)throw Error('Fixture initialization failed '+sig);
    if(v?.confirmationStatus==='finalized'){landed=true;break;}
    await new Promise(r=>setTimeout(r,1000));
  }
  if(!landed)throw Error('Finality unavailable for '+sig);
  console.log(state.id);
}catch(e){console.error(e.message);process.exitCode=1;}
