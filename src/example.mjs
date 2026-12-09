// Deterministic account buffers for a fictional SPL mint; never contact an RPC.
import {createHash} from 'node:crypto';
import {TOKEN,GENESIS,scan,b58,raw} from './chain.mjs';
import {keypair} from '../operator/wire.mjs';
export async function sampleScan(){
  const id=name=>keypair(createHash('sha256').update('authshift illustrative scanner '+name).digest()).id;
  const mintId=id('mint'),multiId=id('multisig');
  const mint=Buffer.alloc(82);mint.writeUInt32LE(1,0);raw(multiId).copy(mint,4);mint[45]=1;
  const multi=Buffer.alloc(355);multi[0]=2;multi[1]=3;multi[2]=1;
  for(let i=0;i<3;i++)raw(id('signer'+i)).copy(multi,3+32*i);
  const accounts=new Map([[mintId,mint],[multiId,multi]]);
  function account(addr){const data=accounts.get(addr);return data?{owner:TOKEN,executable:false,data:[data.toString('base64'),'base64']}:null;}
  const result=await scan(mintId,async(method,args)=>{
    if(method==='getGenesisHash')return GENESIS;
    if(method==='getAccountInfo')return {context:{slot:1},value:account(args[0])};
    if(method==='getMultipleAccounts')return {context:{slot:1},value:args[0].map(account)};
    throw Error('Unexpected sample read');
  });
  return {...result,mode:'synthetic-account-fixture',genesis:null,scope:'Illustrative SPL mint with a 2-of-3 mint authority and a revoked freeze authority. All accounts and slots are synthetic.'};
}
