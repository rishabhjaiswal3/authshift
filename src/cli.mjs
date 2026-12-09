import {readFile,writeFile} from 'node:fs/promises';
import {lab} from './policy.mjs';
import {scan} from './chain.mjs';
import {localRun,verifyLocal} from './proof.mjs';
import {verifyChain} from './chain-proof.mjs';
try{
  const [op,...args]=process.argv.slice(2);let out;
  switch(op){
    case 'demo': {const run=localRun();if(args[0])await writeFile(args[0],JSON.stringify(run.proof,null,2)+'\n',{flag:'wx'});out=run.result;break;}
    case 'verify-chain':out=await verifyChain(JSON.parse(await readFile(args[0],'utf8')));break;
    case 'verify':out=verifyLocal(JSON.parse(await readFile(args[0],'utf8')));break;
    case 'lab':out=lab(...args.slice(0,3).map(Number),args[3]);break;
    case 'scan':out=await scan(args[0]);break;
    default:throw Error('Usage: node src/cli.mjs demo [new-proof.json] | verify file | scan address | lab total pq quorum verifier');
  }
  console.log(JSON.stringify(out,null,2));
}catch(e){console.error(e.message);process.exitCode=1;}
