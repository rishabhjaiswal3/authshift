// Optional adapter for the combined-program Vector ABI. The caller supplies its pinned SDK,
// a recent nonce, a local Falcon signer and a fresh legacy fixture. Secret keys stay off the API.
import {VECTOR} from '../src/chain.mjs';
export async function vectorTransaction({sdk,web3,connection,payer,program,state,falconKeypair,operation}){
  if(!['handover','increment'].includes(operation))throw Error('Unknown operation');
  const publicKey=sdk.falcon512PublicKey(falconKeypair);
  const derived=sdk.findVectorPda(sdk.FALCON512,publicKey);
  const vector=Array.isArray(derived)?derived[0]:derived;
  const info=await connection.getAccountInfo(vector,'finalized');
  if(!info || info.owner.toBase58()!==VECTOR || info.data.length!==1100 || info.data[72]!==4)throw Error('A registered combined-program Falcon Vector account is required');
  const native=(pubkey,isSigner,isWritable)=>({pubkey,isSigner,isWritable});
  // The PDA signer is promoted inside Passthrough, never by the outer transaction.
  const keys=[native(state,false,true)];
  if(operation==='handover')keys.push(native(payer.publicKey,true,false));
  keys.push(native(vector,false,false));
  const sub=new web3.TransactionInstruction({programId:program,keys,data:Buffer.from([operation==='handover'?5:6])});
  const pass=sdk.createPassthroughInstruction(sdk.FALCON512,publicKey,[sub]);
  if(pass.programId.toBase58()!==VECTOR)throw Error('Vector SDK targets another deployment');
  const pre=[web3.ComputeBudgetProgram.setComputeUnitLimit({units:550000})],post=[pass];
  const expiry=BigInt(await connection.getSlot('confirmed'))+180n;
  const signed=await sdk.signAdvanceInstructionFalcon512(falconKeypair,info.data.subarray(0,32),pre,post,payer.publicKey,expiry);
  const advance=[signed,signed?.instruction,signed?.ix,...(Array.isArray(signed)?signed:[])].find(x=>x?.programId?.toBase58?.()===VECTOR);
  if(!advance||advance.data[0]!==0||Buffer.from(advance.data).readBigUInt64LE(1)!==expiry)throw Error('Incompatible SDK Advance result or expiry');
  const recent=await connection.getLatestBlockhash('confirmed');
  const tx=new web3.Transaction({feePayer:payer.publicKey,blockhash:recent.blockhash,lastValidBlockHeight:recent.lastValidBlockHeight}).add(...pre,advance,pass);
  tx.sign(payer);const wire=tx.serialize();if(wire.length>1232)throw Error('Transaction exceeds the legacy packet limit');
  return {tx,wire,expiry,vector};
}
