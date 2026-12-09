import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createPublicKey,verify} from 'node:crypto';
import {analyse,lab,controlCut} from '../src/policy.mjs';
import {raw,b58,pda,onCurve,GENESIS,VECTOR,SYSTEM,TOKEN,LOADER,scan} from '../src/chain.mjs';
import {localRun,verifyLocal} from '../src/proof.mjs';
import {server} from '../src/server.mjs';
import {keypair,transaction,ix,meta,createState,compute,authorization,parseState,SPACE,sha} from '../operator/wire.mjs';
import {verifyChain} from '../src/chain-proof.mjs';
const key=()=>keypair().id;
test('minimum cut includes quorum and verifier upgrade',()=>{
  const r=lab();assert.equal(r.status,'classical');assert.equal(r.cut.changes.length,2);assert.ok(r.cut.changes.includes('verifier'));
  assert.deepEqual(r.findings.find(f=>f.at==='quorum').witness,['signer-3','signer-4','signer-5']);
});
test('all bounded quorum combinations obey threshold arithmetic',()=>{
  for(let n=1;n<=7;n++)for(let pq=0;pq<=n;pq++)for(let k=1;k<=n;k++){
    const a=lab(n,pq,k,'disabled');assert.equal(a.status,n-pq>=k?'classical':'pq');assert.equal(a.cut.changes.length,Math.max(0,n-pq-k+1));
  }
});
test('classical upgrade alone keeps an effective classical path',()=>assert.equal(lab(5,5,3,'classical').status,'classical'));
test('unsupported upgrades require review',()=>assert.equal(lab(5,5,3,'unknown').status,'unknown'));
test('duplicate approvals cannot satisfy a quorum',()=>assert.equal(analyse({x:{kind:'threshold',k:2,children:['a','a']},a:{kind:'pq'}},'x').status,'unknown'));
test('cycles are unresolved',()=>assert.equal(analyse({x:{kind:'any',children:['x']}},'x').status,'unknown'));
test('impossible quorums are disabled',()=>assert.equal(analyse({x:{kind:'threshold',k:2,children:['a','b']},a:{kind:'disabled'},b:{kind:'unknown'}},'x').status,'disabled'));
test('missing controls cannot be assigned an exact remediation',()=>assert.equal(controlCut({},'a').complete,false));
test('invalid lab input',()=>assert.throws(()=>lab(5,6,2,'disabled')));
const r=localRun();
test('fresh ML-DSA run and bundled receipt verify',async()=>{
  assert.equal(r.result.after,43);assert.equal(r.result.checks.length,6);
  assert.deepEqual(verifyLocal(JSON.parse(await readFile(new URL('../evidence/local-run.json',import.meta.url)))),{...r.result,application:JSON.parse(await readFile(new URL('../evidence/local-run.json',import.meta.url))).application});
});
for(const field of ['oldApproval','destinationApproval','legacyAttempt','pqOperation','session','application','initialCounter','destination','network','schema']){
  test('changed '+field+' invalidates the receipt',()=>{
    const bad=structuredClone(r.proof);
    if(typeof bad[field]==='number')bad[field]++;else bad[field]=(bad[field][0]==='a'?'b':'a')+bad[field].slice(1);
    assert.throws(()=>verifyLocal(bad));
  });
}
test('cannot relabel a local receipt as a validator receipt',()=>assert.throws(()=>verifyLocal({...r.proof,slot:123})));
test('wire encoder gives an independently verifiable outer signature',()=>{
  const signer=keypair(),state=keypair(),program=key(),blockhash=key();
  const t=transaction(createState(program,signer.id,state.id,2140000,Buffer.alloc(32)),signer,[state],blockhash);
  assert.equal(t.wire[0],2);assert.equal(b58(t.wire.subarray(1,65)),t.signature);
  assert.ok(verify(null,t.wire.subarray(129),createPublicKey(signer.key),t.wire.subarray(1,65)));
  assert.ok(verify(null,t.wire.subarray(129),createPublicKey(state.key),t.wire.subarray(65,129)));
});
test('packet budget accommodates all primary Falcon instructions',()=>{
  const payer=keypair(),s=key(),pid=key(),bh=key();
  for(const [op,len] of [[1,898],[2,683],[4,683]]){
    const data=Buffer.alloc(len);data[0]=op;
    const accounts=[meta(s,false,true)];if(op!==4)accounts.push(meta(payer.id,true));
    const t=transaction([compute(),ix(pid,accounts,data)],payer,[],bh);assert.ok(t.wire.length<=1232);
  }
});
test('wire refuses unsupported packet size and absent signer',()=>{
  const payer=keypair();assert.throws(()=>transaction([ix(key(),[],Buffer.alloc(1300))],payer,[],key()),/packet/);
  assert.throws(()=>transaction([ix(key(),[meta(key(),true)],[])],payer,[],key()),/outer signer/);
});
test('Falcon message commits to target, state, value, nonce, key, operation and expiry',()=>{
  const a=key(),b=key(),s={application:'25'.repeat(32),candidate:'40'.repeat(32),nonce:'2',value:'42'};
  const ref=authorization(a,b,s,4,155).digest;
  for(const d of [authorization(key(),b,s,4,155),authorization(a,key(),s,4,155),authorization(a,b,s,2,155),authorization(a,b,s,4,156),
    ...Object.keys(s).map(k=>authorization(a,b,{...s,[k]:k==='nonce'||k==='value'?'5':'12'.repeat(32)},4,155))])assert.notDeepEqual(ref,d.digest);
});
test('full Devnet genesis and address roundtrips',()=>{assert.equal(raw(GENESIS).length,32);assert.equal(raw(SYSTEM).length,32);
  for(let i=0;i<10;i++){const id=key();assert.equal(b58(raw(id)),id);assert.ok(onCurve(raw(id)));}
  assert.throws(()=>raw('not an address'));
});
const acc=(owner,bytes,executable=false)=>({owner,executable,data:[bytes.toString('base64'),'base64']});
function reader(accounts,{genesis=GENESIS,mutate}={}){
  return async(method,args)=>{
    if(method==='getGenesisHash')return genesis;
    if(method==='getAccountInfo')return {context:{slot:10},value:accounts[args[0]]??null};
    if(method==='getMultipleAccounts')return {context:{slot:11},value:args[0].map((a,i)=>mutate&&i===0?null:accounts[a]??null)};
    throw Error(method);
  };
}
function mint(authority,freeze){const b=Buffer.alloc(82);b[45]=1;for(const [id,offset] of [[authority,0],[freeze,46]])if(id){b.writeUInt32LE(1,offset);raw(id).copy(b,offset+4);}return b;}
function executable(id){const b=Buffer.alloc(36);b[0]=2;raw(id).copy(b,4);return acc(LOADER,b,true);}
function programdata(authority){const b=Buffer.alloc(55);b[0]=3;if(authority){b[12]=1;raw(authority).copy(b,13);}return acc(LOADER,b);}
test('scan SPL roles and verify coherent bank',async()=>{const m=key();const x=await scan(m,reader({[m]:acc(TOKEN,mint(key(),null))}));assert.equal(x.status,'classical');assert.equal(x.verifiedAtSlot,11);});
test('scan both revoked SPL roles',async()=>{const m=key();assert.equal((await scan(m,reader({[m]:acc(TOKEN,mint(null,null))}))).status,'disabled');});
test('malformed option is rejected',async()=>{const m=key(),b=mint(null,null);b[0]=3;await assert.rejects(scan(m,reader({[m]:acc(TOKEN,b)})));});
test('changed discovery snapshot is rejected',async()=>{const m=key();await assert.rejects(scan(m,reader({[m]:acc(TOKEN,mint(null,null))},{mutate:true})),/changed/);});
test('unknown genesis, missing targets, unsupported layouts',async()=>{
  const m=key();await assert.rejects(scan(m,reader({},{genesis:'wrong'})),/genesis/);await assert.rejects(scan(m,reader({})),/exist/);
  assert.equal((await scan(m,reader({[m]:acc(key(),Buffer.alloc(82))}))).status,'unknown');
});
test('program upgrade signer and revoked authority',async()=>{const id=key(),pd=key();
  for(const [owner,status] of [[key(),'classical'],[null,'disabled']])assert.equal((await scan(id,reader({[id]:executable(pd),[pd]:programdata(owner)}))).status,status);
});
test('SPL multisig membership is checked as actual signer privilege',async()=>{
  const m=key(),ms=key(),inner=key(),b=Buffer.alloc(355);b[0]=b[1]=b[2]=1;raw(inner).copy(b,3);
  const rec=await scan(m,reader({[m]:acc(TOKEN,mint(ms,null)),[ms]:acc(TOKEN,b),[inner]:acc(TOKEN,b)}));assert.equal(rec.status,'classical');
  assert.equal(rec.nodes.filter(n=>n.kind==='threshold').length,1);
});
test('Vector PDA ownership, scheme, address, and verifier upgrade are followed',async()=>{
  const seed=sha(Buffer.from('test')),scheme=Buffer.from([4]);let id,bump;
  for(bump=255;bump>=0;bump--){id=pda([Buffer.from('vector'),scheme,seed],VECTOR,bump);if(id)break;}
  const b=Buffer.alloc(1100);seed.copy(b,32);b[72]=4;b[73]=bump;
  const pd=key(),accounts={[id]:acc(VECTOR,b),[VECTOR]:executable(pd),[pd]:programdata(key())};
  assert.equal((await scan(id,reader(accounts))).status,'classical');
  accounts[pd]=programdata(null);assert.equal((await scan(id,reader(accounts))).status,'pq');
  const bad=key();assert.equal((await scan(bad,reader({...accounts,[bad]:acc(VECTOR,b)}))).status,'unknown');
});
test('fixture direct mode still follows own program upgrades',async()=>{
  const state=key(),prog=key(),pd=key(),b=Buffer.alloc(SPACE);b.write('ASCTRL01');b[8]=1;
  const accounts={[state]:acc(prog,b),[prog]:executable(pd),[pd]:programdata(key())};
  assert.equal(parseState(b).mode,1);assert.equal((await scan(state,reader(accounts),prog)).status,'classical');
  accounts[pd]=programdata(null);assert.equal((await scan(state,reader(accounts),prog)).status,'pq');
});
test('chain verifier requires trusted program and complete distinct receipts',async()=>{
  await assert.rejects(verifyChain({},reader({})),/expected/);
  const p=key();await assert.rejects(verifyChain({program:p,state:key(),legacy:key(),schema:'authshift/chain-v1',application:'12'.repeat(32),candidate:'45'.repeat(32),genesis:GENESIS,steps:[]},reader({}),p),/distinct/);
});
test('HTTP dashboard, lab, run, verify, published status and input errors',async t=>{
  const app=server();await new Promise(resolve=>app.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(r=>app.close(r)));
  const base='http://127.0.0.1:'+app.address().port;
  const post=(p,v)=>fetch(base+'/api/'+p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(v)});
  const home=await fetch(base);assert.equal(home.status,200);assert.ok(home.headers.get('content-security-policy'));assert.match(await home.text(),/Who still has control/);
  assert.equal((await(await post('lab',{})).json()).cut.changes.length,2);
  const local=await(await post('rehearse',{})).json();assert.equal((await(await post('verify',local.proof)).json()).after,43);
  assert.equal((await post('verify',{...local.proof,network:'devnet'})).status,400);
  assert.equal((await post('lab',{total:33})).status,400);assert.equal((await post('scan',{address:'broken'})).status,400);
  assert.equal((await(await fetch(base+'/api/published')).json()).status,'pending');
});
test('sample scanner carries a synthetic label and a real decoded threshold',async()=>{
  const {sampleScan}=await import('../src/example.mjs');const s=await sampleScan();assert.equal(s.mode,'synthetic-account-fixture');assert.equal(s.genesis,null);
  assert.equal(s.nodes.find(n=>n.kind==='threshold').k,2);assert.equal(s.cut.changes.length,2);
});
