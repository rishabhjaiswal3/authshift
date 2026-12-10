import {createHash} from 'node:crypto';
import {analyse,controlCut} from './policy.mjs';
const alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export const VECTOR='vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV';
export const LOADER='BPFLoaderUpgradeab1e11111111111111111111111';
export const TOKEN='TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const SYSTEM='11111111111111111111111111111111';
export const GENESIS='EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
export const MAGIC=Buffer.from('ASCTRL01');
export function b58(bytes){
  const b=Buffer.from(bytes); let n=BigInt('0x'+(b.toString('hex')||'0')), s='';
  while(n){s=alphabet[Number(n%58n)]+s;n/=58n;}
  for(const byte of b){if(byte!==0)break;s='1'+s;}
  return s;
}
export function raw(s,len=32){
  if(typeof s!=='string'||s.length<1||s.length>90)throw Error('Invalid base58');
  let n=0n;for(const c of s){const v=alphabet.indexOf(c);if(v<0)throw Error('Invalid base58');n=n*58n+BigInt(v);}
  let hex=n.toString(16);if(hex.length%2)hex='0'+hex;
  const b=Buffer.concat([Buffer.alloc(s.match(/^1*/)[0].length),n?Buffer.from(hex,'hex'):Buffer.alloc(0)]);
  if(b.length!==len)throw Error('Unexpected address or signature length');
  return b;
}
const p=(1n<<255n)-19n;
const mod=n=>(n%p+p)%p;
function power(n,e){let a=1n;for(;e;e>>=1n){if(e&1n)a=mod(a*n);n=mod(n*n);}return a;}
const d=mod(-121665n*power(121666n,p-2n));
export function onCurve(bytes){
  const enc=Buffer.from(bytes),sign=enc[31]>>7;enc[31]&=127;
  const y=BigInt('0x'+enc.reverse().toString('hex'));
  if(y>=p)return false;
  const num=mod(y*y-1n),den=mod(d*y*y+1n);
  if(den===0n)return false;
  if(num===0n)return sign===0;
  return power(mod(num*den),(p-1n)/2n)===1n;
}
export function pda(seeds,program,bump){
  const hash=createHash('sha256').update(Buffer.concat([...seeds,Buffer.from([bump]),raw(program),Buffer.from('ProgramDerivedAddress')])).digest();
  return onCurve(hash)?null:b58(hash);
}
const pause=ms=>new Promise(r=>setTimeout(r,ms));
export async function rpc(method,params=[],url=process.env.SOLANA_RPC||'https://api.devnet.solana.com'){
  const waits=[2000,4000,8000,15000,30000,30000];
  let last=Error('RPC unavailable');
  for(let attempt=0;;attempt++){
    try{
      const res=await fetch(url,{method:'POST',headers:{'content-type':'application/json'},signal:AbortSignal.timeout(20000),
        body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
      if(res.status===429||res.status>=500){
        const retryAfter=Number(res.headers.get('retry-after'));
        last=Error('RPC unavailable ('+res.status+')');
        await res.body?.cancel?.();
        if(attempt>=waits.length)throw last;
        await pause(Number.isFinite(retryAfter)&&retryAfter>=0?Math.min(retryAfter*1000,60000):waits[attempt]);
        continue;
      }
      if(!res.ok)throw Error('RPC unavailable ('+res.status+')');
      const body=await res.json();if(body.error)throw Error('RPC rejected '+method);
      return body.result;
    }catch(err){
      const message=String(err?.message||'');
      if(message.startsWith('RPC rejected'))throw err;
      if(message.startsWith('RPC unavailable')&&!/\((429|5\d\d)\)$/.test(message))throw err;
      last=message.startsWith('RPC')?err:Error('RPC unavailable');
      if(attempt>=waits.length)throw last;
      await pause(waits[attempt]);
    }
  }
}
const opt=(b,at)=>{const tag=b.readUInt32LE(at);if(tag>1)throw Error('Invalid option tag');return tag?b58(b.subarray(at+4,at+36)):null;};
export async function scan(address, call=rpc, fixtureProgram=process.env.FIXTURE_PROGRAM){
  raw(address);
  const genesis=await call('getGenesisHash');
  if(genesis!==GENESIS && !(process.env.AUTHSHIFT_VALIDATOR_GENESIS && genesis===process.env.AUTHSHIFT_VALIDATOR_GENESIS)) throw Error('Unrecognised cluster genesis');
  const graph=Object.create(null), snapshots=[], loaded=new Map();
  async function account(id){
    if(loaded.has(id))return loaded.get(id);
    if(loaded.size>=32)throw Error('Account read limit exceeded');
    const x=await call('getAccountInfo',[id,{encoding:'base64',dataSlice:{offset:0,length:22000},commitment:'finalized',...(snapshots.length?{minContextSlot:snapshots[0].slot}:{})}]);
    if(!Number.isSafeInteger(x?.context?.slot))throw Error('Invalid RPC slot');
    snapshots.push({address:id,slot:x.context.slot});
    if(x.value && (x.value.data?.[1]!=='base64'||typeof x.value.data[0]!=='string'))throw Error('Invalid account encoding');
    const a=x.value?{...x.value,b:Buffer.from(x.value.data[0],'base64')}:null;
    loaded.set(id,a);return a;
  }
  function leaf(id,kind,label){graph[id]={kind,label};return id;}
  async function authority(id,depth,tokenRole=false){
    if(!id)return leaf('disabled','disabled','Authority revoked');
    const nodeId=tokenRole?id+'/token-role':id;
    if(graph[nodeId])return nodeId;
    leaf(nodeId,'unknown','Unsupported signer '+id.slice(0,8));
    if(depth>8||loaded.size>=32)return nodeId;
    const a=await account(id);
    // SPL checks the threshold only when interpreting its own named authority.
    // Membership and upgrade-authority checks require actual signer privilege.
    if(tokenRole && a?.owner===TOKEN && a.b.length===355){
      const k=a.b[0],n=a.b[1];
      if(a.b[2]===1&&k>0&&k<=n&&n<=11){
        const keys=Array.from({length:n},(_,i)=>b58(a.b.subarray(3+32*i,35+32*i)));
        if(new Set(keys).size===n){
          graph[nodeId]={kind:'threshold',k,label:'SPL multisig',children:[]};
          for(const key of keys)graph[nodeId].children.push(await authority(key,depth+1));
        }
      }
    } else if(tokenRole) graph[nodeId]={kind:'any',label:'Named signer',children:[await authority(id,depth+1)]};
    else if(a?.owner===VECTOR && [1100,21932].includes(a.b.length)){
      const scheme=a.b[72],size=scheme===4?1100:scheme===5?21932:0;
      if(size===a.b.length && pda([Buffer.from('vector'),a.b.subarray(72,73),a.b.subarray(32,64)],VECTOR,a.b[73])===id){
        graph[nodeId]={kind:'any',label:'Vector signing authority',children:[leaf(id+'/key','pq',scheme===4?'Falcon-512':'ML-DSA-44'),await upgrade(VECTOR,depth+1)]};
      }
    } else if(onCurve(raw(id)))leaf(nodeId,'classical','Ed25519-capable address '+id.slice(0,8));
    return nodeId;
  }
  async function upgrade(program,depth){
    const id=program+'/upgrade';if(graph[id])return id;
    leaf(id,'unknown','Program upgrade authority (unresolved)');
    const a=await account(program);
    if(a?.executable && a.owner===LOADER && a.b.length===36 && a.b.readUInt32LE(0)===2){
      const target=b58(a.b.subarray(4)),pd=await account(target);
      if(pd?.owner===LOADER && pd.b.length>=45 && pd.b.readUInt32LE(0)===3 && pd.b[12]<=1){
        graph[id]={kind:'any',label:'Program upgrade authority',children:[await authority(pd.b[12]?b58(pd.b.subarray(13,45)):null,depth+1)]};
      }
    }
    return id;
  }
  const a=await account(address);if(!a)throw Error('Target account does not exist');
  const root='scope',children=[];
  if(a.owner===TOKEN && a.b.length===82 && a.b[45]===1){
    for(const [label,off] of [['Mint authority',0],['Freeze authority',46]]){
      const id=label.toLowerCase().split(' ')[0];
      graph[id]={kind:'any',label,children:[await authority(opt(a.b,off),0,true)]};children.push(id);
    }
  } else if(a.owner===LOADER && a.executable)children.push(await upgrade(address,0));
  else if(fixtureProgram && a.owner===fixtureProgram && a.b.length===1152 && a.b.subarray(0,8).equals(MAGIC)){
    if (a.b[8]===1)children.push(leaf('direct-key','pq','Falcon-512 application authority'));
    else if ([0,2].includes(a.b[8]))children.push(await authority(b58(a.b.subarray(9,41)),0));
    else children.push(leaf('mode','unknown','Unknown authority mode'));
    children.push(await upgrade(fixtureProgram,0));
  } else if(a.owner===VECTOR || a.owner===TOKEN && a.b.length===355)children.push(await authority(address,0,a.owner===TOKEN));
  if(!children.length)leaf(root,'unknown','Unsupported account or layout');
  else graph[root]={kind:'any',label:'Scanned authority scope',children};
  // Confirm discovered dependencies from one finalized bank before publishing a policy.
  const ids=[...loaded.keys()];
  const consistent=await call('getMultipleAccounts',[ids,{encoding:'base64',dataSlice:{offset:0,length:22000},commitment:'finalized',minContextSlot:Math.max(...snapshots.map(s=>s.slot))}]);
  if(!Number.isSafeInteger(consistent?.context?.slot) || consistent.value?.length!==ids.length)throw Error('Incomplete consistent snapshot');
  for(const [i,id] of ids.entries()){
    const before=loaded.get(id),after=consistent.value[i];
    if(Boolean(before)!==Boolean(after) || before && (before.owner!==after.owner || before.executable!==after.executable || !before.b.equals(Buffer.from(after.data[0],'base64'))))throw Error('Accounts changed during discovery. Re-run the scan.');
  }
  return {version:1,mode:genesis===GENESIS?'devnet-read':'validator-read',genesis,address,snapshots,verifiedAtSlot:consistent.context.slot,
    scope:'Named authorities of this account. SPL mint scans cover mint and freeze roles; token program governance is outside that scope.',
    ...analyse(graph,root),cut:controlCut(graph,root)};
}
