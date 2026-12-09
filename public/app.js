const $=id=>document.getElementById(id);
const node=(tag,text)=>{const e=document.createElement(tag);e.textContent=text;return e;};
const names={classical:'Classical control path',pq:'PQ approval required',disabled:'Authority disabled',unknown:'Review required'};
const short=id=>id.length>36?id.slice(0,8)+'…'+id.slice(-6):id;
async function api(path,data){
  const r=await fetch('/api/'+path,data?{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(data)}:{});
  const out=await r.json();if(!r.ok)throw Error(out.error||'Request failed');return out;
}
function tab(){
  const view=['lab','scan','proof'].includes(location.hash.slice(1))?location.hash.slice(1):'lab';
  for(const id of ['lab','scan','proof'])$(id).hidden=view!==id;
  for(const a of document.querySelectorAll('nav a')){if(a.hash==='#'+view)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');}
}
window.addEventListener('hashchange',tab);tab();
function tree(out){
  const map=new Map(out.nodes.map(n=>[n.id,n]));
  let remaining=100;
  function show(id,depth,seen){
    remaining--;
    const n=map.get(id),box=node('div','');box.className='route '+(n?.status||'unknown');
    const label=node('strong',n?.label||short(id));label.title=id;box.append(label,node('em',names[n?.status]||'Review required'));
    if(depth<8 && n?.children && !seen.has(id)){
      const c=node('div','');c.className='routes';
      const next=new Set([...seen,id]);for(const child of n.children){if(remaining<1){c.append(node('small','Further dependencies omitted from this view'));break;}c.append(show(child,depth+1,next));}box.append(c);
    }
    return box;
  }
  return show(out.root,0,new Set());
}
let labSeq=0;
async function evaluate(e){
  e?.preventDefault();const seq=++labSeq;
  const f=new FormData($('policy'));const args=Object.fromEntries(f);
  for(const k of ['total','pq','threshold'])args[k]=Number(args[k]);
  try{const out=await api('lab',args);if(seq!==labSeq)return;
    $('verdict').textContent=names[out.status];$('graph').replaceChildren(tree(out));
    const labels=out.cut.changes.map(id=>out.nodes.find(x=>x.id===id)?.label||id);
    $('cut').textContent=labels.length?'Require PQ control for '+labels.join(' and ')+'.':out.cut.complete?'No change needed for these modeled paths.':out.cut.reason;
  }catch(e){if(seq===labSeq){$('verdict').textContent=e.message;$('graph').replaceChildren();$('cut').textContent='';}}
}
$('policy').addEventListener('submit',evaluate);evaluate();
function showScan(r){
  $('scanTitle').textContent=names[r.status];$('scanResult').replaceChildren(tree(r),node('p',r.scope),node('small',r.mode+' · '+r.snapshots.length+' account reads · common slot '+r.verifiedAtSlot));
}
$('sample').onclick=async()=>{try{showScan(await api('sample-scan',{}));}catch(e){$('scanTitle').textContent='Sample unavailable';$('scanResult').textContent=e.message;}};
$('scanForm').addEventListener('submit',async e=>{
  e.preventDefault();const btn=e.submitter;btn.disabled=true;$('scanTitle').textContent='Reading finalized accounts…';$('scanResult').replaceChildren();
  try{const r=await api('scan',{address:new FormData(e.target).get('address').trim()});
    showScan(r);
  }catch(e){$('scanTitle').textContent='Scan incomplete';$('scanResult').textContent=e.message;}finally{btn.disabled=false;}
});
let current;
function display(r){$('proofTitle').textContent='Handover verified locally';$('checks').replaceChildren(node('p','Application counter '+r.before+' → '+r.atHandover+' at handover → '+r.after+' after the authorized operation.'));
  const list=node('ol','');for(const check of r.checks)list.append(node('li',check));$('checks').append(list,node('small','ML-DSA-44 · local state machine'));}
$('run').onclick=async()=>{const b=$('run');b.disabled=true;current=null;$('download').hidden=true;
  try{const r=await api('rehearse',{});current=r.proof;display(r.result);$('download').hidden=false;}
  catch(e){$('proofTitle').textContent='Rehearsal failed';$('checks').textContent=e.message;}finally{b.disabled=false;}};
$('download').onclick=()=>{if(!current)return;const url=URL.createObjectURL(new Blob([JSON.stringify(current,null,2)],{type:'application/json'}));
  const a=document.createElement('a');a.href=url;a.download='authshift-local-'+current.session.slice(0,8)+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
$('receipt').onchange=async e=>{current=null;$('download').hidden=true;try{const f=e.target.files[0];if(!f)return;if(f.size>32768)throw Error('Receipt exceeds 32 KB');const r=await api('verify',JSON.parse(await f.text()));display(r);}catch(e){$('proofTitle').textContent='Receipt rejected';$('checks').textContent=e.message;}};
async function published(){try{const p=await api('published');if(p.status!=='verified'){$('published').textContent=p.status==='pending'?'No finalized chain run has been published.':'Published evidence could not be verified against the configured RPC.';return;}
  const r=p.report;$('network').textContent=r.mode+' evidence';const list=node('ol','');for(const tx of r.receipts){const item=node('li',tx.name+' · '+tx.outcome+' · slot '+tx.slot+' ');
    if(r.mode==='devnet'){const a=node('a','Explorer');a.href='https://explorer.solana.com/tx/'+tx.signature+'?cluster=devnet';a.rel='noreferrer';item.append(a);}list.append(item);}
  $('published').replaceChildren(node('p','RPC verified on '+r.mode+'. Fixture upgrade authority: '+(r.upgradeAuthority||'revoked')),list);
}catch{$('published').textContent='Chain evidence status unavailable.';}}
published();
