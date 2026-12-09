// Each edge represents one sufficient authority route. Threshold children are distinct signers.
export function analyse(graph, root, replaced = new Set()) {
  const seen = new Set(), active = new Set(), findings = [];
  const statuses = new Map();
  function visit(id, depth) {
    if (active.has(id) || depth > 16 || !Object.hasOwn(graph, id)) return 'unknown';
    if (statuses.has(id)) return statuses.get(id);
    const n = graph[id];
    seen.add(id);
    active.add(id);
    let result = 'unknown';
    if (n.kind === 'classical') result = replaced.has(id) ? 'pq' : 'classical';
    if (n.kind === 'pq' || n.kind === 'disabled') result = n.kind;
    if (['any', 'threshold'].includes(n.kind)) {
      const k = n.kind === 'any' ? 1 : n.k;
      if (Array.isArray(n.children) && n.children.length && n.children.length <= 40 &&
          n.children.length === new Set(n.children).size && Number.isInteger(k) && k > 0 && k <= n.children.length) {
        const rows = n.children.map(child => [child, visit(child, depth + 1)]);
        const count = s => rows.filter(([, state]) => state === s).length;
        const classical = count('classical'), uncertain = count('unknown');
        if (classical >= k) {
          result = 'classical';
          findings.push({at:id, approvals:k, witness:rows.filter(([, s]) => s === 'classical').slice(0,k).map(([child]) => child)});
        } else if (classical + uncertain >= k) result = 'unknown';
        else if (classical + count('pq') >= k) result = 'pq';
        else result = classical + count('pq') + uncertain >= k ? 'unknown' : 'disabled';
      }
    }
    active.delete(id);
    statuses.set(id, result);
    return result;
  }
  const status = visit(root,0);
  return {root,status,findings,nodes:[...seen].map(id => ({id,...graph[id],status:statuses.get(id)}))};
}

export function controlCut(graph, root) {
  const report = analyse(graph,root);
  if (report.status === 'pq' || report.status === 'disabled') return {changes:[],complete:true};
  const candidates = report.nodes.filter(n=>n.kind==='classical').map(n=>n.id).sort();
  if (candidates.length > 12) return {changes:[],complete:false,reason:'Exact search limited to 12 distinct keys'};
  for (let size=1;size<=candidates.length;size++) {
    function search(start, chosen) {
      if (chosen.length === size) return analyse(graph, root, new Set(chosen)).status === 'pq' ? chosen : null;
      for(let i=start; i<=candidates.length-(size-chosen.length); i++) {
        const hit=search(i+1,[...chosen,candidates[i]]);
        if(hit) return hit;
      }
      return null;
    }
    const changes=search(0,[]);
    if(changes) return {changes,complete:true};
  }
  return {changes:[],complete:false,reason:'Unresolved or disabled routes need operator review'};
}
export function lab(total=5, pq=2, threshold=3, verifier='classical') {
  if (![total,pq,threshold].every(Number.isInteger) || total<1 || total>10 ||
      pq<0 || pq>total || threshold<1 || threshold>total || !['disabled','classical','unknown'].includes(verifier)) throw Error('Invalid policy inputs');
  const graph={authority:{kind:'any',label:'Effective control',children:['quorum','verifier']},
    quorum:{kind:'threshold',label:'Approval quorum',k:threshold,children:[]},
    verifier:{kind:verifier,label:'Verifier upgrade authority'}};
  for(let i=0;i<total;i++) {
    const id='signer-'+(i+1);
    graph.quorum.children.push(id);
    graph[id]={kind:i<pq?'pq':'classical',label:(i<pq?'PQ':'Ed25519')+' signer '+(i+1)};
  }
  return {...analyse(graph,'authority'),cut:controlCut(graph,'authority')};
}
