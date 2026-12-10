import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {rpc} from '../src/chain.mjs';
const listen=handler=>new Promise(resolve=>{
  const server=createServer(handler);
  server.listen(0,'127.0.0.1',()=>resolve(server));
});
test('rate limits are retried and other HTTP failures are not',async()=>{
  let hits=0;
  const server=await listen((req,res)=>{
    hits++;
    if(hits<3){res.writeHead(429,{'retry-after':'0'});res.end('slow');return;}
    res.writeHead(200,{'content-type':'application/json'});
    res.end(JSON.stringify({jsonrpc:'2.0',id:1,result:{ok:true}}));
  });
  const url='http://127.0.0.1:'+server.address().port;
  try{
    assert.deepEqual(await rpc('getHealth',[],url),{ok:true});
    assert.equal(hits,3);
    const denied=createServer((req,res)=>{res.writeHead(400);res.end('no');});
    await new Promise(resolve=>denied.listen(0,'127.0.0.1',resolve));
    await assert.rejects(rpc('getHealth',[],'http://127.0.0.1:'+denied.address().port),/RPC unavailable \(400\)/);
    denied.close();
  }finally{server.close();}
});
