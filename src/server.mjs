import http from 'node:http';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {localRun,verifyLocal} from './proof.mjs';
import {lab} from './policy.mjs';
import {scan,raw} from './chain.mjs';
import {sampleScan} from './example.mjs';
import {verifyChain} from './chain-proof.mjs';
const pages=new Map([['/',['index.html','text/html']],['/app.js',['app.js','text/javascript']],['/style.css',['style.css','text/css']]]);
async function body(req){
  let n=0;const chunks=[];for await(const part of req){n+=part.length;if(n>32768)throw Error('Body too large');chunks.push(part);}
  return JSON.parse(Buffer.concat(chunks).toString());
}
export function server(){
  let published=null, publishedAt=0;
  let running=0, credits=80, last=Date.now();
  return http.createServer(async(req,res)=>{
    res.setHeader('content-security-policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    res.setHeader('x-content-type-options','nosniff');res.setHeader('referrer-policy','no-referrer');res.setHeader('cache-control','no-store');
    const url=new URL(req.url,'http://localhost');
    const json=(s,x)=>{res.writeHead(s,{'content-type':'application/json; charset=utf-8'});res.end(JSON.stringify(x));};
    let acquired=false;
    try {
      if(req.method==='GET'&&pages.has(url.pathname)){
        const [file,type]=pages.get(url.pathname);const data=await readFile(new URL('../public/'+file,import.meta.url));res.writeHead(200,{'content-type':type+'; charset=utf-8'});res.end(data);return;
      }
      if(url.pathname==='/api/health'&&req.method==='GET')return json(200,{service:'authshift',version:'0.1.0'});
      if(url.pathname==='/api/published'&&req.method==='GET'){
        if(!process.env.CHAIN_PROOF)return json(200,{status:'pending'});
        if(!published || Date.now()-publishedAt>60000){
          if(!published || !published.pending){
            published={pending:true,promise:verifyChain(JSON.parse(await readFile(process.env.CHAIN_PROOF,'utf8')))};
            publishedAt=Date.now();
          }
        }
        if(published.pending){try{const report=await published.promise;published={status:'verified',report};}
          catch{published={status:'unavailable'};}}
        return json(200,published);
      }
      if(req.method!=='POST')return json(404,{error:'Unknown endpoint'});
      if(!req.headers['content-type']?.startsWith('application/json'))return json(415,{error:'Use application/json'});
      if(running>=4)return json(429,{error:'Busy. Retry shortly.'});
      const cost=url.pathname==='/api/scan'?10:1;
      credits=Math.min(80,credits+(Date.now()-last)/1000);last=Date.now();
      if(credits<cost)return json(429,{error:'Request budget reached. Retry shortly.'});
      credits-=cost;running++;acquired=true;
      const data=await body(req);
      if(url.pathname==='/api/sample-scan')return json(200,await sampleScan());
      if(url.pathname==='/api/lab')return json(200,lab(data.total,data.pq,data.threshold,data.verifier));
      if(url.pathname==='/api/rehearse')return json(200,localRun());
      if(url.pathname==='/api/verify')return json(200,verifyLocal(data));
      if(url.pathname==='/api/scan'){
        raw(data.address);
        try{return json(200,await scan(data.address));}catch(e){return json(502,{error:e.message,mode:'unverified'});}
      }
      return json(404,{error:'Unknown endpoint'});
    } catch(e){return json(400,{error:e.message});}
    finally{if(acquired)running--;}
  });
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
  const port=Number(process.env.PORT||4173),host=process.env.HOST||'127.0.0.1';
  server().listen(port,host,()=>console.log('AUTHSHIFT listening on '+host+':'+port));
}
