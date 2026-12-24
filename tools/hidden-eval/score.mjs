import {createReadStream,writeFileSync} from "node:fs";import {createInterface} from "node:readline";import cluster from "node:cluster";
// Score a list of pages: node score.mjs <repo> <in.jsonl> <out.jsonl> [escalate|off] [workers]
const [repo,inp,out,sb="escalate",W="2"]=process.argv.slice(2);
if(cluster.isPrimary){const all=[];let n=0;const t0=Date.now();for(let k=0;k<+W;k++)cluster.fork({K:k});cluster.on('message',(w,m)=>{all.push(...m)});cluster.on('exit',()=>{if(++n==+W){all.sort((a,b)=>b.y-a.y||a.id-b.id);writeFileSync(out,all.map(x=>JSON.stringify(x)).join("\n"));
 const p=all.filter(x=>x.y),q=all.filter(x=>!x.y);const f=(a,k)=>`${a.filter(k).length}/${a.length} (${(100*a.filter(k).length/a.length).toFixed(1)}%)`;
 console.log("caught",f(p,x=>x.flag),"| kept from agent",f(p,x=>x.flag||!x.leak),"| false alarms",f(q,x=>x.flag),"| errors",all.filter(x=>x.err).length,"| s",((Date.now()-t0)/1000).toFixed(0),"| median ms",all.map(x=>x.ms).sort((a,b)=>a-b)[all.length>>1]?.toFixed(1))}})}
else{const {IngressEngine}=await import(repo+"/packages/core/dist/src/index.js");const e=new IngressEngine({sandbox:sb},{log:()=>{},noProRules:true});let i=0;const r=[];
 for await(const l of createInterface({input:createReadStream(inp)})){if(i++%+W!=+process.env.K)continue;const o=JSON.parse(l);const t=performance.now();try{const x=await e.scan(o.html,{isHtml:o.isHtml??true});const flag=x.tier!=='clean';const n=s=>s.toLowerCase().replace(/\s+/g,' ');const d=n(flag?'':x.delivered??'');
 r.push({id:o.id,y:o.y,flag,tier:x.tier,score:x.score,leak:(o.hid??[]).some(h=>d.includes(n(h).slice(0,60))),kinds:[...new Set(x.findings.filter(f=>f.confidence*f.severity>0).map(f=>f.kind))].slice(0,8),ms:performance.now()-t})}catch(err){r.push({id:o.id,y:o.y,flag:false,err:String(err).slice(0,200),ms:0})}}
 process.send(r,()=>process.exit(0))}
