// Cache a stable accepted-state snapshot; verify_final.mjs anchors it to a final on-chain head.
import fs from 'node:fs';import {createClient} from 'genlayer-js';import {studionet} from 'genlayer-js/chains';
const d=JSON.parse(fs.readFileSync('evidence/deployment.json'));const c=createClient({chain:studionet});
const read=async(fn,args)=>{for(let n=0;n<3;n++){try{return JSON.parse(await c.readContract({address:d.address,functionName:fn,args}));}catch(e){if(n===2)throw e;await new Promise(r=>setTimeout(r,5000));}}};
const state=await read('get_case',['2']);const receipts=[];
for(let i=1;i<=state.receipt_count;i++){receipts.push(await read('get_receipt',['2',i]));await new Promise(r=>setTimeout(r,3500));}
const stable=await read('get_case',['2']);if(stable.head!==state.head)throw Error('Concurrent mutation');
fs.writeFileSync('evidence/case-2-live.json',JSON.stringify(state,null,2)+'\n');fs.writeFileSync('evidence/receipts-2-live.json',JSON.stringify(receipts,null,2)+'\n');console.log({state:state.state,outcome:state.result?.outcome,receipts:receipts.length});
