// Read-only RPC exporter; no credentials or transaction signing.
import fs from 'node:fs';
import crypto from 'node:crypto';
import {createClient} from 'genlayer-js';
import {studionet} from 'genlayer-js/chains';
import {TransactionHashVariant} from 'genlayer-js/types';
const d=JSON.parse(fs.readFileSync('evidence/deployment.json'));
const c=createClient({chain:studionet});
const json=o=>JSON.stringify(o,(_,v)=>typeof v==='bigint'?String(v):v,2)+'\n';
let last=0;
async function paced(fn){const ms=Math.max(0,last+3500-Date.now());if(ms)await new Promise(r=>setTimeout(r,ms));last=Date.now();return await fn();}
const code=await paced(()=>c.getContractCode(d.address));
const bytes=code.startsWith('0x')?Buffer.from(code.slice(2),'hex'):Buffer.from(code);
if(!bytes.equals(fs.readFileSync('contracts/dependency_fence.py')))throw Error('Deployed source differs');
const compactEq=n=>Object.fromEntries(Object.entries(n.eq_outputs??{}).map(([k,v])=>[k,v.payload?.readable??v.status]));
const txs=[];
for(const t of [...d.transactions,...(d.rejected_transactions??[])]){
 const r=await paced(()=>c.getTransaction({hash:t.hash}));
 const projection={export_format:'dependency-fence-rpc-projection-v1',omitted:'Repeated binary calldata, state, logs and encoded evidence; read-only exporter validates full RPC responses.',hash:r.hash,from:r.from_address,to:r.to_address,status:r.statusName,result:r.result_name,execution:r.txExecutionResultName,leader_only:r.leader_only,votes:r.consensus_data?.votes,leader_receipt:r.consensus_data?.leader_receipt?.map(n=>({mode:n.mode,vote:n.vote,execution_result:n.execution_result,eq_outputs:compactEq(n)})),validators:r.consensus_data?.validators?.map(n=>({mode:n.mode,vote:n.vote,execution_result:n.execution_result,nondet_disagree:n.nondet_disagree,eq_outputs:compactEq(n)}))};
 fs.writeFileSync(`evidence/tx-${t.action}.json`,json(projection));
 if(r.to_address?.toLowerCase()!==d.address.toLowerCase())throw Error('Transaction targets another contract: '+t.action);
 if(r.statusName!=='FINALIZED'||r.result_name!==(t.result??'MAJORITY_AGREE')||r.leader_only!==false||!r.consensus_data?.leader_receipt?.some(n=>n.execution_result==='SUCCESS'))throw Error('Not finalized successful consensus: '+t.action);
 txs.push({action:t.action,...projection});
}
const read=async(name,args)=>JSON.parse(await paced(()=>c.readContract({address:d.address,functionName:name,args,transactionHashVariant:TransactionHashVariant.LATEST_FINAL})));
const cases={};
for(const id of d.case_ids){
 const state=await read('get_case',[id]);const receipts=[];
 for(let i=1;i<=state.receipt_count;i++)receipts.push(await read('get_receipt',[id,i]));
 const stable=await read('get_case',[id]);if(stable.head!==state.head)throw Error('Concurrent mutation; retry export');
 fs.writeFileSync(`evidence/case-${id}-live.json`,json(state));fs.writeFileSync(`evidence/receipts-${id}-live.json`,json(receipts));cases[id]=state;
}
const verified={source_matches:true,source_sha256:crypto.createHash('sha256').update(bytes).digest('hex'),transactions:txs,cases,live_semantic_consensus_verified:txs.some(t=>t.result==='MAJORITY_AGREE'&&t.action.startsWith('assess')&&t.leader_receipt?.some(n=>n.eq_outputs?.['1'])&&Object.values(t.votes??{}).filter(v=>v==='agree').length>=2)};
fs.writeFileSync('evidence/verified-live.json',json(verified));console.log(json({source_matches:true,transactions:txs.map(t=>({action:t.action,status:t.status,result:t.result,votes:t.votes})),cases:Object.fromEntries(Object.entries(cases).map(([k,v])=>[k,{state:v.state,result:v.result?.outcome}]))}));
