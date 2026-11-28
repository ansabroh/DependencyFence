// Verify the final on-chain case and its complete hash-linked receipt history.
import fs from 'node:fs';
import crypto from 'node:crypto';
import {createClient} from 'genlayer-js';
import {studionet} from 'genlayer-js/chains';
import {TransactionHashVariant} from 'genlayer-js/types';
const d=JSON.parse(fs.readFileSync('evidence/deployment.json'));
const c=createClient({chain:studionet});
const json=x=>JSON.stringify(x,(_,v)=>typeof v==='bigint'?String(v):v,2)+'\n';
const read=async(fn,args)=>JSON.parse(await c.readContract({address:d.address,functionName:fn,args,transactionHashVariant:TransactionHashVariant.LATEST_FINAL}));
const tx=d.transactions.find(t=>t.action==='finalize-2');if(!tx)throw Error('No finalization recorded');
let r=await c.getTransaction({hash:tx.hash});
for(let n=0;r.statusName!=='FINALIZED'&&n<18;n++){await new Promise(resolve=>setTimeout(resolve,5000));r=await c.getTransaction({hash:tx.hash});}
if(r.to_address?.toLowerCase()!==d.address.toLowerCase()||r.statusName!=='FINALIZED'||r.result_name!=='MAJORITY_AGREE'||r.leader_only!==false||!r.consensus_data?.leader_receipt?.some(n=>n.execution_result==='SUCCESS'))throw Error('Finalization not finalized successful consensus');
const state=await read('get_case',['2']);if(state.state!=='FINAL')throw Error('Case is not final');
const receipts=fs.existsSync('evidence/receipts-2-live.json')?JSON.parse(fs.readFileSync('evidence/receipts-2-live.json')):[];
for(let i=receipts.length+1;i<=state.receipt_count;i++)receipts.push(await read('get_receipt',['2',i]));
if(receipts.length!==state.receipt_count)throw Error('Receipt count mismatch');
// Python canonical JSON uses ASCII escapes, including UTF-16 surrogate pairs.
const stringify=v=>Array.isArray(v)?'['+v.map(stringify).join(',')+']':v&&typeof v==='object'?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+stringify(v[k])).join(',')+'}':JSON.stringify(v);
const canonical=v=>stringify(v).replace(/[\u007f-\uffff]/g,ch=>'\\u'+ch.charCodeAt(0).toString(16).padStart(4,'0'));
const hash=v=>crypto.createHash('sha256').update(canonical(v)).digest('hex');
let previous='0'.repeat(64);
for(let i=0;i<receipts.length;i++){
 const {hash:h,...body}=receipts[i];
 if(body.domain!=='DependencyFence/v1'||body.contract.toLowerCase()!==d.address.toLowerCase()||body.chain_id!==61999||body.case_id!=='2'||body.sequence!==i+1||body.previous!==previous||hash(body)!==h)throw Error('Receipt chain invalid');
 if(body.action==='ASSESS'&&hash(body.detail.result)!==body.detail.decision_hash)throw Error('Decision hash mismatch');
 previous=h;
}
if(previous!==state.head)throw Error('Receipt head differs from on-chain final state');
const code=await c.getContractCode(d.address);const bytes=code.startsWith('0x')?Buffer.from(code.slice(2),'hex'):Buffer.from(code);
if(!bytes.equals(fs.readFileSync('contracts/dependency_fence.py')))throw Error('Final contract source mismatch');
fs.writeFileSync('evidence/case-2-live.json',json(state));fs.writeFileSync('evidence/receipts-2-live.json',json(receipts));
const out={contract:d.address,case_id:'2',state:state.state,outcome:state.result.outcome,scope:'Locked documented-evidence criterion; synthetic source/report fixtures, not independently reproduced software behavior.',round:state.round,receipt_count:state.receipt_count,head:state.head,source_matches:true,source_sha256:crypto.createHash('sha256').update(bytes).digest('hex'),finalization:{hash:tx.hash,status:r.statusName,result:r.result_name,votes:r.consensus_data.votes,leader_only:r.leader_only}};
fs.writeFileSync('evidence/finalized-live.json',json(out));console.log(json(out));
