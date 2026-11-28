"""Offline consistency index of live RPC exports; not a fresh network query."""
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def read(p):return json.loads((ROOT/p).read_text())
d=read('evidence/deployment.json');final=read('evidence/finalized-live.json')
assert hashlib.sha256((ROOT/'contracts/dependency_fence.py').read_bytes()).hexdigest()==final['source_sha256']
transactions=[]
for t in d['transactions']+d.get('rejected_transactions',[]):
    if t['action']=='finalize-2':
        r={'action':t['action'],**final['finalization'],'execution_verified_by':'scripts/verify_final.mjs'}
    else:
        r=read('evidence/tx-'+t['action']+'.json')
        assert r['hash']==t['hash'] and r['status']=='FINALIZED' and r['result']==t.get('result','MAJORITY_AGREE') and r['leader_only'] is False
        assert any(n['execution_result']=='SUCCESS' for n in r['leader_receipt'])
        r={'action':t['action'],**r}
    transactions.append(r)
cases={id:read('evidence/case-'+id+'-live.json') for id in d['case_ids']}
semantic=all(any(n.get('eq_outputs',{}).get('1') for n in r.get('leader_receipt',[])) and sum(v=='agree' for v in r['votes'].values())>=3 for r in transactions if r['action'] in ['assess-2','assess-2-round-2'])
assert semantic and cases['2']['state']=='FINAL' and cases['2']['head']==final['head']
result={'verification_mode':'Offline consistency assembly of live RPC exports. Run verify_live.mjs for fresh network queries; verify_final.mjs anchors the receipt chain to final on-chain state.','source_matches':True,'source_sha256':final['source_sha256'],'transactions':transactions,'cases':cases,'live_semantic_consensus_verified':semantic,'finalized_case':'2','scope':final['scope']}
(ROOT/'evidence/verified-live.json').write_text(json.dumps(result,indent=2)+'\n')
d.update(live_semantic_consensus_verified=True,source_sha256=final['source_sha256'],finalized_case='2',finalized_outcome=final['outcome'],source_commit='a8f9d7d581979f9167fe6ad8f673aaa057c842ba',evidence_note='Case 1 has no consensus result. Final case 2 verifies explicitly documented claims using synthetic fixtures; no real package audit is claimed.')
(ROOT/'evidence/deployment.json').write_text(json.dumps(d,indent=2)+'\n')
print('Evidence index verified:',len(transactions),'transactions, final case 2 with',final['receipt_count'],'receipts')
