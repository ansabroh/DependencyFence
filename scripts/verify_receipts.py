import hashlib,json,sys
from pathlib import Path
canon=lambda o:json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True)
def verify(case,receipts):
    assert len(receipts)==case['receipt_count'] and len(receipts)>0
    previous='0'*64
    context=None
    for i,original in enumerate(receipts,1):
        r=dict(original);h=r.pop('hash')
        assert r['domain']=='DependencyFence/v1' and r['sequence']==i and r['previous']==previous
        identity=(r['chain_id'],r['contract'],r['case_id'])
        if context is None:context=identity
        assert identity==context
        assert hashlib.sha256(canon(r).encode()).hexdigest()==h
        if r['action']=='ASSESS':assert hashlib.sha256(canon(r['detail']['result']).encode()).hexdigest()==r['detail']['decision_hash']
        previous=h
    assert previous==case['head']
    return previous
if __name__=='__main__':print('Verified receipt head:',verify(*(json.loads(Path(p).read_text()) for p in sys.argv[1:])))
