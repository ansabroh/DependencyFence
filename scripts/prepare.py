"""Build exact pins and Studio arguments for the published synthetic fixture."""
import hashlib,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def prepare(target,reports):
    assert re.fullmatch('[0-9a-f]{40}',target) and re.fullmatch('[0-9a-f]{40}',reports)
    policy=json.loads((ROOT/'fixtures/policy.json').read_text())
    assert policy['target_commit']==target
    pins=[]
    for role in ('manifest','vulnerabilities','release_notes','ci'):
        path='fixtures/package-lock.json' if role=='manifest' else 'fixtures/'+role+('.txt' if role=='release_notes' else '.json')
        b=(ROOT/path).read_bytes()
        pins.append(dict(role=role,commit=target if role=='manifest' else reports,path=path,sha256=hashlib.sha256(b).hexdigest(),bytes=len(b)))
    calls=dict(create=dict(policy_json=json.dumps(policy,sort_keys=True,separators=(',',':')),reviewer='USE_SEPARATE_STUDIO_ACCOUNT'),lock={'case_id':'1'},submit=dict(case_id='1',pins_json=json.dumps(pins,sort_keys=True,separators=(',',':'))),assess={'case_id':'1'},finalize={'case_id':'1'})
    for name,obj in (('pins',pins),('calls',calls)):(ROOT/f'docs/{name}.json').write_text(json.dumps(obj,indent=2)+'\n')
if __name__=='__main__':prepare(*sys.argv[1:])
