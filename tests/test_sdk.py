"""Pinned SDK execution with mocked network/model calls; not network consensus."""
import hashlib
import json
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).parents[1]/'scripts'))
from make_fixtures import generate

def setup_sdk(vm,deploy,alice,bob):
    vm.check_pickling=True
    c=deploy('contracts/dependency_fence.py',sdk_version='v0.2.16')
    from genlayer import Address,gl
    from genlayer.py.types import Lazy
    unsafe=gl.vm.run_nondet_unsafe
    unsafe.lazy=lambda leader,validator:Lazy(lambda:unsafe(leader,validator))
    nondet=gl.vm.run_nondet
    nondet.lazy=lambda leader,validator:Lazy(lambda:nondet(leader,validator))
    vm.warp('2026-11-28T14:00:00Z');gl.message_raw['datetime']='2026-11-28T14:00:00Z'
    vm.sender=alice;p,b=generate();cid=c.create(json.dumps(p),str(Address(bob)))
    vm.sender=bob;c.lock(cid);vm.sender=alice
    pins=[dict(role=r,commit='a'*40,path='evidence/'+r,sha256=hashlib.sha256(b[r].encode()).hexdigest(),bytes=len(b[r].encode())) for r in b]
    c.submit(cid,json.dumps(pins))
    for role,body in b.items():vm.mock_web(r'.*/'+role+'$',{'status':200,'body':body})
    review={'requirements':[dict(id='API',status='PASS',role='release_notes',quote=b['release_notes'][:140],reason='The API and return shape are explicitly unchanged.')]}
    vm.mock_llm('Independently audit dependency',json.dumps(json.dumps(review)))
    vm.mock_llm('Validate ALL proposed quotes',json.dumps(json.dumps({'grounded':True})))
    return c,cid

def test_pinned_sdk_lifecycle(direct_vm,direct_deploy,direct_alice,direct_bob):
    c,cid=setup_sdk(direct_vm,direct_deploy,direct_alice,direct_bob)
    c.assess(cid)
    assert json.loads(c.get_case(cid))['result']['outcome']=='VERIFIED'
    assert direct_vm.run_validator() is True
    with direct_vm.expect_revert():c.finalize(cid)
    from genlayer import gl
    direct_vm.warp('2026-11-28T14:02:00Z');gl.message_raw['datetime']='2026-11-28T14:02:00Z'
    c.finalize(cid);assert json.loads(c.get_case(cid))['state']=='FINAL'
