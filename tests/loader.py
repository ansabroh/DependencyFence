"""Small deterministic harness. External I/O is mocked; not live GenVM consensus."""
import importlib.util
import sys
import types
from pathlib import Path

def load():
    mod=types.ModuleType('genlayer')
    class Return:
        def __init__(self,value): self.calldata=value
    class VM:
        Return=Return if False else None
        def run_nondet_unsafe(self,leader,validator):
            answer=leader()
            self.last_validator=validator
            self.last_answer=answer
            assert validator(Return(answer)), 'validator disagreement'
            return answer
    vm=VM();vm.Return=Return
    gl=types.SimpleNamespace(Contract=object,public=types.SimpleNamespace(write=lambda x:x,view=lambda x:x),message=types.SimpleNamespace(sender_address='0x'+'1'*40,contract_address='0x'+'9'*40,chain_id=61999),vm=vm,nondet=types.SimpleNamespace(web=types.SimpleNamespace(),exec_prompt=None),eq_principle=types.SimpleNamespace(strict_eq=lambda f:f()))
    mod.gl=gl;mod.TreeMap=dict;mod.u256=int;mod.Address=str
    old=sys.modules.get('genlayer');sys.modules['genlayer']=mod
    try:
        spec=importlib.util.spec_from_file_location('dependency_fence_test',Path(__file__).parents[1]/'contracts/dependency_fence.py')
        w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
    finally:
        if old:sys.modules['genlayer']=old
        else:sys.modules.pop('genlayer',None)
    return w
