"""Synthetic fixtures, never represented as real npm advisories or CI runs."""
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def dump(path,obj):
    (ROOT/path).write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')
def generate(commit='a'*40):
    policy=dict(version=1,repository='ansabroh/DependencyFence',target_commit=commit,required_versions={'fence-example':'2.1.0'},prohibited=['unsafe-example'],max_cvss_tenths=69,min_tests=10,scan_after=1795824000,scan_before=1795840000,requirements=[dict(id='API',criterion='The release notes must explicitly state that parse(input) and its {value, errors} return shape are unchanged, and CI must document passing API regression tests covering success and malformed input. Assess these documented claims, without claiming independently reproduced software behavior.')],challenge_seconds=60)
    lock=dict(name='dependency-fence-fixture',version='1.0.0',lockfileVersion=3,packages={'':{'name':'dependency-fence-fixture','version':'1.0.0','dependencies':{'fence-example':'2.1.0'}},'node_modules/fence-example':{'version':'2.1.0'}})
    inv={'node_modules/fence-example':dict(name='fence-example',version='2.1.0')}
    scan=dict(schema=1,commit=commit,scanner='synthetic-fixture/1 (not a real security scan)',scanned_at=1795830000,inventory=inv,vulnerabilities=[])
    ci=dict(schema=1,commit=commit,passed=True,failed=0,skipped=0,tests=12,requirement_ids=['API'],summary='Synthetic CI fixture: all 12 tests pass. parse(input) retains its input signature and returns the same {value, errors} object shape; API regression tests cover success and malformed input.')
    notes='Synthetic release notes for fence-example 2.1.0. The parse(input) API and its {value, errors} return shape are unchanged. API regression tests cover both successful parses and malformed input. No compatibility workaround is required.'
    bodies={'manifest':json.dumps(lock,sort_keys=True,indent=2)+'\n','vulnerabilities':json.dumps(scan,sort_keys=True,indent=2)+'\n','ci':json.dumps(ci,sort_keys=True,indent=2)+'\n','release_notes':notes+'\n'}
    return policy,bodies
if __name__=='__main__':
    import sys
    p,b=generate(sys.argv[1] if len(sys.argv)>1 else 'a'*40)
    dump(Path('fixtures/policy.json'),p)
    for role,raw in b.items():
        path='fixtures/package-lock.json' if role=='manifest' else 'fixtures/'+role+('.txt' if role=='release_notes' else '.json')
        (ROOT/path).write_text(raw)
