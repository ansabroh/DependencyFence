# DependencyFence

A standalone GenLayer Intelligent Contract for evidence-backed dependency upgrade assessments. It locks security and compatibility requirements, checks commit-pinned npm lockfiles and reports, and uses independently reproduced AI reasoning for compatibility claims.

**Contract:** [0xDAb8BC3a4965246f57e783fE3fA7eC301dA62290](https://explorer-studio.genlayer.com/address/0xDAb8BC3a4965246f57e783fE3fA7eC301dA62290) · GenLayer Studio / Studionet

**Validation:** 60 tests pass. Live case 2 completed the full lifecycle, including a challenge and reassessment, and finalized VERIFIED for its documented-evidence criterion. [Finalized evidence](evidence/finalized-live.json) · [Transactions](docs/evidence-index.md)

**Scope:** An assessment of submitted evidence against an agreed policy, never a guarantee of vulnerability-free software. Current adapter supports npm package-lock v3 with exact stable semantic versions. The supplied example package, reports and release notes are explicitly synthetic.

## Outcomes

| Outcome | Deterministic meaning |
|---|---|
| VERIFIED | All numeric/package gates pass, every criterion has test mapping and independent semantic PASS |
| CONDITIONAL | All hard gates pass, no unknown criteria, and at least one documented compatible mitigation or residual risk |
| VIOLATION | A validated hard gate fails, or semantic evidence explicitly contradicts a locked requirement |
| INCONCLUSIVE | Unavailable, malformed, unbound or stale evidence; missing test mapping; ambiguous semantic support |

A validated failure has precedence over ambiguity within a well-formed evidence set. Invalid evidence yields INCONCLUSIVE before any content is treated as a proven failure. Threshold comparison is `cvss_tenths > max_cvss_tenths`; equality passes.

## Workflow

1. An owner calls `create(policy_json, reviewer)` with an immutable policy and a distinct reviewer address.
2. The reviewer calls `lock(case_id)`. Neither party can edit the policy, including its repository, target commit, thresholds or criteria.
3. The owner calls `submit(case_id, pins_json)` with four SHA-256 and exact UTF-8 byte-length pins.
4. Anyone calls `assess(case_id)`. GenLayer independently fetches identical pinned bytes under strict equality; deterministic logic checks package identity/version, nested packages, banned names, the complete report inventory, vulnerability scores, commit linkage, scan window and CI results.
5. For valid evidence without hard failures, leader and validators each independently assess all semantic criteria. A custom Equivalence Principle compares exact per-ID statuses and separately checks the proposed quotations in context.
6. Either party may `challenge` before the deadline with different evidence pins at the same locked target source commit. At most three total rounds; old receipts remain readable.
7. Anyone may `finalize` after the challenge deadline. Final cases cannot change.

The different reviewer address enforces account separation, not proof of different human ownership. This is an application challenge process, distinct from protocol appeals.

## Evidence and trust

Four roles: `manifest`, `vulnerabilities`, `release_notes`, `ci`. Every pin contains `role`, `commit` (40 lowercase hex), `path`, `sha256`, `bytes`. Only `https://raw.githubusercontent.com/<locked repository>/<full commit>/<validated path>` is constructed. No custom host, credentials, query, fragment or branch names. The manifest pin must use the target source commit. Reports may be created in later commits and must internally refer to the target source commit; this avoids self-referential commit hashes.

Fetched response status, digest and exact byte length must agree. Four files, at most 16 KB each and 32 KB combined; 100 installed package entries, 100 vulnerability instances, 8 semantic requirements. No submitted code is executed. See [EVIDENCE.md](EVIDENCE.md) for schemas and limitations.

Evidence files with dotted filenames must be placed under a directory, such as `evidence/package-lock.json`; root-level dotted filenames are outside the v1 path grammar.

Git provenance proves which bytes were submitted; it does **not** prove a scanner was exhaustive or CI actually ran. These are repository-authored reports, not issuer-signed attestations. A malicious maintainer can fabricate reports. Consumers must independently trust the evidence publisher and the locked policy. The verifier does not contact advisory databases, check npm tarball provenance, or discover absent vulnerabilities.

## Run checks

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
genvm-lint check contracts/dependency_fence.py
genvm-lint schema contracts/dependency_fence.py
npm ci
npm run schema
```

60 tests cover all four outcomes, nested version mismatches, prohibited dependencies, CVSS boundaries, CI coverage mapping, malformed inputs, hash/byte mismatch, unsafe URLs, fabricated quotes, independent validator rejection, roles, challenge bounds, finality and receipt integrity. One test executes the actual pinned SDK with mocked I/O; tests are not live multi-node evidence.

See [DEPLOYMENT.md](DEPLOYMENT.md), [SECURITY.md](SECURITY.md), [SUBMISSION.md](SUBMISSION.md) and [docs/architecture.md](docs/architecture.md).

The live documented-evidence case uses the exact policy in `docs/policy-live.json`. Its result assesses release-note and CI claims, not independently reproduced package behavior. The original broader case remains without a result after validator disagreements; see EVIDENCE.md.
