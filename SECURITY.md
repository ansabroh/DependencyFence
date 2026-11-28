# Security model

## Enforced properties

- Immutable case policies, separate owner/reviewer permissions, public assessment and timed public finalization.
- Evidence bound to full Git commits, exact SHA-256 and byte lengths. Manifest must be fetched from the locked target source commit.
- Only raw.githubusercontent.com URLs constructed from validated repository, commit and bounded relative path components. No caller-provided URLs or executable evidence. Dot traversal and duplicate JSON keys are rejected.
- Input limits: four artifacts, 32 KB total, 16 KB/file; 100 packages and advisories; eight criteria; three assessment rounds. No unbounded application-level retry loop.
- Strict parsing excludes JSON NaN/Infinity, bool-as-integer, ranges, prereleases, workspace links, aliases with a different declared name, unsupported lockfile versions and unknown report fields.
- Complete scanner inventory equality with the supplied lockfile; transitive and nested entries included.
- Leader output never directly chooses the overall outcome. Deterministic aggregation decides. Validators independently reproduce exact per-requirement statuses and audit quotation support against the locked criterion.
- Prompts treat every source field as untrusted data. Quotes must be exact source substrings, then checked semantically. Invalid model schemas become UNKNOWN; validator disagreement rejects consensus rather than silently accepting a verdict.
- Receipts include domain, chain, contract, case, sequence, timestamp, actor, prior hash and details; assessment decision hashes bind policy, evidence and round. No upgrades or administrative overwrite API.

## Explicit limits

A report's repository publisher is the trust root: commit hashes are integrity references, not proof of truthful CI or exhaustive vulnerability discovery. No cryptographic CI issuer signatures, live advisory lookups, package tarball integrity verification or reproducible builds are implemented. npm `resolved` and tarball `integrity` are not independently verified. Report inventories are checked against the supplied lockfile, not an installed filesystem. Do not treat package labels as registry authenticity proof.

Only stable x.y.z package versions are supported; prereleases, other ecosystems, aliases and workspace evidence should receive INCONCLUSIVE. Larger real-world lockfiles require a new bounded adapter or separate policy scope; do not trim a lockfile to make it appear fully scanned.

A hard failure is conclusive only within well-formed, bound evidence. Bad evidence is INCONCLUSIVE. Consensus may fail/revert for model outages or disagreement; the pending case stays submitted and no success receipt is produced. Each successful assessment consumes one round; reversion cannot impose a global limit on transactions outsiders submit or protocol recovery attempts.

Hash-linked history detects edits in an exported history only when the final head is checked against a trusted chain read. Model consensus reduces single-model dependence; it cannot eliminate hallucinations, prompt injection or colluding validators. Different accounts do not establish independent people. No funds, escrow, automatic upgrade execution, package installation or security certification.

Report vulnerabilities privately to the repository owner. Never publish keys or sensitive reports as evidence: raw GitHub artifacts and on-chain data are public.
