# Evidence schema and reproducibility

The example in `fixtures/` is synthetic. `fence-example` is a fictional package used only to exercise the protocol. Its security scan and 12-test CI result are assertions in fixtures, not results of running a real package or public vulnerability scan.

## Policy

`fixtures/policy.json` is the complete example. Fields are exact:

- `version`: 1; `repository`: owner/name; `target_commit`: full 40-character commit.
- `required_versions`: name to exact stable x.y.z; all occurrences of a required name must match.
- `prohibited`: names banned anywhere in the lockfile, including nested packages.
- `max_cvss_tenths`: integer 0–100; a higher reported score violates.
- `min_tests`: completed CI tests required (`tests - skipped`); failures or `passed=false` violate.
- `scan_after`, `scan_before`: inclusive Unix-second report window; the window must end by case creation.
- `requirements`: 1–8 unique `{id, criterion}` records. Every ID must appear in CI requirement mapping for a complete result.
- `challenge_seconds`: 60–604800.

`policy_hash = SHA256(canonical(policy))`; canonical means sorted keys, ASCII escaping, compact separators and UTF-8. Hashes cover bytes, not parsed equivalence.

## Four artifacts

1. `manifest`: native npm `package-lock.json`, lockfileVersion 3 with a root packages entry and 1–100 installed package paths. Stable numeric versions only. Nested `node_modules/` and scoped names are supported.
2. `vulnerabilities`: exact `{schema:1, commit, scanned_at, scanner, inventory, vulnerabilities}`. Inventory maps each installed package path to `{name,version}` and must exactly equal the lockfile inventory. `vulnerabilities` is a bounded list of `{id,path,cvss_tenths}` for unresolved findings applicable to those exact installed entries. Empty findings is a publisher assertion, not an independent assurance.
3. `release_notes`: bounded UTF-8 text describing compatibility and migration risks.
4. `ci`: exact `{schema:1,commit,passed,failed,skipped,tests,requirement_ids,summary}`. `passed` is boolean; counts are integers; `tests` includes skipped cases. IDs are unique locked requirement IDs. Summary contains meaningful test coverage descriptions for semantic assessment.

Both report `commit` fields must equal the target source commit. `scripts/make_fixtures.py TARGET_COMMIT` regenerates example reports. Never regenerate a published pinned fixture without a new commit and new pins.

## Prepare pins

```sh
python scripts/prepare.py TARGET_COMMIT REPORTS_COMMIT
```

This creates `docs/pins.json` and `docs/calls.json` using actual file bytes. It expects the manifest at `fixtures/package-lock.json` in the target commit and reports in the reports commit. Use generated calls in Studio; replace the example reviewer with a separate controlled Studio account. Pin hashes are exact and include trailing newlines.

## Receipts

`get_receipt(case_id, sequence)` returns append-only canonical JSON. Remove `hash`, recompute SHA-256 over canonical remaining fields, check `previous` against prior receipt hash and check final hash equals on-chain `get_case().head`.

```sh
python scripts/verify_receipts.py evidence/case-live.json evidence/receipts-live.json
```

Each ASSESS detail contains the result and its decision hash. A challenge preserves that history, clears the current result, and requires different pins while retaining the immutable policy and source target.

`evidence/deployment.json` and exported RPC receipts distinguish deployed state from mocked tests. Only explicitly recorded finalized SUCCESS transactions demonstrate live execution; schema success and a deployment alone do not prove semantic consensus.

## Live fixture scopes

Case 1 locks a broad claim about preserving actual API behavior. Two assessments were rejected by validators; that case remains SUBMITTED with no assessment result. The rejected transactions are retained in the deployment manifest and diagnostic exports.

Case 2 is a separate immutable policy, not an edit to case 1. Its criterion explicitly assesses what the release notes and CI report document, rather than independently reproduced software behavior. It uses the same security thresholds and source commit, and a 300-second challenge window. Its exact policy and historical arguments are `docs/policy-live.json` and `docs/calls-live.json`. Any successful result for case 2 applies only to that documented-evidence scope.

The v1 path grammar allows letters, digits, underscore and hyphen in the first path segment, with dots allowed in subsequent segments. For conventional `.json` filenames, use a directory path such as `fixtures/package-lock.json` or `evidence/package-lock.json` in the locked target commit. Root-level dotted filenames are not accepted by this version.
