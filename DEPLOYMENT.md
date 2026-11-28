# Deployment and operation

Deploy `contracts/dependency_fence.py` as a single file in [GenLayer Studio](https://studio.genlayer.com/contracts). It has no constructor parameters. The source contains an explicit py-genlayer runner pin accepted by GenVM lint and SDK validation.

Use **Normal (Full Consensus)**; do not select Leader Only. Use Studio's built-in wallet; no wallet seed or private key is needed in this repository. This is a Studio/Studionet contract, not a mainnet audit.

Contract: [0x895D619BD22358dDbD32CA069c9903208Eb92411](https://explorer-studio.genlayer.com/address/0x895D619BD22358dDbD32CA069c9903208Eb92411)

Deployment transaction: [0xa8646580012da490de9875d3216bac649e16a1d1c25f72bb16c6b85ea09c3cad](https://explorer-studio.genlayer.com/transactions/0xa8646580012da490de9875d3216bac649e16a1d1c25f72bb16c6b85ea09c3cad)

## Full lifecycle

1. Prepare policy with real source commit and an ended scan window. Have evidence reports published in another commit, with internal commit fields referencing the source target.
2. From owner account, `create(policy_json, reviewer_address)`; retain returned case ID.
3. Switch to the reviewer account and call `lock(case_id)`.
4. Switch back to owner and call `submit(case_id, pins_json)`.
5. Call `assess(case_id)` in Full Consensus mode. Wait for FINALIZED, inspect execution success and votes; then read `get_case(case_id)` from finalized state.
6. Optionally challenge with new pins and a specific reason before `finalize_at`; the target manifest still belongs to the original source commit.
7. After deadline call `finalize(case_id)`, wait for finality and export the case and receipts.

The result is provisional while REVIEWED. A challenged case has no current result until reassessed. A final INCONCLUSIVE is allowed and remains visibly distinct from VERIFIED.

## Read-only verification

`npm run schema` requests live Studionet schema extraction. `npm run verify:live` reads the deployment transaction and code, checks final execution and exact deployed bytes, and exports evidence. No private key is used by either script.

The separate SDK test suite uses mocked network and model calls; it does not demonstrate live validator independence or finality. Consult `evidence/verified-live.json` for actual recorded network verification.

Official references consulted:

- https://docs.genlayer.com/developers/intelligent-contracts/equivalence-principle
- https://docs.genlayer.com/developers/intelligent-contracts/features/non-determinism
- https://docs.genlayer.com/developers/intelligent-contracts/examples/snippets
