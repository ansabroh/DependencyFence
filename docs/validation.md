# Validation record

- 60 local tests passed, including real pinned SDK execution with mocked web/model calls and closure pickling enabled.
- GenVM lint and SDK validation passed. Eight public methods: six writes, two views.
- Live Studionet schema extraction accepted the deployed final source.
- Initial implementation CI: https://github.com/ansabroh/DependencyFence/actions/runs/46127848953
- Reviewer address normalization CI: https://github.com/ansabroh/DependencyFence/actions/runs/46128369348
- Full final deployment evidence is in `evidence/verified-live.json`; model/network consensus must be checked separately from local tests.

The initial contract was superseded after live testing found Studio integer encoding of Address arguments. The final signature accepts and validates an explicit hexadecimal address string. Source and successful deployment evidence for the initial implementation are preserved in `evidence/initial-deployment/`; that instance must not be used for new cases.

Live case 2 completed ASSESS, CHALLENGE and ASSESS round 2. Both assessments reached MAJORITY_AGREE with SUCCESS execution and a VERIFIED document-scope result. The additional CI artifact has different SHA-256/bytes and commit provenance. The first receipt's policy remains immutable through the challenge. Transaction finality and application finalization are recorded separately in the deployment manifest.

Final case 2 is FINAL / VERIFIED in round 2, with seven receipts. Finalization transaction: `0x0ccf4445808bda0172d37143a1a148513513a5aef1ce20283e3320516c63ee84`. Source hash: `e37f0774f7eef8920ca20c71bbf59ab646baae7f4dbe141f4567cf3bb1b630a4`. A temporary RPC database error interrupted the bulk exporter; all transaction projections were already exported, and a stable case snapshot plus a separate final-state verifier completed source, finality and receipt-head checks. The offline assembly script labels its provenance and does not claim a new network query.
