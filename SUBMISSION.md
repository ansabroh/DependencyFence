# Intelligent Contracts submission

**Title:** DependencyFence — Dependency Upgrade Verification

**Notes / Description:**

DependencyFence is a standalone GenLayer Intelligent Contract that assesses dependency upgrades against immutable security and compatibility requirements. It verifies commit-pinned npm lockfiles, vulnerability inventories, CVSS thresholds, prohibited packages and CI evidence. Leader and validators independently assess compatibility claims; a custom Equivalence Principle compares per-requirement outcomes and checks source quotations in context. Outcomes are VERIFIED, CONDITIONAL, VIOLATION or INCONCLUSIVE. Separate owner/reviewer actions, bounded challenges, timed finalization and hash-linked receipts preserve assessment history. Includes 60 adversarial and SDK tests, live consensus evidence and reproducible receipts. Results assess submitted evidence and do not guarantee vulnerability-free software.

**Evidence:**

- Repository: https://github.com/ansabroh/DependencyFence
- Contract: https://explorer-studio.genlayer.com/address/0xDAb8BC3a4965246f57e783fE3fA7eC301dA62290
- Source: https://github.com/ansabroh/DependencyFence/blob/main/contracts/dependency_fence.py
- Tests: https://github.com/ansabroh/DependencyFence/tree/main/tests
- Deployment evidence: https://github.com/ansabroh/DependencyFence/tree/main/evidence
- Security limits: https://github.com/ansabroh/DependencyFence/blob/main/SECURITY.md

- Live finalized assessment: https://github.com/ansabroh/DependencyFence/blob/main/evidence/finalized-live.json
- Full transaction index: https://github.com/ansabroh/DependencyFence/blob/main/docs/evidence-index.md

**Live verification scope:** Case 2 completed create, lock, submit, assess, challenge, reassess and finalize. Both semantic rounds reached full consensus; the final outcome is VERIFIED for explicitly documented claims in synthetic fixtures. Case 1's broader claim had rejected assessments and remains without a result. This is disclosed rather than presented as successful software-behavior verification.
