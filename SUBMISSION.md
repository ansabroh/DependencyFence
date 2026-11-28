# Intelligent Contracts submission

**Title:** DependencyFence — Dependency Upgrade Verification

**Notes / Description:**

DependencyFence is a standalone GenLayer Intelligent Contract that assesses dependency upgrades against immutable security and compatibility requirements. It verifies commit-pinned npm lockfiles, vulnerability inventories, CVSS thresholds, prohibited packages and CI evidence. Leader and validators independently assess compatibility claims; a custom Equivalence Principle compares per-requirement outcomes and checks source quotations in context. Outcomes are VERIFIED, CONDITIONAL, VIOLATION or INCONCLUSIVE. Separate owner/reviewer actions, bounded challenges, timed finalization and hash-linked receipts preserve assessment history. Includes adversarial tests, pinned SDK checks and reproducible evidence. Results assess submitted evidence and do not guarantee vulnerability-free software.

**Evidence:**

- Repository: https://github.com/ansabroh/DependencyFence
- Contract: https://explorer-studio.genlayer.com/address/0x895D619BD22358dDbD32CA069c9903208Eb92411
- Source: https://github.com/ansabroh/DependencyFence/blob/main/contracts/dependency_fence.py
- Tests: https://github.com/ansabroh/DependencyFence/tree/main/tests
- Deployment evidence: https://github.com/ansabroh/DependencyFence/tree/main/evidence
- Security limits: https://github.com/ansabroh/DependencyFence/blob/main/SECURITY.md
