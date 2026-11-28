# Architecture

`DependencyFence` stores canonical JSON case records in `TreeMap[str,str]`, and separate immutable receipts keyed by case/sequence. No stateful object is captured inside a nondeterministic closure: only immutable input snapshots, strings and plain data.

```mermaid
stateDiagram-v2
    [*] --> DRAFT: owner creates immutable policy
    DRAFT --> LOCKED: reviewer locks
    LOCKED --> SUBMITTED: owner submits pins
    SUBMITTED --> REVIEWED: public assessment
    REVIEWED --> SUBMITTED: party challenges with new evidence
    REVIEWED --> FINAL: public finalization after deadline
    FINAL --> [*]
```

Strict equality handles deterministic evidence byte retrieval. The semantic leader calls an LLM and validates a bounded schema with exact quotation substrings. A validator calls the same task independently before comparing per-ID status. It then audits all proposed quotations against their named sources and locked criteria in a separate call. Invalid leader data, independent disagreement, ungrounded reasoning or validator errors reject the proposed result. No text similarity tolerance can turn a different verdict into agreement.

Hard-gate failures bypass AI because semantics cannot waive package/security/CI requirements. Deterministic aggregation chooses the final outcome and binds the result to policy hash, evidence hash and round before appending a receipt. No token handling, package installation or automatic upgrade occurs.
