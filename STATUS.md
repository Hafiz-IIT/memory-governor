# Project status

## Implemented

- SQLite-backed persistent memory with scope-aware retrieval.
- Provenance and sensitivity labels supplied by the caller.
- TTL/expiry handling, explicit forgetting, and atomic superseding.
- Heuristic phrase-based poisoning screen with explicit rejection events.
- Hash-chained audit records for write/retrieve/forget/reject/supersede events.
- Deterministic unit tests, GitHub Actions, and reproducible fixtures.

## Trust assumptions and limitations

- Provenance and sensitivity values are caller-supplied metadata, not authenticated identity claims.
- The phrase screen is heuristic and is not a standalone prompt-injection defense.
- Scope filtering is a prototype control, not independently authenticated tenant isolation.
- The audit hash chain detects edits to existing event payloads and many interior insertions, deletions, or reorderings when verification starts from the genesis value. It cannot detect tail truncation without an externally stored checkpoint, and it is not signed or protected by a secret key; an attacker able to rewrite the database and recompute the entire chain may forge a replacement history.
- Deleting a memory row does not guarantee secure physical erasure from storage media, backups, or database journals.

## Research-stage / not claimed

- encrypted storage or secrets management
- formal privacy guarantees
- production prompt-injection detection
- semantic/vector retrieval
- real multi-user access-control deployment
- real-agent longitudinal update/revocation validation

## Claims boundary

The prototype is a deterministic local SQLite implementation. Synthetic lifecycle tests do not establish performance or reliability in deployed agents.

## Version

Public prototype line: **0.1.x**.
