# Roadmap

## Completed in the current prototype
- [x] SQLite-backed scoped memory storage and retrieval
- [x] Caller-supplied provenance and sensitivity metadata
- [x] TTL expiry, explicit forgetting and atomic superseding
- [x] Heuristic poisoning screen with explicit rejection events
- [x] Hash-chained audit records for write/retrieve/forget/reject/supersede
- [x] External audit checkpoint API for tail-truncation detection when checkpoint is stored separately
- [x] Deterministic lifecycle, retention and Tier 2 dataset tests
- [x] CI and reproducible fixtures

## Remaining local engineering
1. Add an encrypted-at-rest storage adapter with explicit key-management and rotation interfaces.
2. Add stale-memory conflict resolution and policy tests for superseded facts.
3. Add semantic retrieval behind the current scope/provenance filters; preserve deterministic lexical fallback.
4. Add backup/restore lifecycle tests and document what forgetting does not erase.
5. Add a signed external audit-checkpoint example and tamper/replay tests.

## External validation still required
- Longitudinal evaluation with a real agent's memory updates and revocations.
- Independent security review of scope enforcement, poisoning heuristics and audit assumptions.
- Multi-user isolation testing in a real authenticated host.

Deleting a row does not establish secure physical erasure from media, backups or database journals. Caller-supplied provenance is not authenticated identity. The current implementation is a local deterministic prototype, not a production privacy or prompt-injection guarantee.
