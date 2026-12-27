# Memory Governor

<p align="center">
  <strong>Governed Memory for Long-Lived AI Agents</strong><br/>
  <sub>Persistent memory with provenance, scope, sensitivity, expiry and explicit forgetting.</sub>
</p>

<p align="center">
  <a href="https://github.com/Hafiz-IIT/memory-governor/actions"><img src="https://img.shields.io/github/actions/workflow/status/Hafiz-IIT/memory-governor/ci.yml?label=CI" alt="CI"/></a>
  <img src="https://img.shields.io/badge/status-research%20prototype-blue" alt="Research prototype"/>
  <img src="https://img.shields.io/badge/storage-SQLite-informational" alt="SQLite"/>
</p>

![Architecture](docs/architecture.svg)

## Research question

**How should an agent decide whether an old memory is still authoritative enough to retrieve and use?**

The project treats memory as governed state—not as an unlimited transcript.

## Architecture

```
Write
 ↓
Provenance + sensitivity + scope
 ↓
Poison / validity checks
 ↓
Persistent store
 ↓
Governed retrieval
 ↓
Expiry / supersede / forget
 ↓
Audit trail
```

## Try it

```bash
python memory_governor.py
python -m unittest discover -s tests -v
```

The second-stage implementation in `retention_policy.py` adds provenance-aware and age-bounded retrieval on top of the persistent store.

## Implemented

- SQLite-backed persistence
- provenance labels
- scoped retrieval
- sensitivity labels
- TTL / expiry
- explicit forgetting
- memory-poison screening
- hash-chained audit logging with optional external tail checkpoints
- retention-policy layer
- deterministic tests + CI

## Security and trust boundaries

The poison screen is a narrow, deterministic phrase heuristic. It normalizes Unicode compatibility forms and removes Unicode format-control characters before checking a small denylist. This reduces a few trivial obfuscations; it does not detect semantic prompt injection, paraphrases, malicious tool instructions, or every Unicode confusable.

The provenance and sensitivity fields are labels supplied by the caller, not cryptographically authenticated identities or authorization claims. Scope filtering is application-level filtering inside this SQLite prototype, not a deployed multi-tenant security boundary. The audit table is stored in the same SQLite database and is hash-chained. It detects ordinary event-payload edits and many interior insertions, deletions or reorderings when verification starts from the trusted genesis value. `audit_checkpoint()` returns a tail ID/hash that can detect later tail truncation when passed to `verify_audit_chain(checkpoint)`; the caller must protect that checkpoint outside this database. The checkpoint is not signed by this library, and an attacker able to rewrite both the database and checkpoint can still recompute the chain. This is tamper-evident under a limited threat model, not a secure audit service. No encryption-at-rest or formal privacy guarantee is provided.

## Design principle

A memory can be **stored without being trusted**. Retrieval policy is therefore separate from persistence.

## Research boundary

No claim is made that this constitutes a production memory-security solution. The repository is an inspectable prototype for experimenting with governance mechanisms.

Related work: [Agent Evidence Probes](https://github.com/Hafiz-IIT/agent-evidence-probes) · [~haf.s__ OS Core](https://github.com/Hafiz-IIT/hafs-os-core)

## Reproducibility

Start with `tests/` and `docs/ARCHITECTURE.md`. All included tests are deterministic and run in GitHub Actions.
