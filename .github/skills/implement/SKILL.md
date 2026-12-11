---
name: implement
description: implement
disable-model-invocation: true
---
Write the implementation (`mod.rs` in Rust; `[folder].ts` in TypeScript) for the target node folder, conforming to the folder's module documentation (`Requirements:`, cross-references, and branch contract).

- Narrow untrusted external intake on entry (`docs/agents/guards.md`); at family product boundaries, run the family's acceptance function on receipt before decoding, obtain typed views exclusively through the owning product package's receipt decoder (decoding all inputs before committing any single-use wrapper), and enforce pre-effect single-use recovery and durable store/lease custody on irreversible effects (`docs/agents/families.md`).
- Use the workspace's instrumentation facade directly (`docs/agents/logging.md`); introduce no undeclared dependencies and reach no concrete or adapter package outside a composition root (`docs/agents/boundaries.md`).

Conforms to: `docs/agents/composition.md`, `docs/agents/dependency-injection.md`, `docs/agents/types.md`, `docs/agents/errors-and-returns.md`, `docs/agents/guards.md`, `docs/agents/logging.md`, `docs/agents/families.md`.

Do only the implementation file. Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.


