---
name: implement
description: implement
disable-model-invocation: true
---
Write the implementation (`mod.rs` in Rust; `[folder].ts` in TypeScript) for the target node folder, conforming to the folder's module documentation (`Requirements:`, cross-references, and branch contract).

- Narrow untrusted external intake on entry (`docs/agents/standards/code/guards.md`); at family product boundaries, run the family's acceptance function on receipt before decoding, obtain typed views exclusively through the owning product package's receipt decoder (decoding all inputs before committing any single-use wrapper), and enforce pre-effect single-use recovery and durable store/lease custody on irreversible effects (`docs/agents/standards/families.md`).
- Use the workspace's instrumentation facade directly (`docs/agents/standards/code/instrumentation/facade.md`); introduce no undeclared dependencies and reach no concrete or adapter package outside a composition root (`docs/agents/standards/structure/boundaries.md`).

Conforms to: `docs/agents/standards/code/composition.md`, `docs/agents/standards/code/dependency-injection.md`, `docs/agents/standards/code/types.md`, `docs/agents/standards/code/errors-and-returns.md`, `docs/agents/standards/code/guards.md`, `docs/agents/process/proof/debugging.md`, `docs/agents/standards/code/instrumentation.md`, `docs/agents/standards/families.md`.

Do only the implementation file. Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.


