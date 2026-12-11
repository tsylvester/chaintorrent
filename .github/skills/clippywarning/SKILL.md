---
name: clippywarning
description: clippyWarning
disable-model-invocation: true
---
Each Clippy warning has an owning rule that prevents it and a mechanical resolution (`docs/agents/linting-proof.md#recurring-lints-resolve-by-their-owning-rule`).

Read `docs/agents/index.md`, every Process topic, and `docs/agents/linting-proof.md`.

Pick the first offending node folder. Read its module documentation (`Requirements:`, cross-references, and branch contract) and offending file(s), locate the preventative rule and mechanical solution in the owning Standards topic, and explain:

- how to resolve the warning in the folder's file(s) strictly by the owning rule (never via `#[allow(...)]` or local type-alias dodges); and
- whether resolving it alters any cross-folder signature or module-documentation contract (which requires a planning update via `correction` / `fix`).

Halt and wait for explicit instruction to apply the edit.

Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.
