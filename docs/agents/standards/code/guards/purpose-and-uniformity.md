# Purpose and uniformity

Part of [Guards](../guards.md).

## Purpose — the three jobs a guard does

1. **Narrow `unknown` at a runtime boundary** — data from configuration documents, wire JSON, an API, or user input, where the compiler has no jurisdiction over shape.
2. **Enforce invariants the type system cannot express** — non-empty strings, numeric ranges, enum membership, cross-field rules ("`mode` `"custom"` requires `customLimit`"). The compiler checks shape; the guard checks content.
3. **Channel management** — a runtime tripwire so a half-formed object hits a brick wall at every untrusted boundary crossing, regardless of who authored the producer.

The guard is only a tripwire if the guard itself is complete. The thing that certifies completeness is the guard **test** (see [tests](../../testing/scopes/guard.md)) — the per-property case checklist. Guard without guard-test is a tripwire the author can quietly disconnect.

## Guard everything (TypeScript implementer) — uniformity, no judgment

In TypeScript, write a guard for **every** type the interface exports, deps included. The implementer never classifies a type as "needs a guard or not" — every owned type gets one.

Rust has no separate guard file (see [workplan-structure](../../structure/workplan-structure/element-files.md)); a Rust intake function narrows untrusted input on entry as [Guard on entry](guard-on-entry.md) shows, and family-boundary products in both Rust and TypeScript validate through their owning product package's receipt decoder (see [Family product boundaries](guard-on-entry.md) below).

The **body** of each guard is what varies, and choosing it is author guidance, not implementer judgment:

- **Data types** (payload, params, produced objects) → check invariants: presence, non-empty, ranges, enum membership, cross-field rules, and the type of every property (delegating to owned or imported guards).
- **Deps / behavior types** → presence-of-method checks only. These are shallow by nature: a guard can assert `typeof x.warn === "function"`, never that it behaves. A passing deps-guard test proves presence, never behavior — never read it as behavioral coverage.
