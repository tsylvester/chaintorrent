---
name: interface
description: interface
disable-model-invocation: true
---
Write the interface (`interface.rs` in Rust; `[folder].interface.ts` in TypeScript) for the target node folder, conforming to the folder's module documentation (`Requirements:`, cross-references, and branch contract).

- **Standalone functions:** declare the four-slot signature (`deps`, `params`, `payload`, and the two-arm `Success | Error` union in TypeScript or `Result<Success, Error>` in Rust) and every owned intermediate or emitted type, recursing down to primitives (`docs/agents/standards/code/composition.md`).
- **Family calls, port interfaces, acceptance functions, and orchestrators:** return the output object or typed error **directly with no per-function return wrapper** (`docs/agents/standards/code/composition/family-port-acceptance-signatures.md`).
- **Family ports:** ensure dynamic dispatchability (`dyn`-compatible in Rust: no `Sized` bound on implementers or extended supertraits, no associated constants, no associated types, no generic methods, `&self` receiver, implementing type named nowhere else, no `async fn`, and no `impl Trait` return — returning sync `Result<Output, FamilyError>` for concrete-only families or a family-named boxed `Send` future when members include an adapter; pure `interface` in TypeScript returning `Output | FamilyError` or `Promise<Output | FamilyError>`).
- **Family errors and product wrappers:** never add concrete-specific or `Mock` variants to a family's selection or family error type; pair concrete-independent failure dispositions with uniquely owned opaque member-error sources (`Send + Sync + 'static`) or closed family-level refusal details, plus single-use pre-effect recovery extractors (`docs/agents/standards/code/errors-and-returns/family-errors.md`, `docs/agents/standards/families/secret-and-single-use-products.md`).

**Completeness is set by the contract.** Declare every type the signature and its emissions require (`docs/agents/process/turn/scope.md`). Close with the complete export-surface enumeration: every symbol this interface exports and its kind (`docs/agents/process/turn/scope.md#coverage-canary`).

A required type whose definition cannot be grounded from the folder's module documentation and cross-referenced folders is a discovery — report it and halt (`docs/agents/process/turn/discovery-halt.md`). Never type inline, widen to `unknown` as a dodge, or mint inline unions (`docs/agents/standards/code/types.md`).

Conforms to: `docs/agents/standards/code/composition.md`, `docs/agents/standards/code/types.md`, `docs/agents/standards/code/errors-and-returns.md`, `docs/agents/standards/code/dependency-injection.md`, `docs/agents/standards/families.md`.

Do only the interface file. Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.


