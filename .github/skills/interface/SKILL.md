---
name: interface
description: interface
disable-model-invocation: true
---
Write the interface (`interface.rs` in Rust; `[folder].interface.ts` in TypeScript) for the target node folder, conforming to the folder's module documentation (`Requirements:`, cross-references, and branch contract).

- **Standalone functions:** declare the four-slot signature (`deps`, `params`, `payload`, and the two-arm `Success | Error` union in TypeScript or `Result<Success, Error>` in Rust) and every owned intermediate or emitted type, recursing down to primitives (`docs/agents/composition.md`).
- **Family calls, port interfaces, acceptance functions, and orchestrators:** return the output object or typed error **directly with no per-function return wrapper** (`docs/agents/composition.md#family-call-port-and-acceptance-signatures-rust-and-typescript`).
- **Family ports:** ensure dynamic dispatchability (`dyn`-compatible in Rust: no `Sized` bound on implementers or extended supertraits, no associated constants, no associated types, no generic methods, `&self` receiver, implementing type named nowhere else, no `async fn`, and no `impl Trait` return — returning sync `Result<Output, FamilyError>` for concrete-only families or a family-named boxed `Send` future when members include an adapter; pure `interface` in TypeScript returning `Output | FamilyError` or `Promise<Output | FamilyError>`).
- **Family errors and product wrappers:** never add concrete-specific or `Mock` variants to a family's selection or family error type; pair concrete-independent failure dispositions with uniquely owned opaque member-error sources (`Send + Sync + 'static`) or closed family-level refusal details, plus single-use pre-effect recovery extractors (`docs/agents/errors-and-returns.md#a-familys-errors`, `docs/agents/types.md#family-boundary-products-secret-wrappers-and-single-use-wrappers`).

**Completeness is set by the contract.** Declare every type the signature and its emissions require (`docs/agents/scope.md`). Close with the complete export-surface enumeration: every symbol this interface exports and its kind (`docs/agents/scope.md#coverage-canary`).

A required type whose definition cannot be grounded from the folder's module documentation and cross-referenced folders is a discovery — report it and halt (`docs/agents/discovery-halt.md`). Never type inline, widen to `unknown` as a dodge, or mint inline unions (`docs/agents/types.md`).

Conforms to: `docs/agents/composition.md`, `docs/agents/types.md`, `docs/agents/errors-and-returns.md`, `docs/agents/dependency-injection.md`, `docs/agents/families.md`.

Do only the interface file. Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.


