# Errors and Returns

Every fallible operation returns a typed two-arm outcome, and every error is surfaced intact with full type fidelity. This topic owns error **representation**, **handling**, **equality**, **opaque-source recovery**, and **single-use input recovery** across Rust and TypeScript; [composition](composition.md) owns signature shapes.

Cited by: planning view (folder module-documentation branch contracts) and implementation view (interface, unit test, contract test, and implementation steps). Governed by all Process topics.

## Errors are typed

- Errors are explicitly typed. You know which errors a function can produce — do not guess the error kind with a ternary.
- Each error is a single, specific failure explaining what went wrong and where.
- Family calls, port methods, family acceptance functions, and the orchestrator return either their output object or their typed error directly (`Result<MyOutput, MyFamilyError>` in Rust; `MyOutput | MyFamilyError` in TypeScript), with **no per-function return wrapper**.

## Ownership, thread safety, and secret safety

- **Unique ownership and thread safety.** Every error type — member errors, family errors, and the orchestrator error — owns its data, is never reference-shared (`Arc` and `Rc` are prohibited), and can always cross threads (`Send + Sync + 'static` in Rust). Where a concrete or adapter encounters a vendor error handle that cannot cross threads, it confines that handle locally and captures its owned, thread-safe facts in the member error.
- **Secret safety.** Raw secret bytes never enter an error. Where pre-effect recovery returns an unconsumed secret-bearing input inside an error, it stays inside its secret wrapper, which renders only its form descriptor in `Debug`/`Display` (Rust) and `toString`/`toJSON`/inspect (TypeScript) so the error can reach instrumentation safely (see [types](types.md#family-boundary-products-secret-wrappers-and-single-use-wrappers)).

## Errors are surfaced, never altered

- Every error is surfaced, every single time.
- Errors are never swallowed, never persisted as stored errors, and never coerced into lossy strings or codes.
- When a dependency or inner family call returns a typed error, carry it unchanged. When a failure originates in the current function (validation or violated precondition), return a specific typed error owned by this module or family.

### Naming a variant that carries a callee's error

A variant carrying a callee's error intact is named by the distinguishing noun of the callee — its family, port, or module — never by the callee's verb: `Storage(StorageError)`, not `ReadStorage(StorageError)`. No prefix and no suffix is shared across every variant of one enum.

Mechanical resolution, applied when `clippy::enum_variant_names` fires, and applied when authoring an error enum so it never fires:

- List the enum's variant names and find the word they all begin with or all end with.
- Rename each variant with that shared word removed so each is the distinguishing noun alone: `CallFirstPort` becomes `FirstPort`, `CallSecondPort` becomes `SecondPort`.
- Leave every carried type unchanged; only the variant identifier changes.
- Rename every reference to each variant across the folder and its tests.
- If removing the shared word leaves two variants with one name, distinguish each by its specific port or module noun.
- Never add `#[allow(clippy::enum_variant_names)]` and never rename a carried type to dodge the lint.

<a id="a-familys-errors"></a>
## A family's errors

A family declares **one error type** for all its concretes and adapters. The family error never enumerates concrete-specific variants (because the family package does not depend on concrete or adapter packages). Instead, it pairs:

1. **A concrete-independent failure disposition:**
   - `ValueRefusal` — payload or service refusal with no irreversible effect performed;
   - `PreEffectFailure` — failure before an irreversible effect enters in-flight store custody;
   - `SettledPostEffectFailure` — observed failure after an effect settled;
   - `AmbiguousInFlightFailure` — failure while an irreversible effect is in flight and unsettled.
2. **A closed family-level cause:**
   - **Member source** — the concrete's or adapter's own member error carried unchanged as a uniquely owned opaque source (`Box<dyn std::error::Error + Send + Sync + 'static>` in Rust, recoverable by reference via standard error-trait downcasting only by code that names that member; a private opaque `Error` cause in TypeScript recoverable by reference via `instanceof` or a typed recovery method only by code importing that member's error class); or
   - **Family-level refusal detail** where no live member error exists: receipt form refusal, unselected identifier, replayed-failure outcome record, live-lease conflict, key-payload mismatch, or already-claimed single-use output.

Where a concrete makes an inner family call, the concrete's typed member error carries that inner family's error unchanged.

```rust
// my_family/error/interface.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MyFamilyDisposition {
    ValueRefusal,
    PreEffectFailure,
    SettledPostEffectFailure,
    AmbiguousInFlightFailure,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MyFamilyRefusalDetail {
    ReceiptFormRefusal { expected_slot: &'static str },
    UnselectedIdentifier { identifier: MyFamilyIdentifier },
    ReplayedFailure { outcome: MyOutcomeRecord },
    LiveLeaseConflict,
    KeyPayloadMismatch,
    AlreadyClaimedSingleUseOutput,
}
```

```ts
// myFamily/error/error.interface.ts
export type MyFamilyDisposition =
  | "valueRefusal"
  | "preEffectFailure"
  | "settledPostEffectFailure"
  | "ambiguousInFlightFailure";

export type MyFamilyRefusalDetail =
  | { readonly kind: "receiptFormRefusal"; readonly expectedSlot: string }
  | { readonly kind: "unselectedIdentifier"; readonly identifier: MyFamilyIdentifier }
  | { readonly kind: "replayedFailure"; readonly outcome: MyOutcomeRecord }
  | { readonly kind: "liveLeaseConflict" }
  | { readonly kind: "keyPayloadMismatch" }
  | { readonly kind: "alreadyClaimedSingleUseOutput" };
```

## Orchestrator error, single-use recovery, and pre-run refusals

- **Orchestrator error.** The orchestrator returns a single opaque error type. It holds the triggering family's error unchanged, attaches the identity of the stage that raised it as context, records any compensation stage errors alongside their stage identities if compensation also failed, and lets callers recover each family or member error by reference via type. The orchestrator declares no per-family wrapper and never converts an opaque error into a form that loses type recovery.
- **Single-use input recovery.** On a `ValueRefusal` or `PreEffectFailure` (including when a pre-effect store write fails before taking custody, a stage has no irreversible effect, or a service definitively refuses without performing an effect), the family error and the orchestrator error carry all unconsumed single-use inputs by move and expose a consuming by-value extractor to recover them — including, on the orchestrator error, any unconsumed single-use products still queued for unexecuted DAG stages. A `ReplayedFailure` yields no single-use wrapper, having returned them on the initial refusal.
- **Distinct pre-run refusals.** Plan-intake and settings-admission **configuration refusals**, pre-fold **service-declaration refusals**, and the fold's **composition refusal** are each their own distinct error types, separate from every family error and from runtime value refusals.

## Outcome records are data, never errors

When an irreversible stage settles, the durable idempotency store records an **outcome record** holding either the output products' encodings or the settlement observed from the outside service. An outcome record holds nothing read from an error, no error type declares a code for it, and a member error is never reconstructed from it. Retrying a settled failure returns the family's `ReplayedFailure` refusal detail carrying the outcome record.

## Error equality and opaque-source recovery

- **Outer equality.** Every family error and the orchestrator error implement equality over their disposition, stage context, family-level refusal details, and every owned field other than opaque sources.
- **Member error equality.** Every member error derives or implements equality, except a member error carrying unchanged a vendor error that lacks equality: it omits only equality, and that omission propagates only through member errors holding it and stops at the opaque source boundary.
- **Wrapper equality and test assertions.** The secret wrapper and single-use wrapper implement constant-time equality over form descriptor and content only under the test configuration. A test asserts an error by equality with the whole expected outer error, recovers each opaque source by reference (including any nested inner-family opaque source inside a concrete's member error) to assert equality with the whole expected member error where equality is implemented, and where applicable extracts and asserts any returned single-use inputs.

## The return is always a two-arm union

- Every fallible function returns a two-arm outcome: `Result<Success, Error>` in Rust, or a discriminated union `Success | Error` in TypeScript. Never three top-level arms, never one.
- Callers narrow the return and handle both arms; reading only the success arm drops an error path.

## Either arm may be a union of flavors

For standalone functions that originate discrete outcomes, either arm may itself be a named union (TypeScript) or `enum` (Rust) of flavors nested **inside** the arm, never hoisted beside `Success` and `Error`:

```ts
export type MyOperationReturn = MyOperationSuccessReturn | MyOperationErrorReturn;

export type MyOperationSuccessReturn =
  | CachedItemReturn
  | ComputedItemReturn;

export type MyOperationErrorReturn =
  | ValidationError
  | StorageError;
```

```rust
pub type MyOperationReturn = Result<MyOperationSuccessReturn, MyOperationErrorReturn>;

#[derive(Debug, PartialEq, Eq)]
pub enum MyOperationSuccessReturn {
    CachedItem(CachedItemReturn),
    ComputedItem(ComputedItemReturn),
}

#[derive(Debug, PartialEq, Eq)]
pub enum MyOperationErrorReturn {
    Validation(ValidationError),
    Storage(StorageError),
}
```

```ts
// FORBIDDEN — hoisting a flavor to create a three-arm top-level union
export type MyOperationReturn = CachedItemReturn | ComputedItemReturn | MyOperationErrorReturn;
```

In TypeScript, flavor membership (`ComputedItemReturn` assignable to `MyOperationSuccessReturn` assignable to `MyOperationReturn`) is proven by typed assignment in the interface test (see [tests](tests.md#interface)).

## Precedence

This topic outranks the statement of work. Any contract or implementation that adds concrete variants to a family error, wraps family/port/acceptance/orchestrator returns in per-function return structs, shares errors via `Arc`/`Rc`, emits non-`Send + Sync + 'static` errors, stores errors or error codes in outcome records, drops opaque-source downcasting or single-use pre-effect recovery, hoists a flavor into a three-arm top-level union, or swallows/rewrites an error is defective — comply with this topic and report the discrepancy.


