# A family's errors

Part of [Errors and Returns](../errors-and-returns.md).

A family with an operation that can fail declares **one opaque error type** (a struct with private fields in Rust; a class or opaque type with private fields in TypeScript) for all its concretes and adapters. 

The family error never enumerates concrete-specific variants (because the family package does not depend on concrete or adapter packages).

The family error never exposes its internal family-level refusal detail enum publicly — callers inspect refusal details through stable accessor and predicate methods so adding a new adapter or refusal detail in a minor release never breaks existing consumers (see [evolution](../../best-practices/evolution/public-api-and-semver.md)). 

Internally, the family error has:

**A concrete-independent failure disposition (closed exhaustive enum):**
   - `ValueRefusal` — payload or service refusal with no irreversible effect performed;
   - `PreEffectFailure` — failure before an irreversible effect enters in-flight store custody;
   - `SettledPostEffectFailure` — observed failure after an effect settled;
   - `AmbiguousInFlightFailure` — failure while an irreversible effect is in flight and unsettled.
**An opaque family-level cause (private representation, inspected via stable accessors and predicates):**
   - **Member source** — the concrete's or adapter's own member error carried unchanged as a uniquely owned opaque source (`Box<dyn std::error::Error + Send + Sync + 'static>` in Rust, recoverable by reference via standard error-trait downcasting only by code that names that member.
    - A private opaque `Error` cause in TypeScript recoverable by reference via `instanceof` or a typed recovery method only by code importing that member's error class).
   - **Family-level refusal detail** where no live member error exists: receipt form refusal, unselected identifier, replayed-failure outcome record, live-lease conflict, key-payload mismatch, or already-claimed single-use output. 
   - Outer equality compares disposition and internal refusal details (see [equality-and-recovery](equality-and-recovery.md)).

Where a concrete makes an inner family call, the concrete's typed member error carries that inner family's error unchanged.

```rust
// my_family/error/interface.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MyFamilyDisposition {
    ValueRefusal,
    PreEffectFailure,
    SettledPostEffectFailure,
    AmbiguousInFlightFailure,
}

impl MyFamilyDisposition {
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MyFamilyRefusalDetail {
    ReceiptFormRefusal { expected_slot: &'static str },
    UnselectedIdentifier { identifier: MyFamilyIdentifier },
    ReplayedFailure { outcome: MyOutcomeRecord },
    LiveLeaseConflict,
    KeyPayloadMismatch,
    AlreadyClaimedSingleUseOutput,
}

// Public error is an opaque struct with private fields and stable accessors/predicates:
// pub struct MyFamilyError { disposition: MyFamilyDisposition, cause: MyFamilyCause, ... }
// impl MyFamilyError {
//     pub fn disposition(&self) -> MyFamilyDisposition { ... }
//     pub fn expected_slot(&self) -> Option<&'static str> { ... }
//     pub fn unselected_identifier(&self) -> Option<MyFamilyIdentifier> { ... }
//     pub fn replayed_failure_outcome(&self) -> Option<&MyOutcomeRecord> { ... }
//     pub fn is_live_lease_conflict(&self) -> bool { ... }
//     pub fn is_key_payload_mismatch(&self) -> bool { ... }
//     pub fn is_already_claimed_single_use_output(&self) -> bool { ... }
// }
```

```ts
// myFamily/error/error.interface.ts
export const MY_FAMILY_DISPOSITIONS = [
  "valueRefusal",
  "preEffectFailure",
  "settledPostEffectFailure",
  "ambiguousInFlightFailure",
] as const;

export type MyFamilyDisposition = (typeof MY_FAMILY_DISPOSITIONS)[number];

// Internal refusal detail representation stays private to the family error module;
// callers inspect MyFamilyError via stable accessor and predicate methods
// (disposition(), expectedSlot(), unselectedIdentifier(), replayedFailureOutcome(),
// isLiveLeaseConflict(), isKeyPayloadMismatch(), isAlreadyClaimedSingleUseOutput()).
```
