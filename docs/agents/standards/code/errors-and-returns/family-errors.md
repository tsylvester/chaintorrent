# A family's errors

Part of [Errors and Returns](../errors-and-returns.md).

A family with an operation that can fail declares **one error type** for all its concretes and adapters. The family error never enumerates concrete-specific variants (because the family package does not depend on concrete or adapter packages). Instead, it pairs:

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
export const MY_FAMILY_DISPOSITIONS = [
  "valueRefusal",
  "preEffectFailure",
  "settledPostEffectFailure",
  "ambiguousInFlightFailure",
] as const;

export type MyFamilyDisposition = (typeof MY_FAMILY_DISPOSITIONS)[number];

export type MyFamilyRefusalDetail =
  | { readonly kind: "receiptFormRefusal"; readonly expectedSlot: string }
  | { readonly kind: "unselectedIdentifier"; readonly identifier: MyFamilyIdentifier }
  | { readonly kind: "replayedFailure"; readonly outcome: MyOutcomeRecord }
  | { readonly kind: "liveLeaseConflict" }
  | { readonly kind: "keyPayloadMismatch" }
  | { readonly kind: "alreadyClaimedSingleUseOutput" };
```
