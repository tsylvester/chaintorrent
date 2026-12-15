# Family call and driving side

Part of [Families](../families.md).

- **Family call.** The family call is the single entry into its family; callers never receive a concrete or adapter. It takes `params` (member identifier and stage plan parameters from the admitted plan) and `payload` (per-run execution context such as stage idempotency key plus the stage invocation envelope: a fresh input object, or a key-only resume for an irreversible stage with single-use inputs in store custody), performs its side effects if any, and returns the output object or family error directly with no per-function return wrapper.
- **Driving side.** The intake form is a plan parameter admitted by the fold before messages arrive; an inbound message failing intake validation is a **value refusal**.

```rust
// my_family/call/interface.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MyFamilyIdentifier {
    MyConcrete,
    OtherConcrete,
}

impl MyFamilyIdentifier {
    pub const ALL: [Self; 2] = [Self::MyConcrete, Self::OtherConcrete];

    pub const fn name(self) -> &'static str {
        match self {
            MyFamilyIdentifier::MyConcrete => "my_concrete",
            MyFamilyIdentifier::OtherConcrete => "other_concrete",
        }
    }
}

pub enum MyInvocationEnvelope {
    Fresh(MyFamilyInput),
    ResumeByKey,
}

pub struct MyFamilyCallParams {
    pub identifier: MyFamilyIdentifier,
    pub plan_params: MyStagePlanParams,
}

pub struct MyFamilyCallPayload {
    pub idempotency_key: StageIdempotencyKey,
    pub envelope: MyInvocationEnvelope,
}
```

```ts
// myFamily/call/call.interface.ts
export const MY_FAMILY_IDENTIFIERS = ["myConcrete", "otherConcrete"] as const;
export type MyFamilyIdentifier = (typeof MY_FAMILY_IDENTIFIERS)[number];

export type MyInvocationEnvelope =
  | { readonly kind: "fresh"; readonly input: MyFamilyInput }
  | { readonly kind: "resumeByKey" };

export interface MyFamilyCallParams {
  readonly identifier: MyFamilyIdentifier;
  readonly planParams: MyStagePlanParams;
}

export interface MyFamilyCallPayload {
  readonly idempotencyKey: StageIdempotencyKey;
  readonly envelope: MyInvocationEnvelope;
}
```
