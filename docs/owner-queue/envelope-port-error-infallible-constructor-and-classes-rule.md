# Finding: `EnvelopeError` in `envelope-port/error` lacks an infallible lifecycle-valid constructor (and `docs/agents/standards/code/composition/classes.md` line 21 conflicts with direct `Result<Output, Error>` family returns)

- **Kind:** proposed correction
- **Source:** `val-r3-envelope-port-call` (`validate` on `packages/envelope-port/src/call` in `.agent/worktrees/gen-envelope-port-call`):

  > ### Findings and Routes
  >
  > 1. **Rules-topic conflict preventing panic-free `EnvelopeError` construction in `call_envelope` (`not detached`) — Route: the owner queue (`docs/agents/standards/code/composition/classes.md`)**
  >    - **Folder and cross-referenced locations:** `packages/envelope-port/src/call/mod.rs`, lines 23 and 90–99 (`EnvelopeCallReturn` = `Result<EnvelopeCallOutput, EnvelopeError>`, `BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER` line 93, and `BRANCH-CALL-REFUSE-OPERATION-MISMATCH` line 98, both specifying `EnvelopeError::try_new` from `crate::error` to resolve `EnvelopeCallFuture` to `Err(EnvelopeError)`), together with `packages/envelope-port/src/error/mod.rs`, line 36 (`"constructed exclusively through `EnvelopeError::try_new(params: EnvelopeErrorConstructorParams) -> EnvelopeErrorTryNewReturn` where `EnvelopeErrorTryNewReturn = Result<EnvelopeError, EnvelopeErrorConstructionError>`, with no other producer"`).
  >    - **Conflicting rules-topic citations:**
  >      - `docs/agents/standards/code/composition/classes.md`, line 21: `"an owned value or error type is a struct or enum with a fallible constructor, `try_new(params) -> Result<Self, …>`, and no other producer."`
  >      - `docs/agents/standards/code/types/strict-typing.md`, line 5: `"No `unwrap`, `expect`, or `panic!` in production code, no `Box<dyn Any>`, no `unsafe`."`
  >      - `docs/agents/standards/code/composition/family-port-acceptance-signatures.md`, lines 5 and 14: `"Family calls, port interfaces, acceptance functions, and the orchestrator return either their output object or their typed error **directly, with no per-function return wrapper**"` and `"It returns the output object or family error directly, with no per-function return wrapper."`
  >    - **Defect:** Because `EnvelopeError` has private fields in `crate::error` and its sole non-test producer `EnvelopeError::try_new` returns `Result<EnvelopeError, EnvelopeErrorConstructionError>`, no terminating, safe, `unwrap`/`expect`/`panic!`-free Rust expression in `packages/envelope-port/src/call` (or in any downstream `concrete-envelope-*` `IEnvelopePort` implementation) can eliminate the `Err(EnvelopeErrorConstructionError)` arm to produce `Result<EnvelopeCallOutput, EnvelopeError>`, while `classes.md` line 21 currently forbids adding an infallible typed constructor on an owned error struct alongside `try_new`.
  >
  > 2. **Cross-referenced built folder `packages/envelope-port/src/error` exposes no infallible `EnvelopeError` constructor for compile-time-valid failure states (`not detached`) — Route: `fix` for `packages/envelope-port/src/error/mod.rs` and `revise` for `packages/envelope-port/src/error`'s built files**
  >
  > 3. **Selected folder `packages/envelope-port/src/call/mod.rs` depends on fallible `EnvelopeError::try_new` in `BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER` and `BRANCH-CALL-REFUSE-OPERATION-MISMATCH` (`not detached`) — Route: `fix` for `packages/envelope-port/src/call/mod.rs`**
  >
  > ### Handoff
  >
  > - **Owner queue — `docs/agents/standards/code/composition/classes.md` (`not detached`):**
  >   - Line 21: replace `"an owned value or error type is a struct or enum with a fallible constructor, `try_new(params) -> Result<Self, …>`, and no other producer."` with `"an owned value type is a struct or enum with a fallible constructor, `try_new(params) -> Result<Self, …>`, and no other producer, while an owned error type returned in the `Err` arm of `Result<Output, Error>` either is a `pub enum` whose variants make illegal states unrepresentable or pairs `try_new(params) -> Result<Self, …>` with `new(params: <InfallibleParams>) -> Self` over a closed typed parameter sum whose variants admit only invariant-valid states."`
  >
  > - **`fix` (then `revise` on built files, once released) — `packages/envelope-port/src/error` (`packages/envelope-port/src/error/mod.rs`, `not detached`):**
  >   - Lines 7–8: replace `"//! - `CR-04`\n//! - `IW-05`"` with `"//! - `CR-04@v2`\n//! - `IW-05@v2`"`.
  >   - Line 36: replace `"constructed exclusively through `EnvelopeError::try_new(params: EnvelopeErrorConstructorParams) -> EnvelopeErrorTryNewReturn` where `EnvelopeErrorTryNewReturn = Result<EnvelopeError, EnvelopeErrorConstructionError>`, with no other producer):"` with:
  >     `"constructed either through `EnvelopeError::try_new(params: EnvelopeErrorConstructorParams) -> EnvelopeErrorTryNewReturn` where `EnvelopeErrorTryNewReturn = Result<EnvelopeError, EnvelopeErrorConstructionError>` or infallibly through `EnvelopeError::new(params: EnvelopeInfallibleErrorParams) -> Self` over closed `EnvelopeInfallibleErrorParams` variants — `PreEffectMemberSource`, `ValueRefusalMemberSource`, `SettledPostEffectMemberSource`, `AmbiguousInFlightMemberSource`, `UnselectedIdentifier`, `PlanOrChannelReceiptRefusal`, `TypedSlotFormMismatch`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput` — where illegal disposition, single-use recovery, outcome-record, and slot-domain combinations are unrepresentable at compile time, with `EnvelopeInfallibleErrorParams` builders in `mock.rs`):"`.
  >   - Line 145: replace `"//!   Outcome: returns `Ok(EnvelopeError)`."` with `"//!   Outcome: returns `Ok(EnvelopeError)`.\n//! - `BRANCH-ERROR-NEW-INFALLIBLE`: Condition: `EnvelopeError::new(params)` is called with any closed `EnvelopeInfallibleErrorParams` variant. Decision: exhaustive `match` maps the compile-time-valid variant directly into `(disposition, cause, unconsumed_single_use_inputs)` without runtime panic, `unwrap`, or `expect` (`CR-04@v2`, `IW-05@v2`). Dependency: none. Outcome: returns `EnvelopeError`."`.
  >
  > - **`fix` — `packages/envelope-port/src/call` (`packages/envelope-port/src/call/mod.rs`, `not detached`, after `packages/envelope-port/src/error` commits the infallible constructor):**
  >   - Line 93: replace `"//!   Dependency: `EnvelopeCallDeps::member`, `EnvelopeInvocationEnvelope::into_unconsumed_single_use_inputs`, and `EnvelopeError::try_new` from [`crate::error`]."` with `"//!   Dependency: `EnvelopeCallDeps::member`, `EnvelopeInvocationEnvelope::into_unconsumed_single_use_inputs`, and `EnvelopeError::new` from [`crate::error`]."`
  >   - Line 98: replace `"//!   Dependency: `EnvelopeCallDeps::member`, `EnvelopeStagePlanParams::operation` from [`crate::declaration`], `EnvelopeCallInput::operation`, `EnvelopeCallInput::into_unconsumed_single_use_inputs`, and `EnvelopeError::try_new` from [`crate::error`]."` with `"//!   Dependency: `EnvelopeCallDeps::member`, `EnvelopeStagePlanParams::operation` from [`crate::declaration`], `EnvelopeCallInput::operation`, `EnvelopeCallInput::into_unconsumed_single_use_inputs`, and `EnvelopeError::new` from [`crate::error`]."`
  >
  > Model: Gemini 3.1 Pro Preview

- **Owner determination:** `docs/agents/standards/code/composition/classes.md` gives way. Its Rust paragraph now keeps `try_new` as the constructor for every input whose invariants are checked at run time, and admits beside it infallible constructors returning `Self`, each over one typed params object whose types make every `try_new` invariant hold by construction. The paragraph above it names one params object per constructor. `strict-typing.md` and `family-port-acceptance-signatures.md` are unchanged. The quoted Handoff's `classes.md` replacement is not applied.
- **Why the quoted Handoff is not applied as written:**
  - Its `TypedSlotFormMismatch` variant cannot be valid at compile time. `EnvelopeReceiptRefusalReason::SlotFormMismatch` carries an untyped `(expected_slot, received_form)` pair, and `received_form.admits_input_slot(expected_slot)` is a run-time relation. The slot-domain invariant has to move into the refusal reason's own type. A parallel infallible-only variant would leave the public reason constructible in an invalid state.
  - Its variants fold disposition into the cause (`PreEffectMemberSource`, `ValueRefusalMemberSource`, …). That leaves the disposition and single-use recovery of the family refusals (`LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `PlanOrChannelReceiptRefusal`) unstated. The correct shape is a disposition arm crossed with a cause, with single-use inputs only on the pre-effect arms.
  - It omits `envelope-port/port`. That folder's tests and `interface.rs` doctests build `SlotFormMismatch` by field and model members with `EnvelopeError::try_new(...).expect(...)`.
- **Proposed correction:**
  - **`envelope-port/error` (`packages/envelope-port/src/error/mod.rs`, built; coupled revision set with `envelope-port/port`):**
    - `Requirements:` `CR-04@v2` and `IW-05@v2`.
    - Declare `EnvelopeSlotFormMismatch` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`). It has one arm per `EnvelopeInputSlot`, in `EnvelopeInputSlot` order, and each arm carries only a descriptor in that slot's domain as `BRANCH-SLOT-FORM-ADMITS-INPUT-SLOT` states it:
      - `KeyGenerationSeed(SecretFormDescriptor)`
      - `CompatibilitySuite(CompatibilitySuiteIdFormDescriptor)`
      - `RecipientPrincipal(PrincipalIdFormDescriptor)`
      - `SignerKeyCommitment(HandshakeKeyCommitmentFormDescriptor)`
      - `RootPqAnchor(PqKeyCommitmentFormDescriptor)`
      - `ReaderPqAnchor(PqKeyCommitmentFormDescriptor)`
      - `RecipientPublicKey(EnvelopePublicKeyFormDescriptor)`
      - `RecipientSecretKey(EnvelopeSecretKeyFormDescriptor)`
      - `PopStatement(PopStatementFormDescriptor)`
      - `ParameterSetDigest(ParameterSetDigestFormDescriptor)`
      - `CredentialPayload(CredentialProductFormDescriptor)`
      - `PairwiseSecretsPayload(SecretFormDescriptor)`
      - `WrapCoins(EnvelopeWrapCoinsSlotForm)`
      - `WrappedEnvelope(EnvelopeProductFormDescriptor)`

      `EnvelopeWrapCoinsSlotForm` has the same derives and the arms `WrapCoins(WrapCoinsFormDescriptor)`, `SingleUse(SingleUseFormDescriptor)`, and `CommitMode(SingleUseCommitMode)`. `EnvelopeSlotFormMismatch` exposes `const fn expected_slot(self) -> EnvelopeInputSlot` and `const fn received_form(self) -> EnvelopeSlotFormDescriptor`.
    - Retype `EnvelopeReceiptRefusalReason::SlotFormMismatch` to `{ mismatch: EnvelopeSlotFormMismatch, violated_relation: Option<EnvelopeCrossSlotRelation> }`. `expected_slot()` and `received_form()` project through `mismatch`, and `Display` output is unchanged.
    - Remove `EnvelopeErrorValidationFailure::SlotFormDomainMismatch` and `BRANCH-ERROR-TRY-NEW-SLOT-FORM-DOMAIN-MISMATCH`. Version `BRANCH-RECEIPT-REASON-SLOT-MISMATCH@v2`, so it projects through `mismatch`. Version `BRANCH-ERROR-TRY-NEW-VALID@v2`, so its condition drops the `SlotFormMismatch` clause.
    - Add `BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS`:
      - Condition: any `EnvelopeSlotFormMismatch` arm is queried via `expected_slot` or `received_form`.
      - Decision: an exhaustive `match` maps the arm to its slot and wraps its descriptor in the matching `EnvelopeSlotFormDescriptor` variant. A `WrapCoins` arm maps to `EnvelopeSlotFormDescriptor::{WrapCoins, SingleUse, CommitMode}`.
      - Dependency: none.
      - Outcome: returns the slot and descriptor, and `received_form().admits_input_slot(expected_slot())` is `true` for every value.
    - Declare move-only `EnvelopeInfallibleErrorCause` with the arms `MemberSource(OpaqueEnvelopeMemberSource)`, `ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason }`, `UnselectedIdentifier { identifier: EnvelopeIdentifier }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`. This is every `EnvelopeErrorCause` except `ReplayedFailure`.
    - Declare move-only `EnvelopeInfallibleErrorParams`, where the arm is the disposition and only the pre-effect arms can carry single-use inputs:
      - `ValueRefusal { cause: EnvelopeInfallibleErrorCause, unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs }`
      - `PreEffectFailure { cause: EnvelopeInfallibleErrorCause, unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs }`
      - `SettledPostEffectFailure { cause: EnvelopeInfallibleErrorCause }`
      - `AmbiguousInFlightFailure { cause: EnvelopeInfallibleErrorCause }`
    - Line 36: `EnvelopeError` is constructed through `EnvelopeError::try_new(params: EnvelopeErrorConstructorParams) -> EnvelopeErrorTryNewReturn` or `EnvelopeError::new(params: EnvelopeInfallibleErrorParams) -> Self`, with no other producer.
    - Add `BRANCH-ERROR-NEW-INFALLIBLE`:
      - Condition: `EnvelopeError::new(params)` is called with any `EnvelopeInfallibleErrorParams` arm.
      - Decision: an exhaustive `match` with no run-time check, `unwrap`, `expect`, or `panic!` (`CR-04@v2`, `IW-05@v2`) maps:
        - the arm to its `EnvelopeDisposition`;
        - `MemberSource` to `EnvelopeErrorCause::MemberSource`, and each other cause arm to `EnvelopeErrorCause::RefusalDetail` of the matching `EnvelopeRefusalDetail`;
        - the pre-effect arms' `unconsumed_single_use_inputs` by move, or `EnvelopeUnconsumedSingleUseInputs::empty()` on the post-custody arms.
      - Dependency: none.
      - Outcome: returns `EnvelopeError`, equal to the `Ok` value `try_new` returns for the same disposition, cause, and inputs.
    - Under `#[cfg(any(test, feature = "test-support"))]`, add the `*Overrides` and `build_*` builders that [mocks](../agents/standards/testing/mocks.md) requires for `EnvelopeSlotFormMismatch`, `EnvelopeWrapCoinsSlotForm`, `EnvelopeInfallibleErrorCause`, and `EnvelopeInfallibleErrorParams`.
    - `ReplayedFailure` stays on `try_new` alone. `SettlementOutcomeEnvelope` does not carry its outcome kind in its type, so a replayed failure is admitted where its record is read from custody, and that code handles `Err(EnvelopeErrorConstructionError)` there. If a producer must return a replayed failure directly, `boundary_wrappers::idempotency_primitives` first needs a narrowed observed-settlement record. That goes to the owner queue as its own discovery.
  - **`envelope-port/port` (`packages/envelope-port/src/port`, built; coupled revision set with `envelope-port/error`):** its module documentation names neither `SlotFormMismatch` nor `try_new`, so it keeps its requirement and branch tags and takes the set's `Coupled:` line. `revise` moves its tests and `interface.rs` doctests:
    - from `SlotFormMismatch { expected_slot, received_form, .. }` to `SlotFormMismatch { mismatch: EnvelopeSlotFormMismatch::…, .. }`;
    - for every member-side construction of a compile-time-valid error, from `EnvelopeError::try_new(...).expect(...)` to `EnvelopeError::new(EnvelopeInfallibleErrorParams::…)`.
  - **`envelope-port/call` (`packages/envelope-port/src/call/mod.rs`, in-flight `generate` in `.agent/worktrees/gen-envelope-port-call`):** after the `envelope-port/error` correction commits, re-dispatch `generate`. Its refusal branches construct through `EnvelopeError::new` from [`crate::error`]:
    - `BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER` uses `EnvelopeInfallibleErrorParams::PreEffectFailure { cause: EnvelopeInfallibleErrorCause::UnselectedIdentifier { identifier: params.identifier }, unconsumed_single_use_inputs: payload.envelope.into_unconsumed_single_use_inputs() }`.
    - `BRANCH-CALL-REFUSE-OPERATION-MISMATCH` uses `EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason::OperationMismatch { expected_operation: params.plan_params.operation(), received_operation: call_input.operation() } }, unconsumed_single_use_inputs: call_input.into_unconsumed_single_use_inputs() }`.
    - Each branch's `Dependency:` names `EnvelopeError::new` in place of `EnvelopeError::try_new`.
- **Blocks:** `packages/envelope-port/src/error` (`envelope-port/error`), `packages/envelope-port/src/port` (`envelope-port/port`), `packages/envelope-port/src/call` (`envelope-port/call`), and downstream `concrete-envelope-*`
- **Status:** `released`
- **Resolution:** Rules-topic decision made (see **Owner determination**); released by owner (`approved, released for correction`) to apply the **Proposed correction** to `envelope-port/error`, `envelope-port/port`, and `envelope-port/call`.
