# Finding: `EnvelopeError` in `envelope-port/error` lacks an infallible lifecycle-valid constructor (and `docs/agents/standards/code/composition/classes.md` line 21 conflicts with direct `Result<Output, Error>` family returns)

- **Kind:** discovery report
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
  >   - Line 36: replace `"constructed exclusively through `EnvelopeError::try_new(params: EnvelopeErrorConstructorParams) -> EnvelopeErrorTryNewReturn` where `EnvelopeErrorTryNewReturn = Result<EnvelopeError, EnvelopeErrorConstructionError>`, with no other producer):"` with `"constructed either through `EnvelopeError::try_new(params: EnvelopeErrorConstructorParams) -> EnvelopeErrorTryNewReturn` where `EnvelopeErrorTryNewReturn = Result<EnvelopeError, EnvelopeErrorConstructionError>` or infallibly through `EnvelopeError::new(params: EnvelopeInfallibleErrorParams) -> Self` over closed `EnvelopeInfallibleErrorParams` variants — `PreEffectMemberSource`, `ValueRefusalMemberSource`, `SettledPostEffectMemberSource`, `AmbiguousInFlightMemberSource`, `UnselectedIdentifier`, `PlanOrChannelReceiptRefusal`, `TypedSlotFormMismatch`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput` — where illegal disposition, single-use recovery, outcome-record, and slot-domain combinations are unrepresentable at compile time, with `EnvelopeInfallibleErrorParams` builders in `mock.rs`):"`.
  >   - Line 145: replace `"//!   Outcome: returns `Ok(EnvelopeError)`."` with `"//!   Outcome: returns `Ok(EnvelopeError)`.\n//! - `BRANCH-ERROR-NEW-INFALLIBLE`: Condition: `EnvelopeError::new(params)` is called with any closed `EnvelopeInfallibleErrorParams` variant. Decision: exhaustive `match` maps the compile-time-valid variant directly into `(disposition, cause, unconsumed_single_use_inputs)` without runtime panic, `unwrap`, or `expect` (`CR-04@v2`, `IW-05@v2`). Dependency: none. Outcome: returns `EnvelopeError`."`.
  >
  > - **`fix` — `packages/envelope-port/src/call` (`packages/envelope-port/src/call/mod.rs`, `not detached`, after `packages/envelope-port/src/error` commits the infallible constructor):**
  >   - Line 93: replace `"//!   Dependency: `EnvelopeCallDeps::member`, `EnvelopeInvocationEnvelope::into_unconsumed_single_use_inputs`, and `EnvelopeError::try_new` from [`crate::error`]."` with `"//!   Dependency: `EnvelopeCallDeps::member`, `EnvelopeInvocationEnvelope::into_unconsumed_single_use_inputs`, and `EnvelopeError::new` from [`crate::error`]."`
  >   - Line 98: replace `"//!   Dependency: `EnvelopeCallDeps::member`, `EnvelopeStagePlanParams::operation` from [`crate::declaration`], `EnvelopeCallInput::operation`, `EnvelopeCallInput::into_unconsumed_single_use_inputs`, and `EnvelopeError::try_new` from [`crate::error`]."` with `"//!   Dependency: `EnvelopeCallDeps::member`, `EnvelopeStagePlanParams::operation` from [`crate::declaration`], `EnvelopeCallInput::operation`, `EnvelopeCallInput::into_unconsumed_single_use_inputs`, and `EnvelopeError::new` from [`crate::error`]."`
  >
  > Model: Gemini 3.1 Pro Preview

- **Blocks:** `packages/envelope-port/src/call` (`envelope-port/call`) and downstream `concrete-envelope-*`
- **Status:** `open`
- **Resolution:** Pending owner review (`docs/agents/standards/code/composition/classes.md` rules-topic decision + `Status: released` to amend `envelope-port/error` and `envelope-port/call`).
