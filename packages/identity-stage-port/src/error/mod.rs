//! Concrete-independent `IdentityStageDisposition`, `IdentityStageRefusalDetail`, closed failed-capability and safe-recovery-action identifiers, unconsumed single-use input form summary, and uniquely owned thread-safe `IdentityStageError` carrying opaque member sources and returning unconsumed single-use identity and pairing inputs by move on pre-effect refusal over [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-error folder owns the sole error type shared across every `identity-stage-port` concrete and port entrypoint with zero concrete, adapter, vendor, or process-boundary dependencies.
//! Every `IdentityStageError` pairs a concrete-independent failure disposition (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`), a closed failed-capability identifier, and a closed secret-free and bypass-free safe recovery action with either a uniquely owned opaque member source (`Box<dyn std::error::Error + Send + Sync + 'static>`, recoverable by reference via standard `std::error::Error::source` downcasting) or a closed `IdentityStageRefusalDetail` variant, never enumerating concrete-specific error variants, never sharing errors via `Arc` or `Rc`, and never leaking raw secret bytes into diagnostics or stored outcome records.
//! Infallible typed constructors make illegal disposition, cause, recovery-action, and single-use recovery combinations unrepresentable by construction: `ValueRefusal` and `PreEffectFailure` carry all unconsumed single-use `SignedIntent` or `Q17g` `PairwisePairing` wrappers by move for consuming by-value extraction via `into_unconsumed_inputs`, whereas `SettledPostEffectFailure` (including `ReplayedFailure` carrying a narrowed data-only `ObservedSettlementOutcome` and `AlreadyClaimedSingleUseOutput`) and `AmbiguousInFlightFailure` always hold `IdentityStageUnconsumedInputs::None`.
//!
//! Requirements:
//! - `IW-01`
//! - `IW-02`
//! - `IW-03`
//! - `IW-04`
//! - `IW-05`
//! - `IW-06`
//! - `IW-07`
//! - `EC-04`
//! - `XA-04`
//! - `X33`
//!
//! Architectural surface — closed identifiers, dispositions, failed capabilities, safe recovery actions, refusal details, and unconsumed-input form summary (with zero shared prefix or suffix across any enum's variants):
//! - Closed boundary-admitted identifier and policy enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<Self, IdentityStageErrorIdentifierError>`, delegated by `TryFrom<&str>`):
//!   - `IdentityStageErrorDomain` (`IdentityStageErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `PreEffectDisposition`, `PostEffectDisposition`, `FailedCapability`, `RecoveryAction`, `PreEffectRecoveryAction`, `SettledRecoveryAction`, `RefusalDetailKind`, canonical snake-case spellings) typing unknown-spelling refusals without carrying closed-set names as text.
//!   - `IdentityStageDisposition` (`IdentityStageDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`):
//!     Exposes `const fn permits_unconsumed_input_recovery(self) -> bool` (`true` solely on `ValueRefusal` and `PreEffectFailure`) and total consuming narrowing `const fn into_narrowing(self) -> IdentityStageDispositionNarrowing`.
//!   - Narrowed disposition subsets preserving derived `Ord` agreement with `IdentityStageDisposition`:
//!     - `IdentityStagePreEffectDisposition` (`IdentityStagePreEffectDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`), exposing total infallible widening `const fn into_disposition(self) -> IdentityStageDisposition`.
//!     - `IdentityStagePostEffectDisposition` (`IdentityStagePostEffectDispositionAdmissionReturn`; `SettledPostEffect`, `AmbiguousInFlight`, spellings `"settled_post_effect"`, `"ambiguous_in_flight"`), exposing total infallible widening `const fn into_disposition(self) -> IdentityStageDisposition` mapping onto `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!     - Closed consuming narrowing sum `IdentityStageDispositionNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `BeforeCustody(IdentityStagePreEffectDisposition)`, `SettledOrInFlight(IdentityStagePostEffectDisposition)`), exposing `const fn into_disposition(self) -> IdentityStageDisposition`.
//!   - `IdentityStageFailedCapability` (`IdentityStageFailedCapabilityAdmissionReturn`; `StageDispatch`, `IdentityBinding`, `EnvelopeKeyRegistration`, `PqKeyCommitmentRotation`, `Q17gReaderPairing`, `DeviceRegistryControl`, `RevokedDeviceLocalPurge`, `CustodyInPlaceUpgrade`, `IdentityRecovery`, `AuthorityRotation`, `ExternalWalletSigning`, `IdempotencyCustody`, canonical snake-case spellings) identifying the concrete-independent capability that failed across `IW-01` through `IW-07`, `EC-04`, `XA-04`, and `X33`, exposing total `const fn from_operation_kind(operation: IdentityStageOperationKind) -> Self` mapping all 11 operations of [`crate::declaration`] deterministically without naming any concrete or adapter package.
//!   - `IdentityStageRecoveryAction` (`IdentityStageRecoveryActionAdmissionReturn`; `FixPlanOrReceiptForm`, `RetryAfterResolvingDependency`, `VerifyCustodyAndRollback`, `ReauthenticateOnRootDevice`, `CompleteRevokedDevicePurge`, `VerifyPrincipalAndAuthorityBindings`, `ReconcileInFlightStage`, `InspectSettledOutcomeAndReplan`, `UseExistingSettledOutput`, canonical snake-case spellings):
//!     Exposes `const fn guidance(self) -> &'static str` returning a non-empty, concrete-independent, secret-free safe recovery instruction with zero insecure bypasses (`XA-04`, `IW-02`, `IW-04`, `IW-05`, `IW-06`, `IW-07`, `EC-04`, `X33`).
//!   - Narrowed recovery-action subsets keeping pre-effect and settled recovery mutually consistent with failure disposition by construction:
//!     - `IdentityStagePreEffectRecoveryAction` (`IdentityStagePreEffectRecoveryActionAdmissionReturn`; `FixPlanOrReceiptForm`, `RetryAfterResolvingDependency`, `VerifyCustodyAndRollback`, `ReauthenticateOnRootDevice`, `CompleteRevokedDevicePurge`, `VerifyPrincipalAndAuthorityBindings`, canonical snake-case spellings), exposing total infallible widening `const fn into_recovery_action(self) -> IdentityStageRecoveryAction`.
//!     - `IdentityStageSettledRecoveryAction` (`IdentityStageSettledRecoveryActionAdmissionReturn`; `VerifyCustodyAndRollback`, `CompleteRevokedDevicePurge`, `VerifyPrincipalAndAuthorityBindings`, `InspectSettledOutcomeAndReplan`, `UseExistingSettledOutput`, canonical snake-case spellings), exposing total infallible widening `const fn into_recovery_action(self) -> IdentityStageRecoveryAction`.
//!   - `IdentityStageRefusalDetailKind` (`IdentityStageRefusalDetailKindAdmissionReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, canonical snake-case spellings) identifying the closed family-level refusal detail arm without relying on `Debug` text.
//! - Closed family-level refusal detail, constructor input sums, and unconsumed-input form summary:
//!   - `IdentityStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero concrete variants, zero stored error codes): `ReceiptFormRefusal { operation: IdentityStageOperationKind, expected_slot: IdentityStageInputSlot }`, `UnselectedIdentifier { identifier: IdentityStageIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` (carrying the narrowed lease-fenced data-only settled-failure record from [`boundary_wrappers::idempotency_primitives`] so output-product envelopes are unrepresentable in `ReplayedFailure`), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`, exposing `const fn kind(&self) -> IdentityStageRefusalDetailKind`.
//!   - `IdentityStagePreEffectRefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): narrowed closed sum admitting `ReceiptFormRefusal { operation: IdentityStageOperationKind, expected_slot: IdentityStageInputSlot }`, `UnselectedIdentifier { identifier: IdentityStageIdentifier }`, `KeyPayloadMismatch`, and `LiveLeaseConflictBeforeCustody` (pre-custody lease conflict returning the caller's unconsumed `Fresh` single-use inputs by move).
//!   - `IdentityStageSettledOrInFlightRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`): narrowed closed sum admitting `ReplayedFailure { outcome: ObservedSettlementOutcome }`, `AlreadyClaimedSingleUseOutput`, and `LiveLeaseConflictInFlight` (in-flight lease conflict on key-only resume or reconciliation with zero single-use inputs).
//!   - `IdentityStagePostEffectMemberOutcome` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): narrowed closed sum admitting `SettledPostEffect { recovery_action: IdentityStageSettledRecoveryAction }` and `AmbiguousInFlight` (fixing `IdentityStageRecoveryAction::ReconcileInFlightStage` by construction).
//!   - `IdentityStageUnconsumedInputForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): closed form-descriptor summary of `IdentityStageUnconsumedInputs` (`None`, `SignedIntent(SignedIntentFormDescriptor)` over [`protocol_products::intent_and_voucher_forms`], or `PairwisePairing { pairwise_wrap_coins: WrapCoinsFormDescriptor, presence_confirmation: SingleUseFormDescriptor }` over [`protocol_products::envelope_and_pop_forms`] and [`boundary_wrappers::single_use_wrapper`]), exposing `fn from_unconsumed_inputs(inputs: &IdentityStageUnconsumedInputs) -> Self` and `const fn is_empty(self) -> bool` so production outer equality and diagnostics inspect unconsumed single-use forms without reading secret or single-use payload bytes.
//! - Boundary identifier-admission error `IdentityStageErrorIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, private `domain: IdentityStageErrorDomain` and `unrecognized_name: String`, constructed via infallible `IdentityStageErrorIdentifierError::from_unknown_name(params: UnknownIdentityStageErrorIdentifierParams) -> Self` over `UnknownIdentityStageErrorIdentifierParams { pub domain: IdentityStageErrorDomain, pub unrecognized_name: String }`), exposing `const fn domain(&self) -> IdentityStageErrorDomain` and `fn unrecognized_name(&self) -> &str`.
//!
//! Architectural surface — `IdentityStageError`, infallible constructors, parameter structs, recovery accessors, and `test-support` builders:
//! - Uniquely owned, thread-safe, concrete-independent family error `IdentityStageError` (omitting `Clone` and `Copy`, zero `Arc`/`Rc`, `Send + Sync + 'static`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`):
//!   - Private fields hold `disposition: IdentityStageDisposition`, `failed_capability: IdentityStageFailedCapability`, `recovery_action: IdentityStageRecoveryAction`, a private closed two-arm cause (`RefusalDetail(IdentityStageRefusalDetail)` or `MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)`), and `unconsumed_inputs: IdentityStageUnconsumedInputs`.
//!   - Four infallible typed constructors (making every production family error reachable without `try_new`, runtime checks, `unwrap`, `expect`, or `panic!` while rendering every illegal disposition, cause, recovery-action, and single-use recovery pairing unrepresentable):
//!     - `IdentityStageError::pre_effect_refusal(params: IdentityStagePreEffectRefusalParams) -> Self` over `IdentityStagePreEffectRefusalParams { pub detail: IdentityStagePreEffectRefusalDetail, pub unconsumed_inputs: IdentityStageUnconsumedInputs }` (omitting `Clone`/`Copy`, form-descriptor-only `Debug`), mapping `ReceiptFormRefusal` (`ValueRefusal`, `from_operation_kind(operation)`, `FixPlanOrReceiptForm`), `UnselectedIdentifier` (`ValueRefusal`, `StageDispatch`, `FixPlanOrReceiptForm`), `KeyPayloadMismatch` (`ValueRefusal`, `IdempotencyCustody`, `FixPlanOrReceiptForm`), and `LiveLeaseConflictBeforeCustody` (`PreEffectFailure`, `IdempotencyCustody`, `ReconcileInFlightStage`) while retaining `unconsumed_inputs` by move.
//!     - `IdentityStageError::settled_or_in_flight_refusal(params: IdentityStageSettledOrInFlightRefusalParams) -> Self` over `IdentityStageSettledOrInFlightRefusalParams { pub detail: IdentityStageSettledOrInFlightRefusalDetail, pub failed_capability: IdentityStageFailedCapability }` (`Clone`, `Debug`, `PartialEq`, `Eq`), mapping `ReplayedFailure` (`SettledPostEffectFailure`, `InspectSettledOutcomeAndReplan`), `AlreadyClaimedSingleUseOutput` (`SettledPostEffectFailure`, `UseExistingSettledOutput`), and `LiveLeaseConflictInFlight` (`AmbiguousInFlightFailure`, `ReconcileInFlightStage`) while fixing `unconsumed_inputs: IdentityStageUnconsumedInputs::None`.
//!     - `IdentityStageError::from_pre_effect_member_source(params: IdentityStagePreEffectMemberErrorParams) -> Self` over `IdentityStagePreEffectMemberErrorParams { pub disposition: IdentityStagePreEffectDisposition, pub failed_capability: IdentityStageFailedCapability, pub recovery_action: IdentityStagePreEffectRecoveryAction, pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>, pub unconsumed_inputs: IdentityStageUnconsumedInputs }` (omitting `Clone`/`Copy`, secret-safe `Debug`), widening `disposition` and `recovery_action` infallibly and retaining `member_source` unchanged alongside moved `unconsumed_inputs`.
//!     - `IdentityStageError::from_post_effect_member_source(params: IdentityStagePostEffectMemberErrorParams) -> Self` over `IdentityStagePostEffectMemberErrorParams { pub outcome: IdentityStagePostEffectMemberOutcome, pub failed_capability: IdentityStageFailedCapability, pub member_source: Box<dyn std::error::Error + Send + Sync + 'static> }` (omitting `Clone`/`Copy`, secret-safe `Debug`), mapping `SettledPostEffect { recovery_action }` (`SettledPostEffectFailure`, `recovery_action.into_recovery_action()`) and `AmbiguousInFlight` (`AmbiguousInFlightFailure`, `ReconcileInFlightStage`) while retaining `member_source` unchanged and fixing `unconsumed_inputs: IdentityStageUnconsumedInputs::None`.
//!   - Inspection, opaque-source downcasting, and consuming by-value single-use recovery:
//!     - `const fn disposition(&self) -> IdentityStageDisposition`, `const fn failed_capability(&self) -> IdentityStageFailedCapability`, `const fn recovery_action(&self) -> IdentityStageRecoveryAction`, `fn refusal_detail(&self) -> Option<&IdentityStageRefusalDetail>`, `const fn has_member_source(&self) -> bool`, and `const fn refusal_detail_label(&self) -> &'static str`.
//!     - `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>` returning `Some(source.as_ref())` on `MemberSource` and `None` on `RefusalDetail`, plus typed helper `fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>` delegating directly to `std::error::Error::source` and `<dyn std::error::Error + 'static>::downcast_ref::<E>`.
//!     - `fn unconsumed_input_form(&self) -> IdentityStageUnconsumedInputForm`, `fn has_unconsumed_inputs(&self) -> bool`, and consuming by-value extractor `fn into_unconsumed_inputs(self) -> IdentityStageUnconsumedInputs` returning moved `SignedIntent` or `PairwisePairing` wrappers on pre-effect refusal and `IdentityStageUnconsumedInputs::None` on `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, or pre-effect refusals without single-use wrappers.
//!   - Outer equality (`PartialEq`, `Eq`): compares `disposition`, `failed_capability`, `recovery_action`, `unconsumed_input_form()`, and cause arm (`RefusalDetail(lhs) == RefusalDetail(rhs)`, `MemberSource(_) == MemberSource(_)` ignoring opaque source identity, differing cause arms unequal) with identical semantics in production and test builds (because `IdentityStageUnconsumedInputs` exposes constant-time byte equality only under `#[cfg(any(test, feature = "test-support"))]` after `into_unconsumed_inputs()`).
//!   - Secret-safe, bypass-free `Display` and `Debug`: renders closed identifier `name()` spellings, `recovery_action.guidance()`, `IdentityStageUnconsumedInputForm` form descriptors, and refusal-detail metadata or an `<opaque_member_source>` marker without reading secret/single-use payload bytes, leaking concrete type names, or suggesting insecure bypasses (`IW-04`, `IW-05`, `XA-04`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned concrete-independent test member error `StubIdentityStageMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; private `label: String` and `detail_code: u16`, constructed via `StubIdentityStageMemberError::new(params: StubIdentityStageMemberErrorParams) -> Self` over `StubIdentityStageMemberErrorParams { pub label: String, pub detail_code: u16 }` deriving `Clone`, `Debug`, `PartialEq`, `Eq`, exposing `fn label(&self) -> &str` and `const fn detail_code(&self) -> u16`) for exercising opaque-source downcasting and outer-equality independence across `error`, `port`, `call`, and `reconcile` tests without importing any concrete package.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for the public-field parameter structs `UnknownIdentityStageErrorIdentifierParams`, `IdentityStagePreEffectRefusalParams`, `IdentityStageSettledOrInFlightRefusalParams`, `IdentityStagePreEffectMemberErrorParams`, `IdentityStagePostEffectMemberErrorParams`, and `StubIdentityStageMemberErrorParams` (omitting enum builders on closed sums), composing upstream builders from [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!   - Real-instance error builders reusing their constructor-params overrides: `build_identity_stage_error_identifier_error`, `build_stub_identity_stage_member_error`, `build_identity_stage_error` (over `IdentityStagePreEffectRefusalParamsOverrides` via `IdentityStageError::pre_effect_refusal`), `build_identity_stage_settled_or_in_flight_refusal_error`, `build_identity_stage_pre_effect_member_error`, and `build_identity_stage_post_effect_member_error`.
//!
//! Branches (canonical `Ord` and `ALL` ordering across all closed identifier, policy, narrowing, and form-summary enums):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every parameterless closed identifier and policy enum (`IdentityStageErrorDomain`, `IdentityStageDisposition`, `IdentityStagePreEffectDisposition`, `IdentityStagePostEffectDisposition`, `IdentityStageFailedCapability`, `IdentityStageRecoveryAction`, `IdentityStagePreEffectRecoveryAction`, `IdentityStageSettledRecoveryAction`, and `IdentityStageRefusalDetailKind`) is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized closed enums (`IdentityStageDispositionNarrowing`, `IdentityStagePreEffectRefusalDetail`, `IdentityStagePostEffectMemberOutcome`, and `IdentityStageUnconsumedInputForm`) are compared across variants and carried fields.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` order (matching widened parent order on narrowed subsets) and orders parameterized closed enums deterministically by declared variant then declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic parameterized-enum ordering.
//!
//! Branches (`name` across all parameterless closed identifier and policy enums):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `IdentityStageErrorDomain`, `IdentityStageDisposition`, `IdentityStagePreEffectDisposition`, `IdentityStagePostEffectDisposition`, `IdentityStageFailedCapability`, `IdentityStageRecoveryAction`, `IdentityStagePreEffectRecoveryAction`, `IdentityStageSettledRecoveryAction`, or `IdentityStageRefusalDetailKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps every closed variant to its distinct static lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across all parameterless closed identifier and policy enums):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches the declared spelling of one variant in the target closed enum's `ALL` slice.
//!   Decision: total scan over `ALL` locates the unique variant whose `name()` equals `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed enum's `ALL` slice.
//!   Decision: scan exhausts `ALL` without a match and refuses fail-closed via `IdentityStageErrorIdentifierError::from_unknown_name`.
//!   Dependency: `<Identifier>::name` and `IdentityStageErrorIdentifierError::from_unknown_name`.
//!   Outcome: returns `Err(IdentityStageErrorIdentifierError)` carrying the target `IdentityStageErrorDomain` and owned `unrecognized_name`.
//!
//! Branches (`IdentityStageDisposition::permits_unconsumed_input_recovery`, `IdentityStageDisposition::into_narrowing`, and disposition widenings):
//! - `BRANCH-DISPOSITION-PRE-EFFECT-NARROWING`: Condition: `self` is `IdentityStageDisposition::ValueRefusal` or `IdentityStageDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` returns `true` for `permits_unconsumed_input_recovery`, narrows to `IdentityStageDispositionNarrowing::BeforeCustody(IdentityStagePreEffectDisposition::{ValueRefusal, PreEffectFailure})`, and widens back losslessly through `into_disposition`.
//!   Dependency: none.
//!   Outcome: returns `true`, `BeforeCustody(_)`, and the identical `IdentityStageDisposition`.
//! - `BRANCH-DISPOSITION-POST-EFFECT-NARROWING`: Condition: `self` is `IdentityStageDisposition::SettledPostEffectFailure` or `IdentityStageDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` returns `false` for `permits_unconsumed_input_recovery`, narrows to `IdentityStageDispositionNarrowing::SettledOrInFlight(IdentityStagePostEffectDisposition::{SettledPostEffect, AmbiguousInFlight})`, and widens back losslessly through `into_disposition`.
//!   Dependency: none.
//!   Outcome: returns `false`, `SettledOrInFlight(_)`, and the identical `IdentityStageDisposition`.
//!
//! Branches (`IdentityStageFailedCapability::from_operation_kind`):
//! - `BRANCH-CAPABILITY-FROM-OPERATION`: Condition: any of the 11 closed `IdentityStageOperationKind` variants from [`crate::declaration`] is mapped via `from_operation_kind(operation)`.
//!   Decision: exhaustive `match` maps `BindIdentity` to `IdentityBinding`, `RegisterEnvelopeKeys` to `EnvelopeKeyRegistration`, `RotatePqKeyCommitment` to `PqKeyCommitmentRotation`, `CoordinateQ17gPairing` to `Q17gReaderPairing`, `AdmitDevice`/`RescopeDevice`/`RevokeDevice` to `DeviceRegistryControl`, `PurgeRevokedDeviceLocalState` to `RevokedDeviceLocalPurge`, `UpgradeCustodyInPlace` to `CustodyInPlaceUpgrade`, `RecoverIdentity` to `IdentityRecovery`, and `RotateAuthority` to `AuthorityRotation`.
//!   Dependency: none.
//!   Outcome: returns the deterministic concrete-independent `IdentityStageFailedCapability`.
//!
//! Branches (`IdentityStageRecoveryAction::guidance` and narrowed recovery-action widenings):
//! - `BRANCH-RECOVERY-ACTION-GUIDANCE-AND-WIDENING`: Condition: any variant of `IdentityStageRecoveryAction` is queried via `guidance(self)`, or any variant of `IdentityStagePreEffectRecoveryAction` or `IdentityStageSettledRecoveryAction` is widened via `into_recovery_action(self)`.
//!   Decision: exhaustive `match` returns a distinct non-empty concrete-independent secret-free safe recovery instruction containing zero insecure bypasses (`XA-04`), and maps every narrowed recovery variant bijectively to its matching `IdentityStageRecoveryAction`.
//!   Dependency: none.
//!   Outcome: returns the `&'static str` guidance text or widened `IdentityStageRecoveryAction`.
//!
//! Branches (`IdentityStageRefusalDetail::kind`):
//! - `BRANCH-REFUSAL-DETAIL-KIND`: Condition: any closed variant of `IdentityStageRefusalDetail` is inspected via `kind(&self)`.
//!   Decision: exhaustive `match` maps each refusal detail variant to its one-to-one `IdentityStageRefusalDetailKind` discriminant.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageRefusalDetailKind`.
//!
//! Branches (`IdentityStageUnconsumedInputForm::from_unconsumed_inputs` and `IdentityStageUnconsumedInputForm::is_empty`):
//! - `BRANCH-UNCONSUMED-INPUT-FORM-NONE`: Condition: `inputs` is `&IdentityStageUnconsumedInputs::None`.
//!   Decision: exhaustive `match` projects to `IdentityStageUnconsumedInputForm::None` (`is_empty() == true`).
//!   Dependency: none.
//!   Outcome: returns `IdentityStageUnconsumedInputForm::None`.
//! - `BRANCH-UNCONSUMED-INPUT-FORM-SIGNED-INTENT`: Condition: `inputs` is `&IdentityStageUnconsumedInputs::SignedIntent(intent)`.
//!   Decision: reads `intent.form_descriptor()` without accessing signed-intent payload bytes and projects to `IdentityStageUnconsumedInputForm::SignedIntent(descriptor)` (`is_empty() == false`).
//!   Dependency: `SignedIntentProduct::form_descriptor`.
//!   Outcome: returns `IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor)`.
//! - `BRANCH-UNCONSUMED-INPUT-FORM-PAIRWISE-PAIRING`: Condition: `inputs` is `&IdentityStageUnconsumedInputs::PairwisePairing { pairwise_wrap_coins, presence_confirmation }`.
//!   Decision: reads `pairwise_wrap_coins.form_descriptor()` and `presence_confirmation.form_descriptor()` without reading secret coin or nonce bytes and projects to `IdentityStageUnconsumedInputForm::PairwisePairing` (`is_empty() == false`).
//!   Dependency: `WrapCoinsProduct::form_descriptor` and `SingleUseWrapper::form_descriptor`.
//!   Outcome: returns `IdentityStageUnconsumedInputForm::PairwisePairing { pairwise_wrap_coins, presence_confirmation }`.
//!
//! Branches (`IdentityStageError::pre_effect_refusal`):
//! - `BRANCH-ERROR-PRE-EFFECT-RECEIPT-FORM-REFUSAL`: Condition: `params.detail` is `IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal { operation, expected_slot }`.
//!   Decision: constructs `IdentityStageError` with `IdentityStageDisposition::ValueRefusal`, `IdentityStageFailedCapability::from_operation_kind(operation)`, `IdentityStageRecoveryAction::FixPlanOrReceiptForm`, `IdentityStageRefusalDetail::ReceiptFormRefusal { operation, expected_slot }`, and moved `params.unconsumed_inputs`.
//!   Dependency: `IdentityStageFailedCapability::from_operation_kind`.
//!   Outcome: returns `IdentityStageError` holding `ValueRefusal`, `ReceiptFormRefusal`, no member source, and moved unconsumed single-use inputs.
//! - `BRANCH-ERROR-PRE-EFFECT-UNSELECTED-IDENTIFIER`: Condition: `params.detail` is `IdentityStagePreEffectRefusalDetail::UnselectedIdentifier { identifier }`.
//!   Decision: constructs `IdentityStageError` with `IdentityStageDisposition::ValueRefusal`, `IdentityStageFailedCapability::StageDispatch`, `IdentityStageRecoveryAction::FixPlanOrReceiptForm`, `IdentityStageRefusalDetail::UnselectedIdentifier { identifier }`, and moved `params.unconsumed_inputs`.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageError` holding `ValueRefusal`, `UnselectedIdentifier`, no member source, and moved unconsumed single-use inputs.
//! - `BRANCH-ERROR-PRE-EFFECT-KEY-PAYLOAD-MISMATCH`: Condition: `params.detail` is `IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch`.
//!   Decision: constructs `IdentityStageError` with `IdentityStageDisposition::ValueRefusal`, `IdentityStageFailedCapability::IdempotencyCustody`, `IdentityStageRecoveryAction::FixPlanOrReceiptForm`, `IdentityStageRefusalDetail::KeyPayloadMismatch`, and moved `params.unconsumed_inputs`.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageError` holding `ValueRefusal`, `KeyPayloadMismatch`, no member source, and moved unconsumed single-use inputs.
//! - `BRANCH-ERROR-PRE-EFFECT-LIVE-LEASE-CONFLICT`: Condition: `params.detail` is `IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody`.
//!   Decision: constructs `IdentityStageError` with `IdentityStageDisposition::PreEffectFailure`, `IdentityStageFailedCapability::IdempotencyCustody`, `IdentityStageRecoveryAction::ReconcileInFlightStage`, `IdentityStageRefusalDetail::LiveLeaseConflict`, and moved `params.unconsumed_inputs` (returning the caller's unconsumed `Fresh` single-use inputs rejected before store custody).
//!   Dependency: none.
//!   Outcome: returns `IdentityStageError` holding `PreEffectFailure`, `LiveLeaseConflict`, no member source, and moved unconsumed single-use inputs.
//!
//! Branches (`IdentityStageError::settled_or_in_flight_refusal`):
//! - `BRANCH-ERROR-REPLAYED-FAILURE`: Condition: `params.detail` is `IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure { outcome }`.
//!   Decision: constructs `IdentityStageError` with `IdentityStageDisposition::SettledPostEffectFailure`, `params.failed_capability`, `IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan`, `IdentityStageRefusalDetail::ReplayedFailure { outcome }`, and `IdentityStageUnconsumedInputs::None` (yielding zero single-use wrappers on replay).
//!   Dependency: none.
//!   Outcome: returns `IdentityStageError` holding `SettledPostEffectFailure`, data-only `ObservedSettlementOutcome`, no member source, and `IdentityStageUnconsumedInputs::None`.
//! - `BRANCH-ERROR-ALREADY-CLAIMED-SINGLE-USE-OUTPUT`: Condition: `params.detail` is `IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput`.
//!   Decision: constructs `IdentityStageError` with `IdentityStageDisposition::SettledPostEffectFailure`, `params.failed_capability`, `IdentityStageRecoveryAction::UseExistingSettledOutput`, `IdentityStageRefusalDetail::AlreadyClaimedSingleUseOutput`, and `IdentityStageUnconsumedInputs::None`.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageError` holding `SettledPostEffectFailure`, `AlreadyClaimedSingleUseOutput`, no member source, and `IdentityStageUnconsumedInputs::None`.
//! - `BRANCH-ERROR-IN-FLIGHT-LIVE-LEASE-CONFLICT`: Condition: `params.detail` is `IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight`.
//!   Decision: constructs `IdentityStageError` with `IdentityStageDisposition::AmbiguousInFlightFailure`, `params.failed_capability`, `IdentityStageRecoveryAction::ReconcileInFlightStage`, `IdentityStageRefusalDetail::LiveLeaseConflict`, and `IdentityStageUnconsumedInputs::None`.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageError` holding `AmbiguousInFlightFailure`, `LiveLeaseConflict`, no member source, and `IdentityStageUnconsumedInputs::None`.
//!
//! Branches (`IdentityStageError::from_pre_effect_member_source` and `IdentityStageError::from_post_effect_member_source`):
//! - `BRANCH-ERROR-PRE-EFFECT-MEMBER-SOURCE`: Condition: member returns its own `Box<dyn std::error::Error + Send + Sync + 'static>` on `IdentityStagePreEffectDisposition::ValueRefusal` or `IdentityStagePreEffectDisposition::PreEffectFailure` with `failed_capability`, `recovery_action`, and moved `unconsumed_inputs`.
//!   Decision: widens `params.disposition` and `params.recovery_action` infallibly and stores `params.member_source` unchanged as the uniquely owned opaque source alongside moved `params.unconsumed_inputs`.
//!   Dependency: `IdentityStagePreEffectDisposition::into_disposition` and `IdentityStagePreEffectRecoveryAction::into_recovery_action`.
//!   Outcome: returns `IdentityStageError` holding the widened pre-effect disposition, opaque member source (`refusal_detail() == None`, `has_member_source() == true`), and moved unconsumed single-use inputs.
//! - `BRANCH-ERROR-POST-EFFECT-SETTLED-MEMBER-SOURCE`: Condition: member returns its own opaque source under `IdentityStagePostEffectMemberOutcome::SettledPostEffect { recovery_action }` with `failed_capability`.
//!   Decision: fixes `IdentityStageDisposition::SettledPostEffectFailure`, widens `recovery_action` infallibly, stores `params.member_source` unchanged, and fixes `IdentityStageUnconsumedInputs::None`.
//!   Dependency: `IdentityStageSettledRecoveryAction::into_recovery_action`.
//!   Outcome: returns `IdentityStageError` holding `SettledPostEffectFailure`, opaque member source, and `IdentityStageUnconsumedInputs::None`.
//! - `BRANCH-ERROR-POST-EFFECT-AMBIGUOUS-MEMBER-SOURCE`: Condition: member returns its own opaque source under `IdentityStagePostEffectMemberOutcome::AmbiguousInFlight` with `failed_capability`.
//!   Decision: fixes `IdentityStageDisposition::AmbiguousInFlightFailure`, `IdentityStageRecoveryAction::ReconcileInFlightStage`, stores `params.member_source` unchanged, and fixes `IdentityStageUnconsumedInputs::None`.
//!   Dependency: none.
//!   Outcome: returns `IdentityStageError` holding `AmbiguousInFlightFailure`, `ReconcileInFlightStage`, opaque member source, and `IdentityStageUnconsumedInputs::None`.
//!
//! Branches (`IdentityStageError` source downcasting and consuming single-use recovery):
//! - `BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MATCH`: Condition: `self` carries an opaque `MemberSource` whose concrete dynamic type equals `E`.
//!   Decision: `std::error::Error::source` returns `Some(source.as_ref())` and `downcast_member_source_ref::<E>` downcasts by shared reference without cloning or altering the member error.
//!   Dependency: `std::error::Error::source` and `<dyn std::error::Error + 'static>::downcast_ref`.
//!   Outcome: returns `Some(&E)` matching the original member error intact.
//! - `BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MISMATCH`: Condition: `self` carries an opaque `MemberSource` whose dynamic type differs from `E`.
//!   Decision: `std::error::Error::source` returns `Some(source.as_ref())` and `downcast_member_source_ref::<E>` fails to match `E`.
//!   Dependency: `std::error::Error::source` and `<dyn std::error::Error + 'static>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-SOURCE-NONE-ON-REFUSAL-DETAIL`: Condition: `self` carries a family-level `RefusalDetail` rather than a `MemberSource`.
//!   Decision: `refusal_detail()` returns `Some(&detail)`, `has_member_source()` returns `false`, `std::error::Error::source` returns `None`, and `downcast_member_source_ref::<E>` returns `None`.
//!   Dependency: none.
//!   Outcome: returns `Some(&IdentityStageRefusalDetail)` from `refusal_detail()` and `None` from `source()` / `downcast_member_source_ref::<E>()`.
//! - `BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-PRESENT`: Condition: `self` is a `ValueRefusal` or `PreEffectFailure` carrying `IdentityStageUnconsumedInputs::SignedIntent(_)` or `IdentityStageUnconsumedInputs::PairwisePairing { .. }`.
//!   Decision: `unconsumed_input_form()` returns the non-empty descriptor, `has_unconsumed_inputs()` returns `true`, and consuming `into_unconsumed_inputs(self)` moves the intact single-use wrappers out unchanged without copying or zeroizing them.
//!   Dependency: `IdentityStageUnconsumedInputForm::from_unconsumed_inputs`.
//!   Outcome: returns the intact `IdentityStageUnconsumedInputs::SignedIntent(_)` or `IdentityStageUnconsumedInputs::PairwisePairing { .. }` by value.
//! - `BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE`: Condition: `self` holds `IdentityStageUnconsumedInputs::None` (including every `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, and non-single-use pre-effect refusal).
//!   Decision: `unconsumed_input_form()` returns `IdentityStageUnconsumedInputForm::None`, `has_unconsumed_inputs()` returns `false`, and consuming `into_unconsumed_inputs(self)` returns `IdentityStageUnconsumedInputs::None`.
//!   Dependency: `IdentityStageUnconsumedInputForm::from_unconsumed_inputs`.
//!   Outcome: returns `IdentityStageUnconsumedInputs::None`.
//!
//! Branches (`IdentityStageError::refusal_detail_label`):
//! - `BRANCH-ERROR-REFUSAL-LABEL-DETAIL`: Condition: `self` carries a `RefusalDetail`.
//!   Decision: projects the detail through `IdentityStageRefusalDetail::kind` and `IdentityStageRefusalDetailKind::name`.
//!   Dependency: `IdentityStageRefusalDetail::kind` and `IdentityStageRefusalDetailKind::name`.
//!   Outcome: returns that `&'static str` spelling.
//! - `BRANCH-ERROR-REFUSAL-LABEL-MEMBER-SOURCE`: Condition: `self` carries a `MemberSource`.
//!   Decision: names the opaque arm without reading or formatting the source (`IW-04`).
//!   Dependency: none.
//!   Outcome: returns `"member_source"`.
//!
//! Branches (`IdentityStageError::eq` for `PartialEq` and `Eq`):
//! - `BRANCH-ERROR-EQ-REFUSAL-DETAIL`: Condition: both `IdentityStageError` values hold `RefusalDetail` with identical `disposition`, `failed_capability`, `recovery_action`, `unconsumed_input_form()`, and equal `IdentityStageRefusalDetail`.
//!   Decision: compares every owned outer field and refusal detail by value without reading secret or single-use payload bytes.
//!   Dependency: `IdentityStageUnconsumedInputForm::from_unconsumed_inputs` and `IdentityStageRefusalDetail::eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQ-OPAQUE-MEMBER-SOURCE`: Condition: both `IdentityStageError` values hold `MemberSource` with identical `disposition`, `failed_capability`, `recovery_action`, and `unconsumed_input_form()` (even when their inner opaque member errors differ in type or fields).
//!   Decision: compares every owned outer field while treating the `MemberSource` arm identically across opaque sources so outer equality remains concrete-independent and member equality is asserted after downcasting.
//!   Dependency: `IdentityStageUnconsumedInputForm::from_unconsumed_inputs`.
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-EQ-MISMATCH`: Condition: two `IdentityStageError` values differ in `disposition`, `failed_capability`, `recovery_action`, `unconsumed_input_form()`, cause arm (`RefusalDetail` vs `MemberSource`), or `IdentityStageRefusalDetail` value.
//!   Decision: detects the outer field, form, cause-arm, or refusal-detail difference.
//!   Dependency: `IdentityStageUnconsumedInputForm::from_unconsumed_inputs` and `IdentityStageRefusalDetail::eq`.
//!   Outcome: returns `false`.
//!
//! Branches (`IdentityStageError` `Display`/`Debug` and `IdentityStageErrorIdentifierError` `Display`/`std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE`: Condition: any `IdentityStageError` (whether carrying `RefusalDetail` or `MemberSource`, and whether holding `None`, `SignedIntent`, or `PairwisePairing` unconsumed inputs) is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: renders `disposition.name()`, `failed_capability.name()`, `recovery_action.name()`, `recovery_action.guidance()`, `unconsumed_input_form()`, and refusal-detail metadata (using closed identifier `name()` methods and `ObservedSettlementOutcome` non-secret metadata) or `<opaque_member_source>`, never reading secret or single-use payload bytes, never emitting concrete type names, and never suggesting insecure bypasses (`IW-04`, `IW-05`, `XA-04`).
//!   Dependency: closed identifier `name()` methods, `IdentityStageRecoveryAction::guidance`, `IdentityStageUnconsumedInputForm::from_unconsumed_inputs`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free, concrete-independent, bypass-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-IDENTIFIER-ERROR-DISPLAY-AND-SOURCE`: Condition: `IdentityStageErrorIdentifierError` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: formats `domain.name()` and `unrecognized_name` without secret material and returns `None` from `source(&self)`.
//!   Dependency: `IdentityStageErrorDomain::name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `std::fmt::Result` on `fmt` and `None` on `source`.

mod diagnostics_and_equality;
mod error_ops;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_member_error;
#[cfg(test)]
mod test_policy_and_forms;

pub use self::interface::{
    IdentityStageDisposition, IdentityStageDispositionAdmissionReturn,
    IdentityStageDispositionNarrowing, IdentityStageError, IdentityStageErrorDomain,
    IdentityStageErrorDomainAdmissionReturn, IdentityStageErrorIdentifierError,
    IdentityStageFailedCapability, IdentityStageFailedCapabilityAdmissionReturn,
    IdentityStagePostEffectDisposition, IdentityStagePostEffectDispositionAdmissionReturn,
    IdentityStagePostEffectMemberErrorParams, IdentityStagePostEffectMemberOutcome,
    IdentityStagePreEffectDisposition, IdentityStagePreEffectDispositionAdmissionReturn,
    IdentityStagePreEffectMemberErrorParams, IdentityStagePreEffectRecoveryAction,
    IdentityStagePreEffectRecoveryActionAdmissionReturn, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageRecoveryAction,
    IdentityStageRecoveryActionAdmissionReturn, IdentityStageRefusalDetail,
    IdentityStageRefusalDetailKind, IdentityStageRefusalDetailKindAdmissionReturn,
    IdentityStageSettledOrInFlightRefusalDetail, IdentityStageSettledOrInFlightRefusalParams,
    IdentityStageSettledRecoveryAction, IdentityStageSettledRecoveryActionAdmissionReturn,
    IdentityStageUnconsumedInputForm, UnknownIdentityStageErrorIdentifierParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IdentityStagePostEffectMemberErrorParamsOverrides,
    IdentityStagePreEffectMemberErrorParamsOverrides, IdentityStagePreEffectRefusalParamsOverrides,
    IdentityStageSettledOrInFlightRefusalParamsOverrides, StubIdentityStageMemberError,
    StubIdentityStageMemberErrorParams, StubIdentityStageMemberErrorParamsOverrides,
    UnknownIdentityStageErrorIdentifierParamsOverrides, build_identity_stage_error,
    build_identity_stage_error_identifier_error, build_identity_stage_post_effect_member_error,
    build_identity_stage_post_effect_member_error_params,
    build_identity_stage_pre_effect_member_error,
    build_identity_stage_pre_effect_member_error_params,
    build_identity_stage_pre_effect_refusal_params,
    build_identity_stage_settled_or_in_flight_refusal_error,
    build_identity_stage_settled_or_in_flight_refusal_params,
    build_stub_identity_stage_member_error, build_stub_identity_stage_member_error_params,
    build_unknown_identity_stage_error_identifier_params,
};
