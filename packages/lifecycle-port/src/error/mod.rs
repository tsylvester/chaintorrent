//! Concrete-independent lifecycle failure dispositions, closed family-level refusal details, safe recovery-action identifiers, and uniquely owned thread-safe `LifecycleError` carrying opaque member error sources and returning unconsumed single-use lifecycle authorizations by move on pre-effect refusal over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This family-error folder owns the single concrete-independent failure surface shared across `lifecycle-port` (`port`, `call`, `reconcile`, and `port_substitute`), the OS service-lifecycle adapter packages (`adapter-lifecycle-systemd`, `adapter-lifecycle-launchd`, `adapter-lifecycle-windows-service`, and `adapter-lifecycle-scheduled-task`), `install-stage-port`, and `plan-orchestrator` without enumerating adapter-specific variants or importing vendor supervisor types.
//! `LifecycleError` pairs a closed `LifecycleDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) with either a uniquely owned `Send + Sync + 'static` opaque member error source (recoverable by reference via typed downcasting only by callers naming that adapter's error type) or a closed `LifecycleRefusalDetail` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`).
//! Unconsumed move-only `SingleUseLifecycleAuthorizationProduct` inputs from [`crate::declaration`] (wrapping `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] over `LifecycleAuthorizationFormDescriptor` carrying `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`]) are carried by move on live `ValueRefusal` and `PreEffectFailure` errors, omitted by construction once custody enters the durable idempotency store or replays via `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`], and rendered strictly as closed form descriptors and canonical identifiers following [`boundary_wrappers::secret_wrapper`] diagnostic safety.
//!
//! Requirements:
//! - `SI-06`
//! - `IC-03`
//! - `XA-04`
//!
//! Architectural surface and owned types:
//! - Capability identifier constant: `LIFECYCLE_CAPABILITY_NAME` (`"lifecycle"`, canonical capability identifier emitted by `LifecycleError::capability_name`, `Display`, and structured instrumentation outcome events so control surfaces identify the failed OS lifecycle capability without parsing `Debug` output).
//! - Closed error-domain, failure-disposition, narrowing, receipt-slot, cause-classification, refusal-classification, and safe-recovery-action identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` in strictly ascending derived `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, LifecycleErrorIdentifierError>`, delegated by `TryFrom<&str>`), and `std::fmt::Display` writing `self.name()` (declaring zero numeric wire codes or error codes because durable settlement outcome records persist only product encodings or observed outside-service settlement facts and never store or reconstruct errors):
//!   - `LifecycleErrorDomain` (`LifecycleErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `PreCustodyDisposition`, `PostCustodyDisposition`, `ReceiptSlot`, `CauseKind`, `RefusalKind`, `RecoveryAction`, snake-case spellings) typing unknown-spelling boundary refusals without holding domain names as raw strings.
//!   - `LifecycleDisposition` (`LifecycleDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), exposing `const fn admits_single_use_recovery(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`, `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`) and consuming narrowing `const fn into_narrowing(self) -> LifecycleDispositionNarrowing`:
//!     - Narrowed pre-custody subset `LifecyclePreCustodyDisposition` (`LifecyclePreCustodyDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`) with total infallible widening `const fn into_disposition(self) -> LifecycleDisposition`.
//!     - Narrowed post-custody subset `LifecyclePostCustodyDisposition` (`LifecyclePostCustodyDispositionAdmissionReturn`; `SettledPostEffect`, `AmbiguousInFlight`, spellings `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`) with total infallible widening `const fn into_disposition(self) -> LifecycleDisposition` mapping onto `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!     - Closed consuming disposition-narrowing sum `LifecycleDispositionNarrowing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `PreCustody(LifecyclePreCustodyDisposition)` and `AfterCustodyHandoff(LifecyclePostCustodyDisposition)`, partitioning `LifecycleDisposition` via one exhaustive `match` with zero runtime re-checks so `LifecycleError::new` restricts single-use authorization custody attachment to pre-custody arms by construction.
//!   - `LifecycleReceiptSlot` (`LifecycleReceiptSlotAdmissionReturn`; `Command`, `Authorization`, `Outcome`, spellings `"command"`, `"authorization"`, `"outcome"`), exposing total infallible widening `const fn from_input_slot(slot: LifecycleInputSlot) -> Self` (`From<LifecycleInputSlot>`) and `const fn input_slot(self) -> Option<LifecycleInputSlot>` over `LifecycleInputSlot` from [`crate::declaration`] (typing both input-slot receipt refusals and returned or replayed `LifecycleOutcomeProduct` receipt refusals without holding slot names as `&'static str`).
//!   - `LifecycleCauseKind` (`LifecycleCauseKindAdmissionReturn`; `MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`) and `LifecycleRefusalKind` (`LifecycleRefusalKindAdmissionReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, snake-case spellings), enabling structured instrumentation outcome events to emit `(disposition, refusal_detail)` strictly as owning identifiers without `Debug` formatting.
//!   - `LifecycleRecoveryAction` (`LifecycleRecoveryActionAdmissionReturn`; `SupplyAcceptedLifecycleForm`, `SelectRegisteredLifecycleMember`, `AwaitOrReconcileLiveLease`, `IssueFreshIdempotencyKey`, `InspectObservedServiceSettlement`, `RetryPreEffectLifecycleCall`, snake-case spellings) naming the safe recovery action for every `(disposition, cause)` pair without suggesting insecure privilege, signature, or lock-fencing bypasses (`XA-04`).
//! - Secret-free uniquely owned boundary text-admission error `LifecycleErrorIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles) enumerating `UnknownIdentifierName { domain: LifecycleErrorDomain, unrecognized_name: String }`.
//! - Closed family-level refusal details and cause representations:
//!   - Narrowed pre-custody recoverable refusal subset `LifecycleVerifiedPreCustodyRefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `ReceiptFormRefusal { expected_slot: LifecycleReceiptSlot }`, `UnselectedIdentifier { identifier: LifecycleIdentifier }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput` (omitting `ReplayedFailure` so `LifecycleError::new` cannot pair a replayed settled failure with an unconsumed single-use authorization), exposing `const fn kind(self) -> LifecycleRefusalKind`, `const fn refusal_name(self) -> &'static str`, and total infallible widening `const fn into_refusal_detail(self) -> LifecycleRefusalDetail`.
//!   - Full family refusal detail `LifecycleRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) enumerating `ReceiptFormRefusal { expected_slot: LifecycleReceiptSlot }`, `UnselectedIdentifier { identifier: LifecycleIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` (carrying narrowed data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] rather than wider `SettlementOutcomeEnvelope`, because `OutputProducts` envelopes replay recorded outputs on the `Ok` arm rather than as an error), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`, exposing `const fn kind(&self) -> LifecycleRefusalKind` and `const fn refusal_name(&self) -> &'static str`.
//!   - Owned cause sum `LifecycleErrorCause` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`) enumerating `MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>)` and `RefusalDetail(LifecycleRefusalDetail)` with `const fn kind(&self) -> LifecycleCauseKind` and `as_ref(&self) -> LifecycleErrorCauseRef<'_>`, paired with borrowed view `LifecycleErrorCauseRef<'a>` (`Clone`, `Copy`, `Debug`; `MemberSource(&'a (dyn std::error::Error + Send + Sync + 'static))`, `RefusalDetail(&'a LifecycleRefusalDetail)`) exposing `const fn kind(self) -> LifecycleCauseKind`.
//! - Closed invariant-preserving error specification, boundary constructor parameters, decomposition record, and construction-invariant refusal:
//!   - `LifecycleErrorSpec` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`) wrapped in `LifecycleErrorVerifiedParams { pub spec: LifecycleErrorSpec }`, enumerating:
//!     - `PreCustodyMemberSource { disposition: LifecyclePreCustodyDisposition, member_source: Box<dyn std::error::Error + Send + Sync + 'static>, unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`,
//!     - `PostCustodyMemberSource { disposition: LifecyclePostCustodyDisposition, member_source: Box<dyn std::error::Error + Send + Sync + 'static> }`,
//!     - `PreCustodyRefusal { disposition: LifecyclePreCustodyDisposition, detail: LifecycleVerifiedPreCustodyRefusalDetail, unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }`,
//!     - `PostCustodyRefusal { disposition: LifecyclePostCustodyDisposition, detail: LifecycleVerifiedPreCustodyRefusalDetail }`, and
//!     - `ReplayedFailure { disposition: LifecycleDisposition, outcome: ObservedSettlementOutcome }`.
//!
//!     Makes post-custody and replayed-failure attachment of unconsumed `SingleUseLifecycleAuthorizationProduct` unrepresentable at compile time in production callers using `LifecycleError::new`, because in-flight and settled mutations have already committed single-use custody into the durable idempotency store and `ReplayedFailure` replays a prior refusal whose single-use input was returned once on the initial live refusal.
//!   - Boundary constructor input `LifecycleErrorConstructorParams { pub disposition: LifecycleDisposition, pub cause: LifecycleErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` and consuming decomposition record `LifecycleErrorParts { pub disposition: LifecycleDisposition, pub cause: LifecycleErrorCause, pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct> }` (both move-only `!Clone`, `!Copy`, descriptor-only `Debug`, `Send + Sync + 'static`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` ignoring opaque `MemberSource` payloads).
//!   - Closed invariant-violation classification `LifecycleErrorInvariantViolation` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `PostCustodyDisposition { disposition: LifecyclePostCustodyDisposition }` and `ReplayedFailure { disposition: LifecyclePreCustodyDisposition }`.
//!   - Move-only boundary construction refusal `LifecycleErrorConstructionError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Display`, `std::error::Error`, descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), holding private `reason: LifecycleErrorInvariantViolation` alongside non-optional `unconsumed_authorization: SingleUseLifecycleAuthorizationProduct` (guaranteed present because `LifecycleError::try_new` refuses only combinations carrying `Some(authorization)`, preserving single-use move custody even on rejected construction) and exposing `const fn reason(&self) -> LifecycleErrorInvariantViolation`, `unconsumed_authorization_form(&self) -> LifecycleAuthorizationFormDescriptor`, and consuming `into_unconsumed_authorization(self) -> SingleUseLifecycleAuthorizationProduct`.
//! - Uniquely owned thread-safe family error `LifecycleError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, keeping private `disposition: LifecycleDisposition`, `cause: LifecycleErrorCause`, and `unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>`):
//!   - Producers: infallible `LifecycleError::new(params: LifecycleErrorVerifiedParams) -> Self` (exhaustive mapping with zero runtime checks, panics, or defaults) and fallible boundary `LifecycleError::try_new(params: LifecycleErrorConstructorParams) -> LifecycleErrorTryNewReturn` (`Result<LifecycleError, LifecycleErrorConstructionError>`).
//!   - Non-consuming projections and opaque-source recovery: `const fn capability_name(&self) -> &'static str` (`LIFECYCLE_CAPABILITY_NAME`), `const fn disposition(&self) -> LifecycleDisposition`, `const fn cause_kind(&self) -> LifecycleCauseKind`, `cause(&self) -> LifecycleErrorCauseRef<'_>`, `refusal_detail(&self) -> Option<&LifecycleRefusalDetail>`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn has_unconsumed_authorization(&self) -> bool`, `unconsumed_authorization_form(&self) -> Option<LifecycleAuthorizationFormDescriptor>`, `unconsumed_authorization(&self) -> Option<&SingleUseLifecycleAuthorizationProduct>`, and `const fn recovery_action(&self) -> LifecycleRecoveryAction`.
//!   - Consuming single-use extractors: `into_unconsumed_authorization(self) -> Option<SingleUseLifecycleAuthorizationProduct>` and `into_parts(self) -> LifecycleErrorParts`.
//!   - Equality, diagnostics, and `std::error::Error`: unconditional `PartialEq` and `Eq` (comparing `disposition`, `cause` variant discriminant and `LifecycleRefusalDetail` while ignoring opaque `MemberSource` payloads, and comparing `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct` equality under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds so downstream concrete member errors and orchestrator errors implement equality across all build profiles without exposing single-use payload bytes as a production comparison oracle), form-descriptor-only `std::fmt::Debug`, identifier-and-descriptor `std::fmt::Display` (`XA-04`), and `std::error::Error::source` returning `Some(member_source.as_ref())` on `MemberSource` and `None` on `RefusalDetail`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Deterministic typed member-error fixture `SampleLifecycleMemberError { pub adapter: LifecycleIdentifier, pub operation: LifecycleOperationKind }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`) with `SampleLifecycleMemberErrorOverrides` and `build_sample_lifecycle_member_error` (exercising opaque-source reference downcasting over production identifiers from [`crate::declaration`] without adding mock variants to `LifecycleIdentifier`).
//!   - Owned-object `Overrides` and `build_*` builders for every struct and owned error type: `LifecycleErrorVerifiedParamsOverrides` / `build_lifecycle_error_verified_params`, `LifecycleErrorConstructorParamsOverrides` / `build_lifecycle_error_constructor_params` / `build_lifecycle_error`, `LifecycleErrorPartsOverrides` / `build_lifecycle_error_parts`, and `LifecycleErrorConstructionErrorOverrides` / `build_lifecycle_error_construction_error` (composing `build_single_use_lifecycle_authorization_product` from [`crate::declaration`] and `build_observed_settlement_outcome` from [`boundary_wrappers::idempotency_primitives`]).
//!
//! Branches (canonical closed-set ordering across all error identifiers, narrowed disposition subsets, disposition narrowings, invariant violations, and pre-custody refusal details):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of every parameterless identifier (`LifecycleErrorDomain`, `LifecycleDisposition`, `LifecyclePreCustodyDisposition`, `LifecyclePostCustodyDisposition`, `LifecycleReceiptSlot`, `LifecycleCauseKind`, `LifecycleRefusalKind`, `LifecycleRecoveryAction`) via `ALL`, or parameterized closed sets (`LifecycleDispositionNarrowing`, `LifecycleErrorInvariantViolation`, `LifecycleVerifiedPreCustodyRefusalDetail`, or `#[cfg(any(test, feature = "test-support"))]` `SampleLifecycleMemberError`), are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending declaration order matching `ALL`, and orders parameterized closed sets by variant in declared order then by carried fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and parameterized closed sets order deterministically by variant then field.
//!
//! Branches (closed-set `name`, `try_from_name`, `Display`, and `LifecycleErrorIdentifierError` across all unit identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY`:
//!   Condition: any closed variant of `LifecycleErrorDomain`, `LifecycleDisposition`, `LifecyclePreCustodyDisposition`, `LifecyclePostCustodyDisposition`, `LifecycleReceiptSlot`, `LifecycleCauseKind`, `LifecycleRefusalKind`, or `LifecycleRecoveryAction` is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns the variant's distinct static spelling and writes it verbatim in `Display`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice, or the resulting `LifecycleErrorIdentifierError` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed with `UnknownIdentifierName { domain, unrecognized_name: name.to_owned() }`; `Display::fmt` formats `domain.name()` and `unrecognized_name` with zero raw secrets, and `Error::source` returns `None`.
//!   Dependency: `<Identifier>::name`, `LifecycleErrorDomain::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `Err(LifecycleErrorIdentifierError::UnknownIdentifierName { domain, unrecognized_name })` with secret-free `Display` and `None` error source.
//!
//! Branches (`LifecycleDisposition::admits_single_use_recovery`, `LifecycleDisposition::into_narrowing`, and narrowed disposition widenings):
//! - `BRANCH-DISPOSITION-NARROW-PRE-CUSTODY`:
//!   Condition: `self` is `LifecycleDisposition::ValueRefusal` or `LifecycleDisposition::PreEffectFailure` (or `LifecyclePreCustodyDisposition` is widened via `into_disposition`).
//!   Decision: exhaustive `match` returns `true` on `admits_single_use_recovery`, narrows `self` onto `LifecycleDispositionNarrowing::PreCustody(LifecyclePreCustodyDisposition)` with zero runtime re-checks, and widens `LifecyclePreCustodyDisposition` infallibly back to `LifecycleDisposition` preserving spelling identity.
//!   Dependency: none.
//!   Outcome: returns `true`, `LifecycleDispositionNarrowing::PreCustody(LifecyclePreCustodyDisposition)`, and widened `LifecycleDisposition`.
//! - `BRANCH-DISPOSITION-NARROW-AFTER-CUSTODY-HANDOFF`:
//!   Condition: `self` is `LifecycleDisposition::SettledPostEffectFailure` or `LifecycleDisposition::AmbiguousInFlightFailure` (or `LifecyclePostCustodyDisposition` is widened via `into_disposition`).
//!   Decision: exhaustive `match` returns `false` on `admits_single_use_recovery`, narrows `self` onto `LifecycleDispositionNarrowing::AfterCustodyHandoff(LifecyclePostCustodyDisposition)` with zero runtime re-checks, and widens `LifecyclePostCustodyDisposition::SettledPostEffect` to `SettledPostEffectFailure` and `AmbiguousInFlight` to `AmbiguousInFlightFailure` preserving spelling identity.
//!   Dependency: none.
//!   Outcome: returns `false`, `LifecycleDispositionNarrowing::AfterCustodyHandoff(LifecyclePostCustodyDisposition)`, and widened `LifecycleDisposition`.
//!
//! Branches (`LifecycleReceiptSlot::from_input_slot` and `LifecycleReceiptSlot::input_slot`):
//! - `BRANCH-RECEIPT-SLOT-INPUT-CONVERSION`:
//!   Condition: `LifecycleReceiptSlot::from_input_slot(slot)` (or `From<LifecycleInputSlot>`) converts `LifecycleInputSlot::Command` or `LifecycleInputSlot::Authorization`, or `self.input_slot()` inspects `LifecycleReceiptSlot::Command` or `LifecycleReceiptSlot::Authorization`.
//!   Decision: exhaustive `match` maps `LifecycleInputSlot::Command` and `LifecycleInputSlot::Authorization` bijectively onto `LifecycleReceiptSlot::Command` and `LifecycleReceiptSlot::Authorization` (`Some(slot)` on `input_slot`).
//!   Dependency: none.
//!   Outcome: returns the matching `LifecycleReceiptSlot` on widening and `Some(LifecycleInputSlot)` on projection.
//! - `BRANCH-RECEIPT-SLOT-OUTCOME-NONE`:
//!   Condition: `LifecycleReceiptSlot::Outcome.input_slot()` is queried.
//!   Decision: exhaustive `match` identifies that output-product receipt verification corresponds to no `LifecycleInputSlot`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`LifecycleVerifiedPreCustodyRefusalDetail`, `LifecycleRefusalDetail`, `LifecycleErrorCause`, and `LifecycleErrorCauseRef` projections and `Display`):
//! - `BRANCH-REFUSAL-DETAIL-PROJECTIONS-AND-DISPLAY`:
//!   Condition: any variant of `LifecycleVerifiedPreCustodyRefusalDetail` or `LifecycleRefusalDetail` is queried via `kind`, `refusal_name`, or `into_refusal_detail`, or formatted via `std::fmt::Display`, or `LifecycleErrorCause` / `LifecycleErrorCauseRef` is queried via `kind` and `as_ref`.
//!   Decision: exhaustive `match` maps each refusal detail arm to its `LifecycleRefusalKind` and `kind.name()`, widens `LifecycleVerifiedPreCustodyRefusalDetail` infallibly to `LifecycleRefusalDetail`, classifies `MemberSource` vs. `RefusalDetail` as `LifecycleCauseKind`, and formats `Display` strictly from canonical `.name()` identifiers (`LifecycleReceiptSlot::name`, `LifecycleIdentifier::name` from [`crate::declaration`], and `SettlementOutcomeRecordVersion::name`, `FencingToken::sequence`, and `ObservedSettlementFactKind::name` from [`boundary_wrappers::idempotency_primitives`]) with zero `Debug` text or stored errors.
//!   Dependency: `LifecycleRefusalKind::name`, `LifecycleReceiptSlot::name`, `LifecycleIdentifier::name`, `ObservedSettlementOutcome::record_version`, `ObservedSettlementOutcome::fencing_token`, `ObservedSettlementOutcome::observation`, `SettlementOutcomeRecordVersion::name`, `FencingToken::sequence`, `ObservedServiceSettlement::fact_kind`, and `ObservedSettlementFactKind::name`.
//!   Outcome: returns exact `LifecycleRefusalKind`, `&'static str`, widened `LifecycleRefusalDetail`, `LifecycleCauseKind`, or `LifecycleErrorCauseRef<'_>`, and writes canonical identifier-only `Display` text.
//!
//! Branches (`LifecycleError::new`):
//! - `BRANCH-ERROR-NEW-VERIFIED`:
//!   Condition: `LifecycleError::new(params)` is called with any closed `LifecycleErrorSpec` variant (`PreCustodyMemberSource`, `PostCustodyMemberSource`, `PreCustodyRefusal`, `PostCustodyRefusal`, or `ReplayedFailure`).
//!   Decision: one exhaustive `match` widens narrowed `LifecyclePreCustodyDisposition` or `LifecyclePostCustodyDisposition` via `into_disposition`, widens `LifecycleVerifiedPreCustodyRefusalDetail` via `into_refusal_detail` or wraps `ObservedSettlementOutcome` as `LifecycleRefusalDetail::ReplayedFailure { outcome }`, preserves `unconsumed_authorization` by move on pre-custody arms, and sets `unconsumed_authorization: None` on post-custody and `ReplayedFailure` arms with zero runtime checks, panics, or backfilled defaults.
//!   Dependency: `LifecyclePreCustodyDisposition::into_disposition`, `LifecyclePostCustodyDisposition::into_disposition`, and `LifecycleVerifiedPreCustodyRefusalDetail::into_refusal_detail`.
//!   Outcome: returns `LifecycleError` sealing private `(disposition, cause, unconsumed_authorization)`.
//!
//! Branches (`LifecycleError::try_new`, `LifecycleErrorInvariantViolation`, and `LifecycleErrorConstructionError`):
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED`:
//!   Condition: `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::AfterCustodyHandoff(post_disposition)` and `params.unconsumed_authorization` is `Some(authorization)`.
//!   Decision: refuses attachment of an unconsumed single-use authorization to a post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) and moves `authorization` unchanged into `LifecycleErrorConstructionError` under `LifecycleErrorInvariantViolation::PostCustodyDisposition { disposition: post_disposition }`.
//!   Dependency: `LifecycleDisposition::into_narrowing`.
//!   Outcome: returns `Err(LifecycleErrorConstructionError)` preserving move-only `authorization`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-AUTHORIZATION-REFUSED`:
//!   Condition: `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(pre_disposition)`, `params.cause` is `LifecycleErrorCause::RefusalDetail(LifecycleRefusalDetail::ReplayedFailure { .. })`, and `params.unconsumed_authorization` is `Some(authorization)`.
//!   Decision: refuses attachment of an unconsumed single-use authorization to a `ReplayedFailure` (whose initial live refusal already returned any single-use input) and moves `authorization` unchanged into `LifecycleErrorConstructionError` under `LifecycleErrorInvariantViolation::ReplayedFailure { disposition: pre_disposition }`.
//!   Dependency: `LifecycleDisposition::into_narrowing`.
//!   Outcome: returns `Err(LifecycleErrorConstructionError)` preserving move-only `authorization`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`:
//!   Condition: `params.unconsumed_authorization` is `None`, or `params.disposition.into_narrowing()` is `LifecycleDispositionNarrowing::PreCustody(_)` and `params.cause` is not `LifecycleErrorCause::RefusalDetail(LifecycleRefusalDetail::ReplayedFailure { .. })`.
//!   Decision: admits validated `(disposition, cause, unconsumed_authorization)` into private `LifecycleError` fields by move without copying or consuming single-use wrapper bytes.
//!   Dependency: `LifecycleDisposition::into_narrowing`.
//!   Outcome: returns `Ok(LifecycleError)`.
//! - `BRANCH-CONSTRUCTION-ERROR-RECOVERY-AND-DIAGNOSTICS`:
//!   Condition: `LifecycleErrorConstructionError` (or `LifecycleErrorInvariantViolation`) is inspected via `reason`, `unconsumed_authorization_form`, or `Error::source`, formatted via `Debug` or `Display`, compared under `#[cfg(any(test, feature = "test-support"))]`, or consumed via `into_unconsumed_authorization`.
//!   Decision: `reason` returns `LifecycleErrorInvariantViolation` by value, `unconsumed_authorization_form` projects `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `Error::source` returns `None`, `Debug` renders `reason` and `unconsumed_authorization_form` alone without reading single-use nonce bytes, `Display` formats canonical disposition identifiers alongside `<authorization_kind.name()>:<privilege_scope.name()>:<lock_scope.name()>:<principal_id_form.name()>` without `Debug` formatting or single-use nonce bytes, test equality compares `reason` and constant-time `SingleUseLifecycleAuthorizationProduct` equality, and `into_unconsumed_authorization` moves out `SingleUseLifecycleAuthorizationProduct` intact.
//!   Dependency: `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `LifecyclePreCustodyDisposition::name`, `LifecyclePostCustodyDisposition::name`, `LifecycleAuthorizationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, and `PrincipalIdFormDescriptor::name`.
//!   Outcome: returns `LifecycleErrorInvariantViolation`, `LifecycleAuthorizationFormDescriptor`, `None`, descriptor-only diagnostics, deterministic test `bool`, or unconsumed `SingleUseLifecycleAuthorizationProduct` by move.
//!
//! Branches (`LifecycleError` projections, opaque member-source downcasting, and deterministic safe `recovery_action`):
//! - `BRANCH-ERROR-CAUSE-AND-AUTHORIZATION-PROJECTIONS`:
//!   Condition: `&LifecycleError` is queried via `capability_name`, `disposition`, `cause_kind`, `cause`, `refusal_detail`, `member_source`, `has_unconsumed_authorization`, `unconsumed_authorization_form`, or `unconsumed_authorization`.
//!   Decision: `capability_name` returns `LIFECYCLE_CAPABILITY_NAME` (`"lifecycle"`); `disposition` and `cause_kind` return their closed identifiers; `cause`, `refusal_detail`, and `member_source` project `MemberSource` (`Some(source.as_ref())`, `None`) or `RefusalDetail` (`None`, `Some(detail)`) by shared reference; and authorization accessors borrow presence, `LifecycleAuthorizationFormDescriptor`, or `&SingleUseLifecycleAuthorizationProduct` without consuming single-use custody.
//!   Dependency: `LifecycleErrorCause::kind`, `LifecycleErrorCause::as_ref`, and `SingleUseLifecycleAuthorizationProduct::form_descriptor`.
//!   Outcome: returns exact borrowed or copied metadata with zero cloning or consumption.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH`:
//!   Condition: `self.cause` is `LifecycleErrorCause::MemberSource(source)` and `source.downcast_ref::<E>()` matches the caller's requested concrete error type `E: std::error::Error + 'static`.
//!   Decision: delegates reference downcasting to `(dyn std::error::Error + 'static)::downcast_ref::<E>` without altering or cloning the member error.
//!   Dependency: `<dyn std::error::Error>::downcast_ref`.
//!   Outcome: returns `Some(&E)`.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL`:
//!   Condition: `self.cause` is `LifecycleErrorCause::RefusalDetail(_)`, or `self.cause` is `LifecycleErrorCause::MemberSource(source)` holding a member error of a concrete type distinct from `E`.
//!   Decision: returns `None` when no member source is present or when `downcast_ref::<E>()` reports a type mismatch.
//!   Dependency: `<dyn std::error::Error>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-RECOVERY-ACTION-MAPPING`:
//!   Condition: `self.recovery_action()` is queried on any `(disposition, cause)` combination of `LifecycleError`.
//!   Decision: exhaustive `match` maps `RefusalDetail(ReceiptFormRefusal { .. })` to `SupplyAcceptedLifecycleForm`, `RefusalDetail(UnselectedIdentifier { .. })` to `SelectRegisteredLifecycleMember`, `RefusalDetail(LiveLeaseConflict)` to `AwaitOrReconcileLiveLease`, `RefusalDetail(KeyPayloadMismatch | AlreadyClaimedSingleUseOutput)` to `IssueFreshIdempotencyKey`, `RefusalDetail(ReplayedFailure { .. })` to `InspectObservedServiceSettlement`, and `MemberSource(_)` by `self.disposition` (`ValueRefusal` to `SupplyAcceptedLifecycleForm`, `PreEffectFailure` to `RetryPreEffectLifecycleCall`, `SettledPostEffectFailure` to `InspectObservedServiceSettlement`, `AmbiguousInFlightFailure` to `AwaitOrReconcileLiveLease`).
//!   Dependency: none.
//!   Outcome: returns the deterministic closed `LifecycleRecoveryAction` identifier with zero insecure bypass suggestions.
//!
//! Branches (`LifecycleError::into_unconsumed_authorization` and `LifecycleError::into_parts`):
//! - `BRANCH-ERROR-EXTRACT-UNCONSUMED-AUTHORIZATION`:
//!   Condition: `LifecycleError` is consumed via `into_unconsumed_authorization(self)` or `into_parts(self)` (whether `unconsumed_authorization` is `Some(authorization)` on a pre-custody error or `None` on an authorization-free, post-custody, or replayed error).
//!   Decision: moves `self.unconsumed_authorization` out by value (alongside `self.disposition` and `self.cause` on `into_parts`) without committing or copying the underlying `SingleUseWrapper`.
//!   Dependency: none.
//!   Outcome: returns `Option<SingleUseLifecycleAuthorizationProduct>` (ready for receipt decoding or retry) or `LifecycleErrorParts`.
//!
//! Branches (`LifecycleError` outer `PartialEq`/`Eq`, descriptor-only `Debug`, `XA-04` `Display`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`:
//!   Condition: two `LifecycleError` instances (or `#[cfg(any(test, feature = "test-support"))]` `LifecycleErrorConstructorParams` / `LifecycleErrorParts` instances) are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, compares `cause` by treating any two `MemberSource(_)` arms as equal regardless of opaque member error payloads, comparing `RefusalDetail(lhs) == RefusalDetail(rhs)` structurally, and returning `false` across `MemberSource` vs. `RefusalDetail`, and compares `unconsumed_authorization` via constant-time `SingleUseLifecycleAuthorizationProduct` equality under `#[cfg(any(test, feature = "test-support"))]` and via `Option<LifecycleAuthorizationFormDescriptor>` outside test builds.
//!   Dependency: `LifecycleRefusalDetail::eq`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, and `#[cfg(any(test, feature = "test-support"))]` `SingleUseLifecycleAuthorizationProduct::eq`.
//!   Outcome: returns `true` when outer non-opaque fields (and test-configuration constant-time single-use payloads) match and `false` otherwise.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`:
//!   Condition: `LifecycleError` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or `LifecycleErrorConstructorParams` / `LifecycleErrorParts` is formatted via `std::fmt::Debug`.
//!   Decision: `LifecycleError`'s `Debug` emits `capability` (`LIFECYCLE_CAPABILITY_NAME`), `disposition`, `cause`, `unconsumed_authorization_form` (`Option<LifecycleAuthorizationFormDescriptor>` alone, never raw single-use nonce bytes), and `recovery_action`, while `LifecycleErrorConstructorParams` and `LifecycleErrorParts`'s `Debug` emit `disposition`, `cause`, and `unconsumed_authorization_form` alone; `LifecycleError`'s `Display` formats `capability=lifecycle`, `disposition=<disposition.name()>`, `cause=<cause_kind.name()>(...)` (delegating to the member error's `Display` or `LifecycleRefusalDetail`'s canonical identifier `Display`), `unconsumed_authorization` (`none` or canonical closed form-descriptor identifiers `<authorization_kind.name()>:<privilege_scope.name()>:<lock_scope.name()>:<principal_id_form.name()>`), and `recovery_action=<recovery_action.name()>`.
//!   Dependency: `LifecycleDisposition::name`, `LifecycleCauseKind::name`, `LifecycleRecoveryAction::name`, `LifecycleRefusalDetail::fmt`, `SingleUseLifecycleAuthorizationProduct::form_descriptor`, `LifecycleAuthorizationKind::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, and `PrincipalIdFormDescriptor::name`.
//!   Outcome: writes secret-free, bypass-free diagnostic and user-facing boundary text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-MEMBER-DELEGATE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.cause` is `LifecycleErrorCause::MemberSource(source)`.
//!   Decision: coerces `source.as_ref()` to `&(dyn std::error::Error + 'static)` without wrapping or altering the member error.
//!   Dependency: none.
//!   Outcome: returns `Some(source.as_ref())`.
//! - `BRANCH-ERROR-STD-SOURCE-REFUSAL-NONE`:
//!   Condition: `std::error::Error::source(&self)` is called when `self.cause` is `LifecycleErrorCause::RefusalDetail(_)`.
//!   Decision: exhaustive `match` reports zero underlying member error source for family-level refusals.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `SampleLifecycleMemberError` and owned-object builders):
//! - `BRANCH-TEST-SUPPORT-BUILDERS`:
//!   Condition: test or downstream `test-support` caller invokes `build_sample_lifecycle_member_error`, `build_lifecycle_error_verified_params`, `build_lifecycle_error_constructor_params`, `build_lifecycle_error`, `build_lifecycle_error_parts`, or `build_lifecycle_error_construction_error` with default or overridden fields.
//!   Decision: supplies deterministic valid defaults from `build_single_use_lifecycle_authorization_product` ([`crate::declaration`]) and `build_observed_settlement_outcome` ([`boundary_wrappers::idempotency_primitives`]), aligning default `unconsumed_authorization` presence with whether the effective `(disposition, cause)` admits single-use recovery unless explicitly overridden, and constructs real validated `LifecycleError` and `LifecycleErrorConstructionError` instances through `LifecycleError::try_new`.
//!   Dependency: `build_single_use_lifecycle_authorization_product`, `build_observed_settlement_outcome`, and `LifecycleError::try_new`.
//!   Outcome: returns valid owned fixtures and real `LifecycleError` / `LifecycleErrorConstructionError` instances ready for whole-error equality, opaque-source downcasting, and single-use extraction assertions.

mod identifiers;
mod interface;
mod interface_error;
mod lifecycle_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_lifecycle_error;
#[cfg(test)]
mod test_lifecycle_error_behavior;
#[cfg(test)]
mod test_narrowing_and_refusal;

pub use self::interface::{
    LIFECYCLE_CAPABILITY_NAME, LifecycleCauseKind, LifecycleCauseKindAdmissionReturn,
    LifecycleDisposition, LifecycleDispositionAdmissionReturn, LifecycleDispositionNarrowing,
    LifecycleError, LifecycleErrorCause, LifecycleErrorCauseRef, LifecycleErrorConstructionError,
    LifecycleErrorConstructorParams, LifecycleErrorDomain, LifecycleErrorDomainAdmissionReturn,
    LifecycleErrorIdentifierError, LifecycleErrorInvariantViolation, LifecycleErrorParts,
    LifecycleErrorSpec, LifecycleErrorTryNewReturn, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePostCustodyDispositionAdmissionReturn,
    LifecyclePreCustodyDisposition, LifecyclePreCustodyDispositionAdmissionReturn,
    LifecycleReceiptSlot, LifecycleReceiptSlotAdmissionReturn, LifecycleRecoveryAction,
    LifecycleRecoveryActionAdmissionReturn, LifecycleRefusalDetail, LifecycleRefusalKind,
    LifecycleRefusalKindAdmissionReturn, LifecycleVerifiedPreCustodyRefusalDetail,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LifecycleErrorConstructionErrorOverrides, LifecycleErrorConstructorParamsOverrides,
    LifecycleErrorPartsOverrides, LifecycleErrorVerifiedParamsOverrides,
    SampleLifecycleMemberError, SampleLifecycleMemberErrorOverrides, build_lifecycle_error,
    build_lifecycle_error_construction_error, build_lifecycle_error_constructor_params,
    build_lifecycle_error_parts, build_lifecycle_error_verified_params,
    build_sample_lifecycle_member_error,
};
