//! Concrete-independent `OperatorEscalationDisposition` and `OperatorEscalationRefusalDetail` secret-free failure classifications and thread-safe `OperatorEscalationError` carrying uniquely owned opaque member failure sources.
//!
//! Cross-references [`crate::declaration`], upstream custody wrappers and idempotency primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], and deployment-identity, Merkle-commitment, key-commitment, credential-form, and explicit-nonce intent and voucher product forms in [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//! Because `operator-escalation-port` boundary products in [`crate::declaration`] carry zero `SecretWrapper` values from [`boundary_wrappers::secret_wrapper`] and zero move-only `SingleUseWrapper` inputs from [`boundary_wrappers::single_use_wrapper`], `OperatorEscalationError` holds zero secret or single-use wrappers and zero raw secret bytes by construction while surfacing secret-free declaration and upstream protocol-product validation errors from [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`] intact as uniquely owned opaque member sources.
//!
//! Requirements:
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero wire codes on error classifications because errors are surfaced as live values and never persisted in outcome records):
//! - Family capability spelling constant:
//!   - `OPERATOR_ESCALATION_CAPABILITY_NAME` (`"operator_escalation"`, canonical snake-case family capability identifier rendered at diagnostic output boundaries alongside optional inner `EscalatedCapabilityKind` context so every surfaced failure message names the failed capability without ad-hoc text literals, `XA-04`).
//! - Closed failure-disposition, replay-disposition, cause-kind, and refusal-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` so instrumentation spans and output surfaces render owning identifiers rather than `Debug` text:
//!   - `OperatorEscalationDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), also exposing `const fn is_pre_effect(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`; `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`) and `const fn admits_refusal_kind(self, refusal_kind: OperatorEscalationRefusalKind) -> bool`:
//!     Admits `ReceiptForm` and `KeyPayload` exclusively on `ValueRefusal`, `UnselectedMember` and `LiveLease` exclusively on `PreEffectFailure`, and `ReplayedSettlement` and `AlreadyClaimedOutput` on `ValueRefusal` and `SettledPostEffectFailure`, while refusing every refusal detail under `AmbiguousInFlightFailure` because deterministic family-level refusals represent decided pre-decode, pre-custody, or already-settled states rather than unsettled in-flight operations.
//!   - `OperatorEscalationReplayDisposition` (`ValueRefusal`, `SettledPostEffectFailure`, spellings `"value_refusal"`, `"settled_post_effect_failure"`), narrowed closed disposition subset admitted on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`, also exposing total infallible widening `const fn into_disposition(self) -> OperatorEscalationDisposition`.
//!   - `OperatorEscalationCauseKind` (`MemberSource`, `RefusalDetail`, spellings `"member_source"`, `"refusal_detail"`) classifying whether an `OperatorEscalationError` carries a live boxed adapter error or a closed family-level refusal detail.
//!   - `OperatorEscalationRefusalKind` (`ReceiptForm`, `UnselectedMember`, `ReplayedSettlement`, `LiveLease`, `KeyPayload`, `AlreadyClaimedOutput`, spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`) enabling typed identifier comparisons over `OperatorEscalationRefusalDetail` variants without string matching.
//! - Closed family-level refusal detail, uniquely owned opaque member-error alias, and closed two-arm error cause:
//!   - `OperatorEscalationRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`) over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`], exposing `const fn kind(&self) -> OperatorEscalationRefusalKind` and `const fn name(&self) -> &'static str`:
//!     Enumerates `ReceiptFormRefusal { expected_slot: OperatorEscalationInputSlot, received_form: OperatorEscalationAlertFormDescriptor }` (carrying typed closed-set slot and form-descriptor identifiers rather than `&'static str` text), `UnselectedIdentifier { identifier: OperatorEscalationIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` (carrying narrowed lease-fenced additive-versioned data-only observed settlement records from [`boundary_wrappers::idempotency_primitives`] with zero stored errors or error codes), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!   - `OpaqueOperatorEscalationMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`, uniquely owned without `Arc` or `Rc` reference sharing so errors move safely across threads under single ownership).
//!   - `OperatorEscalationErrorCause` (`!Clone`, `Send + Sync + 'static`; `MemberSource(OpaqueOperatorEscalationMemberError)` and `RefusalDetail(OperatorEscalationRefusalDetail)`), exposing `const fn kind(&self) -> OperatorEscalationCauseKind`, `const fn refusal_detail(&self) -> Option<&OperatorEscalationRefusalDetail>`, and `fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`:
//!     Implements `std::fmt::Debug` rendering `MemberSource` as the fixed `"<opaque_member_source>"` sentinel (so diagnostic `Debug` output never invokes unvalidated formatting on an arbitrary boxed source, `XA-04`) and implements `PartialEq` and `Eq` treating `(MemberSource(_), MemberSource(_))` as outer-equal while comparing `(RefusalDetail(left), RefusalDetail(right))` by value and returning `false` across distinct cause arms.
//! - Typed failure sum, infallible constructor-params struct, boundary constructor validation error and constructor-params struct, and thread-safe family error `OperatorEscalationError`:
//!   - `OperatorEscalationTypedFailure` (`!Clone`, `Send + Sync + 'static`, `Debug`, `PartialEq`, `Eq`) over [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`] whose closed arms admit exclusively valid `(disposition, cause, member_identifier)` combinations:
//!     Enumerates `MemberSource { disposition: OperatorEscalationDisposition, source: OpaqueOperatorEscalationMemberError, member_identifier: Option<OperatorEscalationIdentifier> }`, `ReceiptFormRefusal { expected_slot: OperatorEscalationInputSlot, received_form: OperatorEscalationAlertFormDescriptor, member_identifier: Option<OperatorEscalationIdentifier> }`, `UnselectedIdentifier { identifier: OperatorEscalationIdentifier }` (fixing `PreEffectFailure` and `member_identifier: None` by construction), `ReplayedFailure { disposition: OperatorEscalationReplayDisposition, outcome: ObservedSettlementOutcome, member_identifier: Option<OperatorEscalationIdentifier> }`, `LiveLeaseConflict { member_identifier: Option<OperatorEscalationIdentifier> }`, `KeyPayloadMismatch { member_identifier: Option<OperatorEscalationIdentifier> }`, and `AlreadyClaimedSingleUseOutput { disposition: OperatorEscalationReplayDisposition, member_identifier: Option<OperatorEscalationIdentifier> }`.
//!     Implements `std::fmt::Debug` rendering `MemberSource`'s `source` as the fixed `"<opaque_member_source>"` sentinel without invoking `Debug` on the boxed error (`XA-04`) while formatting all other fields and variants structurally, and implements `PartialEq` and `Eq` comparing `(disposition, member_identifier)` on `MemberSource` without comparing opaque trait-object payloads, comparing matching refusal arms field-by-field, and returning `false` across distinct variants.
//!   - `OperatorEscalationErrorParams` (`Debug`, `PartialEq`, `Eq`, `!Clone`, `Send + Sync + 'static`; `{ pub failure: OperatorEscalationTypedFailure, pub degraded_dependency: DegradedDependencyKind, pub recovery_action: OperatorRecoveryAction, pub idempotency_key: Option<StageIdempotencyKey>, pub escalated_capability: Option<EscalatedCapabilityKind> }`) consumed by infallible `OperatorEscalationError::new(params: OperatorEscalationErrorParams) -> OperatorEscalationError`.
//!   - `OperatorEscalationErrorValidationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) enumerating `IncompatibleRefusalDisposition { disposition: OperatorEscalationDisposition, refusal_kind: OperatorEscalationRefusalKind }` and `UnexpectedMemberOnUnselectedIdentifier { context_identifier: OperatorEscalationIdentifier, refusal_identifier: OperatorEscalationIdentifier }`.
//!   - `OperatorEscalationErrorConstructorParams` (`Debug`, `PartialEq`, `Eq`, `!Clone`, `Send + Sync + 'static`; `{ pub disposition: OperatorEscalationDisposition, pub cause: OperatorEscalationErrorCause, pub degraded_dependency: DegradedDependencyKind, pub recovery_action: OperatorRecoveryAction, pub member_identifier: Option<OperatorEscalationIdentifier>, pub idempotency_key: Option<StageIdempotencyKey>, pub escalated_capability: Option<EscalatedCapabilityKind> }`) and `OperatorEscalationErrorTryNewReturn` (`Result<OperatorEscalationError, OperatorEscalationErrorValidationError>`).
//!   - `OperatorEscalationError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `!Clone`, private fields, zero `Arc` or `Rc`), constructed infallibly from typed state via `OperatorEscalationError::new(params: OperatorEscalationErrorParams) -> OperatorEscalationError` and fallibly at validation boundaries via `OperatorEscalationError::try_new(params: OperatorEscalationErrorConstructorParams) -> OperatorEscalationErrorTryNewReturn`:
//!     Binds a degraded dependency identifier (`DegradedDependencyKind`) and a closed non-bypass safe `OperatorRecoveryAction` from [`crate::declaration`] to every error instance (`XA-04`), implements outer equality across `disposition`, `cause`, `degraded_dependency`, `recovery_action`, `member_identifier`, `idempotency_key`, and `escalated_capability`, and exposes `disposition`, `cause`, `cause_kind`, `refusal_detail`, `refusal_kind`, `degraded_dependency`, `recovery_action`, `member_identifier`, `idempotency_key`, `escalated_capability`, `member_source`, and `downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders:
//!   - `OperatorEscalationErrorParamsOverrides` (`Default`), `build_operator_escalation_error_params`, `OperatorEscalationErrorConstructorParamsOverrides` (`Default`), `build_operator_escalation_error_constructor_params`, and `build_operator_escalation_error`.
//!
//! Branches (`OperatorEscalationDisposition::name`, `is_pre_effect`, and `admits_refusal_kind`):
//! - `BRANCH-DISPOSITION-NAME-SPELLING`: Condition: `self` is any closed `OperatorEscalationDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`). Decision: exhaustive `match` with zero wildcard arms maps each variant to its canonical snake-case `&'static str` spelling (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`). Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-DISPOSITION-PRE-EFFECT-TRUE`: Condition: `self` is `OperatorEscalationDisposition::ValueRefusal` or `OperatorEscalationDisposition::PreEffectFailure`. Decision: exhaustive `match` classifies payload, form, and pre-custody failures as occurring before any irreversible effect enters in-flight custody or settles. Dependency: none. Outcome: `is_pre_effect` returns `true`.
//! - `BRANCH-DISPOSITION-PRE-EFFECT-FALSE`: Condition: `self` is `OperatorEscalationDisposition::SettledPostEffectFailure` or `OperatorEscalationDisposition::AmbiguousInFlightFailure`. Decision: exhaustive `match` classifies post-settlement and unsettled in-flight failures as non-pre-effect. Dependency: none. Outcome: `is_pre_effect` returns `false`.
//! - `BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-TRUE`: Condition: `(self, refusal_kind)` is `(ValueRefusal, ReceiptForm)`, `(ValueRefusal, KeyPayload)`, `(ValueRefusal, ReplayedSettlement)`, `(ValueRefusal, AlreadyClaimedOutput)`, `(PreEffectFailure, UnselectedMember)`, `(PreEffectFailure, LiveLease)`, `(SettledPostEffectFailure, ReplayedSettlement)`, or `(SettledPostEffectFailure, AlreadyClaimedOutput)`. Decision: exhaustive `match` over every closed `(OperatorEscalationDisposition, OperatorEscalationRefusalKind)` pair admits family-level refusal details aligned with their execution boundary. Dependency: none. Outcome: `admits_refusal_kind` returns `true`.
//! - `BRANCH-DISPOSITION-ADMITS-REFUSAL-KIND-FALSE`: Condition: `(self, refusal_kind)` is `(ValueRefusal, UnselectedMember)`, `(ValueRefusal, LiveLease)`, `(PreEffectFailure, ReceiptForm)`, `(PreEffectFailure, ReplayedSettlement)`, `(PreEffectFailure, KeyPayload)`, `(PreEffectFailure, AlreadyClaimedOutput)`, `(SettledPostEffectFailure, ReceiptForm)`, `(SettledPostEffectFailure, UnselectedMember)`, `(SettledPostEffectFailure, LiveLease)`, `(SettledPostEffectFailure, KeyPayload)`, or any closed `OperatorEscalationRefusalKind` variant paired with `AmbiguousInFlightFailure`. Decision: exhaustive `match` with zero wildcard arms rejects contradictory disposition and refusal-kind combinations. Dependency: none. Outcome: `admits_refusal_kind` returns `false`.
//!
//! Branches (`OperatorEscalationReplayDisposition::name` and `OperatorEscalationReplayDisposition::into_disposition`):
//! - `BRANCH-REPLAY-DISPOSITION-NAME-AND-WIDENING`: Condition: `self` is any closed `OperatorEscalationReplayDisposition` variant (`ValueRefusal` or `SettledPostEffectFailure`). Decision: exhaustive `match` with zero wildcard arms maps `ValueRefusal` to `"value_refusal"` and `SettledPostEffectFailure` to `"settled_post_effect_failure"` in `name` and widens `ValueRefusal` to `OperatorEscalationDisposition::ValueRefusal` and `SettledPostEffectFailure` to `OperatorEscalationDisposition::SettledPostEffectFailure` in `into_disposition`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling from `name` and its widened `OperatorEscalationDisposition` preserving spelling identity from `into_disposition`.
//!
//! Branches (`OperatorEscalationCauseKind::name` and `OperatorEscalationRefusalKind::name`):
//! - `BRANCH-CAUSE-KIND-NAME-SPELLING`: Condition: `self` is `OperatorEscalationCauseKind::MemberSource` or `OperatorEscalationCauseKind::RefusalDetail`. Decision: exhaustive `match` maps `MemberSource` to `"member_source"` and `RefusalDetail` to `"refusal_detail"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-REFUSAL-KIND-NAME-SPELLING`: Condition: `self` is any closed `OperatorEscalationRefusalKind` variant (`ReceiptForm`, `UnselectedMember`, `ReplayedSettlement`, `LiveLease`, `KeyPayload`, or `AlreadyClaimedOutput`). Decision: exhaustive `match` with zero wildcard arms maps each variant to its canonical snake-case `&'static str` spelling (`"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`). Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`OperatorEscalationRefusalDetail::kind` and `OperatorEscalationRefusalDetail::name`):
//! - `BRANCH-REFUSAL-DETAIL-KIND-AND-NAME`: Condition: `self` is any closed `OperatorEscalationRefusalDetail` variant (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`). Decision: exhaustive `match` on `kind` projects each variant onto its corresponding `OperatorEscalationRefusalKind`, and `name` delegates to `self.kind().name()`. Dependency: `OperatorEscalationRefusalKind::name`. Outcome: `kind` returns the matching `OperatorEscalationRefusalKind` and `name` returns its canonical `&'static str` spelling.
//!
//! Branches (`OperatorEscalationErrorCause::kind`, `refusal_detail`, `member_source`, `std::fmt::Debug::fmt`, and `PartialEq::eq`):
//! - `BRANCH-CAUSE-INSPECT-MEMBER-SOURCE`: Condition: `self` is `OperatorEscalationErrorCause::MemberSource(source)`. Decision: exhaustive `match` returns `OperatorEscalationCauseKind::MemberSource` from `kind`, `None` from `refusal_detail`, and `Some(&**source)` from `member_source`. Dependency: none. Outcome: exposes the boxed opaque member error by shared trait-object reference with no family-level refusal detail.
//! - `BRANCH-CAUSE-INSPECT-REFUSAL-DETAIL`: Condition: `self` is `OperatorEscalationErrorCause::RefusalDetail(detail)`. Decision: exhaustive `match` returns `OperatorEscalationCauseKind::RefusalDetail` from `kind`, `Some(detail)` from `refusal_detail`, and `None` from `member_source`. Dependency: none. Outcome: borrows `&OperatorEscalationRefusalDetail` with no opaque member source.
//! - `BRANCH-CAUSE-DEBUG-SECRET-FREE`: Condition: `OperatorEscalationErrorCause` formatted through `std::fmt::Debug`. Decision: exhaustive `match` formats `MemberSource(_)` with the fixed `"<opaque_member_source>"` sentinel without invoking `Debug` on the boxed error and formats `RefusalDetail(detail)` structurally. Dependency: `std::fmt::Formatter::debug_tuple`. Outcome: writes secret-free diagnostic formatting and returns `std::fmt::Result`.
//! - `BRANCH-CAUSE-EQ-BOTH-MEMBER-SOURCES`: Condition: `(self, other)` is `(MemberSource(_), MemberSource(_))`. Decision: outer-equality comparison treats opaque member-source arms as equal without comparing opaque trait-object payloads. Dependency: none. Outcome: `PartialEq::eq` returns `true`.
//! - `BRANCH-CAUSE-EQ-BOTH-REFUSAL-DETAILS`: Condition: `(self, other)` is `(RefusalDetail(left), RefusalDetail(right))`. Decision: compares `left == right` over `OperatorEscalationRefusalDetail`. Dependency: `OperatorEscalationRefusalDetail::eq`. Outcome: `PartialEq::eq` returns `true` when `left == right` and `false` otherwise.
//! - `BRANCH-CAUSE-EQ-DISTINCT-ARMS`: Condition: `(self, other)` is `(MemberSource(_), RefusalDetail(_))` or `(RefusalDetail(_), MemberSource(_))`. Decision: distinguishes opaque member-source causes from family-level refusal details. Dependency: none. Outcome: `PartialEq::eq` returns `false`.
//!
//! Branches (`OperatorEscalationTypedFailure` `std::fmt::Debug::fmt` and `PartialEq::eq`):
//! - `BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE`: Condition: `OperatorEscalationTypedFailure` formatted through `std::fmt::Debug`. Decision: exhaustive `match` with zero wildcard arms formats `MemberSource` with `disposition`, `source` rendered as the fixed `"<opaque_member_source>"` sentinel without invoking `Debug` on the boxed error, and `member_identifier`, and formats every refusal arm (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`) structurally. Dependency: `std::fmt::Formatter::debug_struct`. Outcome: writes secret-free diagnostic formatting and returns `std::fmt::Result`.
//! - `BRANCH-TYPED-FAILURE-OUTER-EQUALITY`: Condition: two `OperatorEscalationTypedFailure` values compared via `PartialEq::eq`. Decision: exhaustive `match` compares `(disposition, member_identifier)` on `(MemberSource, MemberSource)` without comparing opaque trait-object payloads, compares matching refusal arms (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`) field-by-field, and returns `false` across distinct variants. Dependency: `OperatorEscalationDisposition::eq`, `OperatorEscalationReplayDisposition::eq`, `OperatorEscalationIdentifier::eq`, `OperatorEscalationInputSlot::eq`, `OperatorEscalationAlertFormDescriptor::eq`, and `ObservedSettlementOutcome::eq`. Outcome: returns `true` when the variant and every non-opaque field agree and `false` otherwise.
//!
//! Branches (`OperatorEscalationErrorValidationError::fmt` for `std::fmt::Display` and `OperatorEscalationErrorValidationError::source` for `std::error::Error`):
//! - `BRANCH-VALIDATION-ERROR-DISPLAY`: Condition: any `OperatorEscalationErrorValidationError` variant (`IncompatibleRefusalDisposition` or `UnexpectedMemberOnUnselectedIdentifier`) formatted through `std::fmt::Display`. Decision: exhaustive `match` with zero wildcard arms formats a secret-free diagnostic message from canonical `name()` spellings alone. Dependency: `OperatorEscalationDisposition::name`, `OperatorEscalationRefusalKind::name`, `OperatorEscalationIdentifier::name`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the secret-free validation message and returns `std::fmt::Result`.
//! - `BRANCH-VALIDATION-ERROR-SOURCE-NONE`: Condition: `std::error::Error::source` invoked on any `OperatorEscalationErrorValidationError` variant. Decision: exhaustive `match` reports no lower-level `std::error::Error` cause. Dependency: none. Outcome: returns `None`.
//!
//! Branches (`OperatorEscalationError::new`):
//! - `BRANCH-ERROR-NEW`: Condition: `params` is any `OperatorEscalationErrorParams` carrying a closed `OperatorEscalationTypedFailure` variant (`MemberSource`, `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`), `degraded_dependency`, `recovery_action`, `idempotency_key`, and `escalated_capability`.
//!   Decision: exhaustive `match` on `params.failure` with zero wildcard arms, zero runtime checks, and zero `unwrap`, `expect`, or `panic!` maps `MemberSource` to `(disposition, OperatorEscalationErrorCause::MemberSource(source), member_identifier)`, `ReceiptFormRefusal` and `KeyPayloadMismatch` to `OperatorEscalationDisposition::ValueRefusal` with `member_identifier`, `UnselectedIdentifier` to `(OperatorEscalationDisposition::PreEffectFailure, OperatorEscalationErrorCause::RefusalDetail(OperatorEscalationRefusalDetail::UnselectedIdentifier { identifier }), None)`, `LiveLeaseConflict` to `(OperatorEscalationDisposition::PreEffectFailure, OperatorEscalationErrorCause::RefusalDetail(OperatorEscalationRefusalDetail::LiveLeaseConflict), member_identifier)`, and `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` through `OperatorEscalationReplayDisposition::into_disposition` with `member_identifier`, sealing all fields into `OperatorEscalationError`.
//!   Dependency: `OperatorEscalationReplayDisposition::into_disposition`. Outcome: returns `OperatorEscalationError` satisfying every disposition, refusal-detail, and unselected-member invariant by construction.
//!
//! Branches (`OperatorEscalationError::try_new`):
//! - `BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION`: Condition: `params.cause` is `OperatorEscalationErrorCause::RefusalDetail(detail)` and `!params.disposition.admits_refusal_kind(detail.kind())`. Decision: rejects disposition incompatible with the family-level refusal detail before constructing `OperatorEscalationError`. Dependency: `OperatorEscalationRefusalDetail::kind` and `OperatorEscalationDisposition::admits_refusal_kind`. Outcome: returns `Err(OperatorEscalationErrorValidationError::IncompatibleRefusalDisposition { disposition: params.disposition, refusal_kind: detail.kind() })`.
//! - `BRANCH-ERROR-TRY-NEW-UNEXPECTED-MEMBER-ON-UNSELECTED-IDENTIFIER`: Condition: disposition check passes, `params.cause` is `OperatorEscalationErrorCause::RefusalDetail(OperatorEscalationRefusalDetail::UnselectedIdentifier { identifier: refusal_identifier })`, and `params.member_identifier` is `Some(context_identifier)`. Decision: rejects active `member_identifier` context on `UnselectedIdentifier` because an unselected-identifier refusal occurs when no selected member is active (`member_identifier` must be `None`). Dependency: none. Outcome: returns `Err(OperatorEscalationErrorValidationError::UnexpectedMemberOnUnselectedIdentifier { context_identifier, refusal_identifier })`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: `params.cause` is `OperatorEscalationErrorCause::MemberSource(_)` under any `OperatorEscalationDisposition`, or `params.cause` is `OperatorEscalationErrorCause::RefusalDetail(detail)` satisfying `params.disposition.admits_refusal_kind(detail.kind())` and having `params.member_identifier.is_none()` whenever `detail` is `OperatorEscalationRefusalDetail::UnselectedIdentifier { .. }`. Decision: seals `disposition`, `cause`, `degraded_dependency`, `recovery_action`, `member_identifier`, `idempotency_key`, and `escalated_capability` inside `OperatorEscalationError`. Dependency: `OperatorEscalationDisposition::admits_refusal_kind` and `OperatorEscalationRefusalDetail::kind`. Outcome: returns `Ok(OperatorEscalationError)`.
//!
//! Branches (`OperatorEscalationError` inspection accessors, `member_source`, `downcast_member_source_ref`, `PartialEq::eq`, `std::fmt::Display::fmt`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-PROPERTIES`: Condition: validated `OperatorEscalationError` borrowed by shared reference. Decision: reads private `disposition`, `cause`, `cause.kind()`, `cause.refusal_detail()`, `cause.refusal_detail().map(OperatorEscalationRefusalDetail::kind)`, `degraded_dependency`, `recovery_action`, `member_identifier`, `idempotency_key`, and `escalated_capability` without mutation. Dependency: `OperatorEscalationErrorCause::kind`, `OperatorEscalationErrorCause::refusal_detail`, and `OperatorEscalationRefusalDetail::kind`. Outcome: returns each owned classification, optional context identifier, or borrowed cause and refusal detail.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-HIT`: Condition: `self.cause` is `OperatorEscalationErrorCause::MemberSource(source)` whose concrete runtime type is `E`. Decision: borrows `self.member_source()` and downcasts the trait object by shared reference via `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref::<E>()`. Dependency: `OperatorEscalationError::member_source`. Outcome: `member_source` returns `Some(&**source)` and `downcast_member_source_ref::<E>()` returns `Some(&E)`.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-TYPE-MISMATCH`: Condition: `self.cause` is `OperatorEscalationErrorCause::MemberSource(_)` whose concrete runtime type differs from `E`. Decision: downcasts `self.member_source()` by shared reference and observes no type match. Dependency: `OperatorEscalationError::member_source`. Outcome: `downcast_member_source_ref::<E>()` returns `None`.
//! - `BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-ABSENT`: Condition: `self.cause` is `OperatorEscalationErrorCause::RefusalDetail(_)`. Decision: observes `self.member_source()` is `None`. Dependency: `OperatorEscalationError::member_source`. Outcome: `member_source` returns `None` and `downcast_member_source_ref::<E>()` returns `None`.
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `OperatorEscalationError` values compared via `PartialEq::eq`. Decision: compares `disposition`, `cause` (via `OperatorEscalationErrorCause::eq`, ignoring opaque boxed payloads while comparing `OperatorEscalationRefusalDetail` in full), `degraded_dependency`, `recovery_action`, `member_identifier`, `idempotency_key`, and `escalated_capability`. Dependency: `OperatorEscalationErrorCause::eq`. Outcome: returns `true` when every owned non-opaque field and cause classification agrees and `false` when any field or refusal detail differs.
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: `OperatorEscalationError` formatted through `std::fmt::Display`. Decision: formats `OPERATOR_ESCALATION_CAPABILITY_NAME` (`"operator_escalation"`), `self.disposition.name()`, `self.degraded_dependency.name()`, `self.recovery_action.name()`, optional `escalated_capability`, `member_identifier`, and `idempotency_key` (`scope_kind().name()` and `issued_at_unix_millis()`), and either `"cause=member_source"` or the canonical `OperatorEscalationRefusalDetail` identifier, form-descriptor, record-version, and fencing-token summary (`XA-04`), never interpolating raw bytes or unvalidated free-form error text.
//!   Dependency: closed identifier `name` methods in [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`], `StageIdempotencyKey::scope_kind`, `StageIdempotencyKey::issued_at_unix_millis`, `ObservedSettlementOutcome::record_version`, `ObservedSettlementOutcome::fencing_token`, `FencingToken::sequence`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the secret-free, bypass-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-MEMBER`: Condition: `std::error::Error::source` invoked when `self.cause` is `OperatorEscalationErrorCause::MemberSource(source)`. Decision: exhaustive `match` borrows `&**source` as `&(dyn std::error::Error + 'static)` by trait upcasting with zero `as` conversions. Dependency: none. Outcome: returns `Some(&**source)`.
//! - `BRANCH-ERROR-STD-SOURCE-NONE`: Condition: `std::error::Error::source` invoked when `self.cause` is `OperatorEscalationErrorCause::RefusalDetail(_)`. Decision: exhaustive `match` reports no lower-level `std::error::Error` source on family-level refusal details. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `OperatorEscalationDisposition`, `OperatorEscalationReplayDisposition`, `OperatorEscalationCauseKind`, and `OperatorEscalationRefusalKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `error` (`OperatorEscalationDisposition`, `OperatorEscalationReplayDisposition`, `OperatorEscalationCauseKind`, and `OperatorEscalationRefusalKind`) are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in declaration order matching its `ALL` slice. Dependency: none. Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod infallible_error;
mod interface;
mod interface_infallible;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_error_new;
#[cfg(test)]
mod test_error_traits;
#[cfg(test)]
mod test_infallible;

pub use self::interface::{
    OPERATOR_ESCALATION_CAPABILITY_NAME, OpaqueOperatorEscalationMemberError,
    OperatorEscalationCauseKind, OperatorEscalationDisposition, OperatorEscalationError,
    OperatorEscalationErrorCause, OperatorEscalationErrorConstructorParams,
    OperatorEscalationErrorParams, OperatorEscalationErrorTryNewReturn,
    OperatorEscalationErrorValidationError, OperatorEscalationRefusalDetail,
    OperatorEscalationRefusalKind, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    OperatorEscalationErrorConstructorParamsOverrides, OperatorEscalationErrorParamsOverrides,
    build_operator_escalation_error, build_operator_escalation_error_constructor_params,
    build_operator_escalation_error_params,
};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, OperatorEscalationIdentifier,
    OperatorRecoveryAction,
};

impl OperatorEscalationDisposition {
    /// All closed [`OperatorEscalationDisposition`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns `true` when this failure disposition occurred before any irreversible effect entered in-flight custody or settled.
    #[must_use]
    pub const fn is_pre_effect(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` when this failure disposition admits a deterministic family-level refusal of `refusal_kind`.
    #[must_use]
    pub const fn admits_refusal_kind(self, refusal_kind: OperatorEscalationRefusalKind) -> bool {
        match (self, refusal_kind) {
            (
                Self::ValueRefusal,
                OperatorEscalationRefusalKind::ReceiptForm
                | OperatorEscalationRefusalKind::KeyPayload
                | OperatorEscalationRefusalKind::ReplayedSettlement
                | OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            )
            | (
                Self::PreEffectFailure,
                OperatorEscalationRefusalKind::UnselectedMember
                | OperatorEscalationRefusalKind::LiveLease,
            )
            | (
                Self::SettledPostEffectFailure,
                OperatorEscalationRefusalKind::ReplayedSettlement
                | OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            ) => true,
            (
                Self::ValueRefusal,
                OperatorEscalationRefusalKind::UnselectedMember
                | OperatorEscalationRefusalKind::LiveLease,
            )
            | (
                Self::PreEffectFailure,
                OperatorEscalationRefusalKind::ReceiptForm
                | OperatorEscalationRefusalKind::ReplayedSettlement
                | OperatorEscalationRefusalKind::KeyPayload
                | OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            )
            | (
                Self::SettledPostEffectFailure,
                OperatorEscalationRefusalKind::ReceiptForm
                | OperatorEscalationRefusalKind::UnselectedMember
                | OperatorEscalationRefusalKind::LiveLease
                | OperatorEscalationRefusalKind::KeyPayload,
            )
            | (
                Self::AmbiguousInFlightFailure,
                OperatorEscalationRefusalKind::ReceiptForm
                | OperatorEscalationRefusalKind::UnselectedMember
                | OperatorEscalationRefusalKind::ReplayedSettlement
                | OperatorEscalationRefusalKind::LiveLease
                | OperatorEscalationRefusalKind::KeyPayload
                | OperatorEscalationRefusalKind::AlreadyClaimedOutput,
            ) => false,
        }
    }
}

impl OperatorEscalationCauseKind {
    /// All closed [`OperatorEscalationCauseKind`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Returns the total canonical snake-case spelling for this error cause classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }
}

impl OperatorEscalationRefusalKind {
    /// All closed [`OperatorEscalationRefusalKind`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::ReceiptForm,
        Self::UnselectedMember,
        Self::ReplayedSettlement,
        Self::LiveLease,
        Self::KeyPayload,
        Self::AlreadyClaimedOutput,
    ];

    /// Returns the total canonical snake-case spelling for this family-level refusal classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptForm => "receipt_form_refusal",
            Self::UnselectedMember => "unselected_identifier",
            Self::ReplayedSettlement => "replayed_failure",
            Self::LiveLease => "live_lease_conflict",
            Self::KeyPayload => "key_payload_mismatch",
            Self::AlreadyClaimedOutput => "already_claimed_single_use_output",
        }
    }
}

impl OperatorEscalationRefusalDetail {
    /// Projects this refusal detail onto its closed [`OperatorEscalationRefusalKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> OperatorEscalationRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => OperatorEscalationRefusalKind::ReceiptForm,
            Self::UnselectedIdentifier { .. } => OperatorEscalationRefusalKind::UnselectedMember,
            Self::ReplayedFailure { .. } => OperatorEscalationRefusalKind::ReplayedSettlement,
            Self::LiveLeaseConflict => OperatorEscalationRefusalKind::LiveLease,
            Self::KeyPayloadMismatch => OperatorEscalationRefusalKind::KeyPayload,
            Self::AlreadyClaimedSingleUseOutput => {
                OperatorEscalationRefusalKind::AlreadyClaimedOutput
            }
        }
    }

    /// Returns the total canonical snake-case spelling for this refusal detail.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.kind().name()
    }
}

impl OperatorEscalationErrorCause {
    /// Classifies whether this cause carries an opaque member source or a closed family-level refusal detail.
    #[must_use]
    pub const fn kind(&self) -> OperatorEscalationCauseKind {
        match self {
            Self::MemberSource(_) => OperatorEscalationCauseKind::MemberSource,
            Self::RefusalDetail(_) => OperatorEscalationCauseKind::RefusalDetail,
        }
    }

    /// Borrows the closed [`OperatorEscalationRefusalDetail`] when this cause is [`Self::RefusalDetail`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&OperatorEscalationRefusalDetail> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the boxed opaque member error by shared trait-object reference when this cause is [`Self::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match self {
            Self::MemberSource(source) => Some(&**source),
            Self::RefusalDetail(_) => None,
        }
    }
}

impl std::fmt::Debug for OperatorEscalationErrorCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(_) => f
                .debug_tuple("MemberSource")
                .field(&"<opaque_member_source>")
                .finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl PartialEq for OperatorEscalationErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for OperatorEscalationErrorCause {}

impl std::fmt::Display for OperatorEscalationErrorValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IncompatibleRefusalDisposition {
                disposition,
                refusal_kind,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} disposition {} does not admit refusal detail {}",
                disposition.name(),
                refusal_kind.name()
            ),
            Self::UnexpectedMemberOnUnselectedIdentifier {
                context_identifier,
                refusal_identifier,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} unselected_identifier refusal for member {} rejects unexpected active context member {}",
                refusal_identifier.name(),
                context_identifier.name()
            ),
        }
    }
}

impl std::error::Error for OperatorEscalationErrorValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IncompatibleRefusalDisposition { .. }
            | Self::UnexpectedMemberOnUnselectedIdentifier { .. } => None,
        }
    }
}

impl OperatorEscalationError {
    /// Validates disposition/refusal compatibility and unselected-member absence of active `member_identifier` context before sealing [`OperatorEscalationError`].
    pub fn try_new(
        params: OperatorEscalationErrorConstructorParams,
    ) -> OperatorEscalationErrorTryNewReturn {
        match &params.cause {
            OperatorEscalationErrorCause::MemberSource(_) => (),
            OperatorEscalationErrorCause::RefusalDetail(detail) => {
                let refusal_kind = detail.kind();
                if !params.disposition.admits_refusal_kind(refusal_kind) {
                    return Err(
                        OperatorEscalationErrorValidationError::IncompatibleRefusalDisposition {
                            disposition: params.disposition,
                            refusal_kind,
                        },
                    );
                }
                match detail {
                    OperatorEscalationRefusalDetail::UnselectedIdentifier {
                        identifier: refusal_identifier,
                    } => {
                        if let Some(context_identifier) = params.member_identifier {
                            return Err(
                                OperatorEscalationErrorValidationError::UnexpectedMemberOnUnselectedIdentifier {
                                    context_identifier,
                                    refusal_identifier: *refusal_identifier,
                                },
                            );
                        }
                    }
                    OperatorEscalationRefusalDetail::ReceiptFormRefusal { .. }
                    | OperatorEscalationRefusalDetail::ReplayedFailure { .. }
                    | OperatorEscalationRefusalDetail::LiveLeaseConflict
                    | OperatorEscalationRefusalDetail::KeyPayloadMismatch
                    | OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput => (),
                }
            }
        }
        Ok(Self {
            disposition: params.disposition,
            cause: params.cause,
            degraded_dependency: params.degraded_dependency,
            recovery_action: params.recovery_action,
            member_identifier: params.member_identifier,
            idempotency_key: params.idempotency_key,
            escalated_capability: params.escalated_capability,
        })
    }

    /// Returns the concrete-independent [`OperatorEscalationDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> OperatorEscalationDisposition {
        self.disposition
    }

    /// Borrows the closed two-arm [`OperatorEscalationErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &OperatorEscalationErrorCause {
        &self.cause
    }

    /// Returns the closed [`OperatorEscalationCauseKind`] discriminant of `self.cause()`.
    #[must_use]
    pub const fn cause_kind(&self) -> OperatorEscalationCauseKind {
        self.cause.kind()
    }

    /// Borrows the closed [`OperatorEscalationRefusalDetail`] when this error carries a family-level refusal detail.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&OperatorEscalationRefusalDetail> {
        self.cause.refusal_detail()
    }

    /// Returns the closed [`OperatorEscalationRefusalKind`] when this error carries a family-level refusal detail.
    #[must_use]
    pub fn refusal_kind(&self) -> Option<OperatorEscalationRefusalKind> {
        self.cause
            .refusal_detail()
            .map(OperatorEscalationRefusalDetail::kind)
    }

    /// Returns the degraded dependency identifier bound to this failure (`XA-04`).
    #[must_use]
    pub const fn degraded_dependency(&self) -> DegradedDependencyKind {
        self.degraded_dependency
    }

    /// Returns the closed non-bypass safe [`OperatorRecoveryAction`] bound to this failure (`XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> OperatorRecoveryAction {
        self.recovery_action
    }

    /// Returns the optional member identifier active when this failure occurred.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<OperatorEscalationIdentifier> {
        self.member_identifier
    }

    /// Returns the optional [`StageIdempotencyKey`] active when this failure occurred.
    #[must_use]
    pub const fn idempotency_key(&self) -> Option<StageIdempotencyKey> {
        self.idempotency_key
    }

    /// Returns the optional inner [`EscalatedCapabilityKind`] being reconciled or escalated (`XA-04`).
    #[must_use]
    pub const fn escalated_capability(&self) -> Option<EscalatedCapabilityKind> {
        self.escalated_capability
    }

    /// Borrows the boxed opaque member error by shared trait-object reference when `self.cause()` is [`OperatorEscalationErrorCause::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        self.cause.member_source()
    }

    /// Downcasts the boxed opaque member error to concrete error type `E` by shared reference when `self.cause()` is [`OperatorEscalationErrorCause::MemberSource`] of runtime type `E`.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.member_source()?.downcast_ref::<E>()
    }
}

impl PartialEq for OperatorEscalationError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && self.degraded_dependency == other.degraded_dependency
            && self.recovery_action == other.recovery_action
            && self.member_identifier == other.member_identifier
            && self.idempotency_key == other.idempotency_key
            && self.escalated_capability == other.escalated_capability
    }
}

impl Eq for OperatorEscalationError {}

impl std::fmt::Display for OperatorEscalationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "capability={OPERATOR_ESCALATION_CAPABILITY_NAME}, disposition={}, degraded_dependency={}, recovery_action={}",
            self.disposition.name(),
            self.degraded_dependency.name(),
            self.recovery_action.name()
        )?;
        if let Some(capability) = self.escalated_capability {
            write!(f, ", escalated_capability={}", capability.name())?;
        }
        if let Some(member) = self.member_identifier {
            write!(f, ", member={}", member.name())?;
        }
        if let Some(key) = self.idempotency_key {
            write!(
                f,
                ", idempotency_scope={}, issued_at_unix_millis={}",
                key.scope_kind().name(),
                key.issued_at_unix_millis()
            )?;
        }
        match &self.cause {
            OperatorEscalationErrorCause::MemberSource(_) => write!(f, ", cause=member_source"),
            OperatorEscalationErrorCause::RefusalDetail(detail) => match detail {
                OperatorEscalationRefusalDetail::ReceiptFormRefusal {
                    expected_slot,
                    received_form,
                } => write!(
                    f,
                    ", cause={}, expected_slot={}, received_form={}",
                    detail.name(),
                    expected_slot.name(),
                    received_form.name()
                ),
                OperatorEscalationRefusalDetail::UnselectedIdentifier { identifier } => {
                    write!(
                        f,
                        ", cause={}, identifier={}",
                        detail.name(),
                        identifier.name()
                    )
                }
                OperatorEscalationRefusalDetail::ReplayedFailure { outcome } => write!(
                    f,
                    ", cause={}, record_version={}, fencing_token={}",
                    detail.name(),
                    outcome.record_version().name(),
                    outcome.fencing_token().sequence()
                ),
                OperatorEscalationRefusalDetail::LiveLeaseConflict
                | OperatorEscalationRefusalDetail::KeyPayloadMismatch
                | OperatorEscalationRefusalDetail::AlreadyClaimedSingleUseOutput => {
                    write!(f, ", cause={}", detail.name())
                }
            },
        }
    }
}

impl std::error::Error for OperatorEscalationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            OperatorEscalationErrorCause::MemberSource(source) => Some(&**source),
            OperatorEscalationErrorCause::RefusalDetail(_) => None,
        }
    }
}
