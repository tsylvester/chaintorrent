//! Concrete-independent `KdfDisposition` and `KdfRefusalDetail` failure classifications and secret-safe thread-safe `KdfError` carrying uniquely owned opaque member sources and returning unconsumed single-use secret inputs by move on refusal over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port error folder sits directly above [`crate::declaration`] with zero concrete implementations, zero algebraic-capability or vendor types, zero reference-shared `Arc` or `Rc` handles, and zero process-boundary dependencies.
//! It owns the single `kdf-port` family error surface shared across `KMAC256` (`NIST SP 800-185` Option H1) and classical `BLAKE3` concretes, `IKdfPort`, `kdf-port` family calls, inner-calling cryptographic and stage concretes, and `plan-orchestrator` saga error handling:
//! concrete-independent `KdfDisposition` failure classifications, closed `KdfRefusalDetail` and structured `KdfReceiptFormMismatch` diagnostics where no live member error exists, uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>` opaque member-error custody recoverable by reference via standard error-trait downcasting only by callers naming that concrete's member error, and move-only `KdfUnconsumedKeyInput` / `KdfUnconsumedInputs` recovery returning all unconsumed single-use secret inputs unchanged by move on `ValueRefusal` and `PreEffectFailure` (excluding `ReplayedFailure`).
//! Member, mode, slot, domain-profile, key-input, context, output, output-width, and cross-slot-relation descriptors bind [`crate::declaration`], while secret-material custody classifications bind `SecretFormDescriptor`, `SecretMaterialKind`, and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`], move-only secret key recovery binds `SingleUseWrapper`, `SingleUseFormDescriptor`, `SingleUsePayloadKind`, and `SingleUseScope` from [`boundary_wrappers::single_use_wrapper`], and stage-key context plus narrowed data-only replayed-failure settlement records bind `StageIdempotencyKey`, `ObservedSettlementOutcome`, `SettlementOutcomeRecordVersion`, and `ObservedSettlementFactKind` from [`boundary_wrappers::idempotency_primitives`].
//! Structured receipt-form refusal diagnostics and suite projections bind `DeploymentIdFormDescriptor` and `ParameterSetDigestFormDescriptor` from [`protocol_products::deployment_identity`], `GroupIndexForm` and `CounterLayout` from [`protocol_products::piece_geometry`], `CredentialForm`, `AlgebraicCapabilityChoice`, and `IdentityScope` from [`protocol_products::credential_forms`], `SingleUseEncapsulatedKeyProduct`, `EncapsulatedKeyFormDescriptor`, `CapsuleFormDescriptor`, `PieceGroupKeyFormDescriptor`, and `SidecarWrapSuiteIdentifier` from [`protocol_products::capsule_and_key_forms`], and `SuiteKdfIdentifier` from [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `CR-05@v2`
//! - `CR-07@v2`
//!
//! Architectural surface and owned types:
//! - Closed unit-variant domain, disposition, cause-kind, refusal-kind, and receipt-mismatch-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized or cleared memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named two-arm `Result<Self, KdfErrorInvariantError>` alias:
//!   - `KdfErrorDomain` (`KdfErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `CauseKind`, `RefusalKind`, `ReceiptMismatchKind`, spellings `"domain"`, `"disposition"`, `"cause_kind"`, `"refusal_kind"`, `"receipt_mismatch_kind"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `KdfDisposition` (`KdfDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`):
//!     Exposes `const fn admits_unconsumed_single_use_recovery(self) -> bool`, returning `true` on `ValueRefusal` and `PreEffectFailure` (pre-effect states where single-use secret inputs have not entered in-flight durable store custody) and `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure` (post-custody states where single-use custody has already transferred).
//!   - `KdfCauseKind` (`KdfCauseKindAdmissionReturn`; `OpaqueMemberSource`, `FamilyRefusal`, spellings `"opaque_member_source"` and `"family_refusal"`, wire codes `1_u8` and `2_u8`) and `KdfRefusalKind` (`KdfRefusalKindAdmissionReturn`; `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`, wire codes `1_u8..=6_u8`), rendering cause and refusal kinds as canonical identifiers for workspace instrumentation without parsing `Debug` or `Display` text.
//!   - `KdfReceiptMismatchKind` (`KdfReceiptMismatchKindAdmissionReturn`; `UnacceptedKeyInputForm`, `MissingSecondaryKey`, `UnexpectedSecondaryKey`, `UnacceptedContextForm`, `DeploymentOrParameterSetIdentityMismatch`, `PieceGroupGeometryMismatch`, `SidecarOrCapsuleSuiteMismatch`, `OutputFormOrPieceGroupTargetMismatch`, `CrossSlotRelationViolation`, snake-case spellings, wire codes `1_u8..=9_u8`) classifying each structured receipt-form mismatch variant as a closed identifier.
//! - Closed narrowed pre-effect, post-custody, and protocol-refusal subsets (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` so infallible `KdfError` constructors enforce lifecycle invariants by type:
//!   - `KdfPreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`; spellings `"value_refusal"`, `"pre_effect_failure"`), exposing `const fn to_disposition(self) -> KdfDisposition` over the two dispositions where `admits_unconsumed_single_use_recovery()` holds.
//!   - `KdfPostCustodyDisposition` (`SettledPostEffect`, `AmbiguousInFlight`; spellings `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), exposing `const fn to_disposition(self) -> KdfDisposition` over the two post-custody dispositions where single-use custody has already transferred.
//!   - `KdfPreEffectProtocolRefusalKind` (`LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`; spellings `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`), exposing `const fn to_refusal_kind(self) -> KdfRefusalKind` and `const fn to_refusal_detail(self) -> KdfRefusalDetail` while excluding `UnselectedIdentifier` (which requires `member == None`), `ReceiptFormRefusal` (which requires structured slot and mismatch fields), and `ReplayedFailure` (which forbids unconsumed single-use inputs).
//! - Structured receipt-form mismatch descriptor, closed family-level refusal detail, and uniquely owned family error cause:
//!   - `KdfReceiptFormMismatch` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), computable strictly from declarations, plan parameters, and received form descriptors without reading runtime secret payload bytes, exposing `const fn kind(self) -> KdfReceiptMismatchKind`:
//!     - Key-slot and context-slot variants: `UnacceptedKeyInputForm { received_form: KdfKeyInputFormDescriptor }`, `MissingSecondaryKey { operation_mode: KdfOperationMode }`, `UnexpectedSecondaryKey { operation_mode: KdfOperationMode, received_form: KdfKeyInputFormDescriptor }`, and `UnacceptedContextForm { received_form: KdfContextFormDescriptor }`.
//!     - Product-form, output-target, and cross-slot variants: `DeploymentOrParameterSetIdentityMismatch { deployment_id_form: DeploymentIdFormDescriptor, parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor> }`, `PieceGroupGeometryMismatch { group_index_form: GroupIndexForm, counter_layout: CounterLayout }`, `SidecarOrCapsuleSuiteMismatch { credential_form: CredentialForm, wrap_suite: Option<SidecarWrapSuiteIdentifier>, capsule_form: Option<CapsuleFormDescriptor> }`, `OutputFormOrPieceGroupTargetMismatch { target_output_form: KdfOutputFormDescriptor, piece_group_key_form: Option<PieceGroupKeyFormDescriptor>, requested_width: KdfOutputWidthDescriptor }`, and `CrossSlotRelationViolation { relation: KdfCrossSlotRelation, suite_kdf: SuiteKdfIdentifier, capability_choice: Option<AlgebraicCapabilityChoice>, identity_scope: Option<IdentityScope> }`.
//!   - `KdfRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) enumerating `ReceiptFormRefusal { expected_slot: KdfInputSlot, mismatch: KdfReceiptFormMismatch }` (typing `expected_slot` as `KdfInputSlot` from [`crate::declaration`] rather than `&'static str`), `UnselectedIdentifier { identifier: KdfIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` (carrying the narrowed data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] with zero stored errors or error codes so committed output-product settlement envelopes are unrepresentable inside `ReplayedFailure`), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`, exposing `const fn kind(&self) -> KdfRefusalKind`.
//!   - `OpaqueKdfMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`, named in `interface.rs` so no inline composed trait-object signature appears unaliased) and `KdfErrorCause` (`Send + Sync + 'static`, omitting `Clone`, `Arc`, and `Rc` to enforce unique ownership; variants `OpaqueMemberSource(OpaqueKdfMemberError)` and `FamilyRefusal(KdfRefusalDetail)`), exposing `const fn kind(&self) -> KdfCauseKind`, `const fn refusal_detail(&self) -> Option<&KdfRefusalDetail>`, `opaque_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, and `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`.
//! - Move-only single-use secret input recovery carriers (`!Clone`, `!Copy`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and rendering form descriptors alone in `Debug` and `Display` without reading or formatting raw secret bytes):
//!   - `KdfUnconsumedKeyInput` (`SecretMaterial(SingleUseWrapper)` over [`boundary_wrappers::single_use_wrapper`] and `EncapsulatedKey(SingleUseEncapsulatedKeyProduct)` over [`protocol_products::capsule_and_key_forms`]):
//!     Exposes borrow-only `key_input_form(&self) -> KdfKeyInputFormDescriptor`, `secret_material_kind(&self) -> Option<SecretMaterialKind>` and `secret_custody_class(&self) -> Option<SecretCustodyClass>` over [`boundary_wrappers::secret_wrapper`], `single_use_payload_kind(&self) -> SingleUsePayloadKind` and `single_use_scope(&self) -> SingleUseScope`, `credential_form(&self) -> Option<CredentialForm>`, `capability_choice(&self) -> Option<AlgebraicCapabilityChoice>`, and `identity_scope(&self) -> Option<IdentityScope>` over [`protocol_products::credential_forms`], form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//!   - `KdfUnconsumedInputs` (`pub primary_key: Option<KdfUnconsumedKeyInput>`, `pub secondary_key: Option<KdfUnconsumedKeyInput>`, making `DerivationContext` single-use key custody and duplicate slot entries unrepresentable by construction):
//!     Exposes `const fn empty() -> Self`, `const fn is_empty(&self) -> bool`, `const fn count(&self) -> usize` (exhaustive `match` returning `0_usize`, `1_usize`, or `2_usize` with zero bare integer operators), `primary_key_form(&self) -> Option<KdfKeyInputFormDescriptor>`, `secondary_key_form(&self) -> Option<KdfKeyInputFormDescriptor>`, `slot(&self, slot: KdfInputSlot) -> Option<&KdfUnconsumedKeyInput>`, form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//! - Uniquely owned thread-safe secret-safe family error `KdfError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `PartialEq`, `Eq`, `Debug`, `Display`, `std::error::Error`, zero `Arc` or `Rc`, zero raw secret bytes):
//!   - Holds private validated fields `disposition: KdfDisposition`, `member: Option<KdfIdentifier>`, `domain_profile: Option<KdfDomainProfile>`, `stage_key: Option<StageIdempotencyKey>`, `cause: KdfErrorCause`, and `unconsumed_inputs: KdfUnconsumedInputs`, constructed at untrusted boundaries via `KdfError::try_new(params: KdfErrorConstructorParams) -> KdfErrorTryNewReturn` (`Result<KdfError, KdfErrorTryNewError>`) and infallibly from typed lifecycle-valid state via six dedicated constructors returning `KdfError` directly (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` parameter structs, never reusing `KdfErrorConstructorParams` and never defaulting or backfilling caller-variable fields):
//!     - `KdfError::unselected_identifier(params: KdfUnselectedIdentifierErrorParams) -> Self` (`pub disposition: KdfPreEffectDisposition`, `pub identifier: KdfIdentifier`, `pub domain_profile: Option<KdfDomainProfile>`, `pub stage_key: Option<StageIdempotencyKey>`, `pub unconsumed_inputs: KdfUnconsumedInputs`, fixing `member` to `None` and `cause` to `FamilyRefusal(UnselectedIdentifier { identifier })`).
//!     - `KdfError::receipt_form_refusal(params: KdfReceiptFormRefusalErrorParams) -> Self` (`pub disposition: KdfPreEffectDisposition`, `pub member: Option<KdfIdentifier>`, `pub domain_profile: Option<KdfDomainProfile>`, `pub stage_key: Option<StageIdempotencyKey>`, `pub expected_slot: KdfInputSlot`, `pub mismatch: KdfReceiptFormMismatch`, `pub unconsumed_inputs: KdfUnconsumedInputs`).
//!     - `KdfError::pre_effect_protocol_refusal(params: KdfPreEffectProtocolRefusalParams) -> Self` (`pub disposition: KdfPreEffectDisposition`, `pub member: Option<KdfIdentifier>`, `pub domain_profile: Option<KdfDomainProfile>`, `pub stage_key: Option<StageIdempotencyKey>`, `pub refusal_kind: KdfPreEffectProtocolRefusalKind`, `pub unconsumed_inputs: KdfUnconsumedInputs`).
//!     - `KdfError::replayed_failure(params: KdfReplayedFailureErrorParams) -> Self` (`pub disposition: KdfDisposition`, `pub member: Option<KdfIdentifier>`, `pub domain_profile: Option<KdfDomainProfile>`, `pub stage_key: Option<StageIdempotencyKey>`, `pub outcome: ObservedSettlementOutcome`, fixing `cause` to `FamilyRefusal(ReplayedFailure { outcome })` and `unconsumed_inputs` to `KdfUnconsumedInputs::empty()`).
//!     - `KdfError::pre_effect_member_source(params: KdfPreEffectMemberErrorParams) -> Self` (`pub disposition: KdfPreEffectDisposition`, `pub member: KdfIdentifier`, `pub domain_profile: Option<KdfDomainProfile>`, `pub stage_key: Option<StageIdempotencyKey>`, `pub source: OpaqueKdfMemberError`, `pub unconsumed_inputs: KdfUnconsumedInputs`).
//!     - `KdfError::post_custody_member_source(params: KdfPostCustodyMemberErrorParams) -> Self` (`pub disposition: KdfPostCustodyDisposition`, `pub member: KdfIdentifier`, `pub domain_profile: Option<KdfDomainProfile>`, `pub stage_key: Option<StageIdempotencyKey>`, `pub source: OpaqueKdfMemberError`, fixing `unconsumed_inputs` to `KdfUnconsumedInputs::empty()`).
//!     - Rationale: `kdf-port` family calls and `IKdfPort::derive` concretes return `Result<KdfOutput, KdfError>` directly under `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, and `clippy::panic = "deny"`, so encoding every lifecycle-valid `(disposition, member, cause, unconsumed_inputs)` combination in six narrowed parameter structs makes every illegal `KdfError` state unrepresentable at compile time without runtime checks while retaining `KdfError::try_new` for dynamic boundary admission.
//!   - Disposition, member, suite, profile, and stage-key accessors: `const fn disposition(&self) -> KdfDisposition`, `const fn member(&self) -> Option<KdfIdentifier>`, `const fn suite_kdf_identifier(&self) -> Option<SuiteKdfIdentifier>` bridging [`protocol_products::compatibility_suite`], `const fn sidecar_wrap_suite(&self) -> Option<SidecarWrapSuiteIdentifier>` bridging [`protocol_products::capsule_and_key_forms`], `const fn domain_profile(&self) -> Option<KdfDomainProfile>`, and `const fn stage_key(&self) -> Option<&StageIdempotencyKey>`.
//!   - Cause, refusal-detail, opaque-source reference-downcasting, and unconsumed-input borrow accessors: `const fn cause(&self) -> &KdfErrorCause`, `const fn cause_kind(&self) -> KdfCauseKind`, `const fn refusal_detail(&self) -> Option<&KdfRefusalDetail>`, `const fn refusal_kind(&self) -> Option<KdfRefusalKind>`, `opaque_member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn unconsumed_inputs(&self) -> &KdfUnconsumedInputs`, and `const fn has_unconsumed_inputs(&self) -> bool`.
//!   - Consuming by-value recovery extractors: `into_unconsumed_inputs(self) -> KdfUnconsumedInputs` and `into_parts(self) -> KdfErrorParts` (`pub disposition: KdfDisposition`, `pub member: Option<KdfIdentifier>`, `pub domain_profile: Option<KdfDomainProfile>`, `pub stage_key: Option<StageIdempotencyKey>`, `pub cause: KdfErrorCause`, `pub unconsumed_inputs: KdfUnconsumedInputs`).
//!   - Unconditional outer equality (`PartialEq`, `Eq`): compares `disposition`, `member`, `domain_profile`, `stage_key`, outer `cause` (`OpaqueMemberSource` arm discriminant without comparing opaque boxed sources; `FamilyRefusal` by `KdfRefusalDetail` equality), and `unconsumed_inputs` (constant-time wrapper equality over form descriptors and secret content under `#[cfg(any(test, feature = "test-support"))]`; slot form-descriptor equality under `#[cfg(not(any(test, feature = "test-support")))]` so production code exposes no secret-comparison oracle while member errors carrying inner `KdfError` unchanged derive `PartialEq` and `Eq` across all feature sets).
//! - Validation errors and `#[cfg(any(test, feature = "test-support"))]` builders:
//!   - Secret-free `KdfErrorInvariantError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`): `UnknownIdentifierName { domain: KdfErrorDomain, unrecognized_name: String }`, `UnknownWireCode { domain: KdfErrorDomain, wire_code: u8 }`, `MissingMemberForOpaqueSource`, `MemberPresentOnUnselectedIdentifier { member: KdfIdentifier, unselected: KdfIdentifier }`, `UnconsumedInputsForbiddenForDisposition { disposition: KdfDisposition }`, and `UnconsumedInputsForbiddenOnReplayedFailure`.
//!   - Move-only `KdfErrorTryNewError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `PartialEq`, `Eq`, form-descriptor-only `Debug` and `Display`, `std::error::Error` surfacing `reason` via `Error::source`), exposing `const fn reason(&self) -> &KdfErrorInvariantError`, `const fn unconsumed_inputs(&self) -> &KdfUnconsumedInputs`, `into_unconsumed_inputs(self) -> KdfUnconsumedInputs`, and `into_parts(self) -> KdfErrorTryNewErrorParts` (`pub reason: KdfErrorInvariantError`, `pub unconsumed_inputs: KdfUnconsumedInputs`) so rejected `KdfError::try_new` calls never silently drop move-only single-use wrappers.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!     - Concrete-isolated `SyntheticKdfMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `pub member: KdfIdentifier`, `pub detail_code: u16`) for opaque-source downcasting proofs, alongside `SyntheticKdfMemberErrorOverrides`, `build_synthetic_kdf_member_error`, `KdfUnconsumedInputsOverrides`, `build_kdf_unconsumed_inputs`, `KdfErrorConstructorParamsOverrides`, `build_kdf_error_constructor_params`, `build_kdf_error`, `KdfErrorPartsOverrides`, `build_kdf_error_parts`, `KdfErrorTryNewErrorPartsOverrides`, `build_kdf_error_try_new_error_parts`, and `build_kdf_error_try_new_error`.
//!     - Infallible-constructor parameter builders (`#[derive(Default)]` overrides structs and `build_*` functions): `KdfUnselectedIdentifierErrorParamsOverrides`, `build_kdf_unselected_identifier_error_params`, `KdfReceiptFormRefusalErrorParamsOverrides`, `build_kdf_receipt_form_refusal_error_params`, `KdfPreEffectProtocolRefusalParamsOverrides`, `build_kdf_pre_effect_protocol_refusal_params`, `KdfReplayedFailureErrorParamsOverrides`, `build_kdf_replayed_failure_error_params`, `KdfPreEffectMemberErrorParamsOverrides`, `build_kdf_pre_effect_member_error_params`, `KdfPostCustodyMemberErrorParamsOverrides`, and `build_kdf_post_custody_member_error_params`.
//!
//! Branches (closed unit-variant identifier `name`, `wire_code`, `try_from_name`, and `try_from_wire_code` across `KdfErrorDomain`, `KdfDisposition`, `KdfCauseKind`, `KdfRefusalKind`, and `KdfReceiptMismatchKind`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING`: Condition: any closed variant of one of the five error identifier sets is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-ERROR-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of one of the five error identifier sets is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL` so zero-initialized bytes fail closed). Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` matches the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(KdfErrorInvariantError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code scan across `ALL` matches the unique variant owning `wire_code`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code scan exhausts `ALL` without match and refuses zero or unrecognized codes. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(KdfErrorInvariantError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`KdfDisposition::admits_unconsumed_single_use_recovery`):
//! - `BRANCH-DISPOSITION-ADMITS-PRE-EFFECT-RECOVERY`: Condition: `self` is `KdfDisposition::ValueRefusal` or `KdfDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` classifies pre-effect refusal and pre-effect failure states as eligible to carry and return unconsumed single-use secret inputs by move. Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-POST-CUSTODY-RECOVERY`: Condition: `self` is `KdfDisposition::SettledPostEffectFailure` or `KdfDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies settled and ambiguous in-flight states as post-custody dispositions where single-use inputs have already entered store custody. Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`KdfReceiptFormMismatch::kind`, `KdfRefusalDetail::kind`, and secret-free `std::fmt::Display` on `KdfReceiptFormMismatch` and `KdfRefusalDetail`):
//! - `BRANCH-RECEIPT-MISMATCH-KIND-AND-DISPLAY`: Condition: any closed `KdfReceiptFormMismatch` variant is queried via `kind(self)` or formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each of the nine mismatch variants to its matching `KdfReceiptMismatchKind` identifier and formats a secret-free diagnostic summary strictly from closed identifier `name()` spellings and form descriptors across [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!   Dependency: `<Identifier>::name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `KdfReceiptMismatchKind` from `kind` and writes the secret-free summary (`std::fmt::Result`) from `Display::fmt`.
//! - `BRANCH-REFUSAL-DETAIL-KIND-AND-DISPLAY@v2`: Condition: any closed `KdfRefusalDetail` variant is queried via `kind(&self)` or formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each of the six refusal variants to its matching `KdfRefusalKind` identifier and formats `ReceiptFormRefusal` (`expected_slot.name()` plus `mismatch`), `UnselectedIdentifier` (`identifier.name()`), `ReplayedFailure` (non-secret `ObservedSettlementOutcome` record version via `SettlementOutcomeRecordVersion::name`, fencing token, settlement timestamp, and `ObservedSettlementFactKind::name` via `observation().fact_kind().name()` from [`boundary_wrappers::idempotency_primitives`]), `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput` with zero secret bytes.
//!   Dependency: `KdfInputSlot::name`, `KdfIdentifier::name`, `KdfReceiptFormMismatch::fmt`, `ObservedSettlementOutcome` and `ObservedServiceSettlement` metadata accessors, `SettlementOutcomeRecordVersion::name`, `ObservedSettlementFactKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `KdfRefusalKind` from `kind` and writes the secret-free refusal summary (`std::fmt::Result`) from `Display::fmt`.
//!
//! Branches (`KdfErrorCause::kind`, `refusal_detail`, `opaque_source`, and `downcast_member_source`):
//! - `BRANCH-CAUSE-OPAQUE-MEMBER-SOURCE-AND-DOWNCAST-HIT`: Condition: `self` is `KdfErrorCause::OpaqueMemberSource(source)` and `downcast_member_source::<E>()` is called with `E` matching the dynamic concrete member error type inside `source`.
//!   Decision: exhaustive `match` classifies `kind` as `KdfCauseKind::OpaqueMemberSource`, returns `None` for `refusal_detail`, borrows `Some(source.as_ref())` for `opaque_source`, and recovers `source.downcast_ref::<E>()` via `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref` with zero `as` casts.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `KdfCauseKind::OpaqueMemberSource`, `None`, `Some(source_ref)`, and `Some(&E)`.
//! - `BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-MISS`: Condition: `self` is `KdfErrorCause::OpaqueMemberSource(source)` and `downcast_member_source::<E>()` is called with `E` differing from the dynamic concrete member error type inside `source`.
//!   Decision: `source.downcast_ref::<E>()` rejects the mismatched target error type without panicking, cloning, or altering the boxed source.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-CAUSE-FAMILY-REFUSAL-PROJECTIONS`: Condition: `self` is `KdfErrorCause::FamilyRefusal(detail)`.
//!   Decision: exhaustive `match` classifies `kind` as `KdfCauseKind::FamilyRefusal`, borrows `Some(detail)` for `refusal_detail`, and returns `None` for `opaque_source` and `downcast_member_source::<E>()`. Dependency: none.
//!   Outcome: returns `KdfCauseKind::FamilyRefusal`, `Some(detail)`, `None`, and `None`.
//!
//! Branches (`KdfUnconsumedKeyInput` form projections, form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-UNCONSUMED-KEY-SECRET-MATERIAL-PROJECTIONS`: Condition: `self` is `KdfUnconsumedKeyInput::SecretMaterial(wrapper)`.
//!   Decision: borrows `wrapper.form_descriptor()` without consuming or exposing private payload bytes, mapping `key_input_form` to `KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form }`, `secret_material_kind` to `single_use_form.material_kind()`, `secret_custody_class` to `single_use_form.custody_class()`, `single_use_payload_kind` to `single_use_form.payload_kind()`, `single_use_scope` to `single_use_form.scope()`, and delegating `credential_form`, `capability_choice`, and `identity_scope` to `KdfKeyInputFormDescriptor`.
//!   Dependency: `SingleUseWrapper::form_descriptor` and `SingleUseFormDescriptor::{material_kind, custody_class, payload_kind, scope}` from [`boundary_wrappers::single_use_wrapper`], and `KdfKeyInputFormDescriptor::{credential_form, capability_choice, identity_scope}` from [`crate::declaration`].
//!   Outcome: returns the `SingleUseSecret` key-input form descriptor, custody/material classifications, scope, and optional `IdentityScope` metadata without touching secret bytes.
//! - `BRANCH-UNCONSUMED-KEY-ENCAPSULATED-PROJECTIONS`: Condition: `self` is `KdfUnconsumedKeyInput::EncapsulatedKey(product)`.
//!   Decision: borrows `product.form_descriptor()` without consuming or exposing private payload bytes, mapping `key_input_form` to `KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey { encapsulated_key_form }`, `secret_material_kind` to `Some(SecretMaterialKind::DerivedKeyMaterial)`, `secret_custody_class` to `Some(SecretCustodyClass::MemoryOnly)`, `single_use_payload_kind` to `SingleUsePayloadKind::Secret`, `single_use_scope` to `encapsulated_key_form.identity_scope().to_single_use_scope()`, and delegating `credential_form`, `capability_choice`, and `identity_scope` to `KdfKeyInputFormDescriptor`.
//!   Dependency: `SingleUseEncapsulatedKeyProduct::form_descriptor` and `EncapsulatedKeyFormDescriptor::identity_scope` from [`protocol_products::capsule_and_key_forms`], `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`], and `KdfKeyInputFormDescriptor::{credential_form, capability_choice, identity_scope}` from [`crate::declaration`].
//!   Outcome: returns the `SingleUseEncapsulatedKey` form descriptor, memory-only `DerivedKeyMaterial` classifications, and credential/capability/scope metadata without touching secret bytes.
//! - `BRANCH-UNCONSUMED-KEY-DEBUG-AND-DISPLAY-FORM-ONLY`: Condition: `KdfUnconsumedKeyInput` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates formatting solely to `SingleUseWrapper` or `SingleUseEncapsulatedKeyProduct` form-descriptor-only `Debug` and `Display` implementations, never reading or emitting raw secret bytes.
//!   Dependency: `SingleUseWrapper::fmt`, `SingleUseEncapsulatedKeyProduct::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-UNCONSUMED-KEY-TEST-CT-EQ`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `KdfUnconsumedKeyInput` values are compared via `subtle::ConstantTimeEq::ct_eq` and `PartialEq::eq`.
//!   Decision: exhaustive `match` delegates `(SecretMaterial(lhs), SecretMaterial(rhs))` to `SingleUseWrapper::ct_eq` and `(EncapsulatedKey(lhs), EncapsulatedKey(rhs))` to `SingleUseEncapsulatedKeyProduct::ct_eq`, returns `subtle::Choice::from(0_u8)` across distinct variants, and converts via `bool::from` in `PartialEq::eq`.
//!   Dependency: `SingleUseWrapper::ct_eq`, `SingleUseEncapsulatedKeyProduct::ct_eq`, and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns constant-time `subtle::Choice` (`1_u8` iff variant, form descriptor, and secret payload bytes match) and the corresponding `bool`.
//!
//! Branches (`KdfUnconsumedInputs::empty`, `is_empty`, `count`, `primary_key_form`, `secondary_key_form`, `slot`, form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-UNCONSUMED-INPUTS-COUNT-AND-SLOT-INSPECTION`: Condition: `KdfUnconsumedInputs` carries `(None, None)` (including `KdfUnconsumedInputs::empty()`), `(Some(_), None)`, `(None, Some(_))`, or `(Some(_), Some(_))` and is queried via `is_empty`, `count`, `primary_key_form`, `secondary_key_form`, or `slot`.
//!   Decision: exhaustive pattern matching over `(&self.primary_key, &self.secondary_key)` computes `is_empty` and `count` (`0_usize`, `1_usize`, or `2_usize` with zero bare integer arithmetic), projects `primary_key_form` and `secondary_key_form` via `KdfUnconsumedKeyInput::key_input_form`, and maps `slot(KdfInputSlot::PrimaryKey)` to `self.primary_key.as_ref()`, `slot(KdfInputSlot::SecondaryKey)` to `self.secondary_key.as_ref()`, and `slot(KdfInputSlot::DerivationContext)` to `None`.
//!   Dependency: `KdfUnconsumedKeyInput::key_input_form`.
//!   Outcome: returns exact occupancy `bool`, slot count `0..=2`, per-slot `Option<KdfKeyInputFormDescriptor>`, and borrow `Option<&KdfUnconsumedKeyInput>` (`None` on `DerivationContext`).
//! - `BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-FORM-ONLY`: Condition: `KdfUnconsumedInputs` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats `primary_key` and `secondary_key` exclusively through `KdfUnconsumedKeyInput`'s form-descriptor-only `Debug` and `Display` implementations without reading or emitting raw secret bytes.
//!   Dependency: `KdfUnconsumedKeyInput::fmt` and `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only slot-occupancy diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-UNCONSUMED-INPUTS-TEST-CT-EQ`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `KdfUnconsumedInputs` records are compared via `subtle::ConstantTimeEq::ct_eq` and `PartialEq::eq`.
//!   Decision: compares `primary_key` and `secondary_key` pairwise via exhaustive `Option` matching and `KdfUnconsumedKeyInput::ct_eq`, combining both slot `subtle::Choice` values via bitwise `&` without early data-dependent secret branching.
//!   Dependency: `KdfUnconsumedKeyInput::ct_eq`.
//!   Outcome: returns `subtle::Choice` (`1_u8` iff both slots match in presence, form descriptor, and secret content) and `bool::from` in `PartialEq::eq`.
//!
//! Branches (`KdfError::try_new`):
//! - `BRANCH-KDF-ERROR-MISSING-MEMBER-FOR-OPAQUE-SOURCE`: Condition: `params.cause` is `KdfErrorCause::OpaqueMemberSource(_)` and `params.member` is `None`.
//!   Decision: refuses constructing a live member-error `KdfError` that omits the failed `KdfIdentifier`, moving `params.unconsumed_inputs` intact into `KdfErrorTryNewError`.
//!   Dependency: none.
//!   Outcome: returns `Err(KdfErrorTryNewError)` carrying `KdfErrorInvariantError::MissingMemberForOpaqueSource` and `params.unconsumed_inputs`.
//! - `BRANCH-KDF-ERROR-MEMBER-ON-UNSELECTED-IDENTIFIER`: Condition: `params.cause` is `KdfErrorCause::FamilyRefusal(KdfRefusalDetail::UnselectedIdentifier { identifier })` and `params.member` is `Some(member)`.
//!   Decision: refuses attaching an active member identifier to an `UnselectedIdentifier` refusal where no member was constructed or selected, moving `params.unconsumed_inputs` intact into `KdfErrorTryNewError`.
//!   Dependency: none.
//!   Outcome: returns `Err(KdfErrorTryNewError)` carrying `KdfErrorInvariantError::MemberPresentOnUnselectedIdentifier { member, unselected: identifier }` and `params.unconsumed_inputs`.
//! - `BRANCH-KDF-ERROR-UNCONSUMED-FORBIDDEN-FOR-DISPOSITION`: Condition: cause and member invariants hold, `!params.disposition.admits_unconsumed_single_use_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`), and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: refuses carrying unconsumed single-use inputs on post-custody dispositions where single-use custody has already transferred, moving `params.unconsumed_inputs` intact into `KdfErrorTryNewError`.
//!   Dependency: `KdfDisposition::admits_unconsumed_single_use_recovery` and `KdfUnconsumedInputs::is_empty`.
//!   Outcome: returns `Err(KdfErrorTryNewError)` carrying `KdfErrorInvariantError::UnconsumedInputsForbiddenForDisposition { disposition: params.disposition }` and `params.unconsumed_inputs`.
//! - `BRANCH-KDF-ERROR-UNCONSUMED-FORBIDDEN-ON-REPLAYED-FAILURE@v2`: Condition: cause, member, and disposition checks pass, `params.cause` is `KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReplayedFailure { .. })` over `ObservedSettlementOutcome`, and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: refuses attaching single-use wrappers to a `ReplayedFailure` because single-use inputs were returned on the initial pre-effect refusal, moving `params.unconsumed_inputs` intact into `KdfErrorTryNewError`.
//!   Dependency: `KdfUnconsumedInputs::is_empty`.
//!   Outcome: returns `Err(KdfErrorTryNewError)` carrying `KdfErrorInvariantError::UnconsumedInputsForbiddenOnReplayedFailure` and `params.unconsumed_inputs`.
//! - `BRANCH-KDF-ERROR-TRY-NEW-VALID@v2`: Condition: all member, cause, disposition, and single-use recovery invariants hold.
//!   Decision: admits `params` and moves `disposition`, `member`, `domain_profile`, `stage_key`, `cause`, and `unconsumed_inputs` directly into private `KdfError` fields with zero cloning, zero `Arc`/`Rc` sharing, and zero secret-byte reads.
//!   Dependency: `KdfDisposition::admits_unconsumed_single_use_recovery` and `KdfUnconsumedInputs::is_empty`.
//!   Outcome: returns `Ok(KdfError)`.
//!
//! Branches (infallible `KdfError` constructors `unselected_identifier`, `receipt_form_refusal`, `pre_effect_protocol_refusal`, `replayed_failure`, `pre_effect_member_source`, and `post_custody_member_source`, and narrowed subset projections across `KdfPreEffectDisposition`, `KdfPostCustodyDisposition`, and `KdfPreEffectProtocolRefusalKind`):
//! - `BRANCH-KDF-ERROR-INFALLIBLE-UNSELECTED-IDENTIFIER`: Condition: `KdfError::unselected_identifier(params: KdfUnselectedIdentifierErrorParams)` is invoked across `KdfPreEffectDisposition::ALL` (`ValueRefusal`, `PreEffectFailure`, ordered strictly ascending under `Ord` with distinct `name()` spellings), any `identifier: KdfIdentifier`, optional `domain_profile` and `stage_key`, and empty or non-empty `KdfUnconsumedInputs`.
//!   Decision: maps `params.disposition` exhaustively via `KdfPreEffectDisposition::to_disposition`, fixes `member` to `None` so `MemberPresentOnUnselectedIdentifier` is unrepresentable, wraps `KdfRefusalDetail::UnselectedIdentifier { identifier: params.identifier }` inside `KdfErrorCause::FamilyRefusal`, and moves `domain_profile`, `stage_key`, and `unconsumed_inputs` directly into `KdfError` with zero runtime validation or panics.
//!   Dependency: `KdfPreEffectDisposition::{name, to_disposition}`.
//!   Outcome: returns `KdfError` directly (`member() == None`, `suite_kdf_identifier()` and `sidecar_wrap_suite()` projected from `params.identifier`, `refusal_kind() == Some(KdfRefusalKind::UnselectedIdentifier)`, and `unconsumed_inputs` recoverable by move via `into_unconsumed_inputs` or `into_parts`).
//! - `BRANCH-KDF-ERROR-INFALLIBLE-PRE-EFFECT-FAMILY-REFUSAL`: Condition: `KdfError::receipt_form_refusal(params: KdfReceiptFormRefusalErrorParams)` or `KdfError::pre_effect_protocol_refusal(params: KdfPreEffectProtocolRefusalParams)` is invoked across `KdfPreEffectDisposition::ALL`, `member` (`None` or `Some(KdfIdentifier)`), optional `domain_profile` and `stage_key`, any `(expected_slot, mismatch)` or `KdfPreEffectProtocolRefusalKind::ALL` (`LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, ordered strictly ascending under `Ord` with distinct `name()` spellings), and empty or non-empty `KdfUnconsumedInputs`.
//!   Decision: maps `params.disposition` exhaustively via `KdfPreEffectDisposition::to_disposition` and maps `(params.expected_slot, params.mismatch)` to `KdfRefusalDetail::ReceiptFormRefusal` or `params.refusal_kind` exhaustively via `KdfPreEffectProtocolRefusalKind::to_refusal_detail` (excluding `UnselectedIdentifier` and `ReplayedFailure` by type), moving `member`, `domain_profile`, `stage_key`, and `unconsumed_inputs` directly into `KdfError` with zero runtime validation or panics.
//!   Dependency: `KdfPreEffectDisposition::to_disposition` and `KdfPreEffectProtocolRefusalKind::{name, to_refusal_kind, to_refusal_detail}`.
//!   Outcome: returns `KdfError` directly carrying the pre-effect `KdfDisposition`, optional `KdfIdentifier`, `KdfErrorCause::FamilyRefusal` (`ReceiptFormRefusal`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`), and lossless move-only `KdfUnconsumedInputs`.
//! - `BRANCH-KDF-ERROR-INFALLIBLE-REPLAYED-FAILURE`: Condition: `KdfError::replayed_failure(params: KdfReplayedFailureErrorParams)` is invoked across `KdfDisposition::ALL`, `member` (`None` or `Some(KdfIdentifier)`), optional `domain_profile` and `stage_key`, and narrowed `outcome: ObservedSettlementOutcome`.
//!   Decision: wraps `KdfRefusalDetail::ReplayedFailure { outcome: params.outcome }` inside `KdfErrorCause::FamilyRefusal`, fixes `unconsumed_inputs` to `KdfUnconsumedInputs::empty()` so `UnconsumedInputsForbiddenForDisposition` and `UnconsumedInputsForbiddenOnReplayedFailure` are unrepresentable, and moves `disposition`, `member`, `domain_profile`, and `stage_key` directly into `KdfError` with zero runtime validation or panics.
//!   Dependency: `KdfUnconsumedInputs::empty`.
//!   Outcome: returns `KdfError` directly carrying `params.disposition`, `params.member`, `KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReplayedFailure { outcome })`, and empty `KdfUnconsumedInputs`.
//! - `BRANCH-KDF-ERROR-INFALLIBLE-MEMBER-SOURCE`: Condition: `KdfError::pre_effect_member_source(params: KdfPreEffectMemberErrorParams)` (carrying `KdfPreEffectDisposition`, required `member: KdfIdentifier`, `source: OpaqueKdfMemberError`, and empty or non-empty `KdfUnconsumedInputs`) or `KdfError::post_custody_member_source(params: KdfPostCustodyMemberErrorParams)` (carrying `KdfPostCustodyDisposition::ALL` — `SettledPostEffect` or `AmbiguousInFlight`, ordered strictly ascending under `Ord` with distinct `name()` spellings — required `member: KdfIdentifier`, and `source: OpaqueKdfMemberError`) is invoked.
//!   Decision: maps `params.disposition` exhaustively via `KdfPreEffectDisposition::to_disposition` or `KdfPostCustodyDisposition::to_disposition`, stores `Some(params.member)` so `MissingMemberForOpaqueSource` is unrepresentable, wraps `params.source` unchanged inside `KdfErrorCause::OpaqueMemberSource`, and moves `params.unconsumed_inputs` on pre-effect errors or initializes `KdfUnconsumedInputs::empty()` on post-custody errors so `UnconsumedInputsForbiddenForDisposition` is unrepresentable, with zero runtime validation or panics.
//!   Dependency: `KdfPreEffectDisposition::to_disposition`, `KdfPostCustodyDisposition::{name, to_disposition}`, and `KdfUnconsumedInputs::empty`.
//!   Outcome: returns `KdfError` directly carrying `Some(params.member)`, uniquely owned `OpaqueMemberSource` recoverable by reference via `downcast_member_source::<E>()`, and caller-supplied `KdfUnconsumedInputs` on pre-effect dispositions or empty `KdfUnconsumedInputs` on post-custody dispositions.
//!
//! Branches (`KdfError` inspection, suite and wrap-suite projections, opaque-source reference downcasting, and consuming by-value recovery):
//! - `BRANCH-KDF-ERROR-CONTEXT-AND-SUITE-PROJECTIONS`: Condition: a constructed `KdfError` is queried via `disposition`, `member`, `suite_kdf_identifier`, `sidecar_wrap_suite`, `domain_profile`, `stage_key`, `cause`, `cause_kind`, `refusal_detail`, `refusal_kind`, `opaque_member_source`, `downcast_member_source::<E>()`, `unconsumed_inputs`, or `has_unconsumed_inputs`.
//!   Decision: projects `disposition`, `domain_profile`, `stage_key`, and `unconsumed_inputs` directly; resolves the effective `Option<KdfIdentifier>` from `self.member` or `KdfRefusalDetail::UnselectedIdentifier { identifier }` and maps it via `KdfIdentifier::to_suite_kdf_identifier` and `KdfIdentifier::to_sidecar_wrap_suite`; and delegates cause inspection and typed reference downcasting to `KdfErrorCause`.
//!   Dependency: `KdfIdentifier::{to_suite_kdf_identifier, to_sidecar_wrap_suite}` from [`crate::declaration`], `KdfErrorCause::{kind, refusal_detail, opaque_source, downcast_member_source}`, `KdfRefusalDetail::kind`, and `KdfUnconsumedInputs::is_empty`.
//!   Outcome: returns the exact disposition, optional `KdfIdentifier` / `SuiteKdfIdentifier` / `SidecarWrapSuiteIdentifier`, optional profile and stage key, cause metadata, reference-downcast `Option<&E>`, and borrowed `KdfUnconsumedInputs` occupancy.
//! - `BRANCH-KDF-ERROR-CONSUME-UNCONSUMED-AND-PARTS`: Condition: a constructed `KdfError` is consumed via `into_unconsumed_inputs(self)` or `into_parts(self)`.
//!   Decision: moves `self.unconsumed_inputs` out by value (dropping `cause` cleanly in `into_unconsumed_inputs`, or returning `KdfErrorParts` carrying `disposition`, `member`, `domain_profile`, `stage_key`, `cause`, and `unconsumed_inputs` together in `into_parts`).
//!   Dependency: none.
//!   Outcome: returns `KdfUnconsumedInputs` or `KdfErrorParts` by move with zero secret copies.
//!
//! Branches (`KdfError` `PartialEq::eq`, form-descriptor-only `Debug` and `Display`, and `std::error::Error::source`):
//! - `BRANCH-KDF-ERROR-OUTER-EQUALITY`: Condition: two `KdfError` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `member`, `domain_profile`, and `stage_key`; matches `cause` exhaustively (`(OpaqueMemberSource(_), OpaqueMemberSource(_)) => true`, `(FamilyRefusal(lhs), FamilyRefusal(rhs)) => lhs == rhs`, mismatched cause arms `=> false`, omitting opaque boxed-source comparison); and compares `unconsumed_inputs` via `KdfUnconsumedInputs::eq` (constant-time descriptor-and-content equality) under `#[cfg(any(test, feature = "test-support"))]` or via `(primary_key_form(), secondary_key_form())` under `#[cfg(not(any(test, feature = "test-support")))]`.
//!   Dependency: `KdfRefusalDetail::eq` and `KdfUnconsumedInputs::{eq, primary_key_form, secondary_key_form}`.
//!   Outcome: returns `true` iff all outer fields, non-opaque cause details, and unconsumed-input checks match, and `false` otherwise.
//! - `BRANCH-KDF-ERROR-DEBUG-DISPLAY-AND-SOURCE`: Condition: `KdfError` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or queried via `std::error::Error::source`.
//!   Decision: formats `disposition.name()`, optional `member` (`name()`), optional `domain_profile` (`name()`), optional `stage_key`, `cause` (member error formatting or `KdfRefusalDetail`), and `unconsumed_inputs` form descriptors alone without reading raw secret bytes; `Error::source` returns `Some(err.as_ref())` on `KdfErrorCause::OpaqueMemberSource(err)` and `None` on `KdfErrorCause::FamilyRefusal(_)`.
//!   Dependency: `KdfDisposition::name`, `KdfIdentifier::name`, `KdfDomainProfile::name`, `KdfRefusalDetail::fmt`, `KdfUnconsumedInputs::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output (`std::fmt::Result`) and returns `Some(&(dyn std::error::Error + 'static))` for opaque member sources or `None` for family-level refusals.
//!
//! Branches (`KdfErrorInvariantError` and `KdfErrorTryNewError` formatting, `std::error::Error::source`, equality, and unconsumed-input recovery):
//! - `BRANCH-INVARIANT-AND-TRY-NEW-ERROR-FIDELITY@v2`: Condition: `KdfErrorInvariantError` or `KdfErrorTryNewError` is formatted via `Debug` or `Display`, queried via `std::error::Error::source`, compared via `PartialEq::eq`, or consumed via `KdfErrorTryNewError::into_unconsumed_inputs` or `into_parts`.
//!   Decision: exhaustive `match` on `KdfErrorInvariantError` formats secret-free diagnostics from typed identifier `name()` spellings and returns `None` from `Error::source`; `KdfErrorTryNewError` formats `reason` plus `unconsumed_inputs` form descriptors alone, returns `Some(&self.reason)` from `Error::source`, compares `reason` plus `unconsumed_inputs` (constant-time under `#[cfg(any(test, feature = "test-support"))]`, slot form descriptors otherwise), and moves `unconsumed_inputs` out by value on consumption.
//!   Dependency: `KdfErrorDomain::name`, `KdfDisposition::name`, `KdfIdentifier::name`, `KdfUnconsumedInputs::{fmt, eq, primary_key_form, secondary_key_form}`, and `std::fmt::Formatter`.
//!   Outcome: preserves secret-free diagnostics, error-chain `source` traversal, outer equality, and lossless by-move recovery of unconsumed single-use inputs.
//!
//! Branches (canonical closed-set ordering across `KdfErrorDomain`, `KdfDisposition`, `KdfCauseKind`, `KdfRefusalKind`, `KdfReceiptMismatchKind`, and `KdfReceiptFormMismatch`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `error` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod causes_and_fmt;
mod identifiers;
mod infallible_error;
mod interface;
mod interface_infallible;
mod unconsumed;

use std::error::Error;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;

use crate::declaration::{KdfDomainProfile, KdfIdentifier};

pub use interface::{
    KdfCauseKind, KdfCauseKindAdmissionReturn, KdfDisposition, KdfDispositionAdmissionReturn,
    KdfError, KdfErrorCause, KdfErrorConstructorParams, KdfErrorDomain,
    KdfErrorDomainAdmissionReturn, KdfErrorInvariantError, KdfErrorParts, KdfErrorTryNewError,
    KdfErrorTryNewErrorParts, KdfErrorTryNewReturn, KdfPostCustodyDisposition,
    KdfPostCustodyMemberErrorParams, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectProtocolRefusalKind, KdfPreEffectProtocolRefusalParams, KdfReceiptFormMismatch,
    KdfReceiptFormRefusalErrorParams, KdfReceiptMismatchKind,
    KdfReceiptMismatchKindAdmissionReturn, KdfRefusalDetail, KdfRefusalKind,
    KdfRefusalKindAdmissionReturn, KdfReplayedFailureErrorParams, KdfUnconsumedInputs,
    KdfUnconsumedKeyInput, KdfUnselectedIdentifierErrorParams, OpaqueKdfMemberError,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    KdfErrorConstructorParamsOverrides, KdfErrorPartsOverrides, KdfErrorTryNewErrorPartsOverrides,
    KdfPostCustodyMemberErrorParamsOverrides, KdfPreEffectMemberErrorParamsOverrides,
    KdfPreEffectProtocolRefusalParamsOverrides, KdfReceiptFormRefusalErrorParamsOverrides,
    KdfReplayedFailureErrorParamsOverrides, KdfUnconsumedInputsOverrides,
    KdfUnselectedIdentifierErrorParamsOverrides, SyntheticKdfMemberError,
    SyntheticKdfMemberErrorOverrides, build_kdf_error, build_kdf_error_constructor_params,
    build_kdf_error_parts, build_kdf_error_try_new_error, build_kdf_error_try_new_error_parts,
    build_kdf_post_custody_member_error_params, build_kdf_pre_effect_member_error_params,
    build_kdf_pre_effect_protocol_refusal_params, build_kdf_receipt_form_refusal_error_params,
    build_kdf_replayed_failure_error_params, build_kdf_unconsumed_inputs,
    build_kdf_unselected_identifier_error_params, build_synthetic_kdf_member_error,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_causes_and_recovery;
#[cfg(test)]
mod test_infallible_construction;
#[cfg(test)]
mod test_infallible_member_source;
#[cfg(test)]
mod test_kdf_error;
#[cfg(test)]
mod test_kdf_error_diagnostics;
#[cfg(test)]
mod test_mismatch_and_refusal;
#[cfg(test)]
mod test_unconsumed_inputs;

fn unconsumed_inputs_outer_eq(lhs: &KdfUnconsumedInputs, rhs: &KdfUnconsumedInputs) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        lhs == rhs
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        (lhs.primary_key_form(), lhs.secondary_key_form())
            == (rhs.primary_key_form(), rhs.secondary_key_form())
    }
}

impl KdfError {
    /// Validates member, cause, replayed-settlement, disposition, and single-use recovery invariants and moves inputs into [`KdfError`], returning unconsumed single-use inputs by move inside [`KdfErrorTryNewError`] on any refusal.
    pub fn try_new(params: KdfErrorConstructorParams) -> KdfErrorTryNewReturn {
        match (&params.cause, params.member) {
            (KdfErrorCause::OpaqueMemberSource(_), None) => {
                return Err(KdfErrorTryNewError {
                    reason: KdfErrorInvariantError::MissingMemberForOpaqueSource,
                    unconsumed_inputs: Box::new(params.unconsumed_inputs),
                });
            }
            (
                KdfErrorCause::FamilyRefusal(KdfRefusalDetail::UnselectedIdentifier { identifier }),
                Some(member),
            ) => {
                return Err(KdfErrorTryNewError {
                    reason: KdfErrorInvariantError::MemberPresentOnUnselectedIdentifier {
                        member,
                        unselected: *identifier,
                    },
                    unconsumed_inputs: Box::new(params.unconsumed_inputs),
                });
            }
            (KdfErrorCause::OpaqueMemberSource(_), Some(_))
            | (KdfErrorCause::FamilyRefusal(KdfRefusalDetail::UnselectedIdentifier { .. }), None)
            | (
                KdfErrorCause::FamilyRefusal(
                    KdfRefusalDetail::ReceiptFormRefusal { .. }
                    | KdfRefusalDetail::ReplayedFailure { .. }
                    | KdfRefusalDetail::LiveLeaseConflict
                    | KdfRefusalDetail::KeyPayloadMismatch
                    | KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
                ),
                Some(_) | None,
            ) => {}
        }

        let is_replayed_failure = match &params.cause {
            KdfErrorCause::FamilyRefusal(KdfRefusalDetail::ReplayedFailure { .. }) => true,
            KdfErrorCause::OpaqueMemberSource(_)
            | KdfErrorCause::FamilyRefusal(
                KdfRefusalDetail::ReceiptFormRefusal { .. }
                | KdfRefusalDetail::UnselectedIdentifier { .. }
                | KdfRefusalDetail::LiveLeaseConflict
                | KdfRefusalDetail::KeyPayloadMismatch
                | KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
            ) => false,
        };

        if !params.unconsumed_inputs.is_empty() {
            if !params.disposition.admits_unconsumed_single_use_recovery() {
                return Err(KdfErrorTryNewError {
                    reason: KdfErrorInvariantError::UnconsumedInputsForbiddenForDisposition {
                        disposition: params.disposition,
                    },
                    unconsumed_inputs: Box::new(params.unconsumed_inputs),
                });
            }
            if is_replayed_failure {
                return Err(KdfErrorTryNewError {
                    reason: KdfErrorInvariantError::UnconsumedInputsForbiddenOnReplayedFailure,
                    unconsumed_inputs: Box::new(params.unconsumed_inputs),
                });
            }
        }

        Ok(Self {
            disposition: params.disposition,
            member: params.member,
            domain_profile: params.domain_profile,
            stage_key: params.stage_key.map(Box::new),
            cause: Box::new(params.cause),
            unconsumed_inputs: Box::new(params.unconsumed_inputs),
        })
    }

    const fn effective_kdf_identifier(&self) -> Option<KdfIdentifier> {
        match self.member {
            Some(member) => Some(member),
            None => match &*self.cause {
                KdfErrorCause::FamilyRefusal(KdfRefusalDetail::UnselectedIdentifier {
                    identifier,
                }) => Some(*identifier),
                KdfErrorCause::OpaqueMemberSource(_)
                | KdfErrorCause::FamilyRefusal(
                    KdfRefusalDetail::ReceiptFormRefusal { .. }
                    | KdfRefusalDetail::ReplayedFailure { .. }
                    | KdfRefusalDetail::LiveLeaseConflict
                    | KdfRefusalDetail::KeyPayloadMismatch
                    | KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
                ) => None,
            },
        }
    }

    /// Returns this failure's concrete-independent [`KdfDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> KdfDisposition {
        self.disposition
    }

    /// Returns the active [`KdfIdentifier`] member, or `None` when no member was active.
    #[must_use]
    pub const fn member(&self) -> Option<KdfIdentifier> {
        self.member
    }

    /// Projects the active or unselected [`KdfIdentifier`] onto [`SuiteKdfIdentifier`] from [`protocol_products::compatibility_suite`].
    #[must_use]
    pub const fn suite_kdf_identifier(&self) -> Option<SuiteKdfIdentifier> {
        match self.effective_kdf_identifier() {
            Some(identifier) => Some(identifier.to_suite_kdf_identifier()),
            None => None,
        }
    }

    /// Projects the active or unselected [`KdfIdentifier`] onto [`SidecarWrapSuiteIdentifier`] from [`protocol_products::capsule_and_key_forms`].
    #[must_use]
    pub const fn sidecar_wrap_suite(&self) -> Option<SidecarWrapSuiteIdentifier> {
        match self.effective_kdf_identifier() {
            Some(identifier) => Some(identifier.to_sidecar_wrap_suite()),
            None => None,
        }
    }

    /// Returns the optional [`KdfDomainProfile`] context.
    #[must_use]
    pub const fn domain_profile(&self) -> Option<KdfDomainProfile> {
        self.domain_profile
    }

    /// Borrows the optional [`StageIdempotencyKey`] context.
    #[must_use]
    pub const fn stage_key(&self) -> Option<&StageIdempotencyKey> {
        match &self.stage_key {
            Some(key) => Some(&**key),
            None => None,
        }
    }

    /// Borrows the uniquely owned [`KdfErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &KdfErrorCause {
        &self.cause
    }

    /// Classifies [`Self::cause`] onto [`KdfCauseKind`].
    #[must_use]
    pub const fn cause_kind(&self) -> KdfCauseKind {
        self.cause.kind()
    }

    /// Borrows the [`KdfRefusalDetail`] when [`Self::cause`] is a family-level refusal, or `None` for opaque member sources.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&KdfRefusalDetail> {
        self.cause.refusal_detail()
    }

    /// Classifies [`Self::refusal_detail`] onto [`KdfRefusalKind`], or returns `None` for opaque member sources.
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<KdfRefusalKind> {
        match self.cause.refusal_detail() {
            Some(detail) => Some(detail.kind()),
            None => None,
        }
    }

    /// Borrows the opaque thread-safe concrete member error trait object when present.
    #[must_use]
    pub fn opaque_member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        self.cause.opaque_source()
    }

    /// Downcasts the opaque concrete member error by shared reference to `E` when `E` matches the dynamic member error type.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.cause.downcast_member_source::<E>()
    }

    /// Borrows the move-only [`KdfUnconsumedInputs`] record.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &KdfUnconsumedInputs {
        &self.unconsumed_inputs
    }

    /// Reports whether at least one unconsumed single-use key input is carried for pre-effect recovery.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        !self.unconsumed_inputs.is_empty()
    }

    /// Consumes this error by value and returns [`KdfUnconsumedInputs`] by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> KdfUnconsumedInputs {
        *self.unconsumed_inputs
    }

    /// Consumes this error by value and decomposes all owned fields into [`KdfErrorParts`] by move.
    #[must_use]
    pub fn into_parts(self) -> KdfErrorParts {
        KdfErrorParts {
            disposition: self.disposition,
            member: self.member,
            domain_profile: self.domain_profile,
            stage_key: self.stage_key.map(|key| *key),
            cause: *self.cause,
            unconsumed_inputs: *self.unconsumed_inputs,
        }
    }
}

impl PartialEq for KdfError {
    fn eq(&self, other: &Self) -> bool {
        let cause_matches = match (self.cause(), other.cause()) {
            (KdfErrorCause::OpaqueMemberSource(_), KdfErrorCause::OpaqueMemberSource(_)) => true,
            (KdfErrorCause::FamilyRefusal(lhs), KdfErrorCause::FamilyRefusal(rhs)) => lhs == rhs,
            (KdfErrorCause::OpaqueMemberSource(_), KdfErrorCause::FamilyRefusal(_))
            | (KdfErrorCause::FamilyRefusal(_), KdfErrorCause::OpaqueMemberSource(_)) => false,
        };
        self.disposition == other.disposition
            && self.member == other.member
            && self.domain_profile == other.domain_profile
            && self.stage_key() == other.stage_key()
            && cause_matches
            && unconsumed_inputs_outer_eq(self.unconsumed_inputs(), other.unconsumed_inputs())
    }
}

impl Eq for KdfError {}

impl KdfErrorTryNewError {
    /// Borrows the secret-free [`KdfErrorInvariantError`] explaining why [`KdfError::try_new`] rejected construction.
    #[must_use]
    pub const fn reason(&self) -> &KdfErrorInvariantError {
        &self.reason
    }

    /// Borrows the preserved [`KdfUnconsumedInputs`] record.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &KdfUnconsumedInputs {
        &self.unconsumed_inputs
    }

    /// Consumes this constructor refusal by value and returns [`KdfUnconsumedInputs`] by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> KdfUnconsumedInputs {
        *self.unconsumed_inputs
    }

    /// Consumes this constructor refusal by value and decomposes [`KdfErrorTryNewErrorParts`] by move.
    #[must_use]
    pub fn into_parts(self) -> KdfErrorTryNewErrorParts {
        KdfErrorTryNewErrorParts {
            reason: self.reason,
            unconsumed_inputs: *self.unconsumed_inputs,
        }
    }
}

impl PartialEq for KdfErrorTryNewError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && unconsumed_inputs_outer_eq(self.unconsumed_inputs(), other.unconsumed_inputs())
    }
}

impl Eq for KdfErrorTryNewError {}
