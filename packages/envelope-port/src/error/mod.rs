//! Concrete-independent `EnvelopeDisposition` failure dispositions, `EnvelopeRefusalDetail` family-level refusal causes, and thread-safe `EnvelopeError` with opaque member sources and unconsumed single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//!
//! This family-port folder owns the single concrete-independent error contract shared across `envelope-port` sibling folders, all nine `concrete-envelope-*` packages, inner-calling stage concretes, and DAG saga orchestration, with zero process-boundary dependencies and zero concrete, vendor, or algebraic-capability types on the family surface.
//! `EnvelopeError` pairs a closed `EnvelopeDisposition` with either a uniquely owned `OpaqueEnvelopeMemberSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`, recoverable by reference via standard error-trait downcasting solely by callers naming that concrete's member error type) or a closed `EnvelopeRefusalDetail`, carries unconsumed move-only `WrapCoinsProduct` randomness (both recipient wrap coins under `CR-04` and `Q17g` pairwise hedged coin `m` under `IW-05`) by move on pre-effect `ValueRefusal` and `PreEffectFailure`, holds zero `Arc` or `Rc` reference-shared handles, and renders only closed identifiers and form descriptors in `Debug` and `Display` so errors reach direct workspace instrumentation with zero raw secret bytes.
//!
//! Requirements:
//! - `CR-04`
//! - `IW-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed domain, disposition, cause-kind, refusal-kind, and slot-form-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized memory, cleared buffers, and zero-padded words never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named two-arm `*AdmissionReturn` alias (`Result<Self, EnvelopeErrorValidationFailure>`):
//!   - `EnvelopeErrorDomain` (`EnvelopeErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `CauseKind`, `RefusalKind`, `SlotFormKind`, spellings `"domain"`, `"disposition"`, `"cause_kind"`, `"refusal_kind"`, `"slot_form_kind"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as text.
//!   - `EnvelopeDisposition` (`EnvelopeDispositionAdmissionReturn`; `ValueRefusal` `"value_refusal"` at `1_u8`, `PreEffectFailure` `"pre_effect_failure"` at `2_u8`, `SettledPostEffectFailure` `"settled_post_effect_failure"` at `3_u8`, `AmbiguousInFlightFailure` `"ambiguous_in_flight_failure"` at `4_u8`), exposing `const fn admits_unconsumed_single_use_recovery(self) -> bool` returning `true` for `ValueRefusal` and `PreEffectFailure` and `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!   - `EnvelopeCauseKind` (`EnvelopeCauseKindAdmissionReturn`; `MemberSource` `"member_source"` at `1_u8`, `FamilyRefusal` `"family_refusal"` at `2_u8`) classifying `EnvelopeErrorCause` arms for structured instrumentation events without string formatting or parsing.
//!   - `EnvelopeRefusalKind` (`EnvelopeRefusalKindAdmissionReturn`; `ReceiptFormRefusal` `"receipt_form_refusal"` at `1_u8`, `UnselectedIdentifier` `"unselected_identifier"` at `2_u8`, `ReplayedFailure` `"replayed_failure"` at `3_u8`, `LiveLeaseConflict` `"live_lease_conflict"` at `4_u8`, `KeyPayloadMismatch` `"key_payload_mismatch"` at `5_u8`, `AlreadyClaimedSingleUseOutput` `"already_claimed_single_use_output"` at `6_u8`) classifying `EnvelopeRefusalDetail` variants as closed identifiers for structured instrumentation events.
//!   - `EnvelopeSlotFormKind` (`EnvelopeSlotFormKindAdmissionReturn`; `Secret`, `SingleUse`, `CommitMode`, `CompatibilitySuiteId`, `PrincipalId`, `ParameterSetDigest`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `CredentialProduct`, `EnvelopePublicKey`, `EnvelopeSecretKey`, `PopStatement`, `EnvelopeProduct`, `WrapCoins`, spellings `"secret"`, `"single_use"`, `"commit_mode"`, `"compatibility_suite_id"`, `"principal_id"`, `"parameter_set_digest"`, `"handshake_key_commitment"`, `"pq_key_commitment"`, `"credential_product"`, `"envelope_public_key"`, `"envelope_secret_key"`, `"pop_statement"`, `"envelope_product"`, `"wrap_coins"`, wire codes `1_u8..=14_u8`).
//! - Closed receipt-form descriptor sum, pre-decode receipt refusal reason, and family-level refusal detail (representing slot identities, member selections, and form descriptors as closed typed values rather than strings):
//!   - `EnvelopeSlotFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), uniting every closed form descriptor and single-use commit mode across all input slots declared in [`crate::declaration`] and exposing `const fn kind(self) -> EnvelopeSlotFormKind` plus `const fn admits_input_slot(self, slot: EnvelopeInputSlot) -> bool`:
//!     - Wrapper and commit-mode descriptors: `Secret(SecretFormDescriptor)` from [`boundary_wrappers::secret_wrapper`] (for `KeyGenerationSeed` and `PairwiseSecretsPayload`), plus `SingleUse(SingleUseFormDescriptor)` and `CommitMode(SingleUseCommitMode)` from [`boundary_wrappers::single_use_wrapper`] (for `WrapCoins` receipt inspection and scope-governed commit-mode checks).
//!     - Shared deployment and key-commitment descriptors: `CompatibilitySuiteId(CompatibilitySuiteIdFormDescriptor)`, `PrincipalId(PrincipalIdFormDescriptor)`, and `ParameterSetDigest(ParameterSetDigestFormDescriptor)` from [`protocol_products::deployment_identity`] (for `CompatibilitySuite`, `RecipientPrincipal`, and `ParameterSetDigest`), plus `HandshakeKeyCommitment(HandshakeKeyCommitmentFormDescriptor)` and `PqKeyCommitment(PqKeyCommitmentFormDescriptor)` from [`protocol_products::key_commitment`] (for `SignerKeyCommitment`, `RootPqAnchor`, and `ReaderPqAnchor`).
//!     - Credential and envelope/PoP descriptors: `CredentialProduct(CredentialProductFormDescriptor)` from [`protocol_products::credential_forms`] (for `CredentialPayload`), plus `EnvelopePublicKey(EnvelopePublicKeyFormDescriptor)`, `EnvelopeSecretKey(EnvelopeSecretKeyFormDescriptor)`, `PopStatement(PopStatementFormDescriptor)`, `EnvelopeProduct(EnvelopeProductFormDescriptor)`, and `WrapCoins(WrapCoinsFormDescriptor)` from [`protocol_products::envelope_and_pop_forms`] (for `RecipientPublicKey`, `RecipientSecretKey`, `PopStatement`, `WrappedEnvelope`, and `WrapCoins`).
//!   - `EnvelopeReceiptRefusalReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`), exposing `const fn expected_slot(self) -> Option<EnvelopeInputSlot>`, `const fn received_form(self) -> Option<EnvelopeSlotFormDescriptor>`, and `const fn violated_relation(self) -> Option<EnvelopeCrossSlotRelation>`:
//!     - `SlotFormMismatch { expected_slot: EnvelopeInputSlot, received_form: EnvelopeSlotFormDescriptor, violated_relation: Option<EnvelopeCrossSlotRelation> }` (over `EnvelopeInputSlot` and `EnvelopeCrossSlotRelation` from [`crate::declaration`]);
//!     - `ChannelRoleMismatch { member: EnvelopeIdentifier, expected_role: EnvelopeChannelRole, received_role: EnvelopeChannelRole }` and `OperationMismatch { expected_operation: EnvelopeOperation, received_operation: EnvelopeOperation }` (over `EnvelopeIdentifier`, `EnvelopeChannelRole`, and `EnvelopeOperation` from [`crate::declaration`]);
//!     - `DisallowedCredentialForm { member: EnvelopeIdentifier, credential_form: CredentialForm }` (over `CredentialForm` from [`protocol_products::credential_forms`]), `DisallowedPairwiseKemId { member: EnvelopeIdentifier, hpke_kem_id: PairwiseHpkeKemId }` (over `PairwiseHpkeKemId` from [`crate::declaration`]), `DisallowedWrapCommitMode { member: EnvelopeIdentifier, commit_mode: SingleUseCommitMode, wrap_coins_scope: SingleUseScope }` (over `SingleUseCommitMode` and `SingleUseScope` from [`boundary_wrappers::single_use_wrapper`]), and `UnsupportedKeyOnlyResume { operation: EnvelopeOperation }`.
//!   - `EnvelopeRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), exposing `const fn kind(&self) -> EnvelopeRefusalKind` across the closed six-variant family refusal schema:
//!     - `ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason }`;
//!     - `UnselectedIdentifier { identifier: EnvelopeIdentifier }` (over `EnvelopeIdentifier` from [`crate::declaration`]);
//!     - `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` (carrying the additive-versioned data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`] with zero stored errors, error codes, or reconstructed member errors);
//!     - `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//! - Opaque member-source cause, move-only single-use recovery bundle, validated `EnvelopeError`, and recovery-preserving construction failure types:
//!   - `OpaqueEnvelopeMemberSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`, named in `interface.rs` so no signature carries an inline trait-object generic) and `EnvelopeErrorCause` (`MemberSource(OpaqueEnvelopeMemberSource)` and `RefusalDetail(EnvelopeRefusalDetail)`, `Debug`, `Display`, outer `PartialEq` and `Eq`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles so `envelope-port` remains independent of `concrete-envelope-*` packages while preserving thread-safe unique ownership):
//!     - Exposes `from_member_error<E: std::error::Error + Send + Sync + 'static>(member_error: E) -> Self`, `const fn cause_kind(&self) -> EnvelopeCauseKind`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn refusal_detail(&self) -> Option<&EnvelopeRefusalDetail>`, and `const fn refusal_kind(&self) -> Option<EnvelopeRefusalKind>`.
//!   - `EnvelopeUnconsumedSingleUseInputs` (`{ pub wrap_coins: Option<WrapCoinsProduct> }` over move-only `WrapCoinsProduct` from [`protocol_products::envelope_and_pop_forms`], omitting `Clone` and `Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, corresponding to `EnvelopeInputSlot::WrapCoins` as the sole single-use input slot declared in [`crate::declaration`]):
//!     - Exposes `const fn empty() -> Self`, `const fn from_wrap_coins(wrap_coins: WrapCoinsProduct) -> Self`, `const fn has_any(&self) -> bool`, `wrap_coins_form(&self) -> Option<WrapCoinsFormDescriptor>`, and consuming `into_wrap_coins(self) -> Option<WrapCoinsProduct>`, plus form-descriptor-only `Debug` and `Display` and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` delegating to `WrapCoinsProduct`'s constant-time equality over form descriptor and secret content.
//!   - `EnvelopeErrorConstructorParams` (`{ pub disposition: EnvelopeDisposition, pub cause: EnvelopeErrorCause, pub unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs }`), `EnvelopeErrorParts` (`{ pub disposition: EnvelopeDisposition, pub cause: EnvelopeErrorCause, pub unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs }`, `Debug`, outer `PartialEq` and `Eq`, `Send + Sync + 'static`), and `EnvelopeError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, private validated fields, constructed exclusively through `EnvelopeError::try_new(params: EnvelopeErrorConstructorParams) -> EnvelopeErrorTryNewReturn` where `EnvelopeErrorTryNewReturn = Result<EnvelopeError, EnvelopeErrorConstructionError>`, with no other producer):
//!     - Outer `PartialEq` and `Eq` on `EnvelopeError`, `EnvelopeErrorParts`, and `EnvelopeErrorConstructionError` compare `disposition` (or `reason`), outer `cause` (matching `MemberSource` arm presence without comparing opaque sources, and comparing `RefusalDetail` by value), and `unconsumed_wrap_coins_form()` (`Option<WrapCoinsFormDescriptor>`) without reading private secret bytes, so production concrete member errors carrying `EnvelopeError` as an inner-family error implement equality unconditionally without comparing secret bytes in production or altering `PartialEq` behavior across Cargo feature sets, while tests assert outer error equality, downcast opaque member sources by reference, and extract `WrapCoinsProduct` by move for test-configuration constant-time content equality.
//!     - Exposes `const fn disposition(&self) -> EnvelopeDisposition`, `const fn cause(&self) -> &EnvelopeErrorCause`, `const fn cause_kind(&self) -> EnvelopeCauseKind`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn refusal_detail(&self) -> Option<&EnvelopeRefusalDetail>`, `const fn refusal_kind(&self) -> Option<EnvelopeRefusalKind>`, `const fn has_unconsumed_single_use_inputs(&self) -> bool`, `unconsumed_wrap_coins_form(&self) -> Option<WrapCoinsFormDescriptor>`, and consuming extractors `into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs`, `into_unconsumed_wrap_coins(self) -> Option<WrapCoinsProduct>`, and `into_parts(self) -> EnvelopeErrorParts`.
//!     - Implements form-descriptor-only `Debug` and `Display` alongside `std::error::Error` (`source(&self)` returning `Some(source.as_ref())` on `MemberSource` and `None` on `RefusalDetail`).
//!   - `EnvelopeErrorValidationFailure` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes):
//!     - `UnknownIdentifierName { domain: EnvelopeErrorDomain, unrecognized_name: String }` and `UnknownWireCode { domain: EnvelopeErrorDomain, wire_code: u8 }`;
//!     - `UnconsumedSingleUseDisallowedForDisposition { disposition: EnvelopeDisposition, wrap_coins_form: WrapCoinsFormDescriptor }` and `UnconsumedSingleUseDisallowedOnReplayedFailure { disposition: EnvelopeDisposition, wrap_coins_form: WrapCoinsFormDescriptor }`;
//!     - `ReplayedFailureRequiresObservedSettlement { actual_kind: SettlementOutcomeKind }` (over `SettlementOutcomeKind` from [`boundary_wrappers::idempotency_primitives`], refusing committed `OutputProducts` records inside `ReplayedFailure`) and `SlotFormDomainMismatch { expected_slot: EnvelopeInputSlot, received_form_kind: EnvelopeSlotFormKind }`.
//!   - `EnvelopeErrorConstructionError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, private `reason: EnvelopeErrorValidationFailure` and `unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs` so a rejected `EnvelopeError::try_new` call never silently drops an unconsumed `WrapCoinsProduct`), exposing `const fn reason(&self) -> &EnvelopeErrorValidationFailure`, `const fn has_unconsumed_single_use_inputs(&self) -> bool`, `unconsumed_wrap_coins_form(&self) -> Option<WrapCoinsFormDescriptor>`, `into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs`, and `into_unconsumed_wrap_coins(self) -> Option<WrapCoinsProduct>`, plus form-descriptor-only `Debug`/`Display`, outer `PartialEq`/`Eq`, and `std::error::Error` (`source` returning `Some(&self.reason)`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Deterministic sample member error `SampleEnvelopeMemberError` (`{ pub member: EnvelopeIdentifier, pub operation: EnvelopeOperation }`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) with `SampleEnvelopeMemberErrorOverrides` and `build_sample_envelope_member_error`.
//!   - Owned-object `*Overrides` and `build_*` builders for `EnvelopeUnconsumedSingleUseInputs` (`EnvelopeUnconsumedSingleUseInputsOverrides`, `build_envelope_unconsumed_single_use_inputs`, and `build_populated_envelope_unconsumed_single_use_inputs` composing `build_wrap_coins_product` from [`protocol_products::envelope_and_pop_forms`]), `EnvelopeErrorConstructorParams` (`EnvelopeErrorConstructorParamsOverrides`, `build_envelope_error_constructor_params`), real validated `EnvelopeError` (`build_envelope_error`), `EnvelopeErrorParts` (`EnvelopeErrorPartsOverrides`, `build_envelope_error_parts`), and `EnvelopeErrorConstructionError` (`EnvelopeErrorConstructionErrorOverrides`, `build_envelope_error_construction_error`).
//!
//! Branches (`name` across `EnvelopeErrorDomain`, `EnvelopeDisposition`, `EnvelopeCauseKind`, `EnvelopeRefusalKind`, and `EnvelopeSlotFormKind`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `EnvelopeErrorDomain`, `EnvelopeDisposition`, `EnvelopeCauseKind`, `EnvelopeRefusalKind`, or `EnvelopeSlotFormKind` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, and `"ambiguous_in_flight_failure"` on `EnvelopeDisposition`). Dependency: none. Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` across `EnvelopeErrorDomain`, `EnvelopeDisposition`, `EnvelopeCauseKind`, `EnvelopeRefusalKind`, and `EnvelopeSlotFormKind`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice. Decision: total spelling scan over `ALL` locates the unique closed variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice (including empty strings and unrecognized spellings). Decision: spelling scan exhausts `ALL` without a match and fails closed. Dependency: `<Identifier>::name`. Outcome: returns `Err(EnvelopeErrorValidationFailure::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` across `EnvelopeErrorDomain`, `EnvelopeDisposition`, `EnvelopeCauseKind`, `EnvelopeRefusalKind`, and `EnvelopeSlotFormKind`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of `EnvelopeErrorDomain`, `EnvelopeDisposition`, `EnvelopeCauseKind`, `EnvelopeRefusalKind`, or `EnvelopeSlotFormKind` is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8..=5_u8` on `EnvelopeErrorDomain`, `1_u8..=4_u8` on `EnvelopeDisposition`, `1_u8..=2_u8` on `EnvelopeCauseKind`, `1_u8..=6_u8` on `EnvelopeRefusalKind`, and `1_u8..=14_u8` on `EnvelopeSlotFormKind`). Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` wire code of a variant in the target identifier's `ALL` slice. Decision: exhaustive `match` maps `wire_code` to its owning closed variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: wire-code check fails closed at the boundary. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(EnvelopeErrorValidationFailure::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`EnvelopeDisposition::admits_unconsumed_single_use_recovery`):
//! - `BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY`: Condition: `self` is `EnvelopeDisposition::ValueRefusal` or `EnvelopeDisposition::PreEffectFailure`. Decision: exhaustive `match` classifies pre-effect payload refusals and pre-custody failures as eligible to return unconsumed move-only `WrapCoinsProduct` inputs by move (`CR-04`, `IW-05`). Dependency: none. Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY`: Condition: `self` is `EnvelopeDisposition::SettledPostEffectFailure` or `EnvelopeDisposition::AmbiguousInFlightFailure`. Decision: exhaustive `match` classifies settled post-effect and unsettled in-flight failures as ineligible to carry unconsumed single-use inputs because single-use custody has already committed or entered in-flight store custody. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`EnvelopeSlotFormDescriptor::kind`, `EnvelopeSlotFormDescriptor::admits_input_slot`, and `std::fmt::Display` for `EnvelopeSlotFormDescriptor`):
//! - `BRANCH-SLOT-FORM-KIND-AND-DISPLAY`: Condition: any closed `EnvelopeSlotFormDescriptor` variant (`Secret`..=`WrapCoins`) is queried via `kind(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps the variant to its matching `EnvelopeSlotFormKind` and formats `<kind.name()>=<descriptor>` delegating to `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::fmt` or `SingleUseCommitMode::name` from [`boundary_wrappers::single_use_wrapper`], or `name()` on the closed form descriptor from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], or [`protocol_products::envelope_and_pop_forms`].
//!   Dependency: `EnvelopeSlotFormKind::name`, `SecretFormDescriptor::fmt`, `SingleUseFormDescriptor::fmt`, `SingleUseCommitMode::name`, `name()` on upstream protocol-product form descriptors, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `kind` returns the matching `EnvelopeSlotFormKind`, and `fmt` writes the secret-free canonical descriptor summary and returns `std::fmt::Result`.
//! - `BRANCH-SLOT-FORM-ADMITS-INPUT-SLOT`:
//!   Condition: `self.admits_input_slot(slot)` is evaluated where `(slot, self.kind())` is `(KeyGenerationSeed | PairwiseSecretsPayload, Secret)`, `(CompatibilitySuite, CompatibilitySuiteId)`, `(RecipientPrincipal, PrincipalId)`, `(SignerKeyCommitment, HandshakeKeyCommitment)`, `(RootPqAnchor | ReaderPqAnchor, PqKeyCommitment)`, `(RecipientPublicKey, EnvelopePublicKey)`, `(RecipientSecretKey, EnvelopeSecretKey)`, `(PopStatement, PopStatement)`, `(ParameterSetDigest, ParameterSetDigest)`, `(CredentialPayload, CredentialProduct)`, `(WrapCoins, WrapCoins | SingleUse | CommitMode)`, or `(WrappedEnvelope, EnvelopeProduct)`.
//!   Decision: exhaustive `match` over `EnvelopeInputSlot` from [`crate::declaration`] confirms that the descriptor domain matches the input slot's wrapper domain.
//!   Dependency: `EnvelopeSlotFormDescriptor::kind`.
//!   Outcome: returns `true`.
//! - `BRANCH-SLOT-FORM-REFUSES-MISMATCHED-INPUT-SLOT`: Condition: `self.admits_input_slot(slot)` is evaluated on any `(EnvelopeInputSlot, EnvelopeSlotFormDescriptor)` pair outside that input slot's declared descriptor domain. Decision: exhaustive `match` over `EnvelopeInputSlot` rejects cross-domain descriptor attribution. Dependency: `EnvelopeSlotFormDescriptor::kind`. Outcome: returns `false`.
//!
//! Branches (`EnvelopeReceiptRefusalReason` projections and `std::fmt::Display` for `EnvelopeReceiptRefusalReason`):
//! - `BRANCH-RECEIPT-REASON-SLOT-MISMATCH`: Condition: `self` is `EnvelopeReceiptRefusalReason::SlotFormMismatch { expected_slot, received_form, violated_relation }`.
//!   Decision: exhaustive `match` projects `Some(expected_slot)`, `Some(received_form)`, and `violated_relation`, and formats `Display` through `EnvelopeInputSlot::name`, `EnvelopeSlotFormDescriptor::fmt`, and optional `EnvelopeCrossSlotRelation::name`.
//!   Dependency: `EnvelopeInputSlot::name` and `EnvelopeCrossSlotRelation::name` from [`crate::declaration`], `EnvelopeSlotFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `Some(expected_slot)`, `Some(received_form)`, `violated_relation`, or `std::fmt::Result`.
//! - `BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION`: Condition: `self` is `ChannelRoleMismatch`, `OperationMismatch`, `DisallowedCredentialForm`, `DisallowedPairwiseKemId`, `DisallowedWrapCommitMode`, or `UnsupportedKeyOnlyResume`.
//!   Decision: exhaustive `match` projects `None` for slot-specific `expected_slot`, `received_form`, and `violated_relation`, and formats `Display` exclusively through `name()` on `EnvelopeIdentifier`, `EnvelopeChannelRole`, `EnvelopeOperation`, and `PairwiseHpkeKemId` from [`crate::declaration`], `CredentialForm::name` from [`protocol_products::credential_forms`], and `SingleUseCommitMode::name` / `SingleUseScope::name` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: `name()` on closed identifiers from [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::credential_forms`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `None` for slot projections or writes the canonical identifier-based `Display` summary and returns `std::fmt::Result`.
//!
//! Branches (`EnvelopeRefusalDetail::kind` and `std::fmt::Display` for `EnvelopeRefusalDetail`):
//! - `BRANCH-REFUSAL-DETAIL-KIND-AND-DISPLAY`: Condition: `self` is any of the six closed `EnvelopeRefusalDetail` variants (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`).
//!   Decision: exhaustive `match` maps each variant to its `EnvelopeRefusalKind` and formats `Display` using `EnvelopeRefusalKind::name`, `EnvelopeReceiptRefusalReason::fmt`, `EnvelopeIdentifier::name` from [`crate::declaration`], or `SettlementOutcomeEnvelope` metadata (`record_version().name()`, `outcome_kind().name()`, `fencing_token()`, `settled_at_unix_millis()`) from [`boundary_wrappers::idempotency_primitives`] without emitting raw payload bytes.
//!   Dependency: `EnvelopeRefusalKind::name`, `EnvelopeReceiptRefusalReason::fmt`, `EnvelopeIdentifier::name`, `SettlementOutcomeEnvelope` metadata accessors from [`boundary_wrappers::idempotency_primitives`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `kind` returns the matching `EnvelopeRefusalKind`, and `fmt` writes the secret-free diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`EnvelopeErrorCause` constructors, projections, downcasting, outer `PartialEq`, and `std::fmt::Display`):
//! - `BRANCH-CAUSE-MEMBER-SOURCE`: Condition: a concrete's typed member error is boxed via `EnvelopeErrorCause::from_member_error(member_error)` or an `EnvelopeErrorCause::MemberSource(source)` is queried via `cause_kind`, `member_source`, `refusal_detail`, `refusal_kind`, or `std::fmt::Display`.
//!   Decision: `from_member_error` wraps `member_error` unchanged in `Box::new` as `OpaqueEnvelopeMemberSource` with zero `Arc`/`Rc` reference sharing; projections return `EnvelopeCauseKind::MemberSource`, `Some(source.as_ref())`, and `None` for refusal-detail accessors; and `Display::fmt` formats `EnvelopeCauseKind::MemberSource.name()` ahead of `source`'s `Display` output.
//!   Dependency: `EnvelopeCauseKind::name`, `std::fmt::Display::fmt` on the boxed member error, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: constructs `EnvelopeErrorCause::MemberSource` or returns `EnvelopeCauseKind::MemberSource`, `Some(&(dyn std::error::Error + Send + Sync + 'static))`, `None`, or `std::fmt::Result`.
//! - `BRANCH-CAUSE-FAMILY-REFUSAL`: Condition: `self` is `EnvelopeErrorCause::RefusalDetail(detail)` queried via `cause_kind`, `member_source`, `refusal_detail`, `refusal_kind`, or `std::fmt::Display`.
//!   Decision: projections return `EnvelopeCauseKind::FamilyRefusal`, `None` for `member_source`, `Some(detail)`, and `Some(detail.kind())`; `Display::fmt` delegates directly to `EnvelopeRefusalDetail::fmt`.
//!   Dependency: `EnvelopeRefusalDetail::kind` and `EnvelopeRefusalDetail::fmt`.
//!   Outcome: returns `EnvelopeCauseKind::FamilyRefusal`, `None`, `Some(&EnvelopeRefusalDetail)`, `Some(EnvelopeRefusalKind)`, or `std::fmt::Result`.
//! - `BRANCH-CAUSE-DOWNCAST-MATCH`: Condition: `self` is `EnvelopeErrorCause::MemberSource(source)` and the requested concrete member error type `E: std::error::Error + 'static` matches the runtime type inside `source`.
//!   Decision: delegates reference type recovery to `<(dyn std::error::Error + 'static)>::downcast_ref::<E>` on `source.as_ref()` without cloning or consuming `self`.
//!   Dependency: `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: returns `Some(&E)` borrowing the concrete's intact member error.
//! - `BRANCH-CAUSE-DOWNCAST-MISMATCH-OR-REFUSAL`: Condition: `self` is `EnvelopeErrorCause::MemberSource(source)` holding a different concrete error type than `E`, or `self` is `EnvelopeErrorCause::RefusalDetail(_)`.
//!   Decision: `downcast_ref::<E>` returns `None` when `E` does not match, and `RefusalDetail` carries no live member error.
//!   Dependency: `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-CAUSE-OUTER-EQUALITY`: Condition: two `EnvelopeErrorCause` values are compared via `PartialEq::eq`.
//!   Decision: exhaustive pair `match` returns `true` when both arms are `MemberSource(_)` (excluding opaque member sources from outer equality), delegates to `EnvelopeRefusalDetail::eq` when both arms are `RefusalDetail`, and returns `false` when the arms differ.
//!   Dependency: `EnvelopeRefusalDetail::eq`.
//!   Outcome: returns `true` or `false`.
//!
//! Branches (`EnvelopeUnconsumedSingleUseInputs` helpers, formatting, and `#[cfg(any(test, feature = "test-support"))]` constant-time equality):
//! - `BRANCH-UNCONSUMED-INPUTS-INSPECT-AND-EXTRACT`: Condition: `EnvelopeUnconsumedSingleUseInputs` is constructed via `empty()` or `from_wrap_coins(wrap_coins)`, inspected via `has_any(&self)` or `wrap_coins_form(&self)`, formatted via `Debug`/`Display`, or consumed via `into_wrap_coins(self)`.
//!   Decision: holds `wrap_coins: Option<WrapCoinsProduct>` by move without `Clone` or `Copy`, reads `WrapCoinsProduct::form_descriptor` from [`protocol_products::envelope_and_pop_forms`] for non-consuming presence/descriptor checks and form-descriptor-only `Debug`/`Display` output, and moves `Option<WrapCoinsProduct>` out on `into_wrap_coins(self)` without exposing private secret bytes (`CR-04`, `IW-05`).
//!   Dependency: `WrapCoinsProduct::form_descriptor`, `WrapCoinsFormDescriptor::name` from [`protocol_products::envelope_and_pop_forms`], and `std::fmt::Formatter`.
//!   Outcome: returns `EnvelopeUnconsumedSingleUseInputs`, `bool`, `Option<WrapCoinsFormDescriptor>`, `Option<WrapCoinsProduct>`, or `std::fmt::Result`.
//! - `BRANCH-UNCONSUMED-INPUTS-TEST-EQUALITY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `EnvelopeUnconsumedSingleUseInputs` bundles are compared via `PartialEq::eq`.
//!   Decision: compares `self.wrap_coins == other.wrap_coins` using `WrapCoinsProduct`'s test-configuration constant-time equality over form descriptor and secret content.
//!   Dependency: `WrapCoinsProduct::eq` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `true` when both hold `None` or both hold `Some` with matching form descriptor and content, and `false` otherwise.
//!
//! Branches (`EnvelopeError::try_new`):
//! - `BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-SINGLE-USE`: Condition: `!params.disposition.admits_unconsumed_single_use_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) and `params.unconsumed_single_use_inputs.wrap_coins_form()` is `Some(wrap_coins_form)`.
//!   Decision: refuses carrying unconsumed single-use `WrapCoinsProduct` on post-effect or ambiguous in-flight failures while returning `params.unconsumed_single_use_inputs` unconsumed inside `EnvelopeErrorConstructionError`.
//!   Dependency: `EnvelopeDisposition::admits_unconsumed_single_use_recovery` and `EnvelopeUnconsumedSingleUseInputs::wrap_coins_form`.
//!   Outcome: returns `Err(EnvelopeErrorConstructionError)` with `reason == EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedForDisposition { disposition: params.disposition, wrap_coins_form }` and `params.unconsumed_single_use_inputs` preserved by move.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-FORBIDS-SINGLE-USE`: Condition: `params.disposition.admits_unconsumed_single_use_recovery()`, `params.cause` is `EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReplayedFailure { .. })`, and `params.unconsumed_single_use_inputs.wrap_coins_form()` is `Some(wrap_coins_form)`.
//!   Decision: enforces that `ReplayedFailure` yields zero single-use wrappers because any unconsumed input returned on the initial refusal, preserving `params.unconsumed_single_use_inputs` inside `EnvelopeErrorConstructionError`.
//!   Dependency: `EnvelopeDisposition::admits_unconsumed_single_use_recovery` and `EnvelopeUnconsumedSingleUseInputs::wrap_coins_form`.
//!   Outcome: returns `Err(EnvelopeErrorConstructionError)` with `reason == EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedOnReplayedFailure { disposition: params.disposition, wrap_coins_form }` and `params.unconsumed_single_use_inputs` preserved by move.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-OUTPUT-RECORD`: Condition: single-use disposition rules hold, and `params.cause` is `EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReplayedFailure { outcome })` with `outcome.outcome_kind() != SettlementOutcomeKind::ObservedServiceSettlement` (`SettlementOutcomeKind::OutputProducts`).
//!   Decision: refuses constructing `ReplayedFailure` around a committed `OutputProducts` record from [`boundary_wrappers::idempotency_primitives`] so committed output settlements are never surfaced as replayed failures.
//!   Dependency: `SettlementOutcomeEnvelope::outcome_kind` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(EnvelopeErrorConstructionError)` with `reason == EnvelopeErrorValidationFailure::ReplayedFailureRequiresObservedSettlement { actual_kind: outcome.outcome_kind() }` and `params.unconsumed_single_use_inputs` preserved by move.
//! - `BRANCH-ERROR-TRY-NEW-SLOT-FORM-DOMAIN-MISMATCH`: Condition: single-use and outcome-record checks pass, and `params.cause` is `EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason::SlotFormMismatch { expected_slot, received_form, .. } })` where `!received_form.admits_input_slot(expected_slot)`.
//!   Decision: rejects cross-domain `(expected_slot, received_form)` receipt-refusal attribution while returning any `params.unconsumed_single_use_inputs` unconsumed inside `EnvelopeErrorConstructionError`.
//!   Dependency: `EnvelopeSlotFormDescriptor::admits_input_slot` and `EnvelopeSlotFormDescriptor::kind`.
//!   Outcome: returns `Err(EnvelopeErrorConstructionError)` with `reason == EnvelopeErrorValidationFailure::SlotFormDomainMismatch { expected_slot, received_form_kind: received_form.kind() }` and `params.unconsumed_single_use_inputs` preserved by move.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: `params.unconsumed_single_use_inputs` is empty or `params.disposition` is `ValueRefusal` / `PreEffectFailure` on a non-`ReplayedFailure` cause, any `ReplayedFailure` outcome carries `SettlementOutcomeKind::ObservedServiceSettlement`, and any `SlotFormMismatch` satisfies `received_form.admits_input_slot(expected_slot)`.
//!   Decision: encapsulates `disposition`, `cause`, and move-only `unconsumed_single_use_inputs` in private `EnvelopeError` fields with unique ownership and zero secret-byte exposure (`CR-04`, `IW-05`).
//!   Dependency: `EnvelopeDisposition::admits_unconsumed_single_use_recovery`, `SettlementOutcomeEnvelope::outcome_kind`, and `EnvelopeSlotFormDescriptor::admits_input_slot`.
//!   Outcome: returns `Ok(EnvelopeError)`.
//!
//! Branches (`EnvelopeError` accessors, downcasting, and consuming single-use extractors):
//! - `BRANCH-ERROR-INSPECT-AND-DOWNCAST`: Condition: a validated `EnvelopeError` is borrowed via `disposition`, `cause`, `cause_kind`, `member_source`, `downcast_member_source_ref::<E>()`, `refusal_detail`, `refusal_kind`, `has_unconsumed_single_use_inputs`, or `unconsumed_wrap_coins_form`.
//!   Decision: returns `self.disposition` by copy, delegates cause inspection and reference downcasting to `EnvelopeErrorCause`, and delegates single-use presence and `WrapCoinsFormDescriptor` inspection to `EnvelopeUnconsumedSingleUseInputs` without consuming `self` or reading private secret bytes.
//!   Dependency: `EnvelopeErrorCause` projections/downcasting and `EnvelopeUnconsumedSingleUseInputs` projections.
//!   Outcome: returns the exact `EnvelopeDisposition`, `&EnvelopeErrorCause`, `EnvelopeCauseKind`, `Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `Option<&E>`, `Option<&EnvelopeRefusalDetail>`, `Option<EnvelopeRefusalKind>`, `bool`, or `Option<WrapCoinsFormDescriptor>`.
//! - `BRANCH-ERROR-RECOVER-SINGLE-USE-AND-PARTS`: Condition: a validated `EnvelopeError` is consumed by value via `into_unconsumed_single_use_inputs(self)`, `into_unconsumed_wrap_coins(self)`, or `into_parts(self)`.
//!   Decision: moves `unconsumed_single_use_inputs` (or `Option<WrapCoinsProduct>`, or `EnvelopeErrorParts { disposition, cause, unconsumed_single_use_inputs }`) out by value so pre-effect `ValueRefusal` and `PreEffectFailure` callers recover unconsumed `WrapCoinsProduct` (`CR-04` recipient wrap coins and `IW-05` `Q17g` hedged coin `m`) unchanged without cloning (`CR-04`, `IW-05`).
//!   Dependency: `EnvelopeUnconsumedSingleUseInputs::into_wrap_coins`.
//!   Outcome: returns `EnvelopeUnconsumedSingleUseInputs`, `Option<WrapCoinsProduct>`, or `EnvelopeErrorParts` by move.
//!
//! Branches (`EnvelopeError` and `EnvelopeErrorParts` outer `PartialEq`, `std::fmt::Debug`, `std::fmt::Display`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `EnvelopeError` values or two `EnvelopeErrorParts` values are compared via `PartialEq::eq`.
//!   Decision: compares `self.disposition == other.disposition`, `self.cause == other.cause` (matching `MemberSource` arm presence without comparing opaque sources, and comparing `RefusalDetail` by value), and `self.unconsumed_wrap_coins_form() == other.unconsumed_wrap_coins_form()` without reading private secret bytes.
//!   Dependency: `EnvelopeErrorCause::eq` and `EnvelopeUnconsumedSingleUseInputs::wrap_coins_form`.
//!   Outcome: returns `true` when disposition, outer cause, and unconsumed single-use form descriptor match, and `false` otherwise.
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `EnvelopeError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: `Debug` renders `disposition`, `cause`, and `unconsumed_wrap_coins_form` via `debug_struct` without exposing private secret bytes; `Display` renders canonical `self.disposition.name()`, `EnvelopeErrorCause::fmt`, and optional `WrapCoinsFormDescriptor::name` so direct workspace instrumentation records identifiers and form descriptors with zero secret leakage (`CR-04`, `IW-05`).
//!   Dependency: `EnvelopeDisposition::name`, `EnvelopeErrorCause::fmt`, `WrapCoinsFormDescriptor::name` from [`protocol_products::envelope_and_pop_forms`], and `std::fmt::Formatter`.
//!   Outcome: writes secret-free `Debug` or `Display` output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-MEMBER`: Condition: `std::error::Error::source(&self)` is called when `self.cause` is `EnvelopeErrorCause::MemberSource(source)`.
//!   Decision: exposes `Some(source.as_ref())` as `&'a (dyn std::error::Error + 'static)` so callers naming the concrete's member error type recover it by reference via standard error-trait downcasting.
//!   Dependency: none.
//!   Outcome: returns `Some(source.as_ref())`.
//! - `BRANCH-ERROR-STD-SOURCE-NONE-ON-FAMILY-REFUSAL`: Condition: `std::error::Error::source(&self)` is called when `self.cause` is `EnvelopeErrorCause::RefusalDetail(_)`.
//!   Decision: returns `None` because family-level refusal details (including `ReplayedFailure` data-only `SettlementOutcomeEnvelope` records) hold no live member error and never reconstruct one.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`EnvelopeErrorValidationFailure` and `EnvelopeErrorConstructionError` accessors, outer `PartialEq`, `Debug`, `Display`, and `std::error::Error::source`):
//! - `BRANCH-VALIDATION-AND-CONSTRUCTION-ERROR-SURFACE`: Condition: `EnvelopeErrorValidationFailure` or `EnvelopeErrorConstructionError` is formatted via `Debug`/`Display`, queried via `std::error::Error::source` or `reason`, compared via `PartialEq::eq`, or consumed to recover unconsumed single-use inputs.
//!   Decision: `EnvelopeErrorValidationFailure` formats canonical identifier spellings via `name()` and returns `None` from `Error::source`; `EnvelopeErrorConstructionError` borrows `&self.reason` from `reason()` and `Some(&self.reason)` from `Error::source`, compares `(self.reason == other.reason) && (self.unconsumed_wrap_coins_form() == other.unconsumed_wrap_coins_form())`, formats only `WrapCoinsFormDescriptor` in `Debug`/`Display`, and returns `EnvelopeUnconsumedSingleUseInputs` or `Option<WrapCoinsProduct>` by move.
//!   Dependency: `name()` on closed identifiers, `EnvelopeUnconsumedSingleUseInputs` helpers, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostics, returns `None` or `Some(&EnvelopeErrorValidationFailure)` from `Error::source`, returns `bool` on equality, or returns unconsumed single-use inputs by move.
//!
//! Branches (canonical closed-set ordering across `EnvelopeErrorDomain`, `EnvelopeDisposition`, `EnvelopeCauseKind`, `EnvelopeRefusalKind`, `EnvelopeSlotFormKind`, and `EnvelopeSlotFormDescriptor`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `EnvelopeErrorDomain`, `EnvelopeDisposition`, `EnvelopeCauseKind`, `EnvelopeRefusalKind`, `EnvelopeSlotFormKind`, or `EnvelopeSlotFormDescriptor` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration and `wire_code` order matching its `ALL` slice (or variant and inner descriptor order on `EnvelopeSlotFormDescriptor`).
//!   Dependency: none.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod cause_and_error;
mod descriptors_and_refusal;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cause_and_single_use;
#[cfg(test)]
mod test_descriptors_and_refusals;
#[cfg(test)]
mod test_envelope_error;
#[cfg(test)]
mod test_error_diagnostics_and_surface;

pub use self::interface::{
    EnvelopeCauseKind, EnvelopeCauseKindAdmissionReturn, EnvelopeDisposition,
    EnvelopeDispositionAdmissionReturn, EnvelopeError, EnvelopeErrorCause,
    EnvelopeErrorConstructionError, EnvelopeErrorConstructorParams, EnvelopeErrorDomain,
    EnvelopeErrorDomainAdmissionReturn, EnvelopeErrorParts, EnvelopeErrorTryNewReturn,
    EnvelopeErrorValidationFailure, EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail,
    EnvelopeRefusalKind, EnvelopeRefusalKindAdmissionReturn, EnvelopeSlotFormDescriptor,
    EnvelopeSlotFormKind, EnvelopeSlotFormKindAdmissionReturn, EnvelopeUnconsumedSingleUseInputs,
    OpaqueEnvelopeMemberSource,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EnvelopeErrorConstructionErrorOverrides, EnvelopeErrorConstructorParamsOverrides,
    EnvelopeErrorPartsOverrides, EnvelopeUnconsumedSingleUseInputsOverrides,
    SampleEnvelopeMemberError, SampleEnvelopeMemberErrorOverrides, build_envelope_error,
    build_envelope_error_construction_error, build_envelope_error_constructor_params,
    build_envelope_error_parts, build_envelope_unconsumed_single_use_inputs,
    build_populated_envelope_unconsumed_single_use_inputs, build_sample_envelope_member_error,
};
