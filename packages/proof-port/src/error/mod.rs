//! Concrete-independent delivery-proof failure dispositions, family refusal details, and single-use witness-recovering error types over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::delivery_statements`].
//!
//! This family-port error folder sits directly above [`crate::declaration`] inside `proof-port` with zero concrete, vendor, or algebraic-capability dependencies and zero process-boundary coupling.
//! It owns the single family error surface shared across `lnp22_ve_cat5`, `lnp22_ve_cat3`, `dual_lnp22_schnorr_bls12_381`, `schnorr_bls12_381_arkworks`, `schnorr_bls12_381_halo2curves`, `schnorr_bn254_arkworks`, and `schnorr_bn254_halo2curves`, pairing concrete-independent `DeliveryProofDisposition` failure classifications and typed stage context with either uniquely owned opaque member error sources (`Box<dyn std::error::Error + Send + Sync + 'static>`) or closed `DeliveryProofRefusalDetail` causes while returning unconsumed move-only single-use witness, credential, wrap-coins, and boundary single-use wrapper inputs by move on pre-effect refusal.
//!
//! Requirements:
//! - `CR-09`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero concrete or vendor error coupling):
//! - Concrete-independent failure dispositions (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), declaring `ALL` in strictly ascending `Ord` declaration order and total lowercase snake-case `const fn name(self) -> &'static str`, with zero wire or outcome-record error codes so durable outcome records never store or reconstruct errors:
//!   - `DeliveryProofDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, `ALL: [Self; 4]`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), exposing `const fn preserves_unconsumed_single_use_inputs(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`; `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`) and `const fn is_post_custody_or_effect(self) -> bool` (`false` on `ValueRefusal` and `PreEffectFailure`; `true` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
//!   - `DeliveryProofPreEffectDisposition` (`ValueRefusal`, `PreEffectFailure`, `ALL: [Self; 2]`, spellings `"value_refusal"`, `"pre_effect_failure"`), typing pre-effect failure construction where unconsumed single-use inputs remain recoverable by move and exposing `const fn name(self) -> &'static str` and `const fn to_disposition(self) -> DeliveryProofDisposition`.
//! - Closed slot-form, refusal-detail, and stage-context types:
//!   - `DeliveryProofSlotFormDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), typing expected and observed slot form descriptors:
//!     - Protocol-product form variants: `ParameterSet(ParameterSetFormDescriptor)`, `ReissueWitness(ReissueWitnessFormDescriptor)`, and `SingleUseCredential(CredentialProductFormDescriptor)` from [`protocol_products::credential_forms`], `WrapCoins(WrapCoinsFormDescriptor)` and `AuthorEnvelopeSecretKey(EnvelopeSecretKeyFormDescriptor)` from [`protocol_products::envelope_and_pop_forms`], and `DeliveryStatement(DeliveryStatementFormDescriptor)` and `DeliveryProof(DeliveryProofFormDescriptor)` from [`protocol_products::delivery_statements`];
//!     - Boundary-wrapper form variants: `SecretEnvelope(SecretFormDescriptor)` from [`boundary_wrappers::secret_wrapper`] and `SingleUseCustody(SingleUseFormDescriptor)` from [`boundary_wrappers::single_use_wrapper`];
//!     - Kind-name projection: `const fn kind_name(self) -> &'static str` (`"parameter_set"`, `"delivery_statement"`, `"reissue_witness"`, `"single_use_credential"`, `"wrap_coins"`, `"author_envelope_secret_key"`, `"delivery_proof"`, `"secret_envelope"`, `"single_use_custody"`).
//!   - `DeliveryProofRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), enumerating family-level refusal causes where no live concrete member error exists:
//!     - `ReceiptFormRefusal { expected_slot: DeliveryProofInputSlot, violated_relation: Option<DeliveryProofCrossSlotRelation>, expected_form: Option<DeliveryProofSlotFormDescriptor>, actual_form: Option<DeliveryProofSlotFormDescriptor> }` over closed slot and cross-slot relation identifiers from [`crate::declaration`];
//!     - `UnselectedIdentifier { identifier: DeliveryProofIdentifier }` over `DeliveryProofIdentifier` from [`crate::declaration`];
//!     - `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` carrying the data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`];
//!     - `LiveLeaseConflict`;
//!     - `KeyPayloadMismatch`;
//!     - `AlreadyClaimedSingleUseOutput`.
//!   - `DeliveryProofErrorContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub member_identifier: Option<DeliveryProofIdentifier>, pub operation: Option<DeliveryProofOperationKind>, pub purpose: Option<DeliveryPurpose>, pub verifier_form: Option<VerifierForm> }`) over closed member/operation identifiers from [`crate::declaration`] and delivery-purpose/verifier-form identifiers from [`protocol_products::delivery_statements`], with `const fn none() -> Self` setting every optional field to `None`.
//! - Move-only single-use input recovery bundle and descriptor summary:
//!   - `DeliveryProofUnconsumedInputDescriptors` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `{ pub witness_form: Option<ReissueWitnessFormDescriptor>, pub credential_form: Option<CredentialProductFormDescriptor>, pub wrap_coins_form: Option<WrapCoinsFormDescriptor>, pub single_use_wrapper_form: Option<SingleUseFormDescriptor> }`).
//!   - `DeliveryProofUnconsumedInputs` (`!Clone`, `!Copy`, `Send + Sync + 'static`, omitting `Default` in production, `{ pub witness: Option<ReissueWitnessProduct>, pub credential: Option<SingleUseCredentialProduct>, pub wrap_coins: Option<WrapCoinsProduct>, pub single_use_wrapper: Option<SingleUseWrapper> }`):
//!     - Exposes `const fn none() -> Self`, `const fn is_empty(&self) -> bool`, `const fn has_unconsumed_inputs(&self) -> bool`, and non-consuming `descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors`.
//!     - Implements form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` (never reading or emitting wrapped secret bytes), plus `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` across all populated single-use slots over form descriptor and secret content.
//! - Uniquely owned opaque-source aliases, closed failure envelope, and thread-safe family error `DeliveryProofError` (zero `Arc` or `Rc` reference sharing, `Send + Sync + 'static`):
//!   - Named opaque-source aliases in `interface.rs`: `DeliveryProofMemberSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`), `DeliveryProofMemberSourceRef<'a>` (`&'a (dyn std::error::Error + Send + Sync + 'static)`), and `DeliveryProofStdErrorRef<'a>` (`&'a (dyn std::error::Error + 'static)`).
//!   - `DeliveryProofFailureEnvelope` (`!Clone`, `!Copy`, `Send + Sync + 'static`), encoding disposition, cause, and pre-effect single-use recovery coupling as one closed sum type:
//!     - Member-source arms: `ValueRefusalWithMember { source: DeliveryProofMemberSource, unconsumed_inputs: DeliveryProofUnconsumedInputs }`, `PreEffectWithMember { source: DeliveryProofMemberSource, unconsumed_inputs: DeliveryProofUnconsumedInputs }`, `SettledPostEffectWithMember { source: DeliveryProofMemberSource }`, and `AmbiguousInFlightWithMember { source: DeliveryProofMemberSource }`.
//!     - Family-refusal arms: `ReceiptForm { expected_slot: DeliveryProofInputSlot, violated_relation: Option<DeliveryProofCrossSlotRelation>, expected_form: Option<DeliveryProofSlotFormDescriptor>, actual_form: Option<DeliveryProofSlotFormDescriptor>, unconsumed_inputs: DeliveryProofUnconsumedInputs }`, `UnselectedMember { disposition: DeliveryProofPreEffectDisposition, identifier: DeliveryProofIdentifier, unconsumed_inputs: DeliveryProofUnconsumedInputs }`, `ReplayedOutcome { disposition: DeliveryProofDisposition, outcome: SettlementOutcomeEnvelope }`, `LeaseConflict { unconsumed_inputs: DeliveryProofUnconsumedInputs }`, `PayloadKeyMismatch { unconsumed_inputs: DeliveryProofUnconsumedInputs }`, and `ClaimedSingleUseOutput`.
//!   - `DeliveryProofErrorConstructorParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `{ pub context: DeliveryProofErrorContext, pub envelope: DeliveryProofFailureEnvelope }`) and `DeliveryProofCauseView<'a>` (`Copy`, `Debug`, enumerating `MemberSource(DeliveryProofMemberSourceRef<'a>)` and `RefusalDetail(&'a DeliveryProofRefusalDetail)`).
//!   - `DeliveryProofError` (`!Clone`, `!Copy`, `PartialEq`, `Eq`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`), keeping `disposition`, `context`, internal cause, and `unconsumed_inputs` private and constructed exclusively via `DeliveryProofError::new(params: DeliveryProofErrorConstructorParams) -> Self`:
//!     - Rationale: `DeliveryProofFailureEnvelope` makes missing causes, dual causes, and unconsumed single-use inputs on `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure` unrepresentable at compile time, keeping `DeliveryProofError` the sole error type declared by `proof-port/error` and allowing concretes and the family call to construct errors infallibly under workspace-denied `unwrap` and `expect`.
//!     - Exposes `const fn disposition(&self) -> DeliveryProofDisposition`, `const fn context(&self) -> DeliveryProofErrorContext`, `cause(&self) -> DeliveryProofCauseView<'_>`, `refusal_detail(&self) -> Option<&DeliveryProofRefusalDetail>`, `member_source(&self) -> Option<DeliveryProofMemberSourceRef<'_>>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `const fn has_unconsumed_inputs(&self) -> bool`, `unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors`, and consuming `into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs`.
//!     - Implements outer `PartialEq` and `Eq` over `(disposition, context, cause_without_opaque_source, unconsumed_input_descriptors)` across all build configurations without comparing opaque member sources or raw secret bytes, delegates `std::error::Error::source` to `Some(source)` on `MemberSource` and `None` on `RefusalDetail`, and renders form-descriptor-only `Debug` and `Display` safe for workspace instrumentation.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Sample opaque member error `DeliveryProofSampleMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) with `DeliveryProofSampleMemberErrorOverrides` and `build_delivery_proof_sample_member_error` for concrete-free opaque-source downcasting tests and builder defaults.
//!   - Owned-object `Overrides` and `build_*` builders: `DeliveryProofErrorContextOverrides`, `build_delivery_proof_error_context`, `DeliveryProofUnconsumedInputDescriptorsOverrides`, `build_delivery_proof_unconsumed_input_descriptors`, `DeliveryProofUnconsumedInputsOverrides`, `build_delivery_proof_unconsumed_inputs`, `DeliveryProofErrorConstructorParamsOverrides`, `build_delivery_proof_error_constructor_params`, `DeliveryProofErrorOverrides`, and `build_delivery_proof_error`.
//!
//! Branches (`DeliveryProofDisposition`, `DeliveryProofPreEffectDisposition`, `DeliveryProofSlotFormDescriptor`, `DeliveryProofErrorContext`, and `DeliveryProofUnconsumedInputDescriptors` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `DeliveryProofDisposition::ALL` and `DeliveryProofPreEffectDisposition::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and `DeliveryProofSlotFormDescriptor`, `DeliveryProofErrorContext`, and `DeliveryProofUnconsumedInputDescriptors` instances are compared across distinct variants and carried closed-descriptor fields.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` declaration order and orders parameterized descriptors and optional-descriptor records deterministically by variant then declared field order. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending total order.
//!
//! Branches (`DeliveryProofDisposition::name`, `DeliveryProofDisposition::preserves_unconsumed_single_use_inputs`, `DeliveryProofDisposition::is_post_custody_or_effect`, `DeliveryProofPreEffectDisposition::name`, and `DeliveryProofPreEffectDisposition::to_disposition`):
//! - `BRANCH-DISPOSITION-SPELLING`: Condition: `self` is any closed `DeliveryProofDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`) or `DeliveryProofPreEffectDisposition` variant (`ValueRefusal` or `PreEffectFailure`) queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`). Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-DISPOSITION-PRE-EFFECT-RECOVERY-POSTURE`: Condition: `self` is `DeliveryProofDisposition::ValueRefusal` or `DeliveryProofDisposition::PreEffectFailure` queried via `preserves_unconsumed_single_use_inputs` or `is_post_custody_or_effect`, or any `DeliveryProofPreEffectDisposition` variant converted via `to_disposition`.
//!   Decision: exhaustive `match` classifies payload, form, and pre-custody failures as preserving unconsumed single-use inputs (`true`) with zero irreversible effect in custody or settled (`false`), and maps `DeliveryProofPreEffectDisposition` onto its matching `DeliveryProofDisposition`. Dependency: none.
//!   Outcome: returns `true` from `preserves_unconsumed_single_use_inputs`, `false` from `is_post_custody_or_effect`, or the matching pre-effect `DeliveryProofDisposition`.
//! - `BRANCH-DISPOSITION-POST-CUSTODY-OR-SETTLED-POSTURE`: Condition: `self` is `DeliveryProofDisposition::SettledPostEffectFailure` or `DeliveryProofDisposition::AmbiguousInFlightFailure` queried via `preserves_unconsumed_single_use_inputs` or `is_post_custody_or_effect`.
//!   Decision: exhaustive `match` classifies settled post-effect and unsettled in-flight failures as post-custody transitions (`true`) holding zero unconsumed single-use wrappers (`false`). Dependency: none.
//!   Outcome: returns `false` from `preserves_unconsumed_single_use_inputs` and `true` from `is_post_custody_or_effect`.
//!
//! Branches (`DeliveryProofSlotFormDescriptor::kind_name` and `DeliveryProofSlotFormDescriptor::fmt` for `std::fmt::Display`):
//! - `BRANCH-SLOT-FORM-DESCRIPTOR-KIND-AND-DISPLAY`: Condition: `self` is any closed `DeliveryProofSlotFormDescriptor` variant (`ParameterSet`, `DeliveryStatement`, `ReissueWitness`, `SingleUseCredential`, `WrapCoins`, `AuthorEnvelopeSecretKey`, `DeliveryProof`, `SecretEnvelope`, or `SingleUseCustody`) queried via `kind_name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case kind spelling and formats `<kind_name>:<inner_descriptor>` delegating to `name()` on product form descriptors from [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::delivery_statements`] or `Display` on `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: `ParameterSetFormDescriptor::name`, `DeliveryStatementFormDescriptor::name`, `ReissueWitnessFormDescriptor::name`, `CredentialProductFormDescriptor::name`, `WrapCoinsFormDescriptor::name`, `EnvelopeSecretKeyFormDescriptor::name`, `DeliveryProofFormDescriptor::name`, `SecretFormDescriptor::fmt`, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the variant's static kind spelling or writes the secret-free slot form-descriptor summary and returns `std::fmt::Result`.
//!
//! Branches (`DeliveryProofErrorContext::none`):
//! - `BRANCH-ERROR-CONTEXT-NONE`: Condition: `DeliveryProofErrorContext::none()` is invoked before member selection or stage resolution.
//!   Decision: constructs an explicit absent context record with `member_identifier: None`, `operation: None`, `purpose: None`, and `verifier_form: None` without using `Default` in production. Dependency: none.
//!   Outcome: returns `DeliveryProofErrorContext` with all optional closed-identifier fields set to `None`.
//!
//! Branches (`DeliveryProofUnconsumedInputs::none`, `DeliveryProofUnconsumedInputs::is_empty`, `DeliveryProofUnconsumedInputs::has_unconsumed_inputs`, `DeliveryProofUnconsumedInputs::descriptors`, `DeliveryProofUnconsumedInputs::fmt`, and `#[cfg(any(test, feature = "test-support"))]` `DeliveryProofUnconsumedInputs::ct_eq` / `eq`):
//! - `BRANCH-UNCONSUMED-INPUTS-EMPTY`: Condition: `DeliveryProofUnconsumedInputs::none()` is constructed or an instance with `witness: None`, `credential: None`, `wrap_coins: None`, and `single_use_wrapper: None` is inspected via `is_empty`, `has_unconsumed_inputs`, or `descriptors`.
//!   Decision: inspects each optional slot by shared reference without consuming `self` and projects all descriptor fields to `None`. Dependency: none.
//!   Outcome: returns `true` for `is_empty`, `false` for `has_unconsumed_inputs`, and `DeliveryProofUnconsumedInputDescriptors` with all fields `None`.
//! - `BRANCH-UNCONSUMED-INPUTS-POPULATED-DESCRIPTORS`: Condition: `DeliveryProofUnconsumedInputs` holds one or more populated move-only wrappers (`witness`, `credential`, `wrap_coins`, or `single_use_wrapper`) and is inspected via `is_empty`, `has_unconsumed_inputs`, or `descriptors`.
//!   Decision: borrows each populated wrapper in place to read its closed form descriptor without touching or copying private secret bytes and without consuming any single-use wrapper.
//!   Dependency: `ReissueWitnessProduct::form_descriptor`, `SingleUseCredentialProduct::form_descriptor`, `WrapCoinsProduct::form_descriptor`, and `SingleUseWrapper::form_descriptor`.
//!   Outcome: returns `false` for `is_empty`, `true` for `has_unconsumed_inputs`, and `DeliveryProofUnconsumedInputDescriptors` carrying `Some(...)` for every populated slot.
//! - `BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-FORM-DESCRIPTOR-ONLY`: Condition: `DeliveryProofUnconsumedInputs` (empty or holding secret-bearing witness, credential, wrap-coins, or boundary single-use wrappers) is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: renders diagnostic output exclusively from `self.descriptors()` and closed form-descriptor metadata, never reading, summarizing, or emitting any byte of wrapped secret material.
//!   Dependency: `DeliveryProofUnconsumedInputs::descriptors`, `ReissueWitnessFormDescriptor::name`, `CredentialProductFormDescriptor::name`, `WrapCoinsFormDescriptor::name`, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-UNCONSUMED-INPUTS-CT-EQ-TEST-ONLY`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `DeliveryProofUnconsumedInputs` bundles are compared via `subtle::ConstantTimeEq::ct_eq` or `PartialEq::eq`.
//!   Decision: evaluates all slot pairs (`witness`, `credential`, `wrap_coins`, `single_use_wrapper`) via bitwise `subtle::Choice` conjunction over presence parity and each populated wrapper's constant-time equality over form descriptor and secret content without short-circuiting across populated secret slots.
//!   Dependency: `ReissueWitnessProduct::ct_eq`, `SingleUseCredentialProduct::ct_eq`, `WrapCoinsProduct::ct_eq`, and `SingleUseWrapper::ct_eq`.
//!   Outcome: returns `Choice::from(1_u8)` and `true` when every slot matches in presence, form descriptor, and secret bytes, and `Choice::from(0_u8)` and `false` when any slot differs in presence, descriptor, or secret content.
//!
//! Branches (`DeliveryProofRefusalDetail::fmt` for `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE`: Condition: any closed `DeliveryProofRefusalDetail` variant (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`) is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders the refusal cause strictly from closed-set identifier spellings (`DeliveryProofInputSlot::name`, `DeliveryProofCrossSlotRelation::name`, `DeliveryProofIdentifier::name`, `DeliveryProofSlotFormDescriptor::fmt`) or data-only `SettlementOutcomeEnvelope` metadata (`record_version`, `fencing_token`, `settled_at_unix_millis`, outcome kind), carrying zero stored errors and zero raw secret bytes.
//!   Dependency: `DeliveryProofInputSlot::name`, `DeliveryProofCrossSlotRelation::name`, `DeliveryProofIdentifier::name`, `DeliveryProofSlotFormDescriptor::fmt`, `SettlementOutcomeEnvelope` getters from [`boundary_wrappers::idempotency_primitives`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free refusal diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`DeliveryProofError::new`):
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-MEMBER-SOURCE`: Condition: `params.envelope` is `DeliveryProofFailureEnvelope::ValueRefusalWithMember { source, unconsumed_inputs }` or `DeliveryProofFailureEnvelope::PreEffectWithMember { source, unconsumed_inputs }`.
//!   Decision: maps the envelope onto `DeliveryProofDisposition::ValueRefusal` or `DeliveryProofDisposition::PreEffectFailure`, captures the uniquely owned opaque `DeliveryProofMemberSource` unchanged, and moves `unconsumed_inputs` directly into private error custody without cloning or copying wrapped bytes. Dependency: none.
//!   Outcome: returns `DeliveryProofError` pairing the pre-effect disposition, `params.context`, opaque member source, and moved `unconsumed_inputs`.
//! - `BRANCH-ERROR-NEW-POST-CUSTODY-MEMBER-SOURCE`: Condition: `params.envelope` is `DeliveryProofFailureEnvelope::SettledPostEffectWithMember { source }` or `DeliveryProofFailureEnvelope::AmbiguousInFlightWithMember { source }`.
//!   Decision: maps the envelope onto `DeliveryProofDisposition::SettledPostEffectFailure` or `DeliveryProofDisposition::AmbiguousInFlightFailure`, captures the uniquely owned opaque `DeliveryProofMemberSource` unchanged, and binds `DeliveryProofUnconsumedInputs::none()` so post-custody errors hold zero single-use wrappers.
//!   Dependency: `DeliveryProofUnconsumedInputs::none`.
//!   Outcome: returns `DeliveryProofError` pairing the post-custody disposition, `params.context`, opaque member source, and empty unconsumed inputs.
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-FAMILY-REFUSAL-WITH-RECOVERY`: Condition: `params.envelope` is `ReceiptForm { expected_slot, violated_relation, expected_form, actual_form, unconsumed_inputs }`, `UnselectedMember { disposition, identifier, unconsumed_inputs }`, `LeaseConflict { unconsumed_inputs }`, or `PayloadKeyMismatch { unconsumed_inputs }`.
//!   Decision: maps `ReceiptForm` and `PayloadKeyMismatch` onto `DeliveryProofDisposition::ValueRefusal`, `LeaseConflict` onto `DeliveryProofDisposition::PreEffectFailure`, and `UnselectedMember` onto `disposition.to_disposition()`, constructs the matching `DeliveryProofRefusalDetail` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch`), and moves `unconsumed_inputs` intact into private error custody.
//!   Dependency: `DeliveryProofPreEffectDisposition::to_disposition`.
//!   Outcome: returns `DeliveryProofError` pairing the pre-effect disposition, `params.context`, `DeliveryProofRefusalDetail`, and moved `unconsumed_inputs`.
//! - `BRANCH-ERROR-NEW-REPLAYED-OR-CLAIMED-REFUSAL-WITHOUT-SINGLE-USE`: Condition: `params.envelope` is `ReplayedOutcome { disposition, outcome }` or `ClaimedSingleUseOutput`.
//!   Decision: maps `ReplayedOutcome` onto `(disposition, DeliveryProofRefusalDetail::ReplayedFailure { outcome })` and `ClaimedSingleUseOutput` onto `(DeliveryProofDisposition::ValueRefusal, DeliveryProofRefusalDetail::AlreadyClaimedSingleUseOutput)`, fixing `DeliveryProofUnconsumedInputs::none()` so replayed settled failures and repeat single-use output claims yield zero single-use wrappers.
//!   Dependency: `DeliveryProofUnconsumedInputs::none`.
//!   Outcome: returns `DeliveryProofError` pairing the target disposition, `params.context`, `DeliveryProofRefusalDetail`, and empty unconsumed inputs.
//!
//! Branches (`DeliveryProofError::disposition`, `DeliveryProofError::context`, `DeliveryProofError::has_unconsumed_inputs`, `DeliveryProofError::unconsumed_input_descriptors`, `DeliveryProofError::cause`, `DeliveryProofError::refusal_detail`, `DeliveryProofError::member_source`, `DeliveryProofError::downcast_member_source`, and `DeliveryProofError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-INSPECT-DISPOSITION-CONTEXT-AND-DESCRIPTORS`: Condition: `DeliveryProofError` is borrowed by shared reference via `disposition`, `context`, `has_unconsumed_inputs`, or `unconsumed_input_descriptors`.
//!   Decision: projects `self.disposition`, `self.context`, `self.unconsumed_inputs.has_unconsumed_inputs()`, or `self.unconsumed_inputs.descriptors()` without touching opaque sources, exposing secret bytes, or consuming `self`.
//!   Dependency: `DeliveryProofUnconsumedInputs::has_unconsumed_inputs` and `DeliveryProofUnconsumedInputs::descriptors`.
//!   Outcome: returns the `Copy` disposition, stage context, boolean flag, or `DeliveryProofUnconsumedInputDescriptors`.
//! - `BRANCH-ERROR-CAUSE-AND-SOURCE-OPAQUE-MEMBER`: Condition: `DeliveryProofError` holds an opaque member source and is inspected via `cause`, `member_source`, `refusal_detail`, `std::error::Error::source`, or `downcast_member_source::<E>()`.
//!   Decision: borrows the boxed `dyn std::error::Error + Send + Sync + 'static` source by shared reference, returns `None` from `refusal_detail`, and evaluates `(dyn std::error::Error + 'static)::downcast_ref::<E>()` returning `Some(&E)` when `E` matches the member error's concrete runtime type and `None` when `E` designates a different error type.
//!   Dependency: `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: returns `DeliveryProofCauseView::MemberSource(source_ref)`, `Some(source_ref)` from `member_source` and `std::error::Error::source`, `None` from `refusal_detail`, `Some(&E)` on matching downcast type `E`, and `None` on non-matching downcast type `E`.
//! - `BRANCH-ERROR-CAUSE-AND-SOURCE-FAMILY-REFUSAL`: Condition: `DeliveryProofError` holds a `DeliveryProofRefusalDetail` and is inspected via `cause`, `refusal_detail`, `member_source`, `std::error::Error::source`, or `downcast_member_source::<E>()`.
//!   Decision: borrows `&DeliveryProofRefusalDetail` on `cause` and `refusal_detail` and reports zero opaque member source on `member_source`, `std::error::Error::source`, and `downcast_member_source`. Dependency: none.
//!   Outcome: returns `DeliveryProofCauseView::RefusalDetail(detail)`, `Some(detail)` from `refusal_detail`, and `None` from `member_source`, `std::error::Error::source`, and `downcast_member_source::<E>()`.
//!
//! Branches (`DeliveryProofError::into_unconsumed_inputs`):
//! - `BRANCH-ERROR-INTO-UNCONSUMED-INPUTS`: Condition: caller consumes `DeliveryProofError` by value via `into_unconsumed_inputs(self)`.
//!   Decision: destructures `self`, drops any boxed opaque member source or `DeliveryProofRefusalDetail`, and moves out `self.unconsumed_inputs` intact (`witness`, `credential`, `wrap_coins`, and `single_use_wrapper` on pre-effect refusals, or all-`None` on `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`) without cloning or exposing raw secret bytes. Dependency: none.
//!   Outcome: returns `DeliveryProofUnconsumedInputs` by move.
//!
//! Branches (`DeliveryProofError::eq` for `PartialEq` and `Eq`):
//! - `BRANCH-ERROR-OUTER-EQUALITY-MATCH`: Condition: two `DeliveryProofError` values share identical `disposition`, `context`, and `unconsumed_input_descriptors()`, and either both carry opaque member sources (including distinct underlying concrete error instances) or both carry equal `DeliveryProofRefusalDetail` values.
//!   Decision: compares `disposition`, `context`, `unconsumed_inputs.descriptors()`, and the non-opaque cause projection (`MemberSource` arm parity versus `RefusalDetail` equality), omitting opaque member sources and raw secret bytes from outer equality across all build configurations.
//!   Dependency: `DeliveryProofUnconsumedInputs::descriptors` and `DeliveryProofRefusalDetail::eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-OUTER-EQUALITY-MISMATCH`: Condition: two `DeliveryProofError` values differ in `disposition`, `context`, `unconsumed_input_descriptors()`, cause arm (`MemberSource` versus `RefusalDetail`), or `DeliveryProofRefusalDetail` content.
//!   Decision: exhaustive structural comparison detects the differing outer field or cause arm without inspecting opaque member error contents or raw secret bytes.
//!   Dependency: `DeliveryProofUnconsumedInputs::descriptors` and `DeliveryProofRefusalDetail::eq`.
//!   Outcome: returns `false`.
//!
//! Branches (`DeliveryProofError::fmt` for `std::fmt::Debug` and `std::fmt::Display`):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `DeliveryProofError` (carrying either an opaque member source or `DeliveryProofRefusalDetail`, with or without secret-bearing unconsumed single-use witness, credential, wrap-coins, or boundary single-use wrappers) is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats `self.disposition.name()`, `self.context`, the cause (`Debug` or `Display` of the opaque member source or `DeliveryProofRefusalDetail`), and `self.unconsumed_inputs.descriptors()` alone, never reading, encoding, summarizing, or emitting any byte of wrapped secret material.
//!   Dependency: `DeliveryProofDisposition::name`, `DeliveryProofRefusalDetail::fmt`, `DeliveryProofUnconsumedInputs::descriptors`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output safe for direct workspace instrumentation and returns `std::fmt::Result`.

mod diagnostics_and_equality;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_error_diagnostics_and_equality;
#[cfg(test)]
mod test_unconsumed_inputs;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::{ReissueWitnessProduct, SingleUseCredentialProduct};
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;

pub use self::interface::{
    DeliveryProofCauseView, DeliveryProofDisposition, DeliveryProofError,
    DeliveryProofErrorConstructorParams, DeliveryProofErrorContext, DeliveryProofFailureEnvelope,
    DeliveryProofMemberSource, DeliveryProofMemberSourceRef, DeliveryProofPreEffectDisposition,
    DeliveryProofRefusalDetail, DeliveryProofSlotFormDescriptor, DeliveryProofStdErrorRef,
    DeliveryProofUnconsumedInputDescriptors, DeliveryProofUnconsumedInputs,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeliveryProofErrorConstructorParamsOverrides, DeliveryProofErrorContextOverrides,
    DeliveryProofErrorOverrides, DeliveryProofSampleMemberError,
    DeliveryProofSampleMemberErrorOverrides, DeliveryProofUnconsumedInputDescriptorsOverrides,
    DeliveryProofUnconsumedInputsOverrides, build_delivery_proof_error,
    build_delivery_proof_error_constructor_params, build_delivery_proof_error_context,
    build_delivery_proof_sample_member_error, build_delivery_proof_unconsumed_input_descriptors,
    build_delivery_proof_unconsumed_inputs,
};

use self::interface::InternalDeliveryProofCause;

impl DeliveryProofDisposition {
    /// All four closed [`DeliveryProofDisposition`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Returns `true` when unconsumed move-only single-use inputs remain recoverable (`ValueRefusal` and `PreEffectFailure`).
    #[must_use]
    pub const fn preserves_unconsumed_single_use_inputs(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` once single-use inputs have entered durable in-flight custody or an effect has settled.
    #[must_use]
    pub const fn is_post_custody_or_effect(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => false,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => true,
        }
    }
}

impl DeliveryProofPreEffectDisposition {
    /// Both closed [`DeliveryProofPreEffectDisposition`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the total canonical lowercase snake-case spelling for this pre-effect disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Converts this pre-effect disposition into its matching [`DeliveryProofDisposition`].
    #[must_use]
    pub const fn to_disposition(self) -> DeliveryProofDisposition {
        match self {
            Self::ValueRefusal => DeliveryProofDisposition::ValueRefusal,
            Self::PreEffectFailure => DeliveryProofDisposition::PreEffectFailure,
        }
    }
}

impl DeliveryProofSlotFormDescriptor {
    /// Returns the canonical snake-case slot kind spelling without reading payload bytes.
    #[must_use]
    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::ParameterSet(_) => "parameter_set",
            Self::DeliveryStatement(_) => "delivery_statement",
            Self::ReissueWitness(_) => "reissue_witness",
            Self::SingleUseCredential(_) => "single_use_credential",
            Self::WrapCoins(_) => "wrap_coins",
            Self::AuthorEnvelopeSecretKey(_) => "author_envelope_secret_key",
            Self::DeliveryProof(_) => "delivery_proof",
            Self::SecretEnvelope(_) => "secret_envelope",
            Self::SingleUseCustody(_) => "single_use_custody",
        }
    }
}

impl DeliveryProofErrorContext {
    /// Constructs an explicit empty stage context before member selection or stage resolution.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            member_identifier: None,
            operation: None,
            purpose: None,
            verifier_form: None,
        }
    }
}

impl DeliveryProofUnconsumedInputs {
    /// Constructs an empty single-use recovery bundle holding zero wrappers.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            witness: None,
            credential: None,
            wrap_coins: None,
            single_use_wrapper: None,
        }
    }

    /// Returns `true` when every optional single-use input slot is `None`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.witness.is_none()
            && self.credential.is_none()
            && self.wrap_coins.is_none()
            && self.single_use_wrapper.is_none()
    }

    /// Returns `true` when at least one single-use input slot holds an unconsumed wrapper.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        !self.is_empty()
    }

    /// Projects the closed form descriptors of all populated single-use slots without reading secret bytes or consuming `self`.
    #[must_use]
    pub fn descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: self
                .witness
                .as_ref()
                .map(ReissueWitnessProduct::form_descriptor),
            credential_form: self
                .credential
                .as_ref()
                .map(SingleUseCredentialProduct::form_descriptor),
            wrap_coins_form: self
                .wrap_coins
                .as_ref()
                .map(WrapCoinsProduct::form_descriptor),
            single_use_wrapper_form: self
                .single_use_wrapper
                .as_ref()
                .map(SingleUseWrapper::form_descriptor),
        }
    }
}

impl DeliveryProofError {
    /// Constructs [`DeliveryProofError`] infallibly from `params`, pairing disposition, stage context, cause, and pre-effect single-use input recovery.
    #[must_use]
    pub fn new(params: DeliveryProofErrorConstructorParams) -> Self {
        let context = params.context;
        match params.envelope {
            DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                source,
                unconsumed_inputs,
            } => Self {
                disposition: DeliveryProofDisposition::ValueRefusal,
                context,
                cause: InternalDeliveryProofCause::MemberSource(source),
                unconsumed_inputs,
            },
            DeliveryProofFailureEnvelope::PreEffectWithMember {
                source,
                unconsumed_inputs,
            } => Self {
                disposition: DeliveryProofDisposition::PreEffectFailure,
                context,
                cause: InternalDeliveryProofCause::MemberSource(source),
                unconsumed_inputs,
            },
            DeliveryProofFailureEnvelope::SettledPostEffectWithMember { source } => Self {
                disposition: DeliveryProofDisposition::SettledPostEffectFailure,
                context,
                cause: InternalDeliveryProofCause::MemberSource(source),
                unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
            },
            DeliveryProofFailureEnvelope::AmbiguousInFlightWithMember { source } => Self {
                disposition: DeliveryProofDisposition::AmbiguousInFlightFailure,
                context,
                cause: InternalDeliveryProofCause::MemberSource(source),
                unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
            },
            DeliveryProofFailureEnvelope::ReceiptForm {
                expected_slot,
                violated_relation,
                expected_form,
                actual_form,
                unconsumed_inputs,
            } => Self {
                disposition: DeliveryProofDisposition::ValueRefusal,
                context,
                cause: InternalDeliveryProofCause::RefusalDetail(
                    DeliveryProofRefusalDetail::ReceiptFormRefusal {
                        expected_slot,
                        violated_relation,
                        expected_form,
                        actual_form,
                    },
                ),
                unconsumed_inputs,
            },
            DeliveryProofFailureEnvelope::UnselectedMember {
                disposition,
                identifier,
                unconsumed_inputs,
            } => Self {
                disposition: disposition.to_disposition(),
                context,
                cause: InternalDeliveryProofCause::RefusalDetail(
                    DeliveryProofRefusalDetail::UnselectedIdentifier { identifier },
                ),
                unconsumed_inputs,
            },
            DeliveryProofFailureEnvelope::ReplayedOutcome {
                disposition,
                outcome,
            } => Self {
                disposition,
                context,
                cause: InternalDeliveryProofCause::RefusalDetail(
                    DeliveryProofRefusalDetail::ReplayedFailure { outcome },
                ),
                unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
            },
            DeliveryProofFailureEnvelope::LeaseConflict { unconsumed_inputs } => Self {
                disposition: DeliveryProofDisposition::PreEffectFailure,
                context,
                cause: InternalDeliveryProofCause::RefusalDetail(
                    DeliveryProofRefusalDetail::LiveLeaseConflict,
                ),
                unconsumed_inputs,
            },
            DeliveryProofFailureEnvelope::PayloadKeyMismatch { unconsumed_inputs } => Self {
                disposition: DeliveryProofDisposition::ValueRefusal,
                context,
                cause: InternalDeliveryProofCause::RefusalDetail(
                    DeliveryProofRefusalDetail::KeyPayloadMismatch,
                ),
                unconsumed_inputs,
            },
            DeliveryProofFailureEnvelope::ClaimedSingleUseOutput => Self {
                disposition: DeliveryProofDisposition::ValueRefusal,
                context,
                cause: InternalDeliveryProofCause::RefusalDetail(
                    DeliveryProofRefusalDetail::AlreadyClaimedSingleUseOutput,
                ),
                unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
            },
        }
    }

    /// Returns the concrete-independent [`DeliveryProofDisposition`] classifying this failure.
    #[must_use]
    pub const fn disposition(&self) -> DeliveryProofDisposition {
        self.disposition
    }

    /// Returns the [`DeliveryProofErrorContext`] attached to this failure.
    #[must_use]
    pub const fn context(&self) -> DeliveryProofErrorContext {
        self.context
    }

    /// Borrows the underlying member error source or [`DeliveryProofRefusalDetail`] without consuming `self`.
    #[must_use]
    pub fn cause(&self) -> DeliveryProofCauseView<'_> {
        match &self.cause {
            InternalDeliveryProofCause::MemberSource(source) => {
                DeliveryProofCauseView::MemberSource(source.as_ref())
            }
            InternalDeliveryProofCause::RefusalDetail(detail) => {
                DeliveryProofCauseView::RefusalDetail(detail)
            }
        }
    }

    /// Borrows [`DeliveryProofRefusalDetail`] when this error carries a family-level refusal cause.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&DeliveryProofRefusalDetail> {
        match &self.cause {
            InternalDeliveryProofCause::MemberSource(_) => None,
            InternalDeliveryProofCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the thread-safe opaque member error source when this error originated in a concrete or adapter member.
    #[must_use]
    pub fn member_source(&self) -> Option<DeliveryProofMemberSourceRef<'_>> {
        match &self.cause {
            InternalDeliveryProofCause::MemberSource(source) => Some(source.as_ref()),
            InternalDeliveryProofCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts an opaque member error source by reference to concrete error type `E` when present and matching.
    #[must_use]
    pub fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            InternalDeliveryProofCause::MemberSource(source) => {
                let std_error: DeliveryProofStdErrorRef<'_> = source.as_ref();
                std_error.downcast_ref::<E>()
            }
            InternalDeliveryProofCause::RefusalDetail(_) => None,
        }
    }

    /// Returns `true` when at least one unconsumed single-use input is recoverable from `self`.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        self.unconsumed_inputs.has_unconsumed_inputs()
    }

    /// Projects the closed form descriptors of all populated unconsumed single-use slots without consuming `self`.
    #[must_use]
    pub fn unconsumed_input_descriptors(&self) -> DeliveryProofUnconsumedInputDescriptors {
        self.unconsumed_inputs.descriptors()
    }

    /// Consumes `self`, drops the underlying cause, and returns all unconsumed single-use inputs by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> DeliveryProofUnconsumedInputs {
        self.unconsumed_inputs
    }
}
