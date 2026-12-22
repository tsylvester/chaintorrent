//! Concrete-independent `DeliveryStageDisposition`, `DeliveryStageRefusalDetail`, and thread-safe `DeliveryStageError` carrying opaque member sources and returning unconsumed single-use credential and witness wrappers by move on pre-effect refusal (`CD-01` to `CD-06`, `CD-08`, `XA-04`).
//!
//! Cross-references [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-port error folder owns the single concrete-independent error type `DeliveryStageError` shared across all `delivery-stage-port` operations (`IDeliveryStagePort`, `delivery-stage-port/call`, `delivery-stage-port/reconcile`, and write-path delivery concretes), pairing a closed failure disposition, failed-capability identifier, and safe recovery-action identifier with either a uniquely owned opaque member error source or a closed family-level refusal detail, and carrying unconsumed move-only single-use inputs by move on pre-effect refusal (`ValueRefusal` and `PreEffectFailure`, excluding `ReplayedFailure`).
//! Because `delivery-stage-port` depends on zero concrete or adapter packages, `DeliveryStageError` declares zero concrete-specific variants; concrete member errors cross the port boundary unchanged inside an opaque `Send + Sync + 'static` source recoverable by reference solely by code naming that concrete error type.
//! Raw secret bytes never enter `DeliveryStageError`, `DeliveryStageRefusalDetail`, `DeliveryStageErrorIdentifierError`, or any `Debug`/`Display` output; recovered secret-bearing single-use inputs stay inside their typed move-only wrappers and render only closed form descriptors so errors reach direct workspace instrumentation safely without suggesting insecure bypasses.
//!
//! Requirements:
//! - `CD-01`
//! - `CD-02`
//! - `CD-03`
//! - `CD-04`
//! - `CD-05`
//! - `CD-06`
//! - `CD-08`
//! - `XA-04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero `Arc`/`Rc` handles, and zero production `Default` implementations):
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `pub const ALL: [Self; N]` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `pub const fn name(self) -> &'static str`, boundary text admission `pub fn try_from_name(name: &str) -> <Type>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `pub const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized memory and cleared buffers never alias a valid variant), and boundary wire-code admission `pub fn try_from_wire_code(wire_code: u8) -> <Type>AdmissionReturn` (delegated by `TryFrom<u8>`), returning `Result<Self, DeliveryStageErrorIdentifierError>` via its named `*AdmissionReturn` alias:
//!   - `DeliveryStageErrorDomain` (`DeliveryStageErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `Capability`, `RecoveryAction`, `RefusalKind`, spellings `"domain"`, `"disposition"`, `"capability"`, `"recovery_action"`, `"refusal_kind"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and invalid-wire-code refusals without carrying closed-set names as text.
//!   - `DeliveryStageDisposition` (`DeliveryStageDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`):
//!     - Exposes `pub const fn admits_pre_effect_single_use_recovery(self) -> bool` (`true` for `ValueRefusal` and `PreEffectFailure`; `false` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), `pub const fn requires_reconciliation(self) -> bool` (`true` solely for `AmbiguousInFlightFailure`), `pub const fn effect_may_have_occurred(self) -> bool` (`false` for `ValueRefusal` and `PreEffectFailure`; `true` for `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), and consuming phase narrowing `pub const fn into_phase(self) -> DeliveryStageDispositionPhase`.
//!   - Narrowed disposition subsets and consuming phase narrowing (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enforcing disposition invariants by construction on `DeliveryStageError` constructors:
//!     - `PreEffectDeliveryDisposition` (`ValueRefusal`, `PreEffectFailure`, `ALL`, `pub const fn name(self) -> &'static str`, `pub const fn wire_code(self) -> u8` matching `1_u8` and `2_u8`, infallible `pub const fn into_disposition(self) -> DeliveryStageDisposition`).
//!     - `PostCustodyDeliveryDisposition` (`SettledPostEffect`, `AmbiguousInFlight`, `ALL`, `pub const fn name(self) -> &'static str`, `pub const fn wire_code(self) -> u8` matching `3_u8` and `4_u8`, infallible `pub const fn into_disposition(self) -> DeliveryStageDisposition` mapping to `SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
//!     - `ReplayedFailureDisposition` (`ValueRefusal`, `SettledPostEffectFailure`, `ALL`, `pub const fn name(self) -> &'static str`, `pub const fn wire_code(self) -> u8` matching `1_u8` and `3_u8`, infallible `pub const fn into_disposition(self) -> DeliveryStageDisposition`).
//!     - `DeliveryStageDispositionPhase` (`PreEffect(PreEffectDeliveryDisposition)`, `PostCustody(PostCustodyDeliveryDisposition)`), returned by `DeliveryStageDisposition::into_phase(self)` via one exhaustive `match` checking nothing again.
//!   - `DeliveryStageCapabilityIdentifier` (`DeliveryStageCapabilityIdentifierAdmissionReturn`; `StageDispatch`, `ReceiptAcceptance`, `CredentialKem`, `RecipientEnvelope`, `DeliveryProof`, `LedgerChain`, `PaymentSettlement`, `IntentSubmission`, `EnvelopeCustody`, `IdempotencyCustody`, spellings `"stage_dispatch"`, `"receipt_acceptance"`, `"credential_kem"`, `"recipient_envelope"`, `"delivery_proof"`, `"ledger_chain"`, `"payment_settlement"`, `"intent_submission"`, `"envelope_custody"`, `"idempotency_custody"`, wire codes `1_u8..=10_u8`, `XA-04`):
//!     - Exposes infallible `pub const fn from_inner_family_role(role: DeliveryStageInnerFamilyRole) -> Self` and `pub const fn inner_family_role(self) -> Option<DeliveryStageInnerFamilyRole>` (`None` for `StageDispatch` and `ReceiptAcceptance`; `Some(role)` for all eight inner family roles from [`crate::declaration`]).
//!   - `DeliveryStageRecoveryAction` (`DeliveryStageRecoveryActionAdmissionReturn`; `AlignAcceptedFormAndRetry`, `UseIssuerMintOrAssetScopeSuite`, `SelectDeclaredStageMember`, `RetryAfterLeaseExpiryOrReconcile`, `IssueFreshIdempotencyKey`, `InspectSettledOutcomeWithoutReplay`, `ReconcileInFlightLease`, `VerifyRecipientKeysAndStatement`, `RecoverEnvelopeFromChainArchive`, `VerifyClaimVoucherAndLineageState`, spellings `"align_accepted_form_and_retry"`, `"use_issuer_mint_or_asset_scope_suite"`, `"select_declared_stage_member"`, `"retry_after_lease_expiry_or_reconcile"`, `"issue_fresh_idempotency_key"`, `"inspect_settled_outcome_without_replay"`, `"reconcile_in_flight_lease"`, `"verify_recipient_keys_and_statement"`, `"recover_envelope_from_chain_archive"`, `"verify_claim_voucher_and_lineage_state"`, wire codes `1_u8..=10_u8`, `XA-04`):
//!     - Every variant names a safe, non-bypass recovery action consistent across CLI, desktop, extension, and API surfaces without suggesting skipped proof verification, disabled scope checks, or memory-only secret persistence (`CD-01` to `CD-06`, `CD-08`, `XA-04`).
//!   - `DeliveryStageRefusalKind` (`DeliveryStageRefusalKindAdmissionReturn`; `ReceiptForm`, `EntitlementScopeGrant`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, spellings `"receipt_form"`, `"entitlement_scope_grant"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`, wire codes `1_u8..=7_u8`) projecting parameterless closed refusal kinds for structured `(disposition, refusal_kind)` instrumentation events without rendering `Debug`/`Display` text as names (`XA-04`).
//! - Closed family-level refusal detail `DeliveryStageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero raw secret bytes, zero concrete-specific variants, exposing `pub const fn kind(&self) -> DeliveryStageRefusalKind`):
//!   - `ReceiptFormRefusal { operation_kind: DeliveryStageOperationKind, expected_slot: DeliveryStageInputSlot, rejected_form: Option<DeliveryStageFormDescriptor> }` — input slot or operation form descriptor refused by `delivery-stage-port` acceptance or receipt validation ahead of decode and single-use consumption (`CD-01` to `CD-06`).
//!   - `HolderAssistedGrantEntitlementScopeRefusal { credential_form: CredentialForm }` — holder-assisted grant authorship refused because the suite's `CredentialForm` from [`protocol_products::credential_forms`] carries `IdentityScope::Entitlement` rather than `IdentityScope::Asset` (`CD-08`).
//!   - `UnselectedIdentifier { identifier: DeliveryStageIdentifier }` — call requested a `DeliveryStageIdentifier` from [`crate::declaration`] absent from the family call's `DeliveryStageCallDeps` map.
//!   - `ReplayedFailure { outcome: ObservedSettlementOutcome }` — retry of an already-settled failed stage key carrying the narrowed strictly data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] (holding zero stored error objects, zero error codes, and zero single-use wrappers).
//!   - `LiveLeaseConflict` — active non-lapsed `FencingToken` lease held by another caller in durable idempotency custody ahead of this attempt taking custody.
//!   - `KeyPayloadMismatch` — reused `ExecutionStageIdempotencyKey` whose `InputFingerprint` disagrees with the stored key's fingerprint ahead of effect custody.
//!   - `AlreadyClaimedSingleUseOutput { output_slot: DeliveryStageOutputSlot }` — retry of a committed delivery stage whose claim-once single-use output slot (such as `DeliveryStageOutputSlot::HandedOverIssuanceSecret` in `CD-06` optional escrow handover) was already delivered by move.
//! - Pre-effect single-use input recovery bundle (`CD-01`, `CD-02`, `CD-05`, `CD-06`, `CD-08`, `XA-04`):
//!   - `DeliveryStageRecoveredInputForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub issuance_secret: Option<IssuanceSecretFormDescriptor>, pub holder_credential: Option<CredentialProductFormDescriptor>, pub reissue_witness: Option<ReissueWitnessFormDescriptor>, pub wrap_coins: Option<WrapCoinsFormDescriptor>, pub signed_intent: Option<SignedIntentFormDescriptor>, pub claim_voucher: Option<ClaimVoucherFormDescriptor> }` carrying secret-free closed form descriptors for production outer equality and instrumentation.
//!   - `DeliveryStageRecoveredInputsParams` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`): `{ pub issuance_secret: Option<IssuanceSecretProduct>, pub holder_credential: Option<SingleUseCredentialProduct>, pub reissue_witness: Option<ReissueWitnessProduct>, pub wrap_coins: Option<WrapCoinsProduct>, pub signed_intent: Option<SignedIntentProduct>, pub claim_voucher: Option<ClaimVoucherProduct> }` over [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!   - `DeliveryStageRecoveredInputs` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, private fields, form-descriptor-only `Debug` and `Display` never reading or emitting raw secret bytes, `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq` over all six wrapped single-use products):
//!     - Constructed infallibly via `DeliveryStageRecoveredInputs::from_params(params: DeliveryStageRecoveredInputsParams) -> Self`.
//!     - Exposes `pub const fn is_empty(&self) -> bool`, `pub fn recovered_slots(&self) -> BTreeSet<DeliveryStageInputSlot>`, `pub fn form_descriptors(&self) -> DeliveryStageRecoveredInputForms`, per-slot form accessors (`issuance_secret_form`, `holder_credential_form`, `reissue_witness_form`, `wrap_coins_form`, `signed_intent_form`, `claim_voucher_form`), and consuming by-value extractor `pub fn into_params(self) -> DeliveryStageRecoveredInputsParams` returning every unconsumed single-use wrapper by move without cloning.
//! - Thread-safe concrete-independent family error `DeliveryStageError` (pointer-sized, `< 128` bytes, move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, uniquely owning zero `Arc`/`Rc` handles via private `state: Box<DeliveryStageErrorState>` holding `disposition`, `operation_kind`, `failed_capability`, `recovery_action`, closed internal cause holding either uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>` or `DeliveryStageRefusalDetail`, and normalized `Option<DeliveryStageRecoveredInputs>` so `Result<_, DeliveryStageError>` returns stay under the `clippy::result_large_err` threshold):
//!   - Infallible family-refusal constructors returning `Self` (each taking its own named `*ErrorParams` struct and fixing valid disposition, capability, recovery action, and single-use recovery policy by construction with zero runtime validation or panics; pre-effect constructors normalize empty `Some(inputs)` to `None`):
//!     - `DeliveryStageError::from_receipt_form_refusal(params: ReceiptFormRefusalErrorParams) -> Self` over `{ pub operation_kind: DeliveryStageOperationKind, pub expected_slot: DeliveryStageInputSlot, pub rejected_form: Option<DeliveryStageFormDescriptor>, pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs> }` -> `ValueRefusal`, `ReceiptAcceptance`, `AlignAcceptedFormAndRetry`, `ReceiptFormRefusal`.
//!     - `DeliveryStageError::from_entitlement_scope_grant_refusal(params: EntitlementScopeGrantRefusalErrorParams) -> Self` over `{ pub credential_form: CredentialForm, pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs> }` -> `ValueRefusal`, `AssetScopeGrant`, `ReceiptAcceptance`, `UseIssuerMintOrAssetScopeSuite`, `HolderAssistedGrantEntitlementScopeRefusal` (`CD-08`).
//!     - `DeliveryStageError::from_unselected_identifier(params: UnselectedIdentifierErrorParams) -> Self` over `{ pub operation_kind: DeliveryStageOperationKind, pub identifier: DeliveryStageIdentifier, pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs> }` -> `PreEffectFailure`, `StageDispatch`, `SelectDeclaredStageMember`, `UnselectedIdentifier`.
//!     - `DeliveryStageError::from_replayed_failure(params: ReplayedFailureErrorParams) -> Self` over `{ pub disposition: ReplayedFailureDisposition, pub operation_kind: DeliveryStageOperationKind, pub outcome: ObservedSettlementOutcome }` -> `params.disposition.into_disposition()`, `IdempotencyCustody`, `InspectSettledOutcomeWithoutReplay`, `ReplayedFailure`, unconditionally `unconsumed_inputs: None`.
//!     - `DeliveryStageError::from_live_lease_conflict(params: LiveLeaseConflictErrorParams) -> Self` over `{ pub operation_kind: DeliveryStageOperationKind, pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs> }` -> `PreEffectFailure`, `IdempotencyCustody`, `RetryAfterLeaseExpiryOrReconcile`, `LiveLeaseConflict`.
//!     - `DeliveryStageError::from_key_payload_mismatch(params: KeyPayloadMismatchErrorParams) -> Self` over `{ pub operation_kind: DeliveryStageOperationKind, pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs> }` -> `ValueRefusal`, `IdempotencyCustody`, `IssueFreshIdempotencyKey`, `KeyPayloadMismatch`.
//!     - `DeliveryStageError::from_already_claimed_single_use_output(params: AlreadyClaimedSingleUseOutputErrorParams) -> Self` over `{ pub operation_kind: DeliveryStageOperationKind, pub output_slot: DeliveryStageOutputSlot }` -> `SettledPostEffectFailure`, `IdempotencyCustody`, `InspectSettledOutcomeWithoutReplay`, `AlreadyClaimedSingleUseOutput`, unconditionally `unconsumed_inputs: None` (`CD-06`).
//!   - Infallible opaque-member-source constructors returning `Self` (each taking a uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>` carried unchanged without concrete-specific variants):
//!     - `DeliveryStageError::from_pre_effect_member_source(params: PreEffectMemberErrorParams) -> Self` over `{ pub disposition: PreEffectDeliveryDisposition, pub operation_kind: DeliveryStageOperationKind, pub failed_capability: DeliveryStageCapabilityIdentifier, pub recovery_action: DeliveryStageRecoveryAction, pub source: Box<dyn std::error::Error + Send + Sync + 'static>, pub unconsumed_inputs: Option<DeliveryStageRecoveredInputs> }` -> `params.disposition.into_disposition()`, normalized `unconsumed_inputs`.
//!     - `DeliveryStageError::from_settled_post_effect_member_source(params: SettledPostEffectMemberErrorParams) -> Self` over `{ pub operation_kind: DeliveryStageOperationKind, pub failed_capability: DeliveryStageCapabilityIdentifier, pub recovery_action: DeliveryStageRecoveryAction, pub source: Box<dyn std::error::Error + Send + Sync + 'static> }` -> `SettledPostEffectFailure`, unconditionally `unconsumed_inputs: None`.
//!     - `DeliveryStageError::from_ambiguous_in_flight_member_source(params: AmbiguousInFlightMemberErrorParams) -> Self` over `{ pub operation_kind: DeliveryStageOperationKind, pub failed_capability: DeliveryStageCapabilityIdentifier, pub source: Box<dyn std::error::Error + Send + Sync + 'static> }` -> `AmbiguousInFlightFailure`, `recovery_action: DeliveryStageRecoveryAction::ReconcileInFlightLease`, unconditionally `unconsumed_inputs: None`.
//!   - Accessors, opaque-source downcasting, by-value single-use recovery, and standard traits on `DeliveryStageError`:
//!     - `disposition(&self) -> DeliveryStageDisposition`, `operation_kind(&self) -> DeliveryStageOperationKind`, `failed_capability(&self) -> DeliveryStageCapabilityIdentifier`, `recovery_action(&self) -> DeliveryStageRecoveryAction`, `refusal_detail(&self) -> Option<&DeliveryStageRefusalDetail>`, `refusal_kind(&self) -> Option<DeliveryStageRefusalKind>`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `has_unconsumed_inputs(&self) -> bool`, `recovered_input_forms(&self) -> Option<DeliveryStageRecoveredInputForms>`, and consuming `into_unconsumed_inputs(self) -> Option<DeliveryStageRecoveredInputs>`.
//!     - Production `PartialEq` and `Eq` over `(disposition, operation_kind, failed_capability, recovery_action, cause_tag_and_refusal_detail, recovered_input_forms)` — comparing `RefusalDetail` values directly while treating opaque `MemberSource` payloads as equivalent at the outer boundary and never comparing raw secret bytes in production; test suites pair whole outer equality with `downcast_member_source` and `into_unconsumed_inputs` equality assertions.
//!     - Secret-free `std::fmt::Debug` and `std::fmt::Display` naming closed identifier spellings (`disposition.name()`, `operation_kind.name()`, `failed_capability.name()`, `recovery_action.name()`, `refusal_kind.name()`), closed form descriptors, and member-source formatting without ever reading raw secret bytes or suggesting insecure bypasses (`XA-04`), plus `std::error::Error::source` returning `Some(source.as_ref())` on member-source errors and `None` on family refusal details.
//! - Secret-free identifier boundary-admission error `DeliveryStageErrorIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `source()` returning `None`) enumerating `UnrecognizedName { domain: DeliveryStageErrorDomain, unrecognized_name: String }` and `InvalidWireCode { domain: DeliveryStageErrorDomain, wire_code: u8 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Constant-time `PartialEq` and `Eq` on `DeliveryStageRecoveredInputs` and `DeliveryStageRecoveredInputsParams` delegating to the `test-support` equality implementations of the six wrapped single-use products.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`, using `Option<Option<T>>` for nullable fields so callers distinguish omitted overrides from explicit `None`) and `build_<type>` builders for `DeliveryStageRecoveredInputForms`, `DeliveryStageRecoveredInputsParams`, `DeliveryStageRecoveredInputs`, all seven family-refusal `*ErrorParams` structs, all three opaque-member-source `*ErrorParams` structs (taking handed `source: Box<dyn std::error::Error + Send + Sync + 'static>` ahead of `overrides`), `build_delivery_stage_error` (from `ReceiptFormRefusalErrorParamsOverrides`), and `build_delivery_stage_member_error` (taking handed `source` ahead of `PreEffectMemberErrorParamsOverrides`), with zero builders on closed enums.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, and `wire_code` ordering across owned closed-set enums and metadata records):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `DeliveryStageErrorDomain`, `DeliveryStageDisposition`, `PreEffectDeliveryDisposition`, `PostCustodyDeliveryDisposition`, `ReplayedFailureDisposition`, `DeliveryStageCapabilityIdentifier`, `DeliveryStageRecoveryAction`, and `DeliveryStageRefusalKind` is inspected across adjacent pairs and `BTreeSet` insertion, and `DeliveryStageDispositionPhase` and `DeliveryStageRecoveredInputForms` values are compared across distinct variants and single-field differences.
//!   Decision: derived `Ord` ranks every unit closed set in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8` on full sets and ascending `DeliveryStageDisposition::wire_code` on narrowed disposition subsets) and orders `DeliveryStageDispositionPhase` (`PreEffect` before `PostCustody`) and `DeliveryStageRecoveredInputForms` deterministically by fields in declared order.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL`, `BTreeSet` iteration order, and ascending `wire_code` agree identically, and composite closed types order deterministically.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `DeliveryStageErrorDomain`, `DeliveryStageDisposition`, `DeliveryStageCapabilityIdentifier`, `DeliveryStageRecoveryAction`, or `DeliveryStageRefusalKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one declared spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no declared spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(DeliveryStageErrorIdentifierError::UnrecognizedName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` across owned closed identifiers):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of `DeliveryStageErrorDomain`, `DeliveryStageDisposition`, `DeliveryStageCapabilityIdentifier`, `DeliveryStageRecoveryAction`, or `DeliveryStageRefusalKind` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8..=N_u8`, with `0_u8` reserved against zero-initialized memory).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` wire code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or exceeds the target identifier's declared range.
//!   Decision: boundary admission fails closed on unrecognized wire code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(DeliveryStageErrorIdentifierError::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`DeliveryStageDisposition` projections, phase narrowing, and disposition-subset widenings):
//! - `BRANCH-DISPOSITION-PROJECTIONS`: Condition: any closed `DeliveryStageDisposition` variant (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) is queried via `admits_pre_effect_single_use_recovery`, `requires_reconciliation`, or `effect_may_have_occurred`.
//!   Decision: exhaustive `match` admits pre-effect single-use recovery solely on `ValueRefusal` and `PreEffectFailure`, requires reconciliation solely on `AmbiguousInFlightFailure`, and reports potential effect execution solely on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
//!   Dependency: none.
//!   Outcome: returns the exact `bool`.
//! - `BRANCH-DISPOSITION-PHASE-NARROWING`: Condition: `DeliveryStageDisposition::into_phase(self)` is called on any closed `DeliveryStageDisposition` variant.
//!   Decision: one exhaustive consuming `match` partitions `ValueRefusal` and `PreEffectFailure` into `DeliveryStageDispositionPhase::PreEffect` and `SettledPostEffectFailure` and `AmbiguousInFlightFailure` into `DeliveryStageDispositionPhase::PostCustody` without checking anything again.
//!   Dependency: none.
//!   Outcome: returns `DeliveryStageDispositionPhase::PreEffect(PreEffectDeliveryDisposition)` or `DeliveryStageDispositionPhase::PostCustody(PostCustodyDeliveryDisposition)`.
//! - `BRANCH-DISPOSITION-SUBSET-WIDENING`: Condition: any closed variant of `PreEffectDeliveryDisposition`, `PostCustodyDeliveryDisposition`, or `ReplayedFailureDisposition` is queried via `into_disposition`, `name`, or `wire_code`.
//!   Decision: exhaustive `match` widens each subset variant infallibly onto its owning `DeliveryStageDisposition` variant and delegates `name` and `wire_code` to `DeliveryStageDisposition`.
//!   Dependency: `DeliveryStageDisposition::name` and `DeliveryStageDisposition::wire_code`.
//!   Outcome: returns the exact `DeliveryStageDisposition`, `&'static str`, or `u8`.
//!
//! Branches (`DeliveryStageCapabilityIdentifier::from_inner_family_role` and `DeliveryStageCapabilityIdentifier::inner_family_role`):
//! - `BRANCH-CAPABILITY-INNER-ROLE-MAPPING`: Condition: `from_inner_family_role` is called on any `DeliveryStageInnerFamilyRole` from [`crate::declaration`], or `inner_family_role` is called on any `DeliveryStageCapabilityIdentifier`.
//!   Decision: exhaustive `match` maps the eight inner family roles bijectively onto their matching `DeliveryStageCapabilityIdentifier` variants and maps `StageDispatch` and `ReceiptAcceptance` to `None` (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the exact `DeliveryStageCapabilityIdentifier` or `Option<DeliveryStageInnerFamilyRole>`.
//!
//! Branches (`DeliveryStageRefusalDetail::kind`):
//! - `BRANCH-REFUSAL-DETAIL-KIND`: Condition: `DeliveryStageRefusalDetail::kind(&self)` is called on any closed `DeliveryStageRefusalDetail` variant.
//!   Decision: exhaustive `match` projects each variant onto its unique parameterless `DeliveryStageRefusalKind` (`ReceiptForm`, `EntitlementScopeGrant`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`) for structured instrumentation (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns the matching `DeliveryStageRefusalKind`.
//!
//! Branches (`DeliveryStageRecoveredInputs` construction, inspection, extraction, and secret-free formatting):
//! - `BRANCH-RECOVERED-INPUTS-EMPTY`: Condition: `DeliveryStageRecoveredInputs::from_params` receives all six `Option` slots as `None`.
//!   Decision: constructs an empty recovery container with `is_empty() == true`, empty `BTreeSet<DeliveryStageInputSlot>`, all-`None` `DeliveryStageRecoveredInputForms`, and all-`None` per-slot form accessors.
//!   Dependency: none.
//!   Outcome: returns empty `DeliveryStageRecoveredInputs`, and `into_params(self)` returns all-`None` `DeliveryStageRecoveredInputsParams`.
//! - `BRANCH-RECOVERED-INPUTS-PRESENT`: Condition: `DeliveryStageRecoveredInputs::from_params` receives one or more move-only single-use products (`IssuanceSecretProduct`, `SingleUseCredentialProduct`, `ReissueWitnessProduct`, `WrapCoinsProduct`, `SignedIntentProduct`, `ClaimVoucherProduct`).
//!   Decision: retains every supplied wrapper privately by move without cloning or reading secret bytes, records its `DeliveryStageInputSlot` in `recovered_slots()`, and projects its closed form descriptor into `DeliveryStageRecoveredInputForms` (`CD-01`, `CD-02`, `CD-05`, `CD-06`, `CD-08`).
//!   Dependency: `IssuanceSecretProduct::form_descriptor`, `SingleUseCredentialProduct::form_descriptor`, `ReissueWitnessProduct::form_descriptor`, `WrapCoinsProduct::form_descriptor`, `SignedIntentProduct::form_descriptor`, and `ClaimVoucherProduct::form_descriptor`.
//!   Outcome: returns non-empty `DeliveryStageRecoveredInputs` whose `into_params(self)` moves every unconsumed wrapper back to the caller unchanged.
//! - `BRANCH-RECOVERED-INPUTS-SECRET-FREE-FORMAT`: Condition: `DeliveryStageRecoveredInputs` is formatted via `Debug` or `Display`, or `DeliveryStageRecoveredInputsParams` is formatted via `Debug`.
//!   Decision: emits only slot spellings from `DeliveryStageInputSlot::name` and closed form descriptors (`form_descriptors()` or per-product `form_descriptor()`), never reading, encoding, or emitting raw secret bytes (`XA-04`).
//!   Dependency: `DeliveryStageInputSlot::name`, `DeliveryStageRecoveredInputs::form_descriptors`, and each wrapped product's `form_descriptor`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`DeliveryStageRecoveredInputs::eq` and `DeliveryStageRecoveredInputsParams::eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-RECOVERED-INPUTS-TEST-EQ-MATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, both `DeliveryStageRecoveredInputs` (or `DeliveryStageRecoveredInputsParams`) values agree on presence (`Some` vs `None`), closed form descriptors, and wrapped payload bytes across all six single-use slots (`issuance_secret`, `holder_credential`, `reissue_witness`, `wrap_coins`, `signed_intent`, `claim_voucher`).
//!   Decision: compares all six optional single-use product slots via each wrapped product's test-support constant-time equality implementation without short-circuiting secret byte comparisons (`CD-01`, `CD-02`, `CD-05`, `CD-06`, `CD-08`).
//!   Dependency: `IssuanceSecretProduct::eq`, `SingleUseCredentialProduct::eq`, `ReissueWitnessProduct::eq`, `WrapCoinsProduct::eq`, `SignedIntentProduct::eq`, and `ClaimVoucherProduct::eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-RECOVERED-INPUTS-TEST-EQ-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, any of the six single-use slots differs in presence (`Some` vs `None`), closed form descriptor, or wrapped payload bytes.
//!   Decision: evaluates each wrapped product's test-support constant-time equality implementation and detects the slot discrepancy (`CD-01`, `CD-02`, `CD-05`, `CD-06`, `CD-08`).
//!   Dependency: `IssuanceSecretProduct::eq`, `SingleUseCredentialProduct::eq`, `ReissueWitnessProduct::eq`, `WrapCoinsProduct::eq`, `SignedIntentProduct::eq`, and `ClaimVoucherProduct::eq`.
//!   Outcome: returns `false`.
//!
//! Branches (`DeliveryStageError` infallible family-refusal constructors):
//! - `BRANCH-ERROR-RECEIPT-FORM-REFUSAL`: Condition: `DeliveryStageError::from_receipt_form_refusal(params)` is called when a delivery input slot or operation form descriptor fails receipt acceptance ahead of decode or single-use consumption (`CD-01` to `CD-06`).
//!   Decision: fixes `disposition = DeliveryStageDisposition::ValueRefusal`, `failed_capability = DeliveryStageCapabilityIdentifier::ReceiptAcceptance`, `recovery_action = DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry`, `cause = RefusalDetail(ReceiptFormRefusal { operation_kind, expected_slot, rejected_form })`, and normalizes `params.unconsumed_inputs` via `!inputs.is_empty()` (`XA-04`).
//!   Dependency: `DeliveryStageRecoveredInputs::is_empty`.
//!   Outcome: returns `DeliveryStageError` with `refusal_detail().is_some()`, `member_source().is_none()`, and recovered non-empty single-use inputs by move.
//! - `BRANCH-ERROR-ENTITLEMENT-SCOPE-GRANT-REFUSAL`: Condition: `DeliveryStageError::from_entitlement_scope_grant_refusal(params)` is called when holder-assisted grant authorship is attempted under an entitlement-scoped credential form (`CD-08`).
//!   Decision: fixes `disposition = DeliveryStageDisposition::ValueRefusal`, `operation_kind = DeliveryStageOperationKind::AssetScopeGrant`, `failed_capability = DeliveryStageCapabilityIdentifier::ReceiptAcceptance`, `recovery_action = DeliveryStageRecoveryAction::UseIssuerMintOrAssetScopeSuite`, `cause = RefusalDetail(HolderAssistedGrantEntitlementScopeRefusal { credential_form })`, and normalizes `params.unconsumed_inputs` (`CD-08`, `XA-04`).
//!   Dependency: `DeliveryStageRecoveredInputs::is_empty`.
//!   Outcome: returns `DeliveryStageError` refusing holder-assisted grant authorship and returning all unconsumed single-use credential, witness, wrap-coins, and signed-intent wrappers by move.
//! - `BRANCH-ERROR-UNSELECTED-IDENTIFIER`: Condition: `DeliveryStageError::from_unselected_identifier(params)` is called when a delivery stage call names a `DeliveryStageIdentifier` absent from `DeliveryStageCallDeps`.
//!   Decision: fixes `disposition = DeliveryStageDisposition::PreEffectFailure`, `failed_capability = DeliveryStageCapabilityIdentifier::StageDispatch`, `recovery_action = DeliveryStageRecoveryAction::SelectDeclaredStageMember`, `cause = RefusalDetail(UnselectedIdentifier { identifier })`, and normalizes `params.unconsumed_inputs` (`XA-04`).
//!   Dependency: `DeliveryStageRecoveredInputs::is_empty`.
//!   Outcome: returns `DeliveryStageError` identifying `StageDispatch` and returning any non-empty unconsumed single-use inputs by move.
//! - `BRANCH-ERROR-REPLAYED-FAILURE`: Condition: `DeliveryStageError::from_replayed_failure(params)` is called on retry of an already-settled failed stage key carrying narrowed data-only `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`].
//!   Decision: widens `params.disposition` via `ReplayedFailureDisposition::into_disposition()`, fixes `failed_capability = DeliveryStageCapabilityIdentifier::IdempotencyCustody`, `recovery_action = DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay`, `cause = RefusalDetail(ReplayedFailure { outcome })`, and sets `unconsumed_inputs = None` because single-use inputs were already returned on the initial refusal (`CD-01` to `CD-06`, `XA-04`).
//!   Dependency: `ReplayedFailureDisposition::into_disposition`.
//!   Outcome: returns `DeliveryStageError` carrying `ObservedSettlementOutcome` with `has_unconsumed_inputs() == false` and `into_unconsumed_inputs() == None`.
//! - `BRANCH-ERROR-LIVE-LEASE-CONFLICT`: Condition: `DeliveryStageError::from_live_lease_conflict(params)` is called when another active non-lapsed lease holds custody of the stage key ahead of this attempt taking custody.
//!   Decision: fixes `disposition = DeliveryStageDisposition::PreEffectFailure`, `failed_capability = DeliveryStageCapabilityIdentifier::IdempotencyCustody`, `recovery_action = DeliveryStageRecoveryAction::RetryAfterLeaseExpiryOrReconcile`, `cause = RefusalDetail(LiveLeaseConflict)`, and normalizes `params.unconsumed_inputs` (`XA-04`).
//!   Dependency: `DeliveryStageRecoveredInputs::is_empty`.
//!   Outcome: returns `DeliveryStageError` identifying `IdempotencyCustody` and returning any non-empty unconsumed single-use inputs by move.
//! - `BRANCH-ERROR-KEY-PAYLOAD-MISMATCH`: Condition: `DeliveryStageError::from_key_payload_mismatch(params)` is called when a retried stage key carries an `InputFingerprint` disagreeing with the stored attempt before effect custody.
//!   Decision: fixes `disposition = DeliveryStageDisposition::ValueRefusal`, `failed_capability = DeliveryStageCapabilityIdentifier::IdempotencyCustody`, `recovery_action = DeliveryStageRecoveryAction::IssueFreshIdempotencyKey`, `cause = RefusalDetail(KeyPayloadMismatch)`, and normalizes `params.unconsumed_inputs` (`XA-04`).
//!   Dependency: `DeliveryStageRecoveredInputs::is_empty`.
//!   Outcome: returns `DeliveryStageError` refusing mismatched key reuse and returning any non-empty unconsumed single-use inputs by move.
//! - `BRANCH-ERROR-ALREADY-CLAIMED-OUTPUT`: Condition: `DeliveryStageError::from_already_claimed_single_use_output(params)` is called on retry of a committed stage whose claim-once single-use output slot (such as `DeliveryStageOutputSlot::HandedOverIssuanceSecret`) was already delivered by move (`CD-06`).
//!   Decision: fixes `disposition = DeliveryStageDisposition::SettledPostEffectFailure`, `failed_capability = DeliveryStageCapabilityIdentifier::IdempotencyCustody`, `recovery_action = DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay`, `cause = RefusalDetail(AlreadyClaimedSingleUseOutput { output_slot })`, and sets `unconsumed_inputs = None` (`CD-06`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `DeliveryStageError` with `has_unconsumed_inputs() == false` and `into_unconsumed_inputs() == None`.
//!
//! Branches (`DeliveryStageError` infallible opaque-member-source constructors):
//! - `BRANCH-ERROR-PRE-EFFECT-MEMBER-SOURCE`: Condition: `DeliveryStageError::from_pre_effect_member_source(params)` wraps a concrete member error (`Box<dyn std::error::Error + Send + Sync + 'static>`) raised on `PreEffectDeliveryDisposition::ValueRefusal` or `PreEffectDeliveryDisposition::PreEffectFailure` (`CD-01` to `CD-06`).
//!   Decision: widens `params.disposition` via `PreEffectDeliveryDisposition::into_disposition()`, stores `params.source` unchanged as a uniquely owned opaque member source with zero concrete-specific variants, preserves `params.operation_kind`, `params.failed_capability`, and `params.recovery_action`, and normalizes `params.unconsumed_inputs` (`XA-04`).
//!   Dependency: `PreEffectDeliveryDisposition::into_disposition` and `DeliveryStageRecoveredInputs::is_empty`.
//!   Outcome: returns `DeliveryStageError` with `refusal_detail().is_none()`, `member_source().is_some()`, and recovered non-empty single-use inputs by move.
//! - `BRANCH-ERROR-SETTLED-POST-EFFECT-MEMBER-SOURCE`: Condition: `DeliveryStageError::from_settled_post_effect_member_source(params)` wraps a concrete member error observed after an irreversible delivery effect settled (`CD-01` to `CD-06`).
//!   Decision: fixes `disposition = DeliveryStageDisposition::SettledPostEffectFailure`, stores `params.source` unchanged as a uniquely owned opaque member source, preserves `params.operation_kind`, `params.failed_capability`, and `params.recovery_action`, and sets `unconsumed_inputs = None` (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `DeliveryStageError` with `member_source().is_some()`, `has_unconsumed_inputs() == false`, and `into_unconsumed_inputs() == None`.
//! - `BRANCH-ERROR-AMBIGUOUS-IN-FLIGHT-MEMBER-SOURCE`: Condition: `DeliveryStageError::from_ambiguous_in_flight_member_source(params)` wraps a concrete member error raised while an irreversible delivery effect is in flight under durable lease custody (`CD-01` to `CD-06`).
//!   Decision: fixes `disposition = DeliveryStageDisposition::AmbiguousInFlightFailure`, `recovery_action = DeliveryStageRecoveryAction::ReconcileInFlightLease`, stores `params.source` unchanged as a uniquely owned opaque member source, preserves `params.operation_kind` and `params.failed_capability`, and sets `unconsumed_inputs = None` because single-use inputs remain in durable store custody (`XA-04`).
//!   Dependency: none.
//!   Outcome: returns `DeliveryStageError` directing callers strictly to lease reconciliation with `has_unconsumed_inputs() == false` and `into_unconsumed_inputs() == None`.
//!
//! Branches (`DeliveryStageError` inspection, opaque-source downcasting, and by-value single-use recovery):
//! - `BRANCH-ERROR-OPAQUE-SOURCE-RECOVERY-MATCH`: Condition: `member_source()`, `std::error::Error::source()`, or `downcast_member_source::<E>()` is called on a `DeliveryStageError` whose cause is `MemberSource` holding concrete error type `E`.
//!   Decision: exposes the uniquely owned trait object reference and downcasts by exact concrete type `E` without cloning or altering the member error (`XA-04`).
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: `member_source()` and `Error::source()` return `Some(source)` and `downcast_member_source::<E>()` returns `Some(&E)`.
//! - `BRANCH-ERROR-OPAQUE-SOURCE-RECOVERY-ABSENT-OR-MISMATCH`: Condition: `member_source()`, `std::error::Error::source()`, or `downcast_member_source::<E>()` is called on a `RefusalDetail` error, or `downcast_member_source::<OtherType>()` is called on a `MemberSource` error holding a different concrete type.
//!   Decision: returns `None` without panicking or fabricating synthetic member errors.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-SINGLE-USE-BY-VALUE-RECOVERY`: Condition: `has_unconsumed_inputs()`, `recovered_input_forms()`, and consuming `into_unconsumed_inputs(self)` are called across `DeliveryStageError` values with non-empty recovered inputs versus absent, empty, replayed-failure, already-claimed, settled-post-effect, or ambiguous-in-flight errors.
//!   Decision: returns `true`, `Some(DeliveryStageRecoveredInputForms)`, and `Some(DeliveryStageRecoveredInputs)` by move exclusively when non-empty unconsumed single-use inputs were attached to a `ValueRefusal` or `PreEffectFailure` error; returns `false`, `None`, and `None` otherwise (`CD-01`, `CD-02`, `CD-05`, `CD-06`, `CD-08`, `XA-04`).
//!   Dependency: `DeliveryStageRecoveredInputs::form_descriptors`.
//!   Outcome: moves every unconsumed single-use issuance-secret, credential, witness, wrap-coins, signed-intent, and claim-voucher wrapper back to the caller intact or returns `None`.
//!
//! Branches (`DeliveryStageError` outer equality, secret-free `Debug`/`Display`, and `DeliveryStageErrorIdentifierError` `Display`/`source`):
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `DeliveryStageError` values are compared via `PartialEq` / `Eq`.
//!   Decision: compares `disposition`, `operation_kind`, `failed_capability`, `recovery_action`, cause arm (`RefusalDetail(a) == RefusalDetail(b)` and `MemberSource(_) == MemberSource(_)`, distinguishing `RefusalDetail` from `MemberSource`), and `recovered_input_forms()` (`Option<DeliveryStageRecoveredInputForms>`) without comparing opaque member-source payloads or raw secret bytes in production.
//!   Dependency: `DeliveryStageRecoveredInputs::form_descriptors`.
//!   Outcome: returns `true` iff all outer fields, cause arm/refusal detail, and recovered input form descriptors match; returns `false` on any single-field difference.
//! - `BRANCH-ERROR-SECRET-FREE-DISPLAY-AND-DEBUG`: Condition: any `DeliveryStageError` value (family refusal or opaque member source, with or without recovered single-use wrappers) is formatted via `std::fmt::Display` or `std::fmt::Debug`.
//!   Decision: formats closed identifier spellings (`disposition.name()`, `operation_kind.name()`, `failed_capability.name()`, `recovery_action.name()`, `refusal_kind.name()`), closed form descriptors, and member-source formatting without ever reading raw secret bytes, leaking private wrapper contents, or suggesting insecure bypasses (`XA-04`).
//!   Dependency: `DeliveryStageDisposition::name`, `DeliveryStageOperationKind::name`, `DeliveryStageCapabilityIdentifier::name`, `DeliveryStageRecoveryAction::name`, `DeliveryStageRefusalDetail::kind`, `DeliveryStageRefusalKind::name`, and `DeliveryStageRecoveredInputs::fmt`.
//!   Outcome: writes secret-free diagnostic text naming failed capability and safe recovery action and returns `std::fmt::Result`.
//! - `BRANCH-IDENTIFIER-ERROR-DISPLAY-AND-SOURCE`: Condition: any `DeliveryStageErrorIdentifierError` variant (`UnrecognizedName` or `InvalidWireCode`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostic text using `DeliveryStageErrorDomain::name` and returns `None` from `source()`.
//!   Dependency: `DeliveryStageErrorDomain::name`.
//!   Outcome: writes secret-free `Display` output and returns `None` from `source()`.

mod delivery_error;
mod error_fmt;
mod identifiers;
mod identifiers_capabilities;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod recovered_inputs;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_constructors;
#[cfg(test)]
mod test_error_inspection_and_fmt;
#[cfg(test)]
mod test_projections;
#[cfg(test)]
mod test_recovered_inputs;

pub use self::interface::{
    AlreadyClaimedSingleUseOutputErrorParams, AmbiguousInFlightMemberErrorParams,
    DeliveryStageCapabilityIdentifier, DeliveryStageCapabilityIdentifierAdmissionReturn,
    DeliveryStageDisposition, DeliveryStageDispositionAdmissionReturn,
    DeliveryStageDispositionPhase, DeliveryStageError, DeliveryStageErrorDomain,
    DeliveryStageErrorDomainAdmissionReturn, DeliveryStageErrorIdentifierError,
    DeliveryStageRecoveredInputForms, DeliveryStageRecoveredInputs,
    DeliveryStageRecoveredInputsParams, DeliveryStageRecoveryAction,
    DeliveryStageRecoveryActionAdmissionReturn, DeliveryStageRefusalDetail,
    DeliveryStageRefusalKind, DeliveryStageRefusalKindAdmissionReturn,
    EntitlementScopeGrantRefusalErrorParams, KeyPayloadMismatchErrorParams,
    LiveLeaseConflictErrorParams, PostCustodyDeliveryDisposition, PreEffectDeliveryDisposition,
    PreEffectMemberErrorParams, ReceiptFormRefusalErrorParams, ReplayedFailureDisposition,
    ReplayedFailureErrorParams, SettledPostEffectMemberErrorParams,
    UnselectedIdentifierErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AlreadyClaimedSingleUseOutputErrorParamsOverrides, AmbiguousInFlightMemberErrorParamsOverrides,
    DeliveryStageRecoveredInputFormsOverrides, DeliveryStageRecoveredInputsOverrides,
    DeliveryStageRecoveredInputsParamsOverrides, EntitlementScopeGrantRefusalErrorParamsOverrides,
    KeyPayloadMismatchErrorParamsOverrides, LiveLeaseConflictErrorParamsOverrides,
    PreEffectMemberErrorParamsOverrides, ReceiptFormRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SettledPostEffectMemberErrorParamsOverrides,
    UnselectedIdentifierErrorParamsOverrides, build_already_claimed_single_use_output_error_params,
    build_ambiguous_in_flight_member_error_params, build_delivery_stage_error,
    build_delivery_stage_member_error, build_delivery_stage_recovered_input_forms,
    build_delivery_stage_recovered_inputs, build_delivery_stage_recovered_inputs_params,
    build_entitlement_scope_grant_refusal_error_params, build_key_payload_mismatch_error_params,
    build_live_lease_conflict_error_params, build_pre_effect_member_error_params,
    build_receipt_form_refusal_error_params, build_replayed_failure_error_params,
    build_settled_post_effect_member_error_params, build_unselected_identifier_error_params,
};
