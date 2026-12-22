//! Consumption-stage sidecar, 2-of-3 quorum, tier-freshness, and cipher-geometry acceptance function (`IC-05`, `EC-01` to `EC-08`, `CR-01`, `CR-04`, `CR-08`, `XA-06`) over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This folder owns the single pre-run and receipt acceptance function (`admit_consumption_stage_composition`), its closed form-descriptor input surface, and the distinct composition-refusal error type (`ConsumptionStageCompositionRefusal`) for the non-irreversible read-path `consumption-stage-port` family package.
//! Both the pre-run DAG fold (`plan-orchestrator/fold`) and receipt-side concrete/call validation invoke `admit_consumption_stage_composition` over member declarations, stage plan parameters, and closed input form descriptors alone — reading zero runtime payload bytes, performing zero decoding, zero process-boundary I/O, and zero secret exposure, and keeping `ConsumptionStageCompositionRefusal` strictly separate from `ConsumptionStageError` and runtime value refusals (with zero dependency on `consumption-stage-port/error` or `consumption-stage-port/port`).
//!
//! Requirements:
//! - `IC-05`
//! - `EC-01`
//! - `EC-02`
//! - `EC-03`
//! - `EC-04`
//! - `EC-05`
//! - `EC-06`
//! - `EC-07`
//! - `EC-08`
//! - `CR-01`
//! - `CR-04`
//! - `CR-08`
//! - `XA-06`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across every closed enum):
//! - Closed freshness-window discriminator identifier `ConsumptionFreshnessWindowKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `StateViewTauSoft`, `WalletAssertionTauWallet`):
//!   - Declares `ALL = [Self::StateViewTauSoft, Self::WalletAssertionTauWallet]` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` (`"state_view_tau_soft"`, `"wallet_assertion_tau_wallet"`), typing `τ_soft` versus `τ_wallet` freshness-bound refusals without carrying closed-set names as text (`EC-04`, `XA-06`).
//! - Closed bounded input form-descriptor structs and sum (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, computable strictly from declarations, plan parameters, and product form descriptors with zero runtime payload values; omitting `Copy` solely where `BTreeSet` fields forbid `Copy`):
//!   - `AuthorizeAttemptInputForms`: `{ pub attempt_context_forms: BTreeSet<AttemptContextFormSummary> }` holding the non-empty ordered set of distinct `AttemptContextFormSummary` values across single-context fold/receipt calls and paginated `EC-05` batch slices (using `BTreeSet` rather than a list so batch form validation is order-independent and reproducible while checking every distinct context form in a batch).
//!   - `UnwrapAndDecryptGroupInputForms`: holds `pub attempt_context_form: AttemptContextFormSummary` alongside pre-decapsulation receipt forms (`pub hash_card_form: DeploymentHashCardFormDescriptor`, `pub compatibility_statement_form: CompatibilityStatementFormDescriptor`, `pub release_set_form: ReleaseCompatibilitySetFormDescriptor`, `pub piece_geometry_form: PieceGeometryForm`, `pub group_index_form: GroupIndexForm`, `pub sidecar_entry_form: SidecarEntryFormDescriptor`, `pub sidecar_root_form: MerkleRootForm`).
//!     Also holds piece-acquisition and Option C1 verification forms (`pub ciphertext_slice_form: MerkleVerifiedSliceForm`, `pub sidecar_slice_form: MerkleVerifiedSliceForm`, `pub plaintext_root_form: MerkleRootForm`, `pub plaintext_outboard_form: Option<MerkleOutboardForm>`, `pub verification_secret_form: Option<MerkleVerificationSecretForm>`, `pub ciphertext_locator_form: SwarmLocatorForm`, `pub sidecar_locator_form: SwarmLocatorForm`), credential-unwrap forms (`pub parameter_set_form: ParameterSetFormDescriptor`, `pub envelope_form: EnvelopeProductFormDescriptor`, `pub envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor`), and `pub single_use_decrypt_forms: BTreeSet<SingleUseFormDescriptor>` (empty when no pre-derived single-use decrypt handle is supplied, or holding the distinct `MemoryOnly` decrypt forms matching `plan_params.decrypt_form().single_use_decrypt_input_form()`).
//!   - `EvaluateIntervalZeroizationInputForms`: `{ pub attempt_context_form: AttemptContextFormSummary, pub live_single_use_forms: BTreeSet<SingleUseFormDescriptor> }` holding the attempt context form summary and the distinct `MemoryOnly` single-use decrypt forms active across live decrypt slots awaiting `HARD`-tier destruction (admitting heterogeneous member-accepted `MemoryOnly` decrypt forms simultaneously because `HARD`-tier interval-end zeroization destroys all live decrypt material kinds together).
//!   - `ConsumptionStageInputForms`: closed sum enumerating `AuthorizeAttempt(AuthorizeAttemptInputForms)`, `UnwrapCredentialAndDecryptGroup(UnwrapAndDecryptGroupInputForms)`, and `EvaluateIntervalZeroization(EvaluateIntervalZeroizationInputForms)`, exposing `pub const fn operation(&self) -> ConsumptionOperationKind`.
//! - Direct acceptance function and named signature aliases (returning `ConsumptionOutputFormDescriptor` or `ConsumptionStageCompositionRefusal` directly with zero per-function return wrapper struct and zero `deps` collaborator struct because acceptance is a pure check over declarations, plan parameters, and form descriptors):
//!   - `pub type ConsumptionStageAcceptanceReturn = Result<ConsumptionOutputFormDescriptor, ConsumptionStageCompositionRefusal>;`
//!   - `pub type AdmitConsumptionStageCompositionFn = fn(&ConsumptionStageMemberDeclaration, &ConsumptionStagePlanParams, &ConsumptionStageInputForms) -> ConsumptionStageAcceptanceReturn;`
//!   - `pub fn admit_consumption_stage_composition(declaration: &ConsumptionStageMemberDeclaration, plan_params: &ConsumptionStagePlanParams, input_forms: &ConsumptionStageInputForms) -> ConsumptionStageAcceptanceReturn`
//! - Distinct uniquely owned secret-free thread-safe pre-run composition refusal error `ConsumptionStageCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw strings or secret bytes, `std::error::Error::source` returning `None`, separate from `ConsumptionStageError` and runtime value refusals):
//!   - Operation, collaborator, and invariant refusals: `OperationNotAccepted { operation: ConsumptionOperationKind }`, `OperationInputFormMismatch { expected_operation: ConsumptionOperationKind, actual_operation: ConsumptionOperationKind }`, `RequiredInnerFamilyMissing { operation: ConsumptionOperationKind, inner_family: ConsumptionInnerFamilyKind }`, and `RequiredCrossSlotRelationMissing { operation: ConsumptionOperationKind, relation: ConsumptionCrossSlotRelation }`.
//!   - Policy-ceiling refusals: `QuorumConfiguredNodesBelowDeclarationMinimum { configured_nodes: u8, declaration_min_nodes: u8 }`, `QuorumRequiredAgreementsBelowDeclarationMinimum { required_agreements: u8, declaration_min_agreements: u8 }`, `FreshnessWindowExceedsDeclarationMaximum { window_kind: ConsumptionFreshnessWindowKind, actual_seconds: u32, declaration_max_seconds: u32 }`, `PendingSettlementAttemptsExceedDeclarationMaximum { actual_attempts: u16, declaration_max_attempts: u16 }`, and `BatchSizeExceedsDeclarationMaximum { actual_batch_size: u16, declaration_max_batch_size: u16 }`.
//!   - Declaration pre-decapsulation and acquisition slot-acceptance refusals: `HashCardFormNotAccepted { form: DeploymentHashCardFormDescriptor }`, `CompatibilityStatementFormNotAccepted { form: CompatibilityStatementFormDescriptor }`, `ReleaseSetFormNotAccepted { form: ReleaseCompatibilitySetFormDescriptor }`, `PieceGeometryFormNotAccepted { form: PieceGeometryForm }`, `GroupIndexFormNotAccepted { form: GroupIndexForm }`, `CommitmentSchemeNotAccepted { scheme_id: CommitmentSchemeId }`, `DisclosureModeNotAccepted { disclosure_mode: PlaintextRootDisclosureMode }`, `PlaintextOutboardFormNotAccepted { form: MerkleOutboardForm }`, and `SwarmLocatorFormNotAccepted { slot: ConsumptionInputSlot, form: SwarmLocatorForm }`.
//!   - Declaration cryptographic, chain, and single-use slot-acceptance refusals: `CredentialFormNotAccepted { credential_form: CredentialForm }`, `EnvelopeAlgebraNotAccepted { algebra: EnvelopeAlgebraIdentifier }`, `WrapSuiteNotAccepted { wrap_suite: SidecarWrapSuiteIdentifier }`, `ChainFormsNotAccepted { chain_forms: SuiteChainFormsIdentifier }`, `HandshakeKeyFormNotAccepted { form: HandshakeKeyCommitmentFormDescriptor }`, and `SingleUseDecryptFormNotAccepted { actual_form: SingleUseFormDescriptor }`.
//!   - Attempt-context form refusals: `EmptyAttemptContextFormSet`, `AttemptContextAssetRootSchemeMismatch { expected_scheme_id: CommitmentSchemeId, actual_scheme_id: CommitmentSchemeId }`, `AttemptContextDeploymentIdFormMismatch { expected_form: DeploymentIdFormDescriptor, actual_form: DeploymentIdFormDescriptor }`, `AttemptContextParameterSetDigestFormMismatch { expected_form: ParameterSetDigestFormDescriptor, actual_form: ParameterSetDigestFormDescriptor }`, `AttemptContextPrincipalFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, and `AttemptContextEntitlementFormMismatch { expected_form: EntitlementIdFormDescriptor, actual_form: EntitlementIdFormDescriptor }`.
//!   - Key-form, interval, tier, and received-slot refusals: `AttemptContextHandshakeKeyFormMismatch { expected_form: HandshakeKeyCommitmentFormDescriptor, actual_form: HandshakeKeyCommitmentFormDescriptor }`, `AttemptContextDeviceKeyFormMismatch { expected_form: HandshakeKeyCommitmentFormDescriptor, actual_form: HandshakeKeyCommitmentFormDescriptor }`, `AttemptContextIntervalFormMismatch { expected_form: IntervalIndexFormDescriptor, actual_form: IntervalIndexFormDescriptor }`, `AttemptContextTierBelowMinimum { declared_tier: SettlementTierIdentifier, min_tier: SettlementTierIdentifier }`, `PairwiseEnvelopeAlgebraRefused { slot: ConsumptionInputSlot, algebra: EnvelopeAlgebraIdentifier }`, `NonMemoryOnlySingleUseDecryptFormRefused { actual_form: SingleUseFormDescriptor }`, and `InputSlotFormMismatch { slot: ConsumptionInputSlot }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `<Type>Overrides` and `build_<type>` builders for `AuthorizeAttemptInputForms`, `UnwrapAndDecryptGroupInputForms`, and `EvaluateIntervalZeroizationInputForms` (with zero enum builders for `ConsumptionFreshnessWindowKind`, `ConsumptionStageInputForms`, or `ConsumptionStageCompositionRefusal`), plus production-typed function mock `mock_admit_consumption_stage_composition` implementing `AdmitConsumptionStageCompositionFn` with identical signature and zero configuration bags (zero `port_substitute`, zero `reconcile`).
//!
//! Branches (closed-set canonical `Ord` and `ALL` ordering across `ConsumptionFreshnessWindowKind` and `ConsumptionStageInputForms`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ConsumptionFreshnessWindowKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, and `ConsumptionStageInputForms` variants and carried form-descriptor fields are compared under derived `Ord`.
//!   Decision: derived `Ord` ranks `ConsumptionFreshnessWindowKind::StateViewTauSoft` ahead of `ConsumptionFreshnessWindowKind::WalletAssertionTauWallet` in strictly ascending `ALL` order and orders `ConsumptionStageInputForms` deterministically by variant then carried fields.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic input-form ordering.
//!
//! Branches (`ConsumptionFreshnessWindowKind::name`):
//! - `BRANCH-FRESHNESS-WINDOW-KIND-SPELLING`: Condition: any `ConsumptionFreshnessWindowKind` variant (`StateViewTauSoft` or `WalletAssertionTauWallet`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps `StateViewTauSoft` to `"state_view_tau_soft"` and `WalletAssertionTauWallet` to `"wallet_assertion_tau_wallet"`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling.
//!
//! Branches (`ConsumptionStageInputForms::operation`):
//! - `BRANCH-INPUT-FORMS-OPERATION`: Condition: any `ConsumptionStageInputForms` variant (`AuthorizeAttempt`, `UnwrapCredentialAndDecryptGroup`, or `EvaluateIntervalZeroization`) is queried via `operation(&self)`.
//!   Decision: exhaustive `match` projects each input-form variant onto its matching `ConsumptionOperationKind` (`AuthorizeAttempt`, `UnwrapCredentialAndDecryptGroup`, or `EvaluateIntervalZeroization`).
//!   Dependency: none.
//!   Outcome: returns the matching `ConsumptionOperationKind`.
//!
//! Branches (`admit_consumption_stage_composition`):
//! - `BRANCH-ACCEPT-OPERATION-NOT-ACCEPTED`: Condition: `!declaration.accepted_operations().contains(&plan_params.operation())`.
//!   Decision: refuses operations absent from the member declaration's admitted read-path operation set before evaluating policy bounds or input forms (`IC-05`, `EC-03`).
//!   Dependency: `ConsumptionStageMemberDeclaration::accepted_operations`, `ConsumptionStagePlanParams::operation`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::OperationNotAccepted { operation: plan_params.operation() })`.
//! - `BRANCH-ACCEPT-OPERATION-INPUT-MISMATCH`: Condition: `plan_params.operation()` is accepted by `declaration` and `input_forms.operation() != plan_params.operation()`.
//!   Decision: refuses mismatched input form descriptors whose operation arm disagrees with the stage plan's selected `ConsumptionOperationKind` (`IC-05`, `EC-03`).
//!   Dependency: `ConsumptionStageInputForms::operation` and `ConsumptionStagePlanParams::operation`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::OperationInputFormMismatch { expected_operation: plan_params.operation(), actual_operation: input_forms.operation() })`.
//! - `BRANCH-ACCEPT-REQUIRED-INNER-FAMILY-MISSING`: Condition: operation matches and is accepted, and `declaration.fixed_inner_families()` omits a required `ConsumptionInnerFamilyKind` for `plan_params.operation()` (`ChainQuorumRead`, `ClockFreshness`, `DeviceSignature`, and `CustodyRead` on `AuthorizeAttempt`; `SidecarPreDecapsulation`, `EnvelopeUnwrap`, `CredentialKem`, `KeyDerivation`, `PayloadCipher`, `MerkleHashing`, and `CustodyRead` on `UnwrapCredentialAndDecryptGroup`, plus `PlaintextCasCommit` solely when `plan_params.acquisition_form().emitted_plaintext_output_form().is_cas_committable()` is `true` because `Keyed` and `Absent` modes are excluded from unkeyed public CAS commit; and `ChainQuorumRead`, `ClockFreshness`, and `CustodyRead` on `EvaluateIntervalZeroization`).
//!   Decision: fails closed when the member's fixed inner collaborator set lacks an inner family required by the selected read-path operation (`IC-05`, `EC-01`, `EC-02`, `EC-03`, `EC-04`, `EC-06`, `EC-07`, `EC-08`, `XA-06`), reporting the lowest missing `ConsumptionInnerFamilyKind` in ascending `Ord` order.
//!   Dependency: `ConsumptionStageMemberDeclaration::fixed_inner_families`, `PieceAcquisitionReceiptFormDescriptor::emitted_plaintext_output_form`, `DecryptedPlaintextOutputForm::is_cas_committable`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::RequiredInnerFamilyMissing { operation: plan_params.operation(), inner_family })`.
//! - `BRANCH-ACCEPT-REQUIRED-CROSS-SLOT-RELATION-MISSING`: Condition: operation and required inner families are admitted, and `declaration.required_cross_slot_relations()` omits a required `ConsumptionCrossSlotRelation` for `plan_params.operation()` (`AttemptContextMatchesCredentialIntervalAndHandshakeKey` and `QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet` on `AuthorizeAttempt`; all relations except `QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet` on `UnwrapCredentialAndDecryptGroup`; and `AttemptContextMatchesCredentialIntervalAndHandshakeKey`, `QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet`, and `DecryptMaterialMemoryOnlyAndZeroizedAtHardTier` on `EvaluateIntervalZeroization`).
//!   Decision: fails closed when the member declaration omits an invariant required by the selected operation (`IC-05`, `EC-01`..`EC-08`, `CR-01`, `CR-04`, `CR-08`, `XA-06`), reporting the lowest missing `ConsumptionCrossSlotRelation` in ascending `Ord` order.
//!   Dependency: `ConsumptionStageMemberDeclaration::required_cross_slot_relations` and `BTreeSet::contains`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::RequiredCrossSlotRelationMissing { operation: plan_params.operation(), relation })`.
//! - `BRANCH-ACCEPT-QUORUM-CONFIGURED-NODES-BELOW-MIN`: Condition: operation, inner families, and cross-slot relations are admitted, and `plan_params.quorum_policy().configured_node_count() < declaration.min_quorum_configured_nodes()`.
//!   Decision: refuses plans configuring fewer quorum nodes than the member declaration's minimum floor (`XA-06`).
//!   Dependency: `QuorumViewPolicy::configured_node_count` and `ConsumptionStageMemberDeclaration::min_quorum_configured_nodes`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::QuorumConfiguredNodesBelowDeclarationMinimum { configured_nodes, declaration_min_nodes })`.
//! - `BRANCH-ACCEPT-QUORUM-AGREEMENTS-BELOW-MIN`: Condition: configured node count meets the declaration floor and `plan_params.quorum_policy().required_agreement_count() < declaration.min_quorum_required_agreements()`.
//!   Decision: refuses plans lowering quorum agreement counts below the member declaration's minimum floor (`XA-06`).
//!   Dependency: `QuorumViewPolicy::required_agreement_count` and `ConsumptionStageMemberDeclaration::min_quorum_required_agreements`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::QuorumRequiredAgreementsBelowDeclarationMinimum { required_agreements, declaration_min_agreements })`.
//! - `BRANCH-ACCEPT-FRESHNESS-WINDOW-EXCEEDS-MAX`: Condition: quorum node and agreement floors hold and `plan_params.quorum_policy().tau_soft_seconds() > declaration.max_freshness_window_seconds()` or `plan_params.quorum_policy().tau_wallet_seconds() > declaration.max_freshness_window_seconds()`.
//!   Decision: refuses plans widening `τ_soft` state-view freshness or `τ_wallet` wallet-assertion freshness past the member declaration's maximum ceiling (`EC-04`, `XA-06`), evaluating `StateViewTauSoft` before `WalletAssertionTauWallet`.
//!   Dependency: `QuorumViewPolicy::tau_soft_seconds`, `QuorumViewPolicy::tau_wallet_seconds`, and `ConsumptionStageMemberDeclaration::max_freshness_window_seconds`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::FreshnessWindowExceedsDeclarationMaximum { window_kind, actual_seconds, declaration_max_seconds })`.
//! - `BRANCH-ACCEPT-PENDING-SETTLEMENT-ATTEMPTS-EXCEED-MAX`: Condition: quorum and freshness bounds hold and `plan_params.pending_settlement_backoff().max_attempts() > declaration.max_pending_settlement_attempts()`.
//!   Decision: refuses plans whose `PENDING_SETTLEMENT` retry attempt ceiling exceeds the member declaration's maximum (`EC-05`).
//!   Dependency: `PendingSettlementBackoffBounds::max_attempts` and `ConsumptionStageMemberDeclaration::max_pending_settlement_attempts`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::PendingSettlementAttemptsExceedDeclarationMaximum { actual_attempts, declaration_max_attempts })`.
//! - `BRANCH-ACCEPT-BATCH-SIZE-EXCEEDS-MAX`: Condition: quorum, freshness, and backoff bounds hold and `plan_params.max_batch_size() > declaration.max_batch_size()`.
//!   Decision: refuses plans whose paginated attempt batch ceiling exceeds the member declaration's maximum (`EC-05`).
//!   Dependency: `ConsumptionStagePlanParams::max_batch_size` and `ConsumptionStageMemberDeclaration::max_batch_size`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::BatchSizeExceedsDeclarationMaximum { actual_batch_size, declaration_max_batch_size })`.
//! - `BRANCH-ACCEPT-PLAN-PRE-DECAPSULATION-FORM-NOT-ACCEPTED`: Condition: policy ceilings hold and any pre-decapsulation or cipher-geometry form in `plan_params.pre_decapsulation_form()` is absent from `declaration`'s corresponding accepted set (`hash_card_form`, `statement_form`, `release_set_form`, `piece_geometry_form`, or `group_index_form`, checked in that order).
//!   Decision: refuses plans declaring unaccepted hash-card, compatibility-statement, release-set, piece-geometry, or group-index forms ahead of activation (`IC-05`, `EC-01`, `CR-01`).
//!   Dependency: `ConsumptionStageMemberDeclaration` accepted pre-decapsulation sets and `BTreeSet::contains`.
//!   Outcome: returns the matching `HashCardFormNotAccepted`, `CompatibilityStatementFormNotAccepted`, `ReleaseSetFormNotAccepted`, `PieceGeometryFormNotAccepted`, or `GroupIndexFormNotAccepted` variant of `ConsumptionStageCompositionRefusal`.
//! - `BRANCH-ACCEPT-PLAN-ACQUISITION-FORM-NOT-ACCEPTED`: Condition: pre-decapsulation forms are accepted and any acquisition or Option C1 form in `plan_params.acquisition_form()` is absent from `declaration`'s corresponding accepted set (`commitment_scheme`, `plaintext_disclosure_mode`, `Some(outboard_form)` from `plaintext_outboard_form()`, `ciphertext_locator_form`, or `sidecar_locator_form`, checked in that order).
//!   Decision: refuses plans declaring unaccepted commitment schemes, Option C1 disclosure modes, plaintext outboard forms, or ciphertext/sidecar swarm locator forms (`IC-05`, `EC-02`, `EC-07`).
//!   Dependency: `ConsumptionStageMemberDeclaration` accepted acquisition sets and `BTreeSet::contains`.
//!   Outcome: returns the matching `CommitmentSchemeNotAccepted`, `DisclosureModeNotAccepted`, `PlaintextOutboardFormNotAccepted`, or `SwarmLocatorFormNotAccepted { slot: ConsumptionInputSlot::SwarmLocator, form }` variant of `ConsumptionStageCompositionRefusal`.
//! - `BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED`: Condition: pre-decapsulation and acquisition forms are accepted and any cryptographic, chain, handshake-key, or single-use decrypt form in `plan_params` is absent from `declaration`'s corresponding accepted set (`decrypt_form.credential_form()`, `decrypt_form.envelope_form().envelope_algebra()`, `decrypt_form.wrapped_key_form().wrap_suite()`, `authorization_form.chain_forms()`, `authorization_form.handshake_key_form()`, `authorization_form.device_key_form()`, or `decrypt_form.single_use_decrypt_input_form()`, checked in that order).
//!   Decision: refuses plans selecting unaccepted KEM, recipient-envelope, wrap-suite, chain, handshake/device-key, or memory-only single-use decrypt forms (`IC-05`, `EC-04`, `EC-06`, `EC-08`, `CR-04`, `CR-08`).
//!   Dependency: `ConsumptionStageMemberDeclaration` accepted cryptographic, chain, and single-use sets and `BTreeSet::contains`.
//!   Outcome: returns the matching `CredentialFormNotAccepted`, `EnvelopeAlgebraNotAccepted`, `WrapSuiteNotAccepted`, `ChainFormsNotAccepted`, `HandshakeKeyFormNotAccepted`, or `SingleUseDecryptFormNotAccepted` variant of `ConsumptionStageCompositionRefusal`.
//! - `BRANCH-ACCEPT-EMPTY-ATTEMPT-CONTEXT-FORM-SET`: Condition: all declaration-vs-plan checks pass, `input_forms` is `ConsumptionStageInputForms::AuthorizeAttempt(forms)`, and `forms.attempt_context_forms.is_empty()`.
//!   Decision: refuses empty attempt-context form batches so per-attempt authorization never passes vacuously without a validated `AttemptContextFormSummary` (`EC-03`, `EC-04`, `EC-05`).
//!   Dependency: `BTreeSet::is_empty`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::EmptyAttemptContextFormSet)`.
//! - `BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH`: Condition: all declaration-vs-plan checks pass and any received `AttemptContextFormSummary` (iterated in ascending `Ord` order on `AuthorizeAttempt`, or checked directly on `UnwrapCredentialAndDecryptGroup` and `EvaluateIntervalZeroization`) violates Option C1 `asset_root_scheme` alignment (`CommitmentSchemeId::CtMerkle512_4kV1` when `acquisition_form.plaintext_disclosure_mode() == PlaintextRootDisclosureMode::Public` so Option C1 universal `Public` `asset_root` remains decoupled from deployment `commitment_scheme`, else `acquisition_form.commitment_scheme()`), `deployment_id_form != DeploymentIdFormDescriptor::CanonicalBytes64`, or `parameter_set_digest_form != ParameterSetDigestFormDescriptor::CanonicalBytes64`.
//!   Also triggers (checked next in order) on `entitlement_contract_form != authorization_form.principal_form()`, `holder_identity_form != authorization_form.principal_form()`, `entitlement_id_form != authorization_form.entitlement_form()`, `bound_handshake_key_form != authorization_form.handshake_key_form()`, `device_key_commitment_form != authorization_form.device_key_form()`, `interval_index_form != authorization_form.interval_form()`, or `!declared_tier.satisfies_minimum(authorization_form.min_settlement_tier())`.
//!   Decision: refuses attempt-context form descriptors disagreeing with Option C1 `asset_root` decoupling, chain principal/entitlement widths, admitted handshake/device key forms, interval forms, or declared minimum settlement tier (`EC-02`, `EC-04`, `EC-07`, `XA-06`).
//!   Dependency: `PieceAcquisitionReceiptFormDescriptor::plaintext_disclosure_mode`, `PieceAcquisitionReceiptFormDescriptor::commitment_scheme`, `AttemptAuthorizationFormDescriptor` accessors, and `SettlementTierIdentifier::satisfies_minimum`.
//!   Outcome: returns the matching `AttemptContextAssetRootSchemeMismatch`, `AttemptContextDeploymentIdFormMismatch`, `AttemptContextParameterSetDigestFormMismatch`, `AttemptContextPrincipalFormMismatch`, `AttemptContextEntitlementFormMismatch`, `AttemptContextHandshakeKeyFormMismatch`, `AttemptContextDeviceKeyFormMismatch`, `AttemptContextIntervalFormMismatch`, or `AttemptContextTierBelowMinimum` variant of `ConsumptionStageCompositionRefusal`.
//! - `BRANCH-ACCEPT-PAIRWISE-ENVELOPE-ALGEBRA-REFUSED`: Condition: declaration-vs-plan and `attempt_context_form` checks pass on `ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(forms)`, and `forms.envelope_form.envelope_algebra().is_pairwise_device_pairing_algebra()` or `forms.envelope_secret_key_form.envelope_algebra().is_pairwise_device_pairing_algebra()` (checking `Envelope` before `EnvelopeSecretKey`).
//!   Decision: explicitly refuses `Q17g` pairwise device-pairing envelopes or ephemeral pairing keys on read-path receipt before generic slot-equality checks (`CR-04`, `EC-06`).
//!   Dependency: `EnvelopeProductFormDescriptor::envelope_algebra`, `EnvelopeSecretKeyFormDescriptor::envelope_algebra`, and `EnvelopeAlgebraIdentifier::is_pairwise_device_pairing_algebra`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::PairwiseEnvelopeAlgebraRefused { slot, algebra })` with `slot` set to `ConsumptionInputSlot::Envelope` or `ConsumptionInputSlot::EnvelopeSecretKey`.
//! - `BRANCH-ACCEPT-UNWRAP-SLOT-FORM-MISMATCH`: Condition: declaration-vs-plan, `attempt_context_form`, and non-pairwise envelope checks pass on `ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(forms)`, and any received pre-decapsulation, acquisition, Option C1 plaintext-root/outboard/verification-secret, swarm-locator, parameter-set, recipient-envelope, or sidecar-entry slot form disagrees with `plan_params` (`hash_card_form`, `compatibility_statement_form`, `release_set_form`, `piece_geometry_form`, `group_index_form`, `sidecar_entry_form`, `sidecar_root_form`, `ciphertext_slice_form`, `sidecar_slice_form`, `plaintext_root_form`, `plaintext_outboard_form`, `verification_secret_form`, `ciphertext_locator_form`, `sidecar_locator_form`, `parameter_set_form`, `envelope_form`, or `envelope_secret_key_form`, checked in that order).
//!   Decision: refuses received or fold-wired slot forms disagreeing with the admitted stage plan before any receipt decode or credential exercise (`IC-05`, `EC-01`, `EC-02`, `EC-06`, `EC-07`, `CR-01`, `CR-04`, `CR-08`).
//!   Dependency: `PreDecapsulationReceiptFormDescriptor`, `PieceAcquisitionReceiptFormDescriptor`, and `DecryptAndZeroizationFormDescriptor` accessors.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::InputSlotFormMismatch { slot })` naming the offending `ConsumptionInputSlot`.
//! - `BRANCH-ACCEPT-SINGLE-USE-DECRYPT-FORM-REFUSED`: Condition: prior checks pass on `UnwrapCredentialAndDecryptGroup(forms)` or `EvaluateIntervalZeroization(forms)`, and any `su_form` in `forms.single_use_decrypt_forms` (on unwrap) or `forms.live_single_use_forms` (on interval zeroization), inspected in ascending `Ord` order, has `su_form.custody_class() != Some(SecretCustodyClass::MemoryOnly)` or `!matches!(su_form.material_kind(), Some(SecretMaterialKind::PieceGroupKey | SecretMaterialKind::DerivedKeyMaterial))`, OR is absent from `declaration.accepted_single_use_decrypt_forms()`, OR (solely on `UnwrapCredentialAndDecryptGroup`) differs from `plan_params.decrypt_form().single_use_decrypt_input_form()`.
//!   Decision: refuses public, custody-protected, non-decrypt, unaccepted, or (on decrypt) plan-mismatched single-use decrypt input forms while admitting heterogeneous member-accepted `MemoryOnly` decrypt material forms on `EvaluateIntervalZeroization` so `HARD`-tier zeroization destroys all live decrypt material together (`EC-08`, `CR-01`).
//!   Dependency: `SingleUseFormDescriptor::custody_class`, `SingleUseFormDescriptor::material_kind`, `ConsumptionStageMemberDeclaration::accepted_single_use_decrypt_forms`, `DecryptAndZeroizationFormDescriptor::single_use_decrypt_input_form`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(ConsumptionStageCompositionRefusal::NonMemoryOnlySingleUseDecryptFormRefused { actual_form: su_form })`, `Err(ConsumptionStageCompositionRefusal::SingleUseDecryptFormNotAccepted { actual_form: su_form })`, or `Err(ConsumptionStageCompositionRefusal::InputSlotFormMismatch { slot: ConsumptionInputSlot::SingleUseDecryptInput })`.
//! - `BRANCH-ACCEPT-AUTHORIZE-ATTEMPT-ADMITTED`: Condition: all declaration, inner-family, cross-slot-relation, quorum/freshness/backoff/batch-policy, plan-form, non-empty batch, and `AttemptContextFormSummary` checks pass for `ConsumptionOperationKind::AuthorizeAttempt`.
//!   Decision: computes `ConsumptionOutputFormDescriptor::AttemptAuthorization` with `authorization_form: *plan_params.authorization_form()` and `ConsumptionOutputInheritance` pinning `deployment_id_slot` and `parameter_set_slot` to `ConsumptionInputSlot::AttemptContext`, `piece_geometry_slot` to `PieceGeometry`, `credential_slot` to `Credential`, `attempt_context_slot` to `AttemptContext`, `plaintext_root_slot` to `MerkleRoot`, and `plaintext_outboard_slot` to `Some(ConsumptionInputSlot::PlaintextOutboard)` when `acquisition_form.plaintext_outboard_form().is_some()` else `None` (`IC-05`, `EC-03`, `EC-04`, `EC-05`, `XA-06`).
//!   Dependency: `ConsumptionStagePlanParams::authorization_form` and `PieceAcquisitionReceiptFormDescriptor::plaintext_outboard_form`.
//!   Outcome: returns `Ok(ConsumptionOutputFormDescriptor::AttemptAuthorization { authorization_form, inheritance })` directly.
//! - `BRANCH-ACCEPT-UNWRAP-AND-DECRYPT-ADMITTED`: Condition: all declaration, inner-family (including `PlaintextCasCommit` when `Public`), cross-slot-relation, policy, plan-form, `AttemptContextFormSummary`, non-pairwise envelope, slot-form, and memory-only single-use decrypt checks pass for `ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup`.
//!   Decision: computes `ConsumptionOutputFormDescriptor::DecryptedPieceGroup` carrying `*plan_params.acquisition_form()`, `*plan_params.decrypt_form()`, `plan_params.pre_decapsulation_form().piece_geometry_form()`, `plan_params.acquisition_form().emitted_plaintext_output_form()`, and `ConsumptionOutputInheritance` pinning `deployment_id_slot` to `HashCard`, `parameter_set_slot` to `ParameterSet`, `piece_geometry_slot` to `PieceGeometry`, `credential_slot` to `Credential`, `attempt_context_slot` to `AttemptContext`, `plaintext_root_slot` to `MerkleRoot`, and `plaintext_outboard_slot` to `Some(ConsumptionInputSlot::PlaintextOutboard)` on `Public`/`Keyed` or `None` on `Absent` (`IC-05`, `EC-01`, `EC-02`, `EC-06`, `EC-07`, `EC-08`, `CR-01`, `CR-04`, `CR-08`).
//!   Dependency: `ConsumptionStagePlanParams::acquisition_form`, `ConsumptionStagePlanParams::decrypt_form`, `PreDecapsulationReceiptFormDescriptor::piece_geometry_form`, and `PieceAcquisitionReceiptFormDescriptor::emitted_plaintext_output_form`.
//!   Outcome: returns `Ok(ConsumptionOutputFormDescriptor::DecryptedPieceGroup { acquisition_form, decrypt_form, piece_geometry_form, plaintext_output_form, inheritance })` directly.
//! - `BRANCH-ACCEPT-INTERVAL-ZEROIZATION-ADMITTED`: Condition: all declaration, inner-family, cross-slot-relation, policy, plan-form, `AttemptContextFormSummary`, and memory-only live-single-use checks pass for `ConsumptionOperationKind::EvaluateIntervalZeroization`.
//!   Decision: computes `ConsumptionOutputFormDescriptor::IntervalZeroization` carrying `stop_attempts_tier: plan_params.zeroization_policy().stop_attempts_tier()`, `zeroization_tier: plan_params.zeroization_policy().destroy_decrypt_material_tier()` (`SettlementTierIdentifier::Hard`), and `ConsumptionOutputInheritance` pinning `deployment_id_slot` and `parameter_set_slot` to `ConsumptionInputSlot::AttemptContext`, `piece_geometry_slot` to `PieceGeometry`, `credential_slot` to `Credential`, `attempt_context_slot` to `AttemptContext`, `plaintext_root_slot` to `MerkleRoot`, and `plaintext_outboard_slot` to `Some(ConsumptionInputSlot::PlaintextOutboard)` when `acquisition_form.plaintext_outboard_form().is_some()` else `None` (`IC-05`, `EC-04`, `EC-08`, `XA-06`).
//!   Dependency: `HardZeroizationPolicy::stop_attempts_tier`, `HardZeroizationPolicy::destroy_decrypt_material_tier`, and `PieceAcquisitionReceiptFormDescriptor::plaintext_outboard_form`.
//!   Outcome: returns `Ok(ConsumptionOutputFormDescriptor::IntervalZeroization { stop_attempts_tier, zeroization_tier, inheritance })` directly.
//!
//! Branches (`ConsumptionStageCompositionRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `ConsumptionStageCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats diagnostic text strictly from closed identifiers (`name()`), closed form descriptors, and integer bounds without reading or emitting raw secret bytes or runtime payload values (`IC-05`).
//!   Dependency: closed identifier `name`, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free composition-refusal diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`ConsumptionStageCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-SOURCE-NONE`: Condition: any `ConsumptionStageCompositionRefusal` variant is queried via `std::error::Error::source`.
//!   Decision: every composition refusal originates directly in `consumption-stage-port/acceptance` with zero wrapped callee error.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod slot_checks;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration_and_policy;
#[cfg(test)]
mod test_inputs_and_slots;
#[cfg(test)]
mod test_plan_forms;
#[cfg(test)]
mod test_refusal_diagnostics;
#[cfg(test)]
mod test_unwrap_and_single_use;
mod validation;

use crate::declaration::{
    ConsumptionInputSlot, ConsumptionOutputFormDescriptor, ConsumptionOutputInheritance,
    ConsumptionStageMemberDeclaration, ConsumptionStagePlanParams,
};

pub use interface::{
    AdmitConsumptionStageCompositionFn, AuthorizeAttemptInputForms, ConsumptionFreshnessWindowKind,
    ConsumptionStageAcceptanceReturn, ConsumptionStageCompositionRefusal,
    ConsumptionStageInputForms, EvaluateIntervalZeroizationInputForms,
    UnwrapAndDecryptGroupInputForms,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AuthorizeAttemptInputFormsOverrides, EvaluateIntervalZeroizationInputFormsOverrides,
    UnwrapAndDecryptGroupInputFormsOverrides, build_authorize_attempt_input_forms,
    build_evaluate_interval_zeroization_input_forms, build_unwrap_and_decrypt_group_input_forms,
    mock_admit_consumption_stage_composition,
};

/// Pure pre-run DAG fold and receipt acceptance function checking member declarations, stage plan parameters, and closed input form descriptors without reading runtime payload bytes (`IC-05`, `EC-01`..`EC-08`, `CR-01`, `CR-04`, `CR-08`, `XA-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, EC-03, EC-04, EC-05, XA-06, BRANCH-ACCEPT-AUTHORIZE-ATTEMPT-ADMITTED, BRANCH-ACCEPT-EMPTY-ATTEMPT-CONTEXT-FORM-SET, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-NONE
/// // Contract: admit_consumption_stage_composition admits aligned AuthorizeAttempt form descriptors and refuses an empty attempt-context batch with a secret-free EmptyAttemptContextFormSet refusal whose Error::source() is None.
/// // Arrange: default ChainPq member declaration, AuthorizeAttempt plan params, one valid AttemptContextFormSummary batch, and an empty batch.
/// // Act: call admit_consumption_stage_composition on both batches.
/// // Assert: valid batch returns Ok(ConsumptionOutputFormDescriptor::AttemptAuthorization { .. }) and empty batch returns Err(EmptyAttemptContextFormSet) with non-empty Display and source() == None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use consumption_stage_port::acceptance::{
///     AuthorizeAttemptInputForms, ConsumptionStageCompositionRefusal, ConsumptionStageInputForms,
///     admit_consumption_stage_composition,
/// };
/// use consumption_stage_port::declaration::{
///     AcquisitionSourceKind, AttemptAuthorizationFormDescriptor, AttemptAuthorizationFormParams,
///     AttemptContextFormSummary, ConsumptionCrashRepetition, ConsumptionCrossSlotRelation,
///     ConsumptionEffectClassification, ConsumptionInnerFamilyKind, ConsumptionInputSlot,
///     ConsumptionOperationKind, ConsumptionOutputFormDescriptor, ConsumptionOutputInheritance,
///     ConsumptionPostAdmissionRefusal, ConsumptionStageIdentifier,
///     ConsumptionStageMemberDeclaration, ConsumptionStageMemberDeclarationConstructorParams,
///     ConsumptionStagePlanParams, ConsumptionStagePlanParamsConstructorParams,
///     DecryptAndZeroizationFormDescriptor, DecryptAndZeroizationFormParams,
///     HardZeroizationPolicy, HardZeroizationPolicyConstructorParams,
///     PendingSettlementBackoffBounds, PendingSettlementBackoffParams,
///     PieceAcquisitionReceiptFormDescriptor, PieceAcquisitionReceiptFormParams,
///     PreDecapsulationReceiptFormDescriptor, PreDecapsulationReceiptFormParams, QuorumViewPolicy,
///     QuorumViewPolicyConstructorParams,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PIECE_GROUP_KEY_ENCODED_BYTES,
///     PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
///     WrappedPieceGroupKeyFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::credential_forms::{
///     CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
///     ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
/// };
/// use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
///     MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
/// };
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};
///
/// // Arrange
/// let su_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: SecretFormDescriptor::PieceGroupKey {
///         declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
///     },
/// };
/// let declaration = ConsumptionStageMemberDeclaration::try_new(
///     ConsumptionStageMemberDeclarationConstructorParams {
///         identifier: ConsumptionStageIdentifier::ReadPath,
///         accepted_operations: BTreeSet::from(ConsumptionOperationKind::ALL),
///         accepted_hash_card_forms: BTreeSet::from([
///             DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///         ]),
///         accepted_statement_forms: BTreeSet::from([
///             CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         ]),
///         accepted_release_set_forms: BTreeSet::from([
///             ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         ]),
///         accepted_piece_geometry_forms: BTreeSet::from(PieceGeometryForm::ALL),
///         accepted_group_index_forms: BTreeSet::from(GroupIndexForm::ALL),
///         accepted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///         accepted_disclosure_modes: BTreeSet::from([PlaintextRootDisclosureMode::Public]),
///         accepted_plaintext_outboard_forms: BTreeSet::from([
///             MerkleOutboardForm::PlaintextPublic {
///                 codec_kind: MerkleCodecKind::EvmAbi,
///             },
///         ]),
///         accepted_swarm_locator_forms: BTreeSet::from([
///             SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
///                 scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                 codec_kind: SwarmCodecKind::EvmAbi,
///             },
///             SwarmLocatorForm::MerkleStreamDeploymentSidecar {
///                 scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                 codec_kind: SwarmCodecKind::EvmAbi,
///             },
///         ]),
///         accepted_credential_forms: BTreeSet::from([CredentialForm::C12MpCat5Asset]),
///         accepted_envelope_algebras: BTreeSet::from([EnvelopeAlgebraIdentifier::ModuleLweCat5]),
///         accepted_wrap_suites: BTreeSet::from([SidecarWrapSuiteIdentifier::Kmac256OptionH1]),
///         accepted_chain_forms: BTreeSet::from([SuiteChainFormsIdentifier::ChainPq]),
///         accepted_handshake_key_forms: BTreeSet::from([
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         ]),
///         accepted_single_use_decrypt_forms: BTreeSet::from([su_form]),
///         required_cross_slot_relations: BTreeSet::from(ConsumptionCrossSlotRelation::ALL),
///         fixed_inner_families: BTreeSet::from(ConsumptionInnerFamilyKind::ALL),
///         effect_classification: ConsumptionEffectClassification::NonIrreversibleReadOnly,
///         crash_repetition: ConsumptionCrashRepetition::ReexecuteFromFreshStateView,
///         post_admission_refusal: ConsumptionPostAdmissionRefusal::CanRefuseWithoutIrreversibleEffect,
///         min_quorum_configured_nodes: 3,
///         min_quorum_required_agreements: 2,
///         max_freshness_window_seconds: 600,
///         max_pending_settlement_attempts: 8,
///         max_batch_size: 32,
///     },
/// )?;
/// let authorization_form = AttemptAuthorizationFormDescriptor::try_new(
///     AttemptAuthorizationFormParams {
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///         interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
///         handshake_key_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         device_key_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         min_settlement_tier: SettlementTierIdentifier::Soft,
///         is_priced: true,
///         require_chain_pq_state_and_receipt_proofs: true,
///     },
/// )?;
/// let plan_params = ConsumptionStagePlanParams::try_new(
///     ConsumptionStagePlanParamsConstructorParams {
///         operation: ConsumptionOperationKind::AuthorizeAttempt,
///         pre_decapsulation_form: PreDecapsulationReceiptFormDescriptor::try_new(
///             PreDecapsulationReceiptFormParams {
///                 hash_card_form:
///                     DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///                 statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///                 release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///                 piece_geometry_form: PieceGeometryForm::EvmAbi {
///                     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///                     extent_width: ExtentWireWidth::SixtyFour,
///                 },
///                 group_index_form: GroupIndexForm::EvmAbi,
///                 sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///                 sidecar_root_form: MerkleRootForm::Sidecar {
///                     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                     codec_kind: MerkleCodecKind::EvmAbi,
///                 },
///                 chain_forms: SuiteChainFormsIdentifier::ChainPq,
///             },
///         )?,
///         acquisition_form: PieceAcquisitionReceiptFormDescriptor::try_new(
///             PieceAcquisitionReceiptFormParams {
///                 commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///                 plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///                 ciphertext_slice_form: MerkleVerifiedSliceForm::Ciphertext {
///                     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                     codec_kind: MerkleCodecKind::EvmAbi,
///                 },
///                 sidecar_slice_form: MerkleVerifiedSliceForm::Sidecar {
///                     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                     codec_kind: MerkleCodecKind::EvmAbi,
///                 },
///                 plaintext_root_form: MerkleRootForm::PlaintextPublic {
///                     codec_kind: MerkleCodecKind::EvmAbi,
///                 },
///                 plaintext_outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
///                     codec_kind: MerkleCodecKind::EvmAbi,
///                 }),
///                 verification_secret_form: None,
///                 ciphertext_locator_form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
///                     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                     codec_kind: SwarmCodecKind::EvmAbi,
///                 },
///                 sidecar_locator_form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
///                     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                     codec_kind: SwarmCodecKind::EvmAbi,
///                 },
///                 source_kind: AcquisitionSourceKind::MultiHomedCombined,
///             },
///         )?,
///         authorization_form,
///         decrypt_form: DecryptAndZeroizationFormDescriptor::try_new(
///             DecryptAndZeroizationFormParams {
///                 credential_form: CredentialForm::C12MpCat5Asset,
///                 envelope_form: EnvelopeProductFormDescriptor::from_credential_form(
///                     CredentialForm::C12MpCat5Asset,
///                 ),
///                 envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
///                 parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///                 credential_product_form: CredentialProductFormDescriptor::C12MpCat5Asset,
///                 capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
///                 encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///                 piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///                 wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
///                 single_use_decrypt_input_form: su_form,
///                 stop_attempts_tier: SettlementTierIdentifier::Soft,
///                 zeroization_tier: SettlementTierIdentifier::Hard,
///             },
///         )?,
///         quorum_policy: QuorumViewPolicy::try_new(QuorumViewPolicyConstructorParams {
///             configured_node_count: 3,
///             required_agreement_count: 2,
///             tau_soft_seconds: 120,
///             tau_wallet_seconds: 300,
///             require_chain_pq_proofs: true,
///         })?,
///         pending_settlement_backoff: PendingSettlementBackoffBounds::try_new(
///             PendingSettlementBackoffParams {
///                 max_attempts: 4,
///                 initial_delay_millis: 250,
///                 max_delay_millis: 4_000,
///                 total_deadline_millis: 30_000,
///                 jitter_basis_points: 1_000,
///             },
///         )?,
///         zeroization_policy: HardZeroizationPolicy::try_new(
///             HardZeroizationPolicyConstructorParams {
///                 stop_attempts_tier: SettlementTierIdentifier::Soft,
///                 destroy_decrypt_material_tier: SettlementTierIdentifier::Hard,
///                 retain_persistent_custody_on_interval_end: true,
///                 purge_envelopes_on_device_revocation: true,
///                 memory_only_material_kinds: BTreeSet::from([
///                     SecretMaterialKind::DecryptedCredential,
///                     SecretMaterialKind::PieceGroupKey,
///                     SecretMaterialKind::CipherState,
///                     SecretMaterialKind::DerivedKeyMaterial,
///                 ]),
///             },
///         )?,
///         max_batch_size: 16,
///     },
/// )?;
/// let valid_inputs = ConsumptionStageInputForms::AuthorizeAttempt(AuthorizeAttemptInputForms {
///     attempt_context_forms: BTreeSet::from([AttemptContextFormSummary {
///         asset_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///         entitlement_contract_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///         holder_identity_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         bound_handshake_key_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         device_key_commitment_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         interval_index_form: IntervalIndexFormDescriptor::UnconstrainedU64,
///         declared_tier: SettlementTierIdentifier::Soft,
///     }]),
/// });
/// let empty_inputs = ConsumptionStageInputForms::AuthorizeAttempt(AuthorizeAttemptInputForms {
///     attempt_context_forms: BTreeSet::new(),
/// });
///
/// // Act
/// let admitted = admit_consumption_stage_composition(&declaration, &plan_params, &valid_inputs)?;
/// let refused = admit_consumption_stage_composition(&declaration, &plan_params, &empty_inputs)
///     .expect_err("empty attempt-context batch must be refused");
///
/// // Assert
/// assert_eq!(
///     admitted,
///     ConsumptionOutputFormDescriptor::AttemptAuthorization {
///         authorization_form,
///         inheritance: ConsumptionOutputInheritance {
///             deployment_id_slot: ConsumptionInputSlot::AttemptContext,
///             parameter_set_slot: ConsumptionInputSlot::AttemptContext,
///             piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
///             credential_slot: ConsumptionInputSlot::Credential,
///             attempt_context_slot: ConsumptionInputSlot::AttemptContext,
///             plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
///             plaintext_outboard_slot: Some(ConsumptionInputSlot::PlaintextOutboard),
///         },
///     }
/// );
/// assert_eq!(refused, ConsumptionStageCompositionRefusal::EmptyAttemptContextFormSet);
/// assert!(refused.to_string().contains("attempt_context"));
/// assert!(refused.source().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_consumption_stage_composition(
    declaration: &ConsumptionStageMemberDeclaration,
    plan_params: &ConsumptionStagePlanParams,
    input_forms: &ConsumptionStageInputForms,
) -> ConsumptionStageAcceptanceReturn {
    let operation = plan_params.operation();
    if !declaration.accepted_operations().contains(&operation) {
        return Err(ConsumptionStageCompositionRefusal::OperationNotAccepted { operation });
    }
    let actual_operation = input_forms.operation();
    if actual_operation != operation {
        return Err(
            ConsumptionStageCompositionRefusal::OperationInputFormMismatch {
                expected_operation: operation,
                actual_operation,
            },
        );
    }
    validation::validate_required_inner_families(declaration, plan_params)?;
    validation::validate_required_cross_slot_relations(declaration, plan_params)?;
    validation::validate_policy_ceilings(declaration, plan_params)?;
    validation::validate_plan_forms(declaration, plan_params)?;

    let plaintext_outboard_slot = plan_params
        .acquisition_form()
        .plaintext_outboard_form()
        .map(|_| ConsumptionInputSlot::PlaintextOutboard);

    match input_forms {
        ConsumptionStageInputForms::AuthorizeAttempt(forms) => {
            if forms.attempt_context_forms.is_empty() {
                return Err(ConsumptionStageCompositionRefusal::EmptyAttemptContextFormSet);
            }
            for &summary in &forms.attempt_context_forms {
                slot_checks::validate_attempt_context_form(plan_params, summary)?;
            }
            Ok(ConsumptionOutputFormDescriptor::AttemptAuthorization {
                authorization_form: plan_params.authorization_form(),
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::AttemptContext,
                    parameter_set_slot: ConsumptionInputSlot::AttemptContext,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot,
                },
            })
        }
        ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(forms) => {
            slot_checks::validate_unwrap_input_forms(declaration, plan_params, forms)?;
            let acquisition_form = plan_params.acquisition_form();
            let decrypt_form = plan_params.decrypt_form();
            Ok(ConsumptionOutputFormDescriptor::DecryptedPieceGroup {
                acquisition_form,
                decrypt_form,
                piece_geometry_form: plan_params.pre_decapsulation_form().piece_geometry_form(),
                plaintext_output_form: acquisition_form.emitted_plaintext_output_form(),
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::HashCard,
                    parameter_set_slot: ConsumptionInputSlot::ParameterSet,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot,
                },
            })
        }
        ConsumptionStageInputForms::EvaluateIntervalZeroization(forms) => {
            slot_checks::validate_attempt_context_form(plan_params, forms.attempt_context_form)?;
            slot_checks::validate_single_use_decrypt_forms(
                declaration,
                plan_params,
                &forms.live_single_use_forms,
                false,
            )?;
            Ok(ConsumptionOutputFormDescriptor::IntervalZeroization {
                stop_attempts_tier: plan_params.zeroization_policy().stop_attempts_tier(),
                zeroization_tier: plan_params
                    .zeroization_policy()
                    .destroy_decrypt_material_tier(),
                inheritance: ConsumptionOutputInheritance {
                    deployment_id_slot: ConsumptionInputSlot::AttemptContext,
                    parameter_set_slot: ConsumptionInputSlot::AttemptContext,
                    piece_geometry_slot: ConsumptionInputSlot::PieceGeometry,
                    credential_slot: ConsumptionInputSlot::Credential,
                    attempt_context_slot: ConsumptionInputSlot::AttemptContext,
                    plaintext_root_slot: ConsumptionInputSlot::MerkleRoot,
                    plaintext_outboard_slot,
                },
            })
        }
    }
}
