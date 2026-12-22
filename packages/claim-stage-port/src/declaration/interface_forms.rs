//! Closed bounded input/output form descriptors, output inheritance records, validated plan parameters, static member declaration types, constructor parameters, and return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{MerkleRootForm, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::interface_error::ClaimStageDeclarationError;
use super::interface_identifiers::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageFinalityMode,
    ClaimStageIdentifier, ClaimStageInheritedProperty, ClaimStageInnerCapability,
    ClaimStageInputSlot, ClaimStageOperation, ClaimStageOutputSlot, FirstFinderDependencyPolicy,
    IssuanceHandoverPolicy, ParameterSetLifecycleAction, SidecarMutationPolicy,
    VerifierKeyStatusPolicy,
};

/// Closed bounded input form descriptor computable strictly from declarations and plan parameters with zero runtime payload reads (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageInputFormDescriptor {
    /// `CT-CLAIM-VOUCHER-V1` escrow claim voucher input form (`PC-03`, `PC-06`, `PC-07`, `X33`).
    Voucher {
        /// Closed claim-voucher wire form (`BaseDualSigned` or `PqPureMlDsa87`).
        voucher_form: ClaimVoucherFormDescriptor,
        /// Claim attestation proof class (`Provenance` or `MaintainerOauth`).
        proof_class: ClaimProofClassIdentifier,
        /// Explicit replay-keying mode (must be [`ReplayKeyingModeIdentifier::VoucherIdentifier`]).
        replay_mode: ReplayKeyingModeIdentifier,
        /// Claim-set Merkle root form (must be [`MerkleRootForm::ClaimSet`]).
        claim_set_root_form: MerkleRootForm,
        /// Payload-length-independent single-use material classification (must be [`PublicSingleUseMaterialKind::ClaimVoucher`]).
        single_use_material_kind: PublicSingleUseMaterialKind,
    },
    /// Signed account intent input form (`X33`).
    Intent {
        /// Closed signed-intent wire form (`EvmEip712` or `PqNativeMlDsa87`).
        intent_form: SignedIntentFormDescriptor,
        /// Declared `CAIP-2` chain namespace aligned with `intent_form.caip2_namespace()`.
        caip2_namespace: Caip2ChainNamespace,
        /// Signed-intent action kind aligned with the operation's `primary_intent_action()`.
        action_kind: IntentActionKind,
        /// Explicit replay-keying mode (must be [`ReplayKeyingModeIdentifier::IntentCounter`]).
        replay_mode: ReplayKeyingModeIdentifier,
        /// Payload-length-independent single-use material classification (must be [`PublicSingleUseMaterialKind::SignedIntent`]).
        single_use_material_kind: PublicSingleUseMaterialKind,
    },
    /// Claimant parameter-set registration and lifecycle metadata input form (`PC-05`, `CD-06`, `LC-09`).
    ClaimantParameterSet {
        /// Closed credential-KEM parameter-set form descriptor.
        parameter_set_form: ParameterSetFormDescriptor,
        /// Parameter-set digest form descriptor.
        digest_form: ParameterSetDigestFormDescriptor,
        /// Declared parameter-set lifecycle action.
        lifecycle_action: ParameterSetLifecycleAction,
    },
    /// Claimant post-quantum `ML-DSA-87` anchor commitment input form (`PC-03`, `X33`).
    ClaimantPqAnchor {
        /// Post-quantum key-commitment form descriptor.
        pq_commitment_form: PqKeyCommitmentFormDescriptor,
        /// Anchor signature scheme (must be [`SignatureSchemeId::MlDsa87`]).
        signer_scheme: SignatureSchemeId,
    },
    /// On-chain verifier attestation key input form (`PC-07`).
    VerifierKey {
        /// Handshake/verifier key-commitment form descriptor.
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
        /// Verifier signature scheme identifier.
        verifier_scheme: SignatureSchemeId,
        /// Active-within-window verifier key status policy.
        key_status_policy: VerifierKeyStatusPolicy,
    },
    /// Existing escrow deployment hash card input form (`PC-05`, `CD-06`, `LC-09`).
    EscrowHashCard {
        /// Deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Settlement chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Deployment authority posture.
        authority_posture: DeploymentAuthorityPosture,
        /// Piece-geometry framing descriptor.
        geometry_form: PieceGeometryForm,
        /// Option C1 plaintext-root disclosure mode.
        plaintext_disclosure: PlaintextRootDisclosureMode,
    },
    /// Optional `CD-06` encrypted escrow issuance-secret handover input form.
    HandoverSecret {
        /// Closed issuance-secret product form descriptor.
        issuance_secret_form: IssuanceSecretFormDescriptor,
        /// Secret material kind (must be [`SecretMaterialKind::IssuanceSecret`]).
        secret_material_kind: SecretMaterialKind,
        /// Secret custody class (must be [`SecretCustodyClass::CustodyProtected`]).
        secret_custody_class: SecretCustodyClass,
        /// Single-use identity scope (must be [`SingleUseScope::AssetScope`]).
        single_use_scope: SingleUseScope,
        /// Recipient envelope public-key form encrypting the handed-over secret.
        handover_envelope_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Optional `CD-06` compatibility proof paired with [`Self::HandoverSecret`].
    HandoverProof {
        /// Delivery statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
        /// Delivery proof form descriptor.
        proof_form: DeliveryProofFormDescriptor,
        /// Verifier form identifier.
        verifier_form: VerifierForm,
    },
    /// Zero-re-encryption sidecar bundle input form (`LC-09`, `PC-05`, `CD-06`).
    SidecarBundle {
        /// Sidecar entry form descriptor.
        sidecar_entry_form: SidecarEntryFormDescriptor,
        /// Capsule form descriptor.
        capsule_form: CapsuleFormDescriptor,
        /// Sidecar wrapping suite identifier.
        wrap_suite: SidecarWrapSuiteIdentifier,
        /// Sidecar Merkle root form.
        sidecar_root_form: MerkleRootForm,
        /// Sidecar swarm locator form.
        sidecar_locator_form: SwarmLocatorForm,
        /// Declared sidecar mutation policy.
        mutation_policy: SidecarMutationPolicy,
    },
    /// Successor deployment publication input form (`PC-05`, `CD-06`, `LC-09`).
    SuccessorDeployment {
        /// Deployment identifier form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Fixed-width single-use deployment-ID form matching `deployment_id_form.single_use_form_descriptor()`.
        deployment_id_single_use: SingleUseFormDescriptor,
        /// Piece-geometry framing descriptor.
        piece_geometry_form: PieceGeometryForm,
        /// Piece-group key counter-layout form descriptor.
        piece_group_key_form: PieceGroupKeyFormDescriptor,
        /// Content-terms form descriptor.
        content_terms_form: ContentTermsFormDescriptor,
        /// Ciphertext swarm locator form.
        ciphertext_locator_form: SwarmLocatorForm,
        /// Minimum settlement finality tier.
        settlement_tier: SettlementTierIdentifier,
    },
    /// Voluntary credential replacement delivery input form (`CD-06`).
    ReplacementDelivery {
        /// Delivery statement form descriptor.
        statement_form: DeliveryStatementFormDescriptor,
        /// Delivery proof form descriptor.
        proof_form: DeliveryProofFormDescriptor,
        /// Credential envelope product form descriptor.
        envelope_form: EnvelopeProductFormDescriptor,
        /// Single-use wrap-coins form descriptor.
        wrap_coins_form: WrapCoinsFormDescriptor,
        /// Single-use reissue witness form descriptor.
        witness_form: ReissueWitnessFormDescriptor,
        /// Migrated credential product form descriptor.
        credential_form: CredentialProductFormDescriptor,
        /// Entitlement identifier form descriptor.
        entitlement_form: EntitlementIdFormDescriptor,
        /// Target interval index form (must be [`IntervalIndexFormDescriptor::PostGenesisPositive`]).
        interval_form: IntervalIndexFormDescriptor,
        /// Delivery purpose (must be [`DeliveryPurpose::Replacement`]).
        purpose: DeliveryPurpose,
    },
}

/// Closed bounded output form descriptor computable strictly from declarations and plan parameters (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageOutputFormDescriptor {
    /// Settled escrow claim authority receipt output form.
    AuthorityReceipt {
        /// Settled claim-voucher wire form.
        voucher_form: ClaimVoucherFormDescriptor,
        /// Claimant principal identifier form.
        principal_form: PrincipalIdFormDescriptor,
        /// Newly registered claimant parameter-set form.
        claimant_parameter_set_form: ParameterSetFormDescriptor,
        /// Claimant parameter-set digest form.
        parameter_set_digest_form: ParameterSetDigestFormDescriptor,
        /// Compatibility suite identifier form.
        suite_id_form: CompatibilitySuiteIdFormDescriptor,
        /// Non-`SagaRun` durable execution idempotency scope.
        execution_scope: ExecutionIdempotencyScopeKind,
        /// Durable output-slot custody mode.
        custody_mode: OutputSlotCustodyMode,
        /// Additive settlement outcome-record schema version.
        outcome_record_version: SettlementOutcomeRecordVersion,
    },
    /// Optional `CD-06` encrypted issuance-secret handover acceptance output form.
    HandoverAcceptance {
        /// Handed-over issuance-secret product form.
        issuance_secret_form: IssuanceSecretFormDescriptor,
        /// Handover policy (must be [`IssuanceHandoverPolicy::EncryptedWithCompatibilityProof`]).
        handover_policy: IssuanceHandoverPolicy,
        /// Envelope algebra protecting the handed-over issuance secret.
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Durable custody mode (must be [`OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`]).
        custody_mode: OutputSlotCustodyMode,
    },
    /// Zero-re-encryption appended sidecar output form (`LC-09`).
    AddedSidecar {
        /// Target deployment identifier form.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Parameter-set digest form bound to the new sidecar.
        parameter_set_digest_form: ParameterSetDigestFormDescriptor,
        /// Appended sidecar entry form.
        sidecar_entry_form: SidecarEntryFormDescriptor,
        /// Appended sidecar Merkle root form.
        sidecar_root_form: MerkleRootForm,
        /// Appended sidecar swarm locator form.
        sidecar_locator_form: SwarmLocatorForm,
        /// Sidecar mutation policy.
        mutation_policy: SidecarMutationPolicy,
    },
    /// Published successor deployment hash card output form (`PC-05`, `CD-06`, `LC-09`).
    SuccessorHashCard {
        /// Successor deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Successor deployment identifier form.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Successor piece-geometry framing descriptor.
        piece_geometry_form: PieceGeometryForm,
        /// Plaintext Merkle root form.
        plaintext_root_form: MerkleRootForm,
        /// Ciphertext Merkle root form.
        ciphertext_root_form: MerkleRootForm,
        /// Covered sidecar entry form.
        sidecar_entry_form: SidecarEntryFormDescriptor,
        /// Ciphertext swarm locator form.
        ciphertext_locator_form: SwarmLocatorForm,
        /// Sidecar swarm locator form.
        sidecar_locator_form: SwarmLocatorForm,
    },
    /// Voluntarily migrated holder credential output form (`CD-06`).
    MigratedCredential {
        /// Replacement delivery statement form.
        statement_form: DeliveryStatementFormDescriptor,
        /// Replacement delivery proof form.
        proof_form: DeliveryProofFormDescriptor,
        /// Delivered replacement envelope form.
        envelope_form: EnvelopeProductFormDescriptor,
        /// Entitlement identifier form.
        entitlement_form: EntitlementIdFormDescriptor,
        /// Post-genesis interval index form.
        interval_form: IntervalIndexFormDescriptor,
        /// Delivery purpose.
        purpose: DeliveryPurpose,
    },
    /// Retired parameter-set settlement receipt output form (`LC-09`, `CD-06`).
    RetiredParameterSet {
        /// Retired parameter-set digest form.
        parameter_set_digest_form: ParameterSetDigestFormDescriptor,
        /// Parameter-set lifecycle action.
        lifecycle_action: ParameterSetLifecycleAction,
        /// Non-`SagaRun` durable execution idempotency scope.
        execution_scope: ExecutionIdempotencyScopeKind,
        /// Durable output-slot custody mode.
        custody_mode: OutputSlotCustodyMode,
        /// Additive settlement outcome-record schema version.
        outcome_record_version: SettlementOutcomeRecordVersion,
    },
}

/// Output-form property inheritance record binding one emitted output slot to one accepted input slot for DAG fold verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageOutputInheritance {
    /// Emitted output slot inheriting `preserved_property`.
    pub output_slot: ClaimStageOutputSlot,
    /// Accepted input slot providing `preserved_property`.
    pub source_input_slot: ClaimStageInputSlot,
    /// Protocol property preserved from `source_input_slot` onto `output_slot`.
    pub preserved_property: ClaimStageInheritedProperty,
}

/// Constructor parameters for [`ClaimStagePlanParameters::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStagePlanParametersConstructorParams {
    /// Target claim-stage lifecycle operation.
    pub operation: ClaimStageOperation,
    /// Declared irreversible-stage finality mode.
    pub finality_mode: ClaimStageFinalityMode,
    /// Declared crash-repetition recovery policy.
    pub crash_repetition_policy: ClaimStageCrashRepetitionPolicy,
    /// Static First-Finder independence policy (`PC-04`).
    pub first_finder_dependency: FirstFinderDependencyPolicy,
    /// Optional escrow issuance-secret handover policy (`CD-06`).
    pub issuance_handover_policy: IssuanceHandoverPolicy,
    /// On-chain verifier attestation key status policy (`PC-07`).
    pub verifier_key_status_policy: VerifierKeyStatusPolicy,
    /// Sidecar mutation policy aligned with `operation` (`LC-09`).
    pub sidecar_mutation_policy: SidecarMutationPolicy,
    /// Parameter-set lifecycle action aligned with `operation` (`PC-05`, `CD-06`, `LC-09`).
    pub parameter_set_lifecycle_action: ParameterSetLifecycleAction,
    /// Settlement `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Maximum multi-record claim batch size bounded to `MIN_CLAIM_SET_RECORD_COUNT..=MAX_CLAIM_SET_RECORD_COUNT`.
    pub max_claim_set_records: u32,
    /// Declared count of simultaneously live parameter sets on the asset.
    pub live_parameter_set_count: u16,
    /// Maximum `CT-CLAIM-VOUCHER-V1` validity window in seconds bounded to `MIN_VOUCHER_VALIDITY_WINDOW_SECONDS..=MAX_VOUCHER_VALIDITY_WINDOW_SECONDS`.
    pub max_voucher_validity_window_seconds: u64,
    /// Non-`SagaRun` durable execution idempotency scope aligned with `crash_repetition_policy`.
    pub execution_scope: ExecutionIdempotencyScopeKind,
    /// Additive settlement outcome-record schema version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Two-arm constructor return alias for [`ClaimStagePlanParameters::try_new`].
pub type ClaimStagePlanParametersReturn =
    Result<ClaimStagePlanParameters, ClaimStageDeclarationError>;

/// Validated plan parameters governing claim-stage execution bounds, handover, sidecar mutation, parameter-set lifecycle, finality, and durable execution scope (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-PLAN-PARAMS-VALID
/// // Contract: ClaimStagePlanParameters::try_new admits valid ClaimEscrow plan parameters with simultaneous live parameter sets and exposes all fields via const fn readers.
/// // Arrange: ClaimStagePlanParametersConstructorParams for ClaimEscrow under Compensable finality and KeyFencedCustodyReplay with 2 live parameter sets.
/// // Act: construct ClaimStagePlanParameters via try_new and inspect readers.
/// // Assert: operation is ClaimEscrow, live_parameter_set_count is 2, and first_finder_dependency is Independent.
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use claim_stage_port::declaration::{
///     ClaimStageCrashRepetitionPolicy, ClaimStageDeclarationError, ClaimStageFinalityMode,
///     ClaimStageOperation, ClaimStagePlanParameters, ClaimStagePlanParametersConstructorParams,
///     FirstFinderDependencyPolicy, IssuanceHandoverPolicy, MAX_CLAIM_SET_RECORD_COUNT,
///     MAX_VOUCHER_VALIDITY_WINDOW_SECONDS, MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///     ParameterSetLifecycleAction, SidecarMutationPolicy, VerifierKeyStatusPolicy,
/// };
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
///
/// // Arrange
/// let params = ClaimStagePlanParametersConstructorParams {
///     operation: ClaimStageOperation::ClaimEscrow,
///     finality_mode: ClaimStageFinalityMode::Compensable,
///     crash_repetition_policy: ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
///     first_finder_dependency: FirstFinderDependencyPolicy::Independent,
///     issuance_handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
///     verifier_key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
///     sidecar_mutation_policy: SidecarMutationPolicy::Unchanged,
///     parameter_set_lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
///     caip2_namespace: Caip2ChainNamespace::ChainPq,
///     max_claim_set_records: MAX_CLAIM_SET_RECORD_COUNT,
///     live_parameter_set_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///     max_voucher_validity_window_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
///     execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
/// };
///
/// // Act
/// let plan = ClaimStagePlanParameters::try_new(params)?;
///
/// // Assert
/// assert_eq!(plan.operation(), ClaimStageOperation::ClaimEscrow);
/// assert_eq!(plan.live_parameter_set_count(), MIN_LIVE_PARAMETER_SETS_AT_CLAIM);
/// assert_eq!(plan.first_finder_dependency(), FirstFinderDependencyPolicy::Independent);
/// # Ok::<(), ClaimStageDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStagePlanParameters {
    pub(super) operation: ClaimStageOperation,
    pub(super) finality_mode: ClaimStageFinalityMode,
    pub(super) crash_repetition_policy: ClaimStageCrashRepetitionPolicy,
    pub(super) first_finder_dependency: FirstFinderDependencyPolicy,
    pub(super) issuance_handover_policy: IssuanceHandoverPolicy,
    pub(super) verifier_key_status_policy: VerifierKeyStatusPolicy,
    pub(super) sidecar_mutation_policy: SidecarMutationPolicy,
    pub(super) parameter_set_lifecycle_action: ParameterSetLifecycleAction,
    pub(super) caip2_namespace: Caip2ChainNamespace,
    pub(super) max_claim_set_records: u32,
    pub(super) live_parameter_set_count: u16,
    pub(super) max_voucher_validity_window_seconds: u64,
    pub(super) execution_scope: ExecutionIdempotencyScopeKind,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Closed parameter triple selecting a canonical static [`ClaimStageIdentifier::EscrowClaim`] declaration via [`ClaimStageMemberDeclaration::escrow_claim_for_operation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscrowClaimOperationDeclarationParams {
    /// Target claim-stage lifecycle operation.
    pub operation: ClaimStageOperation,
    /// Target `CAIP-2` chain namespace (`Eip155` for `Base` or `ChainPq` for `Chain_PQ`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Declared finality mode (`Compensable`, `Resumable`, or `Terminal`).
    pub finality_mode: ClaimStageFinalityMode,
}

/// Constructor parameters for [`ClaimStageMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageMemberDeclarationConstructorParams {
    /// Closed family member identifier.
    pub member_id: ClaimStageIdentifier,
    /// Declared claim-stage lifecycle operation.
    pub operation: ClaimStageOperation,
    /// Accepted bounded input form descriptors keyed by input slot.
    pub accepted_input_forms:
        BTreeMap<ClaimStageInputSlot, BTreeSet<ClaimStageInputFormDescriptor>>,
    /// Emitted bounded output form descriptors keyed by output slot.
    pub emitted_output_forms:
        BTreeMap<ClaimStageOutputSlot, BTreeSet<ClaimStageOutputFormDescriptor>>,
    /// Output property inheritances linking declared output slots to declared source input slots.
    pub output_inheritances: BTreeSet<ClaimStageOutputInheritance>,
    /// Mandatory cross-slot protocol relations verified by DAG fold and acceptance.
    pub required_relations: BTreeSet<ClaimStageCrossSlotRelation>,
    /// Expected inner family collaborator capability roles.
    pub inner_capabilities: BTreeSet<ClaimStageInnerCapability>,
    /// Admitted irreversible-stage finality modes.
    pub admitted_finality_modes: BTreeSet<ClaimStageFinalityMode>,
    /// Admitted crash-repetition recovery policies.
    pub admitted_crash_repetition_policies: BTreeSet<ClaimStageCrashRepetitionPolicy>,
    /// Whether the member performs an irreversible write-path side effect (must be `true`).
    pub performs_irreversible_effect: bool,
    /// Whether the member can raise a post-admission refusal.
    pub can_raise_post_admission_refusal: bool,
    /// Whether a post-admission refusal can follow the member's own irreversible effect.
    pub refusal_can_follow_own_effect: bool,
}

/// Two-arm constructor return alias for [`ClaimStageMemberDeclaration::try_new`] and [`ClaimStageMemberDeclaration::escrow_claim_for_operation`].
pub type ClaimStageMemberDeclarationReturn =
    Result<ClaimStageMemberDeclaration, ClaimStageDeclarationError>;

/// Validated static member declaration for `claim-stage-port` exposing accepted forms, emitted forms, inheritances, cross-slot relations, inner capabilities, and finality posture (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-ESCROW-CLAIM-DECLARATION-FOR-OPERATION, BRANCH-DECLARATION-VALID
/// // Contract: ClaimStageMemberDeclaration::escrow_claim_for_operation constructs a validated canonical EscrowClaim declaration for any (operation, caip2_namespace, finality_mode) triple.
/// // Arrange: EscrowClaimOperationDeclarationParams for ClaimEscrow on ChainPq with Compensable finality.
/// // Act: call ClaimStageMemberDeclaration::escrow_claim_for_operation and inspect member_id, performs_irreversible_effect, and refusal_can_follow_own_effect.
/// // Assert: returns Ok with EscrowClaim member_id, irreversible write posture, post-effect refusal enabled, and ExplicitNonceAntiReplay required.
/// use claim_stage_port::declaration::{
///     ClaimStageCrossSlotRelation, ClaimStageDeclarationError, ClaimStageFinalityMode,
///     ClaimStageIdentifier, ClaimStageMemberDeclaration, ClaimStageOperation,
///     EscrowClaimOperationDeclarationParams,
/// };
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
///
/// // Arrange
/// let params = EscrowClaimOperationDeclarationParams {
///     operation: ClaimStageOperation::ClaimEscrow,
///     caip2_namespace: Caip2ChainNamespace::ChainPq,
///     finality_mode: ClaimStageFinalityMode::Compensable,
/// };
///
/// // Act
/// let declaration = ClaimStageMemberDeclaration::escrow_claim_for_operation(params)?;
///
/// // Assert
/// assert_eq!(declaration.member_id(), ClaimStageIdentifier::EscrowClaim);
/// assert!(declaration.performs_irreversible_effect());
/// assert!(declaration.refusal_can_follow_own_effect());
/// assert!(
///     declaration
///         .required_relations()
///         .contains(&ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay)
/// );
/// # Ok::<(), ClaimStageDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageMemberDeclaration {
    pub(super) member_id: ClaimStageIdentifier,
    pub(super) operation: ClaimStageOperation,
    pub(super) accepted_input_forms:
        BTreeMap<ClaimStageInputSlot, BTreeSet<ClaimStageInputFormDescriptor>>,
    pub(super) emitted_output_forms:
        BTreeMap<ClaimStageOutputSlot, BTreeSet<ClaimStageOutputFormDescriptor>>,
    pub(super) output_inheritances: BTreeSet<ClaimStageOutputInheritance>,
    pub(super) required_relations: BTreeSet<ClaimStageCrossSlotRelation>,
    pub(super) inner_capabilities: BTreeSet<ClaimStageInnerCapability>,
    pub(super) admitted_finality_modes: BTreeSet<ClaimStageFinalityMode>,
    pub(super) admitted_crash_repetition_policies: BTreeSet<ClaimStageCrashRepetitionPolicy>,
    pub(super) performs_irreversible_effect: bool,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}
