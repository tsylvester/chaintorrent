//! Move-only single-use stage inputs, closed invocation envelope, and validated execution payload for [`super`] (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::credential_forms::{
    IssuanceSecretProduct, ParameterSetProduct, ReissueWitnessProduct, SingleUseCredentialProduct,
};
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    ContentTermsProduct, EntitlementId, IntervalIndex, ParameterSetDigest,
    SettlementTierIdentifier, SingleUseDeploymentId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, WrapCoinsProduct,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, ClaimVoucherProduct, SignedIntentProduct,
};
use protocol_products::key_commitment::PqKeyCommitment;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootProduct};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorProduct};

use crate::declaration::ClaimStageInputFormDescriptor;
use crate::error::{BoundedRecoveredPieceGroupKeys, ClaimStageError};

use super::interface_values::{
    ClaimStageEscrowHashCardSlot, ClaimStageSidecarBundle, ClaimVerifierKeyRecord,
};

/// Move-only paired `CD-06` optional encrypted escrow issuance-secret handover input so an unpaired secret or compatibility proof is unrepresentable (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ClaimEscrowHandoverInput {
    /// Move-only `IdentityScope::Asset` escrow issuance secret product.
    pub issuance_secret: IssuanceSecretProduct,
    /// Recipient envelope public key encrypting the handed-over issuance secret.
    pub recipient_envelope_key: EnvelopePublicKeyProduct,
    /// Compatibility delivery statement binding the handed-over secret.
    pub compatibility_statement: DeliveryStatementProduct,
    /// Compatibility delivery proof matching `compatibility_statement.form_descriptor().expected_proof_form()`.
    pub compatibility_proof: DeliveryProofProduct,
}

/// Move-only constructor parameters for [`ClaimEscrowInput::try_new`].
pub struct ClaimEscrowInputConstructorParams {
    /// Move-only `CT-CLAIM-VOUCHER-V1` claim voucher (`PC-03`, `PC-06`, `PC-07`, `X33`).
    pub voucher: ClaimVoucherProduct,
    /// Claim attestation proof class (`Provenance` or `MaintainerOauth`).
    pub proof_class: ClaimProofClassIdentifier,
    /// Canonical codec for the `CT-MERKLE-512-4K-V1` claim-set root.
    pub claim_set_root_codec: MerkleCodecKind,
    /// Move-only signed claimant intent aligned with `voucher` chain namespace (`X33`).
    pub intent: SignedIntentProduct,
    /// Newly registered claimant parameter-set product (`PC-05`, `CD-06`).
    pub claimant_parameter_set: ParameterSetProduct,
    /// Claimant post-quantum `ML-DSA-87` anchor commitment (`PC-03`).
    pub claimant_pq_anchor: PqKeyCommitment,
    /// Active-within-window `ML-DSA-87` verifier key record (`PC-07`).
    pub verifier_key: ClaimVerifierKeyRecord,
    /// Required distinct classical verifier key on `BaseDualSigned` (`None` on `PqPureMlDsa87`).
    pub classical_verifier_key: Option<ClaimVerifierKeyRecord>,
    /// Bounded (`1..=MAX_CLAIM_SET_RECORD_COUNT`), uniform-form, chain-aligned escrow hash-card slots.
    pub escrow_hash_cards: Vec<ClaimStageEscrowHashCardSlot>,
    /// Optional paired `CD-06` encrypted escrow issuance-secret handover input.
    pub handover: Option<ClaimEscrowHandoverInput>,
}

/// Two-arm boundary admission return alias for [`ClaimEscrowInput::try_new`], returning moved single-use inputs intact on refusal.
pub type ClaimEscrowInputReturn = Result<ClaimEscrowInput, ClaimStageError>;

/// Validated move-only input envelope for `ClaimStageOperation::ClaimEscrow` (`PC-03` to `PC-07`, `CD-06`, `X33`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ClaimEscrowInput {
    pub(super) voucher: ClaimVoucherProduct,
    pub(super) proof_class: ClaimProofClassIdentifier,
    pub(super) claim_set_root_codec: MerkleCodecKind,
    pub(super) intent: SignedIntentProduct,
    pub(super) claimant_parameter_set: ParameterSetProduct,
    pub(super) claimant_pq_anchor: PqKeyCommitment,
    pub(super) verifier_key: ClaimVerifierKeyRecord,
    pub(super) classical_verifier_key: Option<ClaimVerifierKeyRecord>,
    pub(super) escrow_hash_cards: Vec<ClaimStageEscrowHashCardSlot>,
    pub(super) escrow_hash_card_form: ClaimStageInputFormDescriptor,
    pub(super) handover: Option<ClaimEscrowHandoverInput>,
}

/// Move-only constructor parameters for [`AddSidecarInput::try_new`].
pub struct AddSidecarInputConstructorParams {
    /// Move-only signed intent aligned with `escrow_hash_card.chain_forms()`.
    pub intent: SignedIntentProduct,
    /// Target live escrow hash-card slot (`PC-05`, `CD-06`, `LC-09`).
    pub escrow_hash_card: ClaimStageEscrowHashCardSlot,
    /// Validated sidecar bundle carrying [`crate::declaration::SidecarMutationPolicy::AppendForNewlyLiveSet`].
    pub sidecar_bundle: ClaimStageSidecarBundle,
}

/// Two-arm boundary admission return alias for [`AddSidecarInput::try_new`].
pub type AddSidecarInputReturn = Result<AddSidecarInput, ClaimStageError>;

/// Validated move-only input envelope for `ClaimStageOperation::AddSidecar` (`LC-09`, `PC-05`, `CD-06`, `X33`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct AddSidecarInput {
    pub(super) intent: SignedIntentProduct,
    pub(super) escrow_hash_card: ClaimStageEscrowHashCardSlot,
    pub(super) sidecar_bundle: ClaimStageSidecarBundle,
}

/// Move-only constructor parameters for [`PublishSuccessorInput::try_new`].
pub struct PublishSuccessorInputConstructorParams {
    /// Move-only signed intent aligned with `escrow_hash_card.chain_forms()`.
    pub intent: SignedIntentProduct,
    /// Existing escrow hash-card slot being succeeded (`PC-05`, `CD-06`, `LC-09`).
    pub escrow_hash_card: ClaimStageEscrowHashCardSlot,
    /// Move-only single-use successor deployment identifier allocation.
    pub deployment_id: SingleUseDeploymentId,
    /// Successor deployment piece geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Move-only bounded piece-group keys aligned with `piece_geometry.form().counter_layout()`.
    pub piece_group_keys: BoundedRecoveredPieceGroupKeys,
    /// Successor content-terms product.
    pub content_terms: ContentTermsProduct,
    /// Ciphertext Merkle root product carrying [`protocol_products::merkle_commitment::MerkleObjectRole::Ciphertext`].
    pub ciphertext_root: MerkleRootProduct,
    /// Bounded (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`), uniform-form, duplicate-free `DeploymentCiphertext` locators.
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Minimum settlement finality tier.
    pub settlement_tier: SettlementTierIdentifier,
    /// Complete live-set (`2..=32`) `FullLiveSetCoverage`, uniform-form, duplicate-free sidecar bundles.
    pub sidecar_bundles: Vec<ClaimStageSidecarBundle>,
}

/// Two-arm boundary admission return alias for [`PublishSuccessorInput::try_new`].
pub type PublishSuccessorInputReturn = Result<PublishSuccessorInput, ClaimStageError>;

/// Validated move-only input envelope for `ClaimStageOperation::PublishSuccessor` (`PC-05`, `CD-06`, `LC-09`, `X33`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PublishSuccessorInput {
    pub(super) intent: SignedIntentProduct,
    pub(super) escrow_hash_card: ClaimStageEscrowHashCardSlot,
    pub(super) deployment_id: SingleUseDeploymentId,
    pub(super) piece_geometry: PieceGeometryProduct,
    pub(super) piece_group_keys: BoundedRecoveredPieceGroupKeys,
    pub(super) content_terms: ContentTermsProduct,
    pub(super) ciphertext_root: MerkleRootProduct,
    pub(super) ciphertext_locators: Vec<SwarmLocatorProduct>,
    pub(super) ciphertext_locator_form: SwarmLocatorForm,
    pub(super) settlement_tier: SettlementTierIdentifier,
    pub(super) sidecar_bundles: Vec<ClaimStageSidecarBundle>,
    pub(super) sidecar_bundle_form: ClaimStageInputFormDescriptor,
}

/// Move-only constructor parameters for [`ReplaceCredentialInput::try_new`].
pub struct ReplaceCredentialInputConstructorParams {
    /// Move-only signed voluntary-replacement intent.
    pub intent: SignedIntentProduct,
    /// Target live escrow hash-card slot.
    pub escrow_hash_card: ClaimStageEscrowHashCardSlot,
    /// Target live claimant parameter-set product.
    pub claimant_parameter_set: ParameterSetProduct,
    /// Delivery statement admitting [`protocol_products::delivery_statements::DeliveryPurpose::Replacement`].
    pub delivery_statement: DeliveryStatementProduct,
    /// Delivery proof matching `delivery_statement.form_descriptor().expected_proof_form()` and admitting `Replacement`.
    pub delivery_proof: DeliveryProofProduct,
    /// Target recipient envelope matching `delivery_statement.form_descriptor().envelope_form()`.
    pub target_envelope: EnvelopeProduct,
    /// Chain-aligned holder entitlement identifier.
    pub entitlement_id: EntitlementId,
    /// Strictly post-genesis replacement interval (`PostGenesisPositive`).
    pub target_interval: IntervalIndex,
    /// Move-only single-use credential product matching target `CredentialForm`.
    pub credential: SingleUseCredentialProduct,
    /// Move-only single-use reissue witness matching `Replacement` origin and target `CredentialForm`.
    pub witness: ReissueWitnessProduct,
    /// Move-only single-use wrap coins matching `target_envelope.form_descriptor()`.
    pub wrap_coins: WrapCoinsProduct,
}

/// Two-arm boundary admission return alias for [`ReplaceCredentialInput::try_new`].
pub type ReplaceCredentialInputReturn = Result<ReplaceCredentialInput, ClaimStageError>;

/// Validated move-only input envelope for `ClaimStageOperation::ReplaceCredential` (`CD-06`, `X33`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReplaceCredentialInput {
    pub(super) intent: SignedIntentProduct,
    pub(super) escrow_hash_card: ClaimStageEscrowHashCardSlot,
    pub(super) claimant_parameter_set: ParameterSetProduct,
    pub(super) delivery_statement: DeliveryStatementProduct,
    pub(super) delivery_proof: DeliveryProofProduct,
    pub(super) target_envelope: EnvelopeProduct,
    pub(super) entitlement_id: EntitlementId,
    pub(super) target_interval: IntervalIndex,
    pub(super) credential: SingleUseCredentialProduct,
    pub(super) witness: ReissueWitnessProduct,
    pub(super) wrap_coins: WrapCoinsProduct,
}

/// Move-only constructor parameters for [`RetireParameterSetInput::try_new`].
pub struct RetireParameterSetInputConstructorParams {
    /// Move-only signed parameter-set retirement intent aligned with `escrow_hash_card.chain_forms()`.
    pub intent: SignedIntentProduct,
    /// Target escrow hash-card slot.
    pub escrow_hash_card: ClaimStageEscrowHashCardSlot,
    /// Parameter-set digest slated for zero-entitlement retirement (`LC-09`, `CD-06`).
    pub retiring_parameter_set_digest: ParameterSetDigest,
}

/// Two-arm boundary admission return alias for [`RetireParameterSetInput::try_new`].
pub type RetireParameterSetInputReturn = Result<RetireParameterSetInput, ClaimStageError>;

/// Validated move-only input envelope for `ClaimStageOperation::RetireParameterSet` (`LC-09`, `CD-06`, `X33`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RetireParameterSetInput {
    pub(super) intent: SignedIntentProduct,
    pub(super) escrow_hash_card: ClaimStageEscrowHashCardSlot,
    pub(super) retiring_parameter_set_digest: ParameterSetDigest,
}

/// Closed move-only stage input sum boxing each operation's validated input (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ClaimStageInput {
    /// First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claim input.
    ClaimEscrow(Box<ClaimEscrowInput>),
    /// Zero-re-encryption sidecar addition input.
    AddSidecar(Box<AddSidecarInput>),
    /// Successor deployment publication input covering all live parameter sets.
    PublishSuccessor(Box<PublishSuccessorInput>),
    /// Voluntary post-genesis credential replacement input.
    ReplaceCredential(Box<ReplaceCredentialInput>),
    /// Zero-live-entitlement parameter-set retirement input.
    RetireParameterSet(Box<RetireParameterSetInput>),
}

/// Closed move-only stage invocation envelope distinguishing a fresh single-use call from a key-only resume (`Fresh` vs `ResumeByKey`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ClaimStageInvocationEnvelope {
    /// Fresh invocation supplying validated move-only single-use stage inputs.
    Fresh(Box<ClaimStageInput>),
    /// Key-only resume invocation for retry, reconciliation, or compensable saga finalizer/compensation child keys.
    ResumeByKey,
}

/// Move-only constructor parameters for [`ClaimStagePayload::try_new`].
pub struct ClaimStagePayloadConstructorParams {
    /// Non-`SagaRun` durable execution idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Move-only invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: ClaimStageInvocationEnvelope,
}

/// Move-only destructured parts returned by [`ClaimStagePayload::into_parts`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ClaimStagePayloadParts {
    /// Non-`SagaRun` durable execution idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Move-only invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: ClaimStageInvocationEnvelope,
}

/// Two-arm boundary admission return alias for [`ClaimStagePayload::try_new`].
pub type ClaimStagePayloadReturn = Result<ClaimStagePayload, ClaimStageError>;

/// Validated move-only execution payload passed into [`super::IClaimStagePort::invoke`], enforcing `ResumeByKey` on `SagaFinalizer` and `SagaCompensation` keys (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, X33, BRANCH-PAYLOAD-VALID-AND-PROJECTIONS
/// // Contract: ClaimStagePayload::try_new admits ResumeByKey under SagaFinalizer scope, exposes idempotency_key/envelope/operation/input_slot_forms, and formats secret-free Display/Debug.
/// // Arrange: ExecutionStageIdempotencyKey under SagaFinalizer scope and ClaimStageInvocationEnvelope::ResumeByKey.
/// // Act: construct ClaimStagePayload via try_new, inspect projections and diagnostics, and destructure via into_parts.
/// // Assert: operation and input_slot_forms are None, Display mentions ResumeByKey, and into_parts preserves the key.
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams,
/// };
/// use claim_stage_port::error::ClaimStageError;
/// use claim_stage_port::port::{
///     ClaimStageInvocationEnvelope, ClaimStagePayload, ClaimStagePayloadConstructorParams,
/// };
///
/// // Arrange
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
///         correlation_id: [0x22_u8; 32],
///         stage_identity_digest: [0x33_u8; 64],
///         issued_at_unix_millis: 1_900_000_000_000,
///     },
/// )
/// .expect("non-zero SagaFinalizer key is valid");
///
/// // Act
/// let payload = ClaimStagePayload::try_new(ClaimStagePayloadConstructorParams {
///     idempotency_key,
///     envelope: ClaimStageInvocationEnvelope::ResumeByKey,
/// })?;
/// let rendered = payload.to_string();
/// let op = payload.operation();
/// let forms = payload.input_slot_forms();
/// let parts = payload.into_parts();
///
/// // Assert
/// assert_eq!(op, None);
/// assert_eq!(forms, None);
/// assert!(rendered.contains("ResumeByKey"));
/// assert_eq!(parts.idempotency_key, idempotency_key);
/// # Ok::<(), ClaimStageError>(())
/// ```
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ClaimStagePayload {
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) envelope: ClaimStageInvocationEnvelope,
}
