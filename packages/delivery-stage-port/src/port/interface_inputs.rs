//! Fresh delivery input structs, claim-lineage inputs, key-only resume request, invocation envelope, port payload, and reconciliation settlement query for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};
use protocol_products::compatibility_suite::DeploymentHashCardProduct;
use protocol_products::credential_forms::{
    IssuanceSecretProduct, ParameterSetProduct, ReissueWitnessProduct, SingleUseCredentialProduct,
};
use protocol_products::delivery_statements::DeliveryStatementProduct;
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest, PaymentAssetId, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, WrapCoinsProduct,
};
use protocol_products::intent_and_voucher_forms::{ClaimVoucherProduct, SignedIntentProduct};
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::DeliveryStageOperationKind;

/// Paired author envelope public key and prior credential envelope for chained `ChainedSchnorr` and `AlternativeDConjunctive` transfers (`CD-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainedEnvelopeInput {
    /// Author's registered [`EnvelopePublicKeyProduct`] bound to the previous credential envelope.
    pub author_envelope_key: EnvelopePublicKeyProduct,
    /// Previous interval's [`EnvelopeProduct`] (`E_o`) proved against on chained transfers.
    pub previous_envelope: EnvelopeProduct,
}

/// Move-only fresh input bundle for interval-zero mint deliveries (`CD-01`, `CD-03`, `LC-11`).
#[derive(Debug)]
pub struct MintDeliveryInput {
    /// Deployment hash card binding deployment authority, suite, and pricing posture.
    pub deployment_hash_card: DeploymentHashCardProduct,
    /// Active public parameter set for the mint deployment.
    pub parameter_set: ParameterSetProduct,
    /// Move-only custody-protected issuance secret (`SecretCustodyClass::CustodyProtected`).
    pub issuance_secret: IssuanceSecretProduct,
    /// Move-only mint reissue witness (`WitnessOrigin::MintIssuance`).
    pub reissue_witness: ReissueWitnessProduct,
    /// Recipient's registered [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_key: EnvelopePublicKeyProduct,
    /// Move-only single-use envelope wrap coins.
    pub wrap_coins: WrapCoinsProduct,
    /// Public verifiable-delivery statement bound to the mint interval and verifier form.
    pub delivery_statement: DeliveryStatementProduct,
    /// Move-only signed account intent authorizing mint submission.
    pub signed_intent: SignedIntentProduct,
    /// Bound `CAIP-19` [`PaymentAssetId`] when `is_priced` holds, or `None` on zero-price mint.
    pub payment_asset: Option<PaymentAssetId>,
}

/// Move-only fresh input bundle for secondary post-genesis resale transfers (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
#[derive(Debug)]
pub struct ResaleTransferInput {
    /// Active public parameter set for the resale transfer.
    pub parameter_set: ParameterSetProduct,
    /// Move-only seller holder credential consumed by `reissue` without requiring the issuance secret.
    pub holder_credential: SingleUseCredentialProduct,
    /// Move-only transfer reissue witness (`WitnessOrigin::TransferReissue`).
    pub reissue_witness: ReissueWitnessProduct,
    /// Buyer's registered [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_key: EnvelopePublicKeyProduct,
    /// Paired author key and previous envelope on chained proofs, or `None` on unchained `Lnp22Ve`.
    pub chained_envelope: Option<ChainedEnvelopeInput>,
    /// Move-only single-use envelope wrap coins.
    pub wrap_coins: WrapCoinsProduct,
    /// Public verifiable-delivery statement bound to the post-genesis resale interval and verifier form.
    pub delivery_statement: DeliveryStatementProduct,
    /// Move-only signed account intent authorizing atomic resale settlement.
    pub signed_intent: SignedIntentProduct,
    /// Target post-genesis [`IntervalIndex`] (`PostGenesisPositive`).
    pub target_interval: IntervalIndex,
    /// Bound `CAIP-19` [`PaymentAssetId`] when `is_priced` holds, or `None` on zero-price resale.
    pub payment_asset: Option<PaymentAssetId>,
}

/// Move-only fresh input bundle for holder-assisted zero-price asset-scope grants (`CD-03`, `CD-05`, `CD-08`, `LC-11`).
#[derive(Debug)]
pub struct AssetScopeGrantInput {
    /// Deployment hash card binding zero-price asset-scope authority posture.
    pub deployment_hash_card: DeploymentHashCardProduct,
    /// Active asset-scoped public parameter set.
    pub parameter_set: ParameterSetProduct,
    /// Move-only granting holder credential consumed by `reissue` under `IdentityScope::Asset`.
    pub holder_credential: SingleUseCredentialProduct,
    /// Move-only transfer reissue witness (`WitnessOrigin::TransferReissue`).
    pub reissue_witness: ReissueWitnessProduct,
    /// Recipient's registered [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_key: EnvelopePublicKeyProduct,
    /// Paired author key and previous envelope on chained proofs, or `None` on unchained `Lnp22Ve`.
    pub chained_envelope: Option<ChainedEnvelopeInput>,
    /// Move-only single-use envelope wrap coins.
    pub wrap_coins: WrapCoinsProduct,
    /// Public verifiable-delivery statement bound to interval zero and the grant verifier form.
    pub delivery_statement: DeliveryStatementProduct,
    /// Move-only signed account intent authorizing holder-assisted grant emission.
    pub signed_intent: SignedIntentProduct,
}

/// Public fresh input bundle for chain-archive `E_n` credential-envelope pickup without secret key custody (`CD-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEnvelopePickupInput {
    /// Target [`DeploymentId`] whose archived envelope is being recovered.
    pub deployment_id: DeploymentId,
    /// Target [`EntitlementId`] identifying the holder's entitlement.
    pub entitlement_id: EntitlementId,
    /// Holder [`PrincipalId`] owning the archived entitlement envelope.
    pub holder_principal: PrincipalId,
    /// Public parameter set governing the archived credential envelope.
    pub parameter_set: ParameterSetProduct,
    /// Target [`IntervalIndex`] of the archived credential envelope `E_n`.
    pub target_interval: IntervalIndex,
}

/// Move-only fresh input bundle for publisher claim-lineage sidecar addition (`CD-06`).
#[derive(Debug)]
pub struct SidecarAdditionInput {
    /// Deployment hash card binding deployment identity and publisher posture.
    pub deployment_hash_card: DeploymentHashCardProduct,
    /// Verified claimant's newly registered public parameter set.
    pub claimant_parameter_set: ParameterSetProduct,
    /// Sidecar [`MerkleRootProduct`] (`CT-MERKLE-512-4K-V1` on `Chain_PQ`).
    pub sidecar_merkle_root: MerkleRootProduct,
    /// Move-only publisher [`ClaimVoucherProduct`] carrying explicit `VoucherNonce`.
    pub claim_voucher: ClaimVoucherProduct,
    /// Move-only signed account intent carrying explicit `IntentNonce`.
    pub signed_intent: SignedIntentProduct,
}

/// Move-only fresh input bundle for optional asset-scope escrow issuance-secret handover (`CD-06`, `CD-08`).
#[derive(Debug)]
pub struct IssuanceSecretHandoverInput {
    /// Source escrow public parameter set (`IdentityScope::Asset`).
    pub source_parameter_set: ParameterSetProduct,
    /// Move-only escrow issuance secret handed over by encrypted claim-once delivery.
    pub issuance_secret: IssuanceSecretProduct,
    /// Verified claimant's registered [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_key: EnvelopePublicKeyProduct,
    /// Move-only single-use envelope wrap coins for encrypted handover.
    pub wrap_coins: WrapCoinsProduct,
    /// Move-only publisher [`ClaimVoucherProduct`] carrying explicit `VoucherNonce`.
    pub claim_voucher: ClaimVoucherProduct,
    /// Move-only signed account intent carrying explicit `IntentNonce`.
    pub signed_intent: SignedIntentProduct,
}

/// Move-only fresh input bundle for voluntary credential replacement under claim lineage (`CD-03`, `CD-06`, `LC-11`).
#[derive(Debug)]
pub struct VoluntaryReplacementInput {
    /// Verified claimant's target public parameter set.
    pub claimant_parameter_set: ParameterSetProduct,
    /// Move-only claimant issuance secret authoring the replacement credential.
    pub issuance_secret: IssuanceSecretProduct,
    /// Move-only replacement reissue witness.
    pub reissue_witness: ReissueWitnessProduct,
    /// Recipient's registered [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_key: EnvelopePublicKeyProduct,
    /// Move-only single-use envelope wrap coins.
    pub wrap_coins: WrapCoinsProduct,
    /// Public verifiable-delivery statement bound to `DeliveryPurpose::Replacement`.
    pub delivery_statement: DeliveryStatementProduct,
    /// Target post-genesis [`IntervalIndex`] (`PostGenesisPositive`).
    pub target_interval: IntervalIndex,
    /// Move-only publisher [`ClaimVoucherProduct`] carrying explicit `VoucherNonce`.
    pub claim_voucher: ClaimVoucherProduct,
    /// Move-only signed account intent carrying explicit `IntentNonce`.
    pub signed_intent: SignedIntentProduct,
}

/// Move-only fresh input bundle for retiring a source parameter set with zero live entitlements (`CD-06`).
#[derive(Debug)]
pub struct ParameterSetRetirementInput {
    /// Source public parameter set being retired once zero live entitlements remain.
    pub source_parameter_set: ParameterSetProduct,
    /// Move-only publisher [`ClaimVoucherProduct`] carrying explicit `VoucherNonce`.
    pub claim_voucher: ClaimVoucherProduct,
    /// Move-only signed account intent carrying explicit `IntentNonce`.
    pub signed_intent: SignedIntentProduct,
}

/// Closed four-arm move-only union over all publisher claim-lineage fresh inputs (`CD-03`, `CD-06`, `CD-08`, `LC-11`).
#[derive(Debug)]
pub enum ClaimLineageInput {
    /// Sidecar parameter-set registration and Merkle-root commitment without ciphertext re-encryption.
    SidecarAddition(SidecarAdditionInput),
    /// Optional asset-scope encrypted handover of the escrow issuance secret.
    IssuanceSecretHandover(IssuanceSecretHandoverInput),
    /// Proof-bearing voluntary credential replacement onto the claimant parameter set.
    VoluntaryReplacement(VoluntaryReplacementInput),
    /// Retirement of a source parameter set carrying zero live entitlements.
    ParameterSetRetirement(ParameterSetRetirementInput),
}

/// Closed five-arm move-only fresh invocation union boxing each arm payload to keep stack frames compact across `Send` future polls (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
#[derive(Debug)]
pub enum DeliveryStageFreshInput {
    /// Interval-zero mint delivery authoring (`CD-01`, `CD-03`, `LC-11`).
    Mint(Box<MintDeliveryInput>),
    /// Secondary post-genesis resale transfer settlement (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
    ResaleTransfer(Box<ResaleTransferInput>),
    /// Zero-price holder-assisted asset-scope grant delivery (`CD-03`, `CD-05`, `CD-08`, `LC-11`).
    AssetScopeGrant(Box<AssetScopeGrantInput>),
    /// Public chain-archive `E_n` credential-envelope pickup (`CD-04`).
    ArchiveEnvelopePickup(Box<ArchiveEnvelopePickupInput>),
    /// Publisher claim-lineage sidecar, handover, replacement, or retirement delivery (`CD-03`, `CD-06`, `CD-08`, `LC-11`).
    ClaimLineage(Box<ClaimLineageInput>),
}

/// Key-only request resuming a previously submitted delivery stage or executing `Compensable` saga finalization or compensation without re-supplying moved single-use inputs (`LC-05`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageResumeByKeyRequest {
    /// Closed [`DeliveryStageOperationKind`] identifying the target delivery operation.
    pub operation_kind: DeliveryStageOperationKind,
    /// Target [`DeploymentId`] of the previously submitted delivery stage.
    pub deployment_id: DeploymentId,
    /// Target [`EntitlementId`], when scoped to a specific entitlement.
    pub entitlement_id: Option<EntitlementId>,
    /// Target [`IntervalIndex`], when scoped to a specific delivery interval.
    pub target_interval: Option<IntervalIndex>,
}

/// Closed two-arm move-only invocation envelope distinguishing fresh delivery authoring from key-only resume, finalization, or compensation (`CD-01` to `CD-06`, `LC-05`, `LC-11`).
#[derive(Debug)]
pub enum DeliveryStageInvocationEnvelope {
    /// Fresh write-path delivery invocation carrying unconsumed single-use products by move.
    Fresh(DeliveryStageFreshInput),
    /// Key-only resume, `Compensable` finalization, or `Compensable` compensation without re-supplying moved single-use inputs.
    ResumeByKey(DeliveryStageResumeByKeyRequest),
}

/// Move-only invocation payload handed to [`super::IDeliveryStagePort::invoke`] with `SagaRun` keys unrepresentable by construction (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-02, CD-05, CD-08, LC-05, LC-11
/// // Contract: DeliveryStagePortPayload binds ExecutionStageIdempotencyKey (excluding SagaRun), optional FencingToken, optional KMAC256 InputFingerprint, and a move-only DeliveryStageInvocationEnvelope while rendering secret-free Debug output.
/// // Arrange: a StageExecution ExecutionStageIdempotencyKey, initial FencingToken, and a key-only ResaleTransfer ResumeByKey envelope.
/// // Act: construct DeliveryStagePortPayload and format it via Debug.
/// // Assert: idempotency_key carries StageExecution scope, fencing_token equals FencingToken::initial(), and Debug renders the operation kind without raw secret bytes.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use delivery_stage_port::declaration::DeliveryStageOperationKind;
/// use delivery_stage_port::port::{
///     DeliveryStageInvocationEnvelope, DeliveryStagePortPayload, DeliveryStageResumeByKeyRequest,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
///
/// // Arrange
/// let idempotency_key =
///     ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let payload = DeliveryStagePortPayload {
///     idempotency_key,
///     fencing_token: Some(FencingToken::initial()),
///     input_fingerprint: None,
///     envelope: DeliveryStageInvocationEnvelope::ResumeByKey(DeliveryStageResumeByKeyRequest {
///         operation_kind: DeliveryStageOperationKind::ResaleTransfer,
///         deployment_id,
///         entitlement_id: None,
///         target_interval: None,
///     }),
/// };
///
/// // Act
/// let rendered = format!("{payload:?}");
///
/// // Assert
/// assert_eq!(
///     payload.idempotency_key.execution_scope_kind(),
///     ExecutionIdempotencyScopeKind::StageExecution
/// );
/// assert_eq!(payload.fencing_token, Some(FencingToken::initial()));
/// assert!(rendered.contains("ResaleTransfer"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct DeliveryStagePortPayload {
    /// Narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`] identifying the execution, inner call, finalizer, or compensation.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Optional authoritative lease [`FencingToken`] fencing writes against superseded callers.
    pub fencing_token: Option<FencingToken>,
    /// Optional secret-safe `64`-byte `KMAC256` [`InputFingerprint`] detecting `KeyPayloadMismatch`.
    pub input_fingerprint: Option<InputFingerprint>,
    /// Move-only [`DeliveryStageInvocationEnvelope`] carrying fresh single-use inputs or a key-only resume request.
    pub envelope: DeliveryStageInvocationEnvelope,
}

/// Read-only lookup query handed to [`super::IDeliveryStagePort::inspect_settlement`] for lapsed-lease reconciliation without consuming single-use inputs or requiring an active lease token (`CD-01` to `CD-06`, `LC-05`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageSettlementQuery {
    /// Narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`] whose external settlement state is queried.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Optional secret-safe `64`-byte `KMAC256` [`InputFingerprint`] corroborating the stage attempt.
    pub input_fingerprint: Option<InputFingerprint>,
    /// Closed [`DeliveryStageOperationKind`] identifying the delivery operation under reconciliation.
    pub operation_kind: DeliveryStageOperationKind,
    /// Target [`DeploymentId`] of the delivery stage under reconciliation.
    pub deployment_id: DeploymentId,
    /// Target [`EntitlementId`], when scoped to an entitlement.
    pub entitlement_id: Option<EntitlementId>,
    /// Target [`IntervalIndex`], when scoped to a specific delivery interval.
    pub target_interval: Option<IntervalIndex>,
    /// Target [`ParameterSetDigest`], when scoped to a specific parameter set.
    pub parameter_set_digest: Option<ParameterSetDigest>,
}
