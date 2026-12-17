//! Public verified-binding, operation-output, return/future/handle alias, and [`IDeliveryProofPort`] definitions for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryPurpose,
    DeliveryStatementFormDescriptor, DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EntitlementId, IntervalIndex,
    ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::PqKeyCommitment;
use protocol_products::merkle_commitment::MerkleRoot;

use crate::error::DeliveryProofError;

use super::interface::{
    ProveMintParams, ProveMintPayload, ProveTransferParams, ProveTransferPayload,
    VerifyDeliveryParams, VerifyDeliveryPayload,
};

/// Canonical verified settlement binding projected across all `16` [`protocol_products::delivery_statements::DeliveryStatementView`] variants (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedDeliveryBinding {
    /// Verified settlement [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Verified [`DeliveryStatementVersion`].
    pub statement_version: DeliveryStatementVersion,
    /// Verified capability-isolated [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Verified [`CredentialForm`].
    pub credential_form: CredentialForm,
    /// Verified [`IdentityScope`] (`Asset` or `Entitlement`).
    pub identity_scope: IdentityScope,
    /// Verified [`CompatibilitySuiteId`] bound across envelope public keys.
    pub suite_id: CompatibilitySuiteId,
    /// Verified settlement chain identifier.
    pub chain_id: u64,
    /// Verified entitlement contract [`PrincipalId`].
    pub entitlement_contract: PrincipalId,
    /// Verified delivered asset [`MerkleRoot`].
    pub asset_root: MerkleRoot,
    /// Verified [`ParameterSetDigest`] bound across parameter set and envelopes.
    pub parameter_set_digest: ParameterSetDigest,
    /// Verified source [`EntitlementId`].
    pub source_entitlement: EntitlementId,
    /// Verified target [`EntitlementId`].
    pub target_entitlement: EntitlementId,
    /// Verified prior [`IntervalIndex`].
    pub old_interval: IntervalIndex,
    /// Verified new [`IntervalIndex`].
    pub new_interval: IntervalIndex,
    /// Verified author [`PrincipalId`].
    pub author_principal: PrincipalId,
    /// Verified recipient [`PrincipalId`].
    pub recipient_principal: PrincipalId,
    /// Verified initial `ML-DSA-87` recipient [`PqKeyCommitment`].
    pub recipient_pq_key_commitment: PqKeyCommitment,
    /// Verified settlement expiry timestamp in Unix seconds.
    pub expiry_unix_seconds: u64,
    /// Verified recipient [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_public_key: EnvelopePublicKeyProduct,
    /// Verified recipient wrapped-credential [`EnvelopeProduct`] `E_n`.
    pub new_envelope: EnvelopeProduct,
    /// Optional verified author [`EnvelopePublicKeyProduct`] on `E_o`-chained and conjunctive transfers.
    pub author_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional verified `64`-byte digest of `previous_envelope` on `E_o`-chained and conjunctive transfers.
    pub previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional verified prior [`EnvelopeProduct`] `E_o` on `E_o`-chained and conjunctive transfers.
    pub previous_envelope: Option<EnvelopeProduct>,
    /// Optional verified `64`-byte shared `T3` settlement context digest on conjunctive `Alternative D` statements.
    pub shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Output emitted by [`IDeliveryProofPort::prove_mint`] pairing the canonical proof product with mandatory single-use consumption receipts (`CD-01`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProveMintOutput {
    /// Emitted canonical [`DeliveryProofProduct`].
    pub proof: DeliveryProofProduct,
    /// Bound [`DeliveryStatementFormDescriptor`].
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Bound [`CredentialForm`].
    pub credential_form: CredentialForm,
    /// Proof-of-consumption [`SingleUseCommitReceipt`] for the mint witness wrapper.
    pub witness_commit_receipt: SingleUseCommitReceipt,
    /// Proof-of-consumption [`SingleUseCommitReceipt`] for the envelope wrap-coins wrapper.
    pub wrap_coins_commit_receipt: SingleUseCommitReceipt,
}

/// Output emitted by [`IDeliveryProofPort::prove_transfer`] pairing the canonical proof product with mandatory single-use consumption receipts and optional author-secret form provenance (`CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProveTransferOutput {
    /// Emitted canonical [`DeliveryProofProduct`].
    pub proof: DeliveryProofProduct,
    /// Bound [`DeliveryStatementFormDescriptor`].
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Bound [`CredentialForm`].
    pub credential_form: CredentialForm,
    /// Proof-of-consumption [`SingleUseCommitReceipt`] for the transfer witness wrapper.
    pub witness_commit_receipt: SingleUseCommitReceipt,
    /// Proof-of-consumption [`SingleUseCommitReceipt`] for the envelope wrap-coins wrapper.
    pub wrap_coins_commit_receipt: SingleUseCommitReceipt,
    /// Closed [`EnvelopeSecretKeyFormDescriptor`] consumed by `E_o`-chained or conjunctive transfer proving, or `None` on unchained `LNP22` transfers.
    pub used_author_envelope_secret_key: Option<EnvelopeSecretKeyFormDescriptor>,
}

/// Output returned by [`IDeliveryProofPort::verify`] attesting verified statement-and-proof binding (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifyDeliveryOutput {
    /// Verified [`DeliveryStatementFormDescriptor`].
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Verified [`DeliveryProofFormDescriptor`].
    pub proof_form: DeliveryProofFormDescriptor,
    /// Heap-allocated canonical unpacked [`VerifiedDeliveryBinding`] across all verified statement fields.
    pub binding: Box<VerifiedDeliveryBinding>,
}

/// Closed boundary output union across [`IDeliveryProofPort::prove_mint`], [`IDeliveryProofPort::prove_transfer`], and [`IDeliveryProofPort::verify`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryProofOperationOutput {
    /// Output of a `ProveMint` operation.
    MintProof(ProveMintOutput),
    /// Output of a `ProveTransfer` operation.
    TransferProof(ProveTransferOutput),
    /// Output of a `Verify` operation.
    VerifiedDelivery(VerifyDeliveryOutput),
}

/// Direct two-arm port return type for [`IDeliveryProofPort::prove_mint`] (`CD-01`, `CR-09`).
pub type ProveMintPortReturn = Result<ProveMintOutput, DeliveryProofError>;

/// Direct two-arm port return type for [`IDeliveryProofPort::prove_transfer`] (`CD-02`, `CR-09`).
pub type ProveTransferPortReturn = Result<ProveTransferOutput, DeliveryProofError>;

/// Direct two-arm port return type for [`IDeliveryProofPort::verify`] (`CD-01`, `CD-02`, `CR-09`).
pub type VerifyDeliveryPortReturn = Result<VerifyDeliveryOutput, DeliveryProofError>;

/// Heap-allocated sendable future returned by [`IDeliveryProofPort::prove_mint`] (`CD-01`, `CR-09`).
pub type ProveMintPortFuture<'a> = Pin<Box<dyn Future<Output = ProveMintPortReturn> + Send + 'a>>;

/// Heap-allocated sendable future returned by [`IDeliveryProofPort::prove_transfer`] (`CD-02`, `CR-09`).
pub type ProveTransferPortFuture<'a> =
    Pin<Box<dyn Future<Output = ProveTransferPortReturn> + Send + 'a>>;

/// Heap-allocated sendable future returned by [`IDeliveryProofPort::verify`] (`CD-01`, `CD-02`, `CR-09`).
pub type VerifyDeliveryPortFuture<'a> =
    Pin<Box<dyn Future<Output = VerifyDeliveryPortReturn> + Send + 'a>>;

/// Shared dynamic-dispatch reference handle to an [`IDeliveryProofPort`] member (`CR-09`).
pub type DeliveryProofPortRef<'a> = &'a dyn IDeliveryProofPort;

/// Owned dynamic-dispatch boxed handle to an [`IDeliveryProofPort`] member (`CR-09`).
pub type DeliveryProofPortBox = Box<dyn IDeliveryProofPort>;

/// Cohesive dynamically dispatchable verifiable-delivery proof port implemented whole by every `proof-port` concrete (`CD-01`, `CD-02`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, BRANCH-INPUT-FORM-SET-VERIFY, BRANCH-VERIFIED-BINDING-UNCHAINED-OR-MINT, BRANCH-OUTPUT-PROJECTIONS-AND-FORM-MATCH
/// // Contract: IDeliveryProofPort dispatches verify dynamically through DeliveryProofPortBox and DeliveryProofPortRef, projecting input_form_set(), unpacking VerifiedDeliveryBinding::from_statement_view, and matching DeliveryProofOutputForm::VerifiedDelivery.
/// // Arrange: an object-safe StubDeliveryProofPort boxed into DeliveryProofPortBox and borrowed as DeliveryProofPortRef alongside a canonical BN254 Mint VerifyDeliveryPayload.
/// // Act: invoke port_ref.verify(verify_params, verify_payload) and poll the returned VerifyDeliveryPortFuture to completion.
/// // Assert: verify resolves to Ok(VerifyDeliveryOutput) whose credential_form() is BonehBoyenBn254Asset and matches_output_form returns true for the expected VerifiedDelivery output form.
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use proof_port::declaration::{
///     DeliveryProofOperationKind, DeliveryProofOutputForm, DeliveryProofStagePlanParams,
/// };
/// use proof_port::error::{
///     DeliveryProofError, DeliveryProofErrorConstructorParams, DeliveryProofErrorContext,
///     DeliveryProofFailureEnvelope,
/// };
/// use proof_port::port::{
///     DeliveryProofAddressingForms, DeliveryProofExecutionContext, DeliveryProofPortBox,
///     DeliveryProofPortRef, IDeliveryProofPort, ProveMintParams, ProveMintPayload,
///     ProveMintPortFuture, ProveTransferParams, ProveTransferPayload, ProveTransferPortFuture,
///     VerifiedDeliveryBinding, VerifyDeliveryInput, VerifyDeliveryOutput, VerifyDeliveryParams,
///     VerifyDeliveryPayload, VerifyDeliveryPortFuture,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::{
///     BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, BonehBoyenBn254ParameterSetMaterialView,
///     CredentialForm, PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor, ParameterSetProduct,
///     ParameterSetProductConstructorParams, ParameterSetView,
/// };
/// use protocol_products::delivery_statements::{
///     BN254_G2_FIRST_MESSAGE_COUNT, ChainedSchnorrMintStatementView,
///     DeliveryProofConstructorParams, DeliveryProofFormDescriptor, DeliveryProofProduct,
///     DeliveryProofView, DeliveryPurpose, DeliveryStatementCommonContext,
///     DeliveryStatementConstructorParams, DeliveryStatementFormDescriptor,
///     DeliveryStatementProduct, DeliveryStatementReceiptParams, DeliveryStatementView,
///     SCHNORR_MINT_SCALAR_COUNT, SchnorrBn254G2FirstMessageMintProofView, VerifierForm,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
///     EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
///     EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
///     EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParams,
///     IntervalIndexFormDescriptor, IntervalIndexView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     ElGamalBn254EnvelopeView, ElGamalBn254PublicKeyView, EnvelopeProduct,
///     EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor,
///     EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
///     EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView, EnvelopeView,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
///
/// struct StubDeliveryProofPort;
///
/// impl IDeliveryProofPort for StubDeliveryProofPort {
///     fn prove_mint<'a>(
///         &'a self,
///         _params: ProveMintParams,
///         payload: ProveMintPayload,
///     ) -> ProveMintPortFuture<'a> {
///         Box::pin(async move {
///             Err(DeliveryProofError::new(DeliveryProofErrorConstructorParams {
///                 context: DeliveryProofErrorContext::none(),
///                 envelope: DeliveryProofFailureEnvelope::PayloadKeyMismatch {
///                     unconsumed_inputs: payload.into_unconsumed_inputs(),
///                 },
///             }))
///         })
///     }
///
///     fn prove_transfer<'a>(
///         &'a self,
///         _params: ProveTransferParams,
///         payload: ProveTransferPayload,
///     ) -> ProveTransferPortFuture<'a> {
///         Box::pin(async move {
///             Err(DeliveryProofError::new(DeliveryProofErrorConstructorParams {
///                 context: DeliveryProofErrorContext::none(),
///                 envelope: DeliveryProofFailureEnvelope::PayloadKeyMismatch {
///                     unconsumed_inputs: payload.into_unconsumed_inputs(),
///                 },
///             }))
///         })
///     }
///
///     fn verify<'a>(
///         &'a self,
///         _params: VerifyDeliveryParams,
///         payload: VerifyDeliveryPayload,
///     ) -> VerifyDeliveryPortFuture<'a> {
///         Box::pin(async move {
///             let forms = payload.input_form_set();
///             let proof_form = payload.input.proof.form_descriptor();
///             let view = match payload.input.statement.decode_receipt(
///                 DeliveryStatementReceiptParams {
///                     accepted_form: forms.statement_form,
///                 },
///             ) {
///                 Ok(decoded) => decoded,
///                 Err(err) => {
///                     return Err(DeliveryProofError::new(
///                         DeliveryProofErrorConstructorParams {
///                             context: DeliveryProofErrorContext::none(),
///                             envelope: DeliveryProofFailureEnvelope::ValueRefusalWithMember {
///                                 source: Box::new(err),
///                                 unconsumed_inputs: payload.into_unconsumed_inputs(),
///                             },
///                         },
///                     ));
///                 }
///             };
///             Ok(VerifyDeliveryOutput {
///                 statement_form: forms.statement_form,
///                 proof_form,
///                 binding: Box::new(VerifiedDeliveryBinding::from_statement_view(view)),
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let parameter_set = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
///     form_descriptor: ParameterSetFormDescriptor::BonehBoyenBn254Asset,
///     view: ParameterSetView::BonehBoyenBn254Asset(BonehBoyenBn254ParameterSetMaterialView {
///         parameter_set_digest: digest.clone(),
///         g1: [0x01_u8; BN254_EIP196_G1_BYTES],
///         u0: [0x02_u8; BN254_EIP196_G1_BYTES],
///         u1: [0x03_u8; BN254_EIP196_G1_BYTES],
///         g2: [0x04_u8; BN254_EIP197_G2_BYTES],
///         hpub: [0x05_u8; BN254_EIP197_G2_BYTES],
///     }),
/// })?;
/// let contract_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x31_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let author_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x32_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let recipient_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let entitlement = EntitlementId::try_new(EntitlementIdConstructorParams {
///     form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
///     view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
///         bytes: [0x41_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
///     }),
/// })?;
/// let genesis = IntervalIndex::try_new(IntervalIndexConstructorParams {
///     form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
///     view: IntervalIndexView { interval: 0 },
/// })?;
/// let statement = DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
///     form_descriptor: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
///     view: DeliveryStatementView::ChainedSchnorrBn254AssetMint(ChainedSchnorrMintStatementView {
///         verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
///         credential_form: CredentialForm::BonehBoyenBn254Asset,
///         common: DeliveryStatementCommonContext {
///             purpose: DeliveryPurpose::Mint,
///             suite_id: suite_id.clone(),
///             chain_id: 8_453,
///             entitlement_contract: contract_principal,
///             asset_root: MerkleRoot::try_new(MerkleRootConstructorParams {
///                 scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                 bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
///             })?,
///             parameter_set_digest: digest.clone(),
///             source_entitlement: entitlement.clone(),
///             target_entitlement: entitlement,
///             old_interval: genesis.clone(),
///             new_interval: genesis,
///             author_principal,
///             recipient_principal,
///             recipient_pq_key_commitment: PqKeyCommitment::try_new(
///                 PqKeyCommitmentConstructorParams {
///                     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///                     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///                         scheme_id: SignatureSchemeId::MlDsa87,
///                         commitment: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
///                     }),
///                 },
///             )?,
///             expiry_unix_seconds: 1_900_000_000,
///         },
///         recipient_envelope_public_key: EnvelopePublicKeyProduct::try_new(
///             EnvelopePublicKeyProductConstructorParams {
///                 form_descriptor: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
///                 view: EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
///                     suite_id,
///                     pk1_g1: [0x06_u8; BN254_EIP196_G1_BYTES],
///                     pk2_g2: [0x07_u8; BN254_EIP197_G2_BYTES],
///                 }),
///             },
///         )?,
///         new_envelope: EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
///             form_descriptor: EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
///             view: EnvelopeView::BonehBoyenBn254AssetElGamal(ElGamalBn254EnvelopeView {
///                 credential_form: CredentialForm::BonehBoyenBn254Asset,
///                 parameter_set_digest: digest,
///                 recipient_public_key_digest: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///                 c1_g1: [0x08_u8; BN254_EIP196_G1_BYTES],
///                 c2_g1: [0x09_u8; BN254_EIP196_G1_BYTES],
///                 d1_g2: [0x0A_u8; BN254_EIP197_G2_BYTES],
///                 d2_g2: [0x0B_u8; BN254_EIP197_G2_BYTES],
///             }),
///         })?,
///     }),
/// })?;
/// let mut canonical_scalar = [0x01_u8; PAIRING_SCALAR_BYTES];
/// canonical_scalar[0] = 0_u8;
/// let mut canonical_g2 = [0x01_u8; BN254_EIP197_G2_BYTES];
/// canonical_g2[0] = 0_u8;
/// canonical_g2[32] = 0_u8;
/// canonical_g2[64] = 0_u8;
/// canonical_g2[96] = 0_u8;
/// let proof = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
///     form_descriptor: DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint,
///     view: DeliveryProofView::SchnorrBn254G2FirstMessageMint(
///         SchnorrBn254G2FirstMessageMintProofView {
///             purpose: DeliveryPurpose::Mint,
///             schnorr_scalars: [canonical_scalar; SCHNORR_MINT_SCALAR_COUNT],
///             g2_first_messages: [canonical_g2; BN254_G2_FIRST_MESSAGE_COUNT],
///         },
///     ),
/// })?;
/// let verify_params = VerifyDeliveryParams {
///     plan_params: DeliveryProofStagePlanParams {
///         operation: DeliveryProofOperationKind::Verify,
///         purpose: DeliveryPurpose::Mint,
///         verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
///         credential_form: CredentialForm::BonehBoyenBn254Asset,
///         chain_forms: SuiteChainFormsIdentifier::Evm,
///     },
/// };
/// let verify_payload = VerifyDeliveryPayload {
///     context: DeliveryProofExecutionContext {
///         idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///             scope_kind: IdempotencyScopeKind::StageExecution,
///             correlation_id: [0x81_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x82_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         })?,
///         input_fingerprint: None,
///     },
///     input: VerifyDeliveryInput {
///         parameter_set,
///         statement,
///         addressing_forms: DeliveryProofAddressingForms::for_purpose(
///             PrincipalIdFormDescriptor::EvmBytes20,
///             EntitlementIdFormDescriptor::EvmUint256,
///             DeliveryPurpose::Mint,
///         ),
///         proof,
///     },
/// };
/// let boxed_port: DeliveryProofPortBox = Box::new(StubDeliveryProofPort);
/// let port_ref: DeliveryProofPortRef<'_> = boxed_port.as_ref();
///
/// // Act
/// let mut future = port_ref.verify(verify_params, verify_payload);
/// let mut task_cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = future.as_mut().poll(&mut task_cx) else {
///     panic!("stub verify future resolves synchronously");
/// };
/// let verified = outcome?;
///
/// // Assert
/// assert_eq!(verified.credential_form(), CredentialForm::BonehBoyenBn254Asset);
/// assert!(verified.matches_output_form(DeliveryProofOutputForm::VerifiedDelivery {
///     statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
///     proof_form: DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint,
///     credential_form: CredentialForm::BonehBoyenBn254Asset,
///     chain_forms: SuiteChainFormsIdentifier::Evm,
/// }));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IDeliveryProofPort: Send + Sync {
    /// Emits a canonical mint or faulted-delivery replacement delivery proof while committing single-use witness and wrap-coins consumption.
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a>;

    /// Emits a canonical resale or asset-scoped holder-assisted grant delivery proof while committing single-use witness and wrap-coins consumption.
    fn prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a>;

    /// Statelessly verifies a public delivery statement and delivery proof and unpacks their canonical [`VerifiedDeliveryBinding`].
    fn verify<'a>(
        &'a self,
        params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a>;
}
