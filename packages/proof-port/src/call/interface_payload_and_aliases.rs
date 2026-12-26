//! Family-call parameter, payload, direct return/future/function-pointer aliases, and internal receipt-refusal projection types for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofStagePlanParams,
};
use crate::error::{DeliveryProofError, DeliveryProofSlotFormDescriptor};
use crate::port::{
    DeliveryProofExecutionContext, DeliveryProofInvocationEnvelope, DeliveryProofOperationOutput,
};

use super::interface::DeliveryProofCallDeps;

/// Target member selection and pre-execution stage plan parameters supplied to [`super::call_delivery_proof`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofCallParams {
    /// Selected [`DeliveryProofIdentifier`] member to invoke.
    pub identifier: DeliveryProofIdentifier,
    /// Pre-execution stage plan parameters from the admitted plan.
    pub plan_params: DeliveryProofStagePlanParams,
}

/// Per-run execution context and move-only operation invocation envelope supplied to [`super::call_delivery_proof`] (`CD-01`, `CD-02`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-PAYLOAD-PROJECTIONS, BRANCH-CALL-PAYLOAD-DIAGNOSTIC-RENDERING, BRANCH-CALL-VERIFY-SUCCESS@v3
/// // Contract: DeliveryProofCallPayload projects operation_kind, input_form_set, and empty Verify unconsumed_input_descriptors, renders secret-free Debug/Display diagnostics, and dispatches call_delivery_proof to Ok(DeliveryProofOperationOutput::VerifiedDelivery) for a registered member.
/// // Arrange: a minimal BN254 Mint IDeliveryProofPort registered under SchnorrBn254Arkworks in DeliveryProofCallDeps alongside a canonical BN254 Mint Verify DeliveryProofCallPayload.
/// // Act: inspect payload projections and Display/Debug output, then poll call_delivery_proof(&deps, params, payload) to completion.
/// // Assert: projections match Verify, ChainedSchnorrBn254AssetMint, and witness_form None, Display and Debug name canonical descriptors, and call_delivery_proof resolves to Ok(DeliveryProofOperationOutput::VerifiedDelivery) matching BonehBoyenBn254Asset.
/// use std::collections::BTreeMap;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use proof_port::call::{
///     DeliveryProofCallDeps, DeliveryProofCallParams, DeliveryProofCallPayload,
///     DeliveryProofRegisteredMember, call_delivery_proof,
/// };
/// use proof_port::declaration::{
///     DeliveryProofIdentifier, DeliveryProofMemberDeclaration, DeliveryProofOperationKind,
///     DeliveryProofStagePlanParams,
/// };
/// use proof_port::error::{
///     DeliveryProofError, DeliveryProofErrorConstructorParams, DeliveryProofErrorContext,
///     DeliveryProofFailureEnvelope,
/// };
/// use proof_port::port::{
///     DeliveryProofAddressingForms, DeliveryProofExecutionContext,
///     DeliveryProofInvocationEnvelope, DeliveryProofOperationOutput, IDeliveryProofPort,
///     ProveMintParams, ProveMintPayload, ProveMintPortFuture, ProveTransferParams,
///     ProveTransferPayload, ProveTransferPortFuture, VerifiedDeliveryBinding,
///     VerifyDeliveryInput, VerifyDeliveryOutput, VerifyDeliveryParams, VerifyDeliveryPayload,
///     VerifyDeliveryPortFuture,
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
/// struct VerifyOnlyPort;
///
/// impl IDeliveryProofPort for VerifyOnlyPort {
///     fn prove_mint<'a>(
///         &'a self,
///         _params: ProveMintParams,
///         payload: ProveMintPayload,
///     ) -> ProveMintPortFuture<'a> {
///         Box::pin(async move {
///             Err(DeliveryProofError::new(DeliveryProofErrorConstructorParams {
///                 context: DeliveryProofErrorContext::none(),
///                 envelope: DeliveryProofFailureEnvelope::LeaseConflict {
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
///                 envelope: DeliveryProofFailureEnvelope::LeaseConflict {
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
///                 Ok(v) => v,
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
/// let identifier = DeliveryProofIdentifier::SchnorrBn254Arkworks;
/// let declaration = DeliveryProofMemberDeclaration::try_new(identifier.declaration_params()?)?;
/// let mut members = BTreeMap::new();
/// members.insert(
///     identifier,
///     DeliveryProofRegisteredMember {
///         declaration,
///         port: Box::new(VerifyOnlyPort),
///     },
/// );
/// let deps = DeliveryProofCallDeps { members };
/// let params = DeliveryProofCallParams {
///     identifier,
///     plan_params: DeliveryProofStagePlanParams {
///         operation: DeliveryProofOperationKind::Verify,
///         purpose: DeliveryPurpose::Mint,
///         verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
///         credential_form: CredentialForm::BonehBoyenBn254Asset,
///         chain_forms: SuiteChainFormsIdentifier::Evm,
///     },
/// };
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
/// let principal = |b: u8| PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [b; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// });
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
///             entitlement_contract: principal(0x31)?,
///             asset_root: MerkleRoot::try_new(MerkleRootConstructorParams {
///                 scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                 bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
///             })?,
///             parameter_set_digest: digest.clone(),
///             source_entitlement: entitlement.clone(),
///             target_entitlement: entitlement,
///             old_interval: genesis.clone(),
///             new_interval: genesis,
///             author_principal: principal(0x32)?,
///             recipient_principal: principal(0x33)?,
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
/// let mut scalar = [0x01_u8; PAIRING_SCALAR_BYTES];
/// scalar[0] = 0_u8;
/// let mut g2 = [0x01_u8; BN254_EIP197_G2_BYTES];
/// g2[0] = 0_u8;
/// g2[32] = 0_u8;
/// g2[64] = 0_u8;
/// g2[96] = 0_u8;
/// let proof = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
///     form_descriptor: DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint,
///     view: DeliveryProofView::SchnorrBn254G2FirstMessageMint(
///         SchnorrBn254G2FirstMessageMintProofView {
///             purpose: DeliveryPurpose::Mint,
///             schnorr_scalars: [scalar; SCHNORR_MINT_SCALAR_COUNT],
///             g2_first_messages: [g2; BN254_G2_FIRST_MESSAGE_COUNT],
///         },
///     ),
/// })?;
/// let payload = DeliveryProofCallPayload {
///     context: DeliveryProofExecutionContext {
///         idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///             scope_kind: IdempotencyScopeKind::StageExecution,
///             correlation_id: [0x91_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x92_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         })?,
///         input_fingerprint: None,
///     },
///     envelope: DeliveryProofInvocationEnvelope::Verify(VerifyDeliveryInput {
///         parameter_set,
///         statement,
///         addressing_forms: DeliveryProofAddressingForms::for_purpose(
///             PrincipalIdFormDescriptor::EvmBytes20,
///             EntitlementIdFormDescriptor::EvmUint256,
///             DeliveryPurpose::Mint,
///         ),
///         proof,
///     }),
/// };
///
/// // Act
/// let op = payload.operation_kind();
/// let forms = payload.input_form_set();
/// let unconsumed_desc = payload.unconsumed_input_descriptors();
/// let display_text = payload.to_string();
/// let debug_text = format!("{payload:?}");
/// let mut future = call_delivery_proof(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = future.as_mut().poll(&mut cx) else {
///     return Err("expected immediate Poll::Ready".into());
/// };
/// let output = outcome?;
///
/// // Assert
/// assert_eq!(op, DeliveryProofOperationKind::Verify);
/// assert_eq!(forms.statement_form, DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint);
/// assert_eq!(unconsumed_desc.witness_form, None);
/// assert!(display_text.contains("DeliveryProofCallPayload"));
/// assert!(display_text.contains("stage_execution"));
/// assert!(display_text.contains("delivery_statement_chained_schnorr_bn254_asset_mint"));
/// assert!(debug_text.contains("DeliveryProofCallPayload"));
/// assert_eq!(output.operation_kind(), DeliveryProofOperationKind::Verify);
/// assert_eq!(output.credential_form(), CredentialForm::BonehBoyenBn254Asset);
/// assert!(matches!(output, DeliveryProofOperationOutput::VerifiedDelivery(_)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct DeliveryProofCallPayload {
    /// Deterministic stage idempotency key and optional secret-safe input fingerprint.
    pub context: DeliveryProofExecutionContext,
    /// Move-only `ProveMint`, `ProveTransfer`, or `Verify` slot-input invocation envelope.
    pub envelope: DeliveryProofInvocationEnvelope,
}

/// Direct two-arm return alias for [`super::call_delivery_proof`] (`CD-01`, `CD-02`, `CR-09`).
pub type DeliveryProofCallReturn = Result<DeliveryProofOperationOutput, DeliveryProofError>;

/// Heap-allocated sendable future returned by [`super::call_delivery_proof`] (`CD-01`, `CD-02`, `CR-09`).
pub type DeliveryProofCallFuture<'a> =
    Pin<Box<dyn Future<Output = DeliveryProofCallReturn> + Send + 'a>>;

/// Function-pointer signature for [`super::call_delivery_proof`] (`CD-01`, `CD-02`, `CR-09`).
pub type DeliveryProofCallFn = for<'a> fn(
    &'a DeliveryProofCallDeps,
    DeliveryProofCallParams,
    DeliveryProofCallPayload,
) -> DeliveryProofCallFuture<'a>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReceiptFormRefusalProjection {
    pub(super) expected_slot: DeliveryProofInputSlot,
    pub(super) violated_relation: Option<DeliveryProofCrossSlotRelation>,
    pub(super) expected_form: Option<DeliveryProofSlotFormDescriptor>,
    pub(super) actual_form: Option<DeliveryProofSlotFormDescriptor>,
}

pub(super) type InternalPostDispatchCheckReturn = Result<(), ReceiptFormRefusalProjection>;
