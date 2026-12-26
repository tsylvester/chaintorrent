//! Registered member entries, ordered member registry, family-call dependencies, parameters, payload, and direct return/future/function-pointer aliases for [`super`].

use std::collections::BTreeMap;

use crate::declaration::{DeliveryProofIdentifier, DeliveryProofMemberDeclaration};
use crate::port::DeliveryProofPortBox;

pub use super::interface_payload_and_aliases::{
    DeliveryProofCallFn, DeliveryProofCallFuture, DeliveryProofCallParams,
    DeliveryProofCallPayload, DeliveryProofCallReturn,
};
pub(super) use super::interface_payload_and_aliases::{
    InternalPostDispatchCheckReturn, ReceiptFormRefusalProjection,
};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_test_support::{
    BuildValidEnvelopeParams, BuildValidEnvelopePayload, DeliveryProofCallCase,
    DeliveryProofCallCaseStrategy, DeliveryProofConsumerContractCheck,
    DeliveryProofConsumerContractDeps, DeliveryProofConsumerContractError,
    DeliveryProofConsumerContractFn, DeliveryProofConsumerContractParams,
    DeliveryProofConsumerContractPayload, DeliveryProofConsumerContractReturn,
    DeliveryProofConsumerContractSuccessReturn, DeliveryProofContractRegressionCase,
    DeliveryProofProducerContractCheck, DeliveryProofProducerContractDeps,
    DeliveryProofProducerContractError, DeliveryProofProducerContractFn,
    DeliveryProofProducerContractParams, DeliveryProofProducerContractPayload,
    DeliveryProofProducerContractReturn, DeliveryProofProducerContractSuccessReturn,
    DeliveryProofReferenceFaultMode, DeliveryProofReferencePort,
    DeliveryProofReferencePortConstructorParams, DeliveryProofValidSampleSourceBox,
    IDeliveryProofValidSampleSource, ProtocolProductsValidSampleSource,
};
#[cfg(any(test, feature = "test-support"))]
pub(super) use super::interface_test_support::{
    CommitProvePairReturn, CommittedProveReceipts, InternalConsumerCheckCountReturn,
    InternalConsumerCheckUnitReturn, InternalProducerCheckUnitReturn, InternalSendFuture,
    MismatchedProofFormTarget, ReferenceAcceptedReturn,
};

/// Constructed [`DeliveryProofPortBox`] handle paired with its own [`DeliveryProofMemberDeclaration`] (`CD-01`, `CD-02`, `CR-09`).
pub struct DeliveryProofRegisteredMember {
    /// Static member declaration checked during pre-dispatch form acceptance.
    pub declaration: DeliveryProofMemberDeclaration,
    /// Dynamically dispatchable member port handle.
    pub port: DeliveryProofPortBox,
}

/// Ordered member registry keyed in canonical ascending [`DeliveryProofIdentifier`] order (`CR-09`).
pub type DeliveryProofMemberRegistry =
    BTreeMap<DeliveryProofIdentifier, DeliveryProofRegisteredMember>;

/// Collaborator registry supplied to [`super::call_delivery_proof`] (`CD-01`, `CD-02`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01@v3, CR-09@v3, BRANCH-CALL-DEPS-SECRET-FREE-DEBUG, BRANCH-CALL-PARAMS-ERROR-CONTEXT, BRANCH-CALL-UNSELECTED-MEMBER@v3
/// // Contract: DeliveryProofCallDeps formats member declarations with opaque port placeholders, DeliveryProofCallParams::error_context populates all four stage fields, and call_delivery_proof refuses an unregistered member with ValueRefusal and UnselectedIdentifier.
/// // Arrange: an empty DeliveryProofCallDeps registry, DeliveryProofCallParams targeting SchnorrBn254Arkworks Verify Mint, and a matching Verify DeliveryProofCallPayload.
/// // Act: format deps via Debug, project params.error_context(), and poll call_delivery_proof(&deps, params, payload) to completion.
/// // Assert: Debug text contains "DeliveryProofCallDeps", error_context populates all four Some(...) stage fields, and call_delivery_proof returns Err(DeliveryProofError) with ValueRefusal, UnselectedIdentifier { identifier: SchnorrBn254Arkworks }, and empty unconsumed inputs.
/// use std::collections::BTreeMap;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use proof_port::call::{
///     DeliveryProofCallDeps, DeliveryProofCallParams, DeliveryProofCallPayload,
///     call_delivery_proof,
/// };
/// use proof_port::declaration::{
///     DeliveryProofIdentifier, DeliveryProofOperationKind, DeliveryProofStagePlanParams,
/// };
/// use proof_port::error::{
///     DeliveryProofDisposition, DeliveryProofError, DeliveryProofErrorConstructorParams,
///     DeliveryProofErrorContext, DeliveryProofFailureEnvelope, DeliveryProofPreEffectDisposition,
///     DeliveryProofRefusalDetail, DeliveryProofUnconsumedInputs,
/// };
/// use proof_port::port::{
///     DeliveryProofAddressingForms, DeliveryProofExecutionContext,
///     DeliveryProofInvocationEnvelope, VerifyDeliveryInput,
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
///     DeliveryStatementProduct, DeliveryStatementView, SCHNORR_MINT_SCALAR_COUNT,
///     SchnorrBn254G2FirstMessageMintProofView, VerifierForm,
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
/// // Arrange
/// let deps = DeliveryProofCallDeps { members: BTreeMap::new() };
/// let params = DeliveryProofCallParams {
///     identifier: DeliveryProofIdentifier::SchnorrBn254Arkworks,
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
///             correlation_id: [0x81_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x82_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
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
/// let expected_context = DeliveryProofErrorContext {
///     member_identifier: Some(DeliveryProofIdentifier::SchnorrBn254Arkworks),
///     operation: Some(DeliveryProofOperationKind::Verify),
///     purpose: Some(DeliveryPurpose::Mint),
///     verifier_form: Some(VerifierForm::SchnorrBn254G2FirstMessage),
/// };
/// let expected_error = DeliveryProofError::new(DeliveryProofErrorConstructorParams {
///     context: expected_context,
///     envelope: DeliveryProofFailureEnvelope::UnselectedMember {
///         disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
///         identifier: DeliveryProofIdentifier::SchnorrBn254Arkworks,
///         unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
///     },
/// });
///
/// // Act
/// let deps_debug = format!("{deps:?}");
/// let actual_context = params.error_context();
/// let mut future = call_delivery_proof(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = future.as_mut().poll(&mut cx) else {
///     return Err("expected immediate Poll::Ready".into());
/// };
///
/// // Assert
/// assert!(deps_debug.contains("DeliveryProofCallDeps"));
/// assert_eq!(actual_context, expected_context);
/// assert_eq!(outcome, Err(expected_error));
/// if let Err(err) = outcome {
///     assert_eq!(err.disposition(), DeliveryProofDisposition::ValueRefusal);
///     assert_eq!(
///         err.refusal_detail(),
///         Some(&DeliveryProofRefusalDetail::UnselectedIdentifier {
///             identifier: DeliveryProofIdentifier::SchnorrBn254Arkworks,
///         })
///     );
///     assert!(err.into_unconsumed_inputs().is_empty());
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct DeliveryProofCallDeps {
    /// Constructed delivery-proof port members keyed by [`DeliveryProofIdentifier`].
    pub members: DeliveryProofMemberRegistry,
}
