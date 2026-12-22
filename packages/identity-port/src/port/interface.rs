//! Dynamically dispatchable [`IIdentityPort`] trait for [`super`].

use crate::declaration::{IdentityCallPayload, IdentityPortParams};

use super::interface_types::IdentityPortCallFuture;
#[cfg(doc)]
use super::interface_types::IdentityPortCallReturn;

/// Cohesive, concrete-independent, dynamically dispatchable (`dyn`-compatible) port trait for the in-process `identity-port` family covering publisher authority binding, zero-maintainer escrow identity commitment, and `W3C CID v1.0` `bytes64` DID anchor construction and verification.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, PC-02, S42
/// // Contract: Box<dyn IIdentityPort> is Send + Sync object-safe and dispatches BindPublisher, CommitEscrow, ConstructDid, and VerifyDid through one cohesive invoke method while failing closed on mismatched slot forms with IdentityError.
/// // Arrange: an in-memory IIdentityPort implementer boxed as Box<dyn IIdentityPort>, valid requests for BindPublisher, CommitEscrow, ConstructDid, and VerifyDid, one mismatched-operation request, and the expected whole refusal IdentityError.
/// // Act: dispatch all four valid operations and the mismatched request through Box<dyn IIdentityPort>, poll each returned Send future to completion, and receipt-decode each emitted boundary product.
/// // Assert: dyn IIdentityPort is Send + Sync, BindPublisher/CommitEscrow/ConstructDid/VerifyDid each produce the matching receipt-decoded IdentityPortOutput variant, and the mismatched request fails closed with the exact expected ValueRefusal ReceiptFormRefusal IdentityError whole.
/// use std::collections::BTreeSet;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
/// };
/// use identity_port::declaration::{
///     DidAnchorConstructionRequest, DidAnchorRecordConstructorParams, DidAnchorRecordFormDescriptor,
///     DidAnchorRecordProduct, DidAnchorRecordReceiptParams, DidAnchorRecordView,
///     DidAnchorVerificationRequest, EscrowIdentityCommitmentConstructorParams,
///     EscrowIdentityCommitmentFormDescriptor, EscrowIdentityCommitmentProduct,
///     EscrowIdentityCommitmentReceiptParams, EscrowIdentityCommitmentView, IdentityCallPayload,
///     IdentityCapabilityLayer, IdentityOperationKind, IdentityPlanParams, IdentityPortInput,
///     IdentityPortOutput, IdentityPortParams, IdentitySlotIdentifier,
///     PublisherAuthorityBindingConstructorParams, PublisherAuthorityBindingFormDescriptor,
///     PublisherAuthorityBindingProduct, PublisherAuthorityBindingReceiptParams,
///     PublisherAuthorityBindingRequest, PublisherAuthorityBindingView, ZeroMaintainerEscrowRequest,
/// };
/// use identity_port::error::{
///     IdentityError, IdentityRecoverableDisposition, IdentityRecoverableMemberSourceErrorParams,
///     IdentityRecoverableRefusalDetail, IdentityRecoverableRefusalErrorParams,
///     IdentityRecoveryAction,
/// };
/// use identity_port::port::{IIdentityPort, IdentityPortCallFuture, IdentityPortCallReturn};
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
///     ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
///     PrincipalIdFormDescriptor, build_deployment_id, build_parameter_set_digest,
///     build_principal_id,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
///     PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
///     build_envelope_public_key_product, build_pop_statement_product,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
///     DidDocumentAnchorReceiptParams, DidDocumentAnchorView,
///     HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
///     ReplayKeyingModeIdentifier, build_did_document_anchor, build_handshake_key_commitment,
///     build_pq_key_commitment,
/// };
///
/// struct ExampleIdentityPort;
///
/// fn make_refusal(
///     operation: IdentityOperationKind,
///     capability_layer: IdentityCapabilityLayer,
///     recovery_action: IdentityRecoveryAction,
///     detail: IdentityRecoverableRefusalDetail,
/// ) -> IdentityError {
///     IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
///         disposition: IdentityRecoverableDisposition::ValueRefusal,
///         operation,
///         capability_layer,
///         recovery_action,
///         detail,
///         unconsumed_single_use_inputs: Vec::new(),
///     })
/// }
///
/// impl IIdentityPort for ExampleIdentityPort {
///     fn invoke<'a>(
///         &'a self,
///         params: IdentityPortParams,
///         payload: IdentityCallPayload,
///     ) -> IdentityPortCallFuture<'a> {
///         Box::pin(async move {
///             let op = params.plan_params.operation;
///             if payload.input.operation() != op {
///                 return Err(make_refusal(
///                     op,
///                     IdentityCapabilityLayer::PrincipalAccount,
///                     IdentityRecoveryAction::ProvideAcceptedSlotForm,
///                     IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: IdentitySlotIdentifier::Principal,
///                     },
///                 ));
///             }
///             match payload.input {
///                 IdentityPortInput::BindPublisher(req) => {
///                     let product = PublisherAuthorityBindingProduct::try_new(
///                         PublisherAuthorityBindingConstructorParams {
///                             form_descriptor: req.binding_form,
///                             view: PublisherAuthorityBindingView {
///                                 authority_posture: params.plan_params.authority_posture,
///                                 chain_forms: params.plan_params.chain_forms,
///                                 principal_id: req.principal_id,
///                                 handshake_key_commitment: req.handshake_key_commitment,
///                                 pq_key_commitment: req.pq_key_commitment,
///                                 did_document_anchor: req.did_document_anchor,
///                                 envelope_public_key_form: req.envelope_public_key.form_descriptor(),
///                                 pop_statement_form: req.pop_statement.form_descriptor(),
///                                 envelope_public_key_digest: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///                                 capability_layers: req.capability_layers,
///                                 replay_keying_mode: req.replay_keying_mode,
///                             },
///                         },
///                     )
///                     .map_err(|err| {
///                         make_refusal(
///                             op,
///                             IdentityCapabilityLayer::PrincipalAccount,
///                             IdentityRecoveryAction::ProveExplicitPublisherAuthority,
///                             IdentityRecoverableRefusalDetail::Declaration(err),
///                         )
///                     })?;
///                     Ok(IdentityPortOutput::PublisherBound(product))
///                 }
///                 IdentityPortInput::CommitEscrow(req) => {
///                     let product = EscrowIdentityCommitmentProduct::try_new(
///                         EscrowIdentityCommitmentConstructorParams {
///                             form_descriptor: req.escrow_form,
///                             view: EscrowIdentityCommitmentView {
///                                 authority_posture: params.plan_params.authority_posture,
///                                 chain_forms: params.plan_params.chain_forms,
///                                 deployment_id: req.deployment_id,
///                                 asset_root: req.asset_root,
///                                 escrow_parameter_set: req.escrow_parameter_set,
///                                 source_provenance: req.source_provenance,
///                                 upstream_attestation: req.upstream_attestation,
///                                 superseded_dead_root: req.superseded_dead_root,
///                             },
///                         },
///                     )
///                     .map_err(|err| {
///                         make_refusal(
///                             op,
///                             IdentityCapabilityLayer::PrincipalAccount,
///                             IdentityRecoveryAction::RecordZeroMaintainerEscrow,
///                             IdentityRecoverableRefusalDetail::Declaration(err),
///                         )
///                     })?;
///                     Ok(IdentityPortOutput::EscrowCommitted(product))
///                 }
///                 IdentityPortInput::ConstructDid(req) => {
///                     let decoded_anchor = req
///                         .did_document_anchor
///                         .decode_receipt(DidDocumentAnchorReceiptParams {
///                             accepted_form: req.did_document_anchor.form_descriptor(),
///                         })
///                         .map_err(|err| {
///                             IdentityError::from_recoverable_member_source(
///                                 IdentityRecoverableMemberSourceErrorParams {
///                                     disposition: IdentityRecoverableDisposition::ValueRefusal,
///                                     operation: op,
///                                     capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
///                                     recovery_action:
///                                         IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
///                                     member_source: Box::new(err),
///                                     unconsumed_single_use_inputs: Vec::new(),
///                                 },
///                             )
///                         })?;
///                     let on_chain_jcs_digest = match decoded_anchor {
///                         DidDocumentAnchorView::OnChainJcsDigest(inner) => inner.jcs_anchor_digest,
///                         DidDocumentAnchorView::W3cCidRfc9964AkpProfile(inner) => {
///                             inner.jcs_anchor_digest
///                         }
///                         DidDocumentAnchorView::W3cCidMultikeyDocument(inner) => {
///                             inner.jcs_anchor_digest
///                         }
///                     };
///                     let product = DidAnchorRecordProduct::try_new(DidAnchorRecordConstructorParams {
///                         form_descriptor: req.did_record_form,
///                         view: DidAnchorRecordView {
///                             chain_forms: params.plan_params.chain_forms,
///                             principal_id: req.principal_id,
///                             did_document_anchor: req.did_document_anchor,
///                             on_chain_jcs_digest,
///                             pq_anchor_commitment: req.pq_anchor_commitment,
///                             envelope_public_key_form: req.envelope_public_key.form_descriptor(),
///                         },
///                     })
///                     .map_err(|err| {
///                         make_refusal(
///                             op,
///                             IdentityCapabilityLayer::PostQuantumAnchor,
///                             IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
///                             IdentityRecoverableRefusalDetail::Declaration(err),
///                         )
///                     })?;
///                     Ok(IdentityPortOutput::DidConstructed(product))
///                 }
///                 IdentityPortInput::VerifyDid(req) => {
///                     let decoded = req
///                         .did_record
///                         .decode_receipt(DidAnchorRecordReceiptParams {
///                             accepted_form: req.did_record.form_descriptor(),
///                         })
///                         .map_err(|err| {
///                             make_refusal(
///                                 op,
///                                 IdentityCapabilityLayer::PostQuantumAnchor,
///                                 IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
///                                 IdentityRecoverableRefusalDetail::Declaration(err),
///                             )
///                         })?;
///                     if decoded.principal_id != req.expected_principal_id
///                         || decoded.on_chain_jcs_digest != req.expected_on_chain_jcs_digest
///                     {
///                         return Err(make_refusal(
///                             op,
///                             IdentityCapabilityLayer::PostQuantumAnchor,
///                             IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
///                             IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
///                                 expected_slot: IdentitySlotIdentifier::DidDocument,
///                             },
///                         ));
///                     }
///                     Ok(IdentityPortOutput::DidVerified(req.did_record))
///                 }
///             }
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// fn poll_ready(mut future: IdentityPortCallFuture<'_>) -> Result<IdentityPortCallReturn, &'static str> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(result) => Ok(result),
///         Poll::Pending => Err("in-memory identity port future unexpectedly pending"),
///     }
/// }
///
/// // Arrange
/// let port: Box<dyn IIdentityPort> = Box::new(ExampleIdentityPort);
/// let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
/// let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///     ..Default::default()
/// });
/// let handshake = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
///     form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
///     ..Default::default()
/// });
/// let pq_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
///     form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
///     ..Default::default()
/// });
/// let did_anchor = build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
///     form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
///     ..Default::default()
/// });
/// let envelope_pk = build_envelope_public_key_product(
///     EnvelopePublicKeyProductConstructorParamsOverrides {
///         form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
///         ..Default::default()
///     },
/// );
/// let pop_statement = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
///     form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
///     ..Default::default()
/// });
/// let bind_params = IdentityPortParams {
///     plan_params: IdentityPlanParams {
///         operation: IdentityOperationKind::BindPublisherAuthority,
///         authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         require_distinct_layer_keys: true,
///         allow_launch_stage_ed25519_handshake: false,
///     },
/// };
/// let bind_payload = IdentityCallPayload {
///     idempotency_key: key,
///     input: IdentityPortInput::BindPublisher(PublisherAuthorityBindingRequest {
///         binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
///         principal_id: principal.clone(),
///         handshake_key_commitment: handshake,
///         pq_key_commitment: pq_anchor.clone(),
///         did_document_anchor: did_anchor.clone(),
///         envelope_public_key: envelope_pk.clone(),
///         pop_statement,
///         capability_layers: BTreeSet::from([
///             IdentityCapabilityLayer::PrincipalAccount,
///             IdentityCapabilityLayer::PostQuantumAnchor,
///             IdentityCapabilityLayer::RecipientEnvelopeKey,
///         ]),
///         replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     }),
/// };
/// let escrow_params = IdentityPortParams {
///     plan_params: IdentityPlanParams {
///         operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         ..bind_params.plan_params
///     },
/// };
/// let escrow_payload = IdentityCallPayload {
///     idempotency_key: key,
///     input: IdentityPortInput::CommitEscrow(ZeroMaintainerEscrowRequest {
///         escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///         deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
///         asset_root: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
///         escrow_parameter_set: build_parameter_set_digest(
///             ParameterSetDigestConstructorParamsOverrides::default(),
///         ),
///         source_provenance: "registry:chaintorrent/pkg@1.0.0".to_owned(),
///         upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
///         superseded_dead_root: None,
///     }),
/// };
/// let construct_params = IdentityPortParams {
///     plan_params: IdentityPlanParams {
///         operation: IdentityOperationKind::ConstructDidAnchor,
///         ..bind_params.plan_params
///     },
/// };
/// let construct_payload = IdentityCallPayload {
///     idempotency_key: key,
///     input: IdentityPortInput::ConstructDid(DidAnchorConstructionRequest {
///         did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
///         principal_id: principal.clone(),
///         did_document_anchor: did_anchor,
///         pq_anchor_commitment: pq_anchor,
///         envelope_public_key: envelope_pk,
///     }),
/// };
/// let verify_params = IdentityPortParams {
///     plan_params: IdentityPlanParams {
///         operation: IdentityOperationKind::VerifyDidAnchor,
///         ..bind_params.plan_params
///     },
/// };
/// let expected_refusal = make_refusal(
///     IdentityOperationKind::BindPublisherAuthority,
///     IdentityCapabilityLayer::PrincipalAccount,
///     IdentityRecoveryAction::ProvideAcceptedSlotForm,
///     IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
///         expected_slot: IdentitySlotIdentifier::Principal,
///     },
/// );
///
/// // Act
/// let bind_out = poll_ready(port.invoke(bind_params, bind_payload))??;
/// let escrow_out = poll_ready(port.invoke(escrow_params, escrow_payload.clone()))??;
/// let construct_out = poll_ready(port.invoke(construct_params, construct_payload))??;
/// let constructed_record = match construct_out {
///     IdentityPortOutput::DidConstructed(record) => record,
///     IdentityPortOutput::PublisherBound(_)
///     | IdentityPortOutput::EscrowCommitted(_)
///     | IdentityPortOutput::DidVerified(_) => return Err("expected DidConstructed output".into()),
/// };
/// let decoded_constructed = constructed_record.decode_receipt(DidAnchorRecordReceiptParams {
///     accepted_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
/// })?;
/// let verify_payload = IdentityCallPayload {
///     idempotency_key: key,
///     input: IdentityPortInput::VerifyDid(DidAnchorVerificationRequest {
///         did_record: constructed_record.clone(),
///         expected_principal_id: principal.clone(),
///         expected_on_chain_jcs_digest: decoded_constructed.on_chain_jcs_digest,
///     }),
/// };
/// let verify_out = poll_ready(port.invoke(verify_params, verify_payload))??;
/// let mismatch_err = poll_ready(port.invoke(bind_params, escrow_payload))?;
///
/// // Assert
/// assert_send_sync::<dyn IIdentityPort>();
/// match bind_out {
///     IdentityPortOutput::PublisherBound(binding) => {
///         let view = binding.decode_receipt(PublisherAuthorityBindingReceiptParams {
///             accepted_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
///         })?;
///         assert_eq!(view.principal_id, principal);
///     }
///     IdentityPortOutput::EscrowCommitted(_)
///     | IdentityPortOutput::DidConstructed(_)
///     | IdentityPortOutput::DidVerified(_) => return Err("expected PublisherBound output".into()),
/// }
/// match escrow_out {
///     IdentityPortOutput::EscrowCommitted(escrow) => {
///         let view = escrow.decode_receipt(EscrowIdentityCommitmentReceiptParams {
///             accepted_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///         })?;
///         assert_eq!(
///             view.authority_posture,
///             DeploymentAuthorityPosture::FirstFinderEscrow
///         );
///     }
///     IdentityPortOutput::PublisherBound(_)
///     | IdentityPortOutput::DidConstructed(_)
///     | IdentityPortOutput::DidVerified(_) => return Err("expected EscrowCommitted output".into()),
/// }
/// assert_eq!(verify_out, IdentityPortOutput::DidVerified(constructed_record));
/// let refusal = match mismatch_err {
///     Ok(_) => return Err("expected refusal on mismatched operation".into()),
///     Err(err) => err,
/// };
/// assert_eq!(refusal, expected_refusal);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IIdentityPort: Send + Sync {
    /// Invokes one admitted `identity-port` operation (`BindPublisher`, `CommitEscrow`, `ConstructDid`, or `VerifyDid`) over `params` and `payload`, returning a `Send` future resolving directly to [`IdentityPortCallReturn`].
    fn invoke<'a>(
        &'a self,
        params: IdentityPortParams,
        payload: IdentityCallPayload,
    ) -> IdentityPortCallFuture<'a>;
}
