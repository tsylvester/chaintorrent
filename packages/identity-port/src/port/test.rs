//! Unit tests for [`IIdentityPort`] trait-object contract, `Send`-future borrowing, and operation dispatch across [`super`].

use std::future::Future;
use std::task::{Context, Poll, Waker};
use std::thread;

use boundary_wrappers::idempotency_primitives::{ChildIdempotencyKeyParams, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdReceiptParams};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProductReceiptParams, PopStatementProductReceiptParams,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParams, DidDocumentAnchorView, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    DidAnchorConstructionRequestOverrides, DidAnchorRecordConstructorParams,
    DidAnchorRecordFormDescriptor, DidAnchorRecordProduct, DidAnchorRecordReceiptParams,
    DidAnchorRecordView, DidAnchorVerificationRequestOverrides,
    EscrowIdentityCommitmentConstructorParams, EscrowIdentityCommitmentFormDescriptor,
    EscrowIdentityCommitmentProduct, EscrowIdentityCommitmentReceiptParams,
    EscrowIdentityCommitmentView, IdentityCallPayload, IdentityCallPayloadOverrides,
    IdentityCapabilityLayer, IdentityMemberDeclaration,
    IdentityMemberDeclarationConstructorParamsOverrides, IdentityOperationKind,
    IdentityPlanParamsOverrides, IdentityPortInput, IdentityPortOutput, IdentityPortParams,
    IdentityPortParamsOverrides, IdentitySlotIdentifier,
    PublisherAuthorityBindingConstructorParams, PublisherAuthorityBindingFormDescriptor,
    PublisherAuthorityBindingProduct, PublisherAuthorityBindingReceiptParams,
    PublisherAuthorityBindingRequestOverrides, PublisherAuthorityBindingView,
    ZeroMaintainerEscrowRequestOverrides, build_did_anchor_construction_request,
    build_did_anchor_verification_request, build_identity_call_payload,
    build_identity_member_declaration, build_identity_plan_params, build_identity_port_params,
    build_publisher_authority_binding_request, build_zero_maintainer_escrow_request,
};
use crate::error::{
    IdentityRecoverableDisposition, IdentityRecoverableRefusalDetail,
    IdentityRecoverableRefusalErrorParamsOverrides, IdentityRecoveryAction, build_identity_error,
};

use super::interface::IIdentityPort;
use super::interface_types::{IdentityPortCallFuture, IdentityPortCallReturn};

const TEST_ENVELOPE_PK_DIGEST_BYTE: u8 = 0x5A;

fn assert_send_sync_unsized<T: Send + Sync + ?Sized>() {}

fn assert_send_sync_sized<T: Send + Sync>() {}

fn assert_send_future_output<F, Out>()
where
    F: Future<Output = Out> + Send,
{
}

pub(super) fn poll_immediate(mut future: IdentityPortCallFuture<'_>) -> IdentityPortCallReturn {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(result) => result,
        Poll::Pending => {
            panic!("in-memory IIdentityPort future unexpectedly returned Poll::Pending")
        }
    }
}

fn invoke_with_declaration<'a>(
    declaration: &'a IdentityMemberDeclaration,
    params: IdentityPortParams,
    payload: IdentityCallPayload,
) -> IdentityPortCallFuture<'a> {
    let supports_op = declaration
        .supported_operations()
        .contains(&params.plan_params.operation);
    let matches_posture = declaration.authority_posture() == params.plan_params.authority_posture;
    let operation = params.plan_params.operation;
    let input_op = payload.input.operation();
    Box::pin(async move {
        if !supports_op || !matches_posture || input_op != operation {
            return Err(build_identity_error(
                IdentityRecoverableRefusalErrorParamsOverrides {
                    disposition: Some(IdentityRecoverableDisposition::ValueRefusal),
                    operation: Some(operation),
                    capability_layer: Some(IdentityCapabilityLayer::PrincipalAccount),
                    recovery_action: Some(IdentityRecoveryAction::ProvideAcceptedSlotForm),
                    detail: Some(IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IdentitySlotIdentifier::Principal,
                    }),
                    unconsumed_single_use_inputs: Some(Vec::new()),
                },
            ));
        }
        match payload.input {
            IdentityPortInput::BindPublisher(req) => {
                req.principal_id
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: req.principal_id.form_descriptor(),
                    })
                    .expect("valid principal");
                req.handshake_key_commitment
                    .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                        accepted_form: req.handshake_key_commitment.form_descriptor(),
                    })
                    .expect("valid handshake commitment");
                req.pq_key_commitment
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: req.pq_key_commitment.form_descriptor(),
                    })
                    .expect("valid pq commitment");
                req.did_document_anchor
                    .decode_receipt(DidDocumentAnchorReceiptParams {
                        accepted_form: req.did_document_anchor.form_descriptor(),
                    })
                    .expect("valid did document anchor");
                req.envelope_public_key
                    .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                        accepted_form: req.envelope_public_key.form_descriptor(),
                    })
                    .expect("valid envelope public key");
                req.pop_statement
                    .decode_receipt(PopStatementProductReceiptParams {
                        accepted_form: req.pop_statement.form_descriptor(),
                    })
                    .expect("valid pop statement");
                let _child_key = payload
                    .idempotency_key
                    .derive_child(ChildIdempotencyKeyParams {
                        child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                        child_identity_label: b"bind-publisher-inner",
                        issued_at_unix_millis: payload.idempotency_key.issued_at_unix_millis(),
                    })
                    .expect("valid child key derivation");
                let product = PublisherAuthorityBindingProduct::try_new(
                    PublisherAuthorityBindingConstructorParams {
                        form_descriptor: req.binding_form,
                        view: PublisherAuthorityBindingView {
                            authority_posture: params.plan_params.authority_posture,
                            chain_forms: params.plan_params.chain_forms,
                            principal_id: req.principal_id,
                            handshake_key_commitment: req.handshake_key_commitment,
                            pq_key_commitment: req.pq_key_commitment,
                            did_document_anchor: req.did_document_anchor,
                            envelope_public_key_form: req.envelope_public_key.form_descriptor(),
                            pop_statement_form: req.pop_statement.form_descriptor(),
                            envelope_public_key_digest: [TEST_ENVELOPE_PK_DIGEST_BYTE;
                                BYTES64_IDENTIFIER_BYTES],
                            capability_layers: req.capability_layers,
                            replay_keying_mode: req.replay_keying_mode,
                        },
                    },
                )
                .expect("valid publisher binding product");
                Ok(IdentityPortOutput::PublisherBound(product))
            }
            IdentityPortInput::CommitEscrow(req) => {
                let product = EscrowIdentityCommitmentProduct::try_new(
                    EscrowIdentityCommitmentConstructorParams {
                        form_descriptor: req.escrow_form,
                        view: EscrowIdentityCommitmentView {
                            authority_posture: params.plan_params.authority_posture,
                            chain_forms: params.plan_params.chain_forms,
                            deployment_id: req.deployment_id,
                            asset_root: req.asset_root,
                            escrow_parameter_set: req.escrow_parameter_set,
                            source_provenance: req.source_provenance,
                            upstream_attestation: req.upstream_attestation,
                            superseded_dead_root: req.superseded_dead_root,
                        },
                    },
                )
                .expect("valid escrow commitment product");
                Ok(IdentityPortOutput::EscrowCommitted(product))
            }
            IdentityPortInput::ConstructDid(req) => {
                let decoded_anchor = req
                    .did_document_anchor
                    .decode_receipt(DidDocumentAnchorReceiptParams {
                        accepted_form: req.did_document_anchor.form_descriptor(),
                    })
                    .expect("valid did anchor");
                let on_chain_jcs_digest = match decoded_anchor {
                    DidDocumentAnchorView::OnChainJcsDigest(inner) => inner.jcs_anchor_digest,
                    DidDocumentAnchorView::W3cCidRfc9964AkpProfile(inner) => {
                        inner.jcs_anchor_digest
                    }
                    DidDocumentAnchorView::W3cCidMultikeyDocument(inner) => inner.jcs_anchor_digest,
                };
                let product = DidAnchorRecordProduct::try_new(DidAnchorRecordConstructorParams {
                    form_descriptor: req.did_record_form,
                    view: DidAnchorRecordView {
                        chain_forms: params.plan_params.chain_forms,
                        principal_id: req.principal_id,
                        did_document_anchor: req.did_document_anchor,
                        on_chain_jcs_digest,
                        pq_anchor_commitment: req.pq_anchor_commitment,
                        envelope_public_key_form: req.envelope_public_key.form_descriptor(),
                    },
                })
                .expect("valid did anchor record");
                Ok(IdentityPortOutput::DidConstructed(product))
            }
            IdentityPortInput::VerifyDid(req) => {
                let decoded = req
                    .did_record
                    .decode_receipt(DidAnchorRecordReceiptParams {
                        accepted_form: req.did_record.form_descriptor(),
                    })
                    .expect("valid did record receipt");
                assert_eq!(decoded.principal_id, req.expected_principal_id);
                assert_eq!(
                    decoded.on_chain_jcs_digest,
                    req.expected_on_chain_jcs_digest
                );
                Ok(IdentityPortOutput::DidVerified(req.did_record))
            }
        }
    })
}

struct BorrowedDeclarationPort<'a> {
    declaration: &'a IdentityMemberDeclaration,
}

impl IIdentityPort for BorrowedDeclarationPort<'_> {
    fn invoke<'a>(
        &'a self,
        params: IdentityPortParams,
        payload: IdentityCallPayload,
    ) -> IdentityPortCallFuture<'a> {
        invoke_with_declaration(self.declaration, params, payload)
    }
}

struct OwnedEscrowPort {
    declaration: IdentityMemberDeclaration,
}

impl IIdentityPort for OwnedEscrowPort {
    fn invoke<'a>(
        &'a self,
        params: IdentityPortParams,
        payload: IdentityCallPayload,
    ) -> IdentityPortCallFuture<'a> {
        invoke_with_declaration(&self.declaration, params, payload)
    }
}

/// Covers: IW-01, IW-03, PC-01, PC-02, S42
/// Contract: IIdentityPort is dyn-compatible, Send + Sync with zero Sized bound, returns a Send IdentityPortCallFuture<'a> borrowing non-'static &'a self, and transfers across threads behind Box<dyn IIdentityPort>.
/// Arrange: a stack-local IdentityMemberDeclaration borrowed by BorrowedDeclarationPort behind &dyn IIdentityPort, plus an OwnedEscrowPort boxed as Box<dyn IIdentityPort> and moved into a worker thread.
/// Act: check compile-time trait bounds, invoke &dyn IIdentityPort over the non-'static borrow, and invoke Box<dyn IIdentityPort> on a spawned thread joined to completion.
/// Assert: dyn IIdentityPort is Send + Sync without Sized, Box<dyn IIdentityPort> is Send + Sync, IdentityPortCallFuture<'_> is Future<Output = IdentityPortCallReturn> + Send, and both local-borrow and cross-thread invocations succeed with the expected IdentityPortOutput variants.
#[test]
fn i_identity_port_is_dyn_compatible_send_sync_without_sized_bound_and_borrows_non_static_self() {
    // Arrange
    let local_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let borrowed_impl = BorrowedDeclarationPort {
        declaration: &local_decl,
    };
    let borrowed_port: &dyn IIdentityPort = &borrowed_impl;
    let bind_params = build_identity_port_params(IdentityPortParamsOverrides::default());
    let bind_payload = build_identity_call_payload(IdentityCallPayloadOverrides::default());

    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        });
    let boxed_port: Box<dyn IIdentityPort> = Box::new(OwnedEscrowPort {
        declaration: escrow_decl,
    });
    let escrow_params = build_identity_port_params(IdentityPortParamsOverrides {
        plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        })),
    });
    let escrow_payload = build_identity_call_payload(IdentityCallPayloadOverrides {
        input: Some(IdentityPortInput::CommitEscrow(
            build_zero_maintainer_escrow_request(ZeroMaintainerEscrowRequestOverrides::default()),
        )),
        ..Default::default()
    });

    // Act
    let local_outcome = poll_immediate(borrowed_port.invoke(bind_params, bind_payload));
    let worker = thread::spawn(move || {
        let future = boxed_port.invoke(escrow_params, escrow_payload);
        poll_immediate(future)
    });
    let remote_outcome = worker
        .join()
        .expect("worker thread executing Box<dyn IIdentityPort> completes cleanly");

    // Assert
    assert_send_sync_unsized::<dyn IIdentityPort>();
    assert_send_sync_sized::<Box<dyn IIdentityPort>>();
    assert_send_future_output::<IdentityPortCallFuture<'_>, IdentityPortCallReturn>();
    assert!(matches!(
        local_outcome,
        Ok(IdentityPortOutput::PublisherBound(_))
    ));
    assert!(matches!(
        remote_outcome,
        Ok(IdentityPortOutput::EscrowCommitted(_))
    ));
} // i_identity_port_is_dyn_compatible_send_sync_without_sized_bound_and_borrows_non_static_self

/// Covers: IW-01, IW-03, PC-01, S42
/// Contract: IIdentityPort::invoke dispatches BindPublisher under ExplicitPublisher, preserving separable CustodyProtected capability layers and receipt-decoded PublisherAuthorityBindingProduct output.
/// Arrange: an ExplicitPublisher BorrowedDeclarationPort behind &dyn IIdentityPort with a ChainPqExplicitPublisher BindPublisher request and matching IdentityPortParams.
/// Act: invoke &dyn IIdentityPort, poll IdentityPortCallFuture to completion, and receipt-decode the emitted PublisherAuthorityBindingProduct.
/// Assert: invoke returns Ok(PublisherBound), decoded view matches the bound principal, ExplicitPublisher posture, ChainPq profile, and separable CustodyProtected capability layers with RecipientEnvelopeKey reuse forbidden against signing/anchor layers.
#[test]
fn i_identity_port_dispatches_bind_publisher_preserving_separable_capabilities_and_explicit_authority()
 {
    // Arrange
    let decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let implementer = BorrowedDeclarationPort { declaration: &decl };
    let port: &dyn IIdentityPort = &implementer;
    let request = build_publisher_authority_binding_request(
        PublisherAuthorityBindingRequestOverrides::default(),
    );
    let expected_principal = request.principal_id.clone();
    let expected_layers = request.capability_layers.clone();
    let params = build_identity_port_params(IdentityPortParamsOverrides::default());
    let payload = build_identity_call_payload(IdentityCallPayloadOverrides {
        input: Some(IdentityPortInput::BindPublisher(request)),
        ..Default::default()
    });

    // Act
    let output = poll_immediate(port.invoke(params, payload))
        .expect("BindPublisher over &dyn IIdentityPort succeeds");
    let binding = match output {
        IdentityPortOutput::PublisherBound(product) => product,
        IdentityPortOutput::EscrowCommitted(_)
        | IdentityPortOutput::DidConstructed(_)
        | IdentityPortOutput::DidVerified(_) => {
            panic!("expected IdentityPortOutput::PublisherBound")
        }
    };
    let decoded = binding
        .decode_receipt(PublisherAuthorityBindingReceiptParams {
            accepted_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
        })
        .expect("emitted PublisherAuthorityBindingProduct decodes cleanly");

    // Assert
    assert_eq!(
        binding.form_descriptor(),
        PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher
    );
    assert_eq!(
        decoded.authority_posture,
        DeploymentAuthorityPosture::ExplicitPublisher
    );
    assert_eq!(decoded.chain_forms, SuiteChainFormsIdentifier::ChainPq);
    assert_eq!(decoded.principal_id, expected_principal);
    assert_eq!(decoded.capability_layers, expected_layers);
    assert!(
        IdentityCapabilityLayer::PostQuantumAnchor
            .admits_distinct_key_from(IdentityCapabilityLayer::RecipientEnvelopeKey)
    );
    assert!(
        IdentityCapabilityLayer::RecipientEnvelopeKey
            .forbids_key_reuse_with(IdentityCapabilityLayer::PostQuantumAnchor)
    );
    assert_eq!(
        IdentityCapabilityLayer::PostQuantumAnchor.custody_class(),
        Some(SecretCustodyClass::CustodyProtected)
    );
    assert_eq!(
        IdentityCapabilityLayer::RecipientEnvelopeKey.custody_class(),
        Some(SecretCustodyClass::CustodyProtected)
    );
} // i_identity_port_dispatches_bind_publisher_preserving_separable_capabilities_and_explicit_authority

/// Covers: PC-02, S42
/// Contract: IIdentityPort::invoke dispatches CommitEscrow across InitialAssetEscrow, CoexistingEscrowDeployment, and AppendOnlyDeadRootReplacement under FirstFinderEscrow with zero maintainer commitment and zero finder publisher rights.
/// Arrange: an OwnedEscrowPort boxed as Box<dyn IIdentityPort> and CommitEscrow requests across all three EscrowIdentityCommitmentFormDescriptor variants.
/// Act: invoke Box<dyn IIdentityPort> for each escrow lineage form and receipt-decode each emitted EscrowIdentityCommitmentProduct.
/// Assert: each form emits Ok(EscrowCommitted) matching FirstFinderEscrow, forbids maintainer commitment and finder publisher rights, and carries superseded_dead_root solely on AppendOnlyDeadRootReplacement.
#[test]
fn i_identity_port_dispatches_commit_escrow_across_lineage_forms_with_zero_maintainer_or_finder_rights()
 {
    // Arrange
    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        });
    let port: Box<dyn IIdentityPort> = Box::new(OwnedEscrowPort {
        declaration: escrow_decl,
    });
    let params = build_identity_port_params(IdentityPortParamsOverrides {
        plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        })),
    });

    for escrow_form in EscrowIdentityCommitmentFormDescriptor::ALL {
        // Arrange
        let request = build_zero_maintainer_escrow_request(ZeroMaintainerEscrowRequestOverrides {
            escrow_form: Some(escrow_form),
            ..Default::default()
        });
        let expected_asset_root = request.asset_root;
        let expected_dead_root = request.superseded_dead_root;
        let payload = build_identity_call_payload(IdentityCallPayloadOverrides {
            input: Some(IdentityPortInput::CommitEscrow(request)),
            ..Default::default()
        });

        // Act
        let output = poll_immediate(port.invoke(params, payload))
            .expect("CommitEscrow over Box<dyn IIdentityPort> succeeds");
        let product = match output {
            IdentityPortOutput::EscrowCommitted(escrow) => escrow,
            IdentityPortOutput::PublisherBound(_)
            | IdentityPortOutput::DidConstructed(_)
            | IdentityPortOutput::DidVerified(_) => {
                panic!("expected IdentityPortOutput::EscrowCommitted")
            }
        };
        let decoded = product
            .decode_receipt(EscrowIdentityCommitmentReceiptParams {
                accepted_form: escrow_form,
            })
            .expect("emitted EscrowIdentityCommitmentProduct decodes cleanly");

        // Assert
        assert_eq!(product.form_descriptor(), escrow_form);
        assert!(!escrow_form.allows_maintainer_commitment());
        assert!(!escrow_form.grants_finder_publisher_rights());
        assert_eq!(
            decoded.authority_posture,
            DeploymentAuthorityPosture::FirstFinderEscrow
        );
        assert_eq!(decoded.asset_root, expected_asset_root);
        assert_eq!(decoded.superseded_dead_root, expected_dead_root);
        assert_eq!(
            decoded.superseded_dead_root.is_some(),
            escrow_form.requires_superseded_dead_root()
        );
    }
} // i_identity_port_dispatches_commit_escrow_across_lineage_forms_with_zero_maintainer_or_finder_rights

/// Covers: IW-03, S42
/// Contract: IIdentityPort::invoke dispatches ConstructDid and VerifyDid over W3C CID v1.0 RFC 9964 AKP bytes64 DID anchors, round-tripping the exact bound principal and on-chain JCS digest.
/// Arrange: an ExplicitPublisher BorrowedDeclarationPort behind &dyn IIdentityPort and a ChainPqRfc9964Akp ConstructDid request.
/// Act: invoke ConstructDid to obtain DidAnchorRecordProduct, decode its receipt, build a matching VerifyDid request, and invoke VerifyDid.
/// Assert: ConstructDid returns Ok(DidConstructed) matching ChainPqRfc9964Akp and VerifyDid returns Ok(DidVerified) with an identical receipt-decoded principal and on-chain JCS digest.
#[test]
fn i_identity_port_dispatches_construct_did_and_verify_did_over_bytes64_jcs_anchor() {
    // Arrange
    let decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let implementer = BorrowedDeclarationPort { declaration: &decl };
    let port: &dyn IIdentityPort = &implementer;
    let construct_req =
        build_did_anchor_construction_request(DidAnchorConstructionRequestOverrides {
            did_record_form: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
            ..Default::default()
        });
    let expected_principal = construct_req.principal_id.clone();
    let construct_params = build_identity_port_params(IdentityPortParamsOverrides {
        plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::ConstructDidAnchor),
            ..Default::default()
        })),
    });
    let construct_payload = build_identity_call_payload(IdentityCallPayloadOverrides {
        input: Some(IdentityPortInput::ConstructDid(construct_req)),
        ..Default::default()
    });
    let verify_params = build_identity_port_params(IdentityPortParamsOverrides {
        plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::VerifyDidAnchor),
            ..Default::default()
        })),
    });

    // Act
    let construct_out = poll_immediate(port.invoke(construct_params, construct_payload))
        .expect("ConstructDid succeeds");
    let constructed = match construct_out {
        IdentityPortOutput::DidConstructed(record) => record,
        IdentityPortOutput::PublisherBound(_)
        | IdentityPortOutput::EscrowCommitted(_)
        | IdentityPortOutput::DidVerified(_) => {
            panic!("expected IdentityPortOutput::DidConstructed")
        }
    };
    let decoded_constructed = constructed
        .decode_receipt(DidAnchorRecordReceiptParams {
            accepted_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
        })
        .expect("constructed DidAnchorRecordProduct decodes cleanly");
    let verify_req = build_did_anchor_verification_request(DidAnchorVerificationRequestOverrides {
        did_record: Some(constructed.clone()),
        expected_principal_id: Some(expected_principal.clone()),
        expected_on_chain_jcs_digest: Some(decoded_constructed.on_chain_jcs_digest),
    });
    let verify_payload = build_identity_call_payload(IdentityCallPayloadOverrides {
        input: Some(IdentityPortInput::VerifyDid(verify_req)),
        ..Default::default()
    });
    let verify_out =
        poll_immediate(port.invoke(verify_params, verify_payload)).expect("VerifyDid succeeds");
    let verified = match verify_out {
        IdentityPortOutput::DidVerified(record) => record,
        IdentityPortOutput::PublisherBound(_)
        | IdentityPortOutput::EscrowCommitted(_)
        | IdentityPortOutput::DidConstructed(_) => {
            panic!("expected IdentityPortOutput::DidVerified")
        }
    };
    let decoded_verified = verified
        .decode_receipt(DidAnchorRecordReceiptParams {
            accepted_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
        })
        .expect("verified DidAnchorRecordProduct decodes cleanly");

    // Assert
    assert_eq!(
        constructed.form_descriptor(),
        DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp
    );
    assert_eq!(verified, constructed);
    assert_eq!(decoded_verified.principal_id, expected_principal);
    assert_eq!(
        decoded_verified.on_chain_jcs_digest,
        decoded_constructed.on_chain_jcs_digest
    );
} // i_identity_port_dispatches_construct_did_and_verify_did_over_bytes64_jcs_anchor
