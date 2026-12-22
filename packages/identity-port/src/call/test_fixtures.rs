//! Shared in-memory [`IIdentityPort`] fixtures, fault injectors, and producer-case builders for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{DidDocumentAnchorReceiptParams, DidDocumentAnchorView};

use crate::acceptance::{
    IdentityAcceptanceDeps, IdentityAcceptanceParams, IdentityAcceptancePayload,
    admit_identity_composition,
};
use crate::declaration::{
    DidAnchorConstructionRequestOverrides, DidAnchorRecordConstructorParams,
    DidAnchorRecordConstructorParamsOverrides, DidAnchorRecordFormDescriptor,
    DidAnchorRecordProduct, DidAnchorRecordReceiptParams, DidAnchorRecordView,
    DidAnchorVerificationRequestOverrides, EscrowIdentityCommitmentConstructorParams,
    EscrowIdentityCommitmentConstructorParamsOverrides, EscrowIdentityCommitmentFormDescriptor,
    EscrowIdentityCommitmentProduct, EscrowIdentityCommitmentView, IdentityCallPayload,
    IdentityCallPayloadOverrides, IdentityCapabilityLayer, IdentityDeclarationError,
    IdentityMemberDeclaration, IdentityOperationKind, IdentityPlanParamsOverrides,
    IdentityPortInput, IdentityPortOutput, IdentityPortParams, IdentitySlotIdentifier,
    PublisherAuthorityBindingConstructorParams,
    PublisherAuthorityBindingConstructorParamsOverrides, PublisherAuthorityBindingFormDescriptor,
    PublisherAuthorityBindingProduct, PublisherAuthorityBindingRequestOverrides,
    PublisherAuthorityBindingView, ZeroMaintainerEscrowRequestOverrides,
    build_did_anchor_construction_request, build_did_anchor_record_product,
    build_did_anchor_verification_request, build_escrow_identity_commitment_product,
    build_identity_call_payload, build_identity_plan_params,
    build_publisher_authority_binding_product, build_publisher_authority_binding_request,
    build_zero_maintainer_escrow_request,
};
use crate::error::{
    IdentityError, IdentityNonRecoverableDisposition, IdentityNonRecoverableRefusalErrorParams,
    IdentityRecoverableDisposition, IdentityRecoverableMemberSourceErrorParams,
    IdentityRecoverableRefusalDetail, IdentityRecoverableRefusalErrorParams,
    IdentityRecoveryAction, StubIdentityMemberErrorOverrides, build_stub_identity_member_error,
};
use crate::port::{IIdentityPort, IdentityPortCallFuture};

use super::{
    IdentityCallDeps, IdentityCallDepsOverrides, IdentityContractCase, build_identity_call_deps,
};

pub(super) const TEST_ENVELOPE_DIGEST_BYTE: u8 = 0x55;
pub(super) const TEST_SECRET_SENTINEL: &str = "CALL_TEST_SECRET_BYTES_32_CHARS!";

pub(super) fn poll_immediate<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => {
            panic!("in-memory identity-port future unexpectedly returned Poll::Pending")
        }
    }
}

pub(super) fn build_secret_single_use_input() -> (SingleUseFormDescriptor, SingleUseWrapper) {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: TEST_SECRET_SENTINEL.as_bytes().to_vec(),
    })
    .expect("32-byte secret sentinel constructs valid SecretWrapper");
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form,
        material: SingleUseMaterial::Secret(secret),
    })
    .expect("secret-backed SingleUseWrapper constructs cleanly");
    (single_use_form, wrapper)
}

#[derive(Clone, Copy)]
pub(super) enum FaultMode {
    Normal,
    WrongOutputOperation,
    WrongOutputFormDescriptor,
    AlwaysMemberSourcePreEffect,
    UnacceptedRetainsSingleUse,
    AlwaysSucceedPublisherBound,
    UnacceptedWrongDisposition,
    UnacceptedWrongRefusalDetailDeclaration,
    UnacceptedOpaqueMemberSource,
    OutsideOrMalformedWrongDisposition,
    OutsideOrMalformedSucceeds,
    OutsideOrMalformedRetainsSingleUse,
}

pub(super) struct ConfigurableIdentityPort {
    declaration: IdentityMemberDeclaration,
    fault_mode: FaultMode,
    invoke_count: Arc<AtomicUsize>,
    _secret_sentinel: String,
}

impl ConfigurableIdentityPort {
    pub(super) fn new(
        declaration: IdentityMemberDeclaration,
        fault_mode: FaultMode,
        invoke_count: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            declaration,
            fault_mode,
            invoke_count,
            _secret_sentinel: TEST_SECRET_SENTINEL.to_owned(),
        }
    }
}

fn make_value_refusal(
    operation: IdentityOperationKind,
    detail: IdentityRecoverableRefusalDetail,
    unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
) -> IdentityError {
    IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
        disposition: IdentityRecoverableDisposition::ValueRefusal,
        operation,
        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
        recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
        detail,
        unconsumed_single_use_inputs,
    })
}

fn handle_unaccepted_input(
    op: IdentityOperationKind,
    fault_mode: FaultMode,
) -> Result<IdentityPortOutput, IdentityError> {
    match fault_mode {
        FaultMode::AlwaysSucceedPublisherBound => Ok(IdentityPortOutput::PublisherBound(
            build_publisher_authority_binding_product(Default::default()),
        )),
        FaultMode::UnacceptedWrongDisposition => Err(IdentityError::from_non_recoverable_refusal(
            IdentityNonRecoverableRefusalErrorParams {
                disposition: IdentityNonRecoverableDisposition::SettledPostEffect,
                operation: op,
                capability_layer: IdentityCapabilityLayer::PrincipalAccount,
                recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
                detail: IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IdentitySlotIdentifier::Principal,
                },
            },
        )),
        FaultMode::UnacceptedWrongRefusalDetailDeclaration => Err(make_value_refusal(
            op,
            IdentityRecoverableRefusalDetail::Declaration(IdentityDeclarationError::ZeroAssetRoot),
            Vec::new(),
        )),
        FaultMode::UnacceptedOpaqueMemberSource => {
            Err(IdentityError::from_recoverable_member_source(
                IdentityRecoverableMemberSourceErrorParams {
                    disposition: IdentityRecoverableDisposition::ValueRefusal,
                    operation: op,
                    capability_layer: IdentityCapabilityLayer::PrincipalAccount,
                    recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
                    member_source: Box::new(build_stub_identity_member_error(
                        StubIdentityMemberErrorOverrides::default(),
                    )),
                    unconsumed_single_use_inputs: Vec::new(),
                },
            ))
        }
        FaultMode::UnacceptedRetainsSingleUse => {
            let (_, wrapper) = build_secret_single_use_input();
            Err(make_value_refusal(
                op,
                IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IdentitySlotIdentifier::Principal,
                },
                vec![wrapper],
            ))
        }
        FaultMode::Normal
        | FaultMode::WrongOutputOperation
        | FaultMode::WrongOutputFormDescriptor
        | FaultMode::AlwaysMemberSourcePreEffect
        | FaultMode::OutsideOrMalformedWrongDisposition
        | FaultMode::OutsideOrMalformedSucceeds
        | FaultMode::OutsideOrMalformedRetainsSingleUse => Err(make_value_refusal(
            op,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::Principal,
            },
            Vec::new(),
        )),
    }
}

fn execute_admitted_input(
    params: IdentityPortParams,
    payload: IdentityCallPayload,
) -> Result<IdentityPortOutput, IdentityDeclarationError> {
    match payload.input {
        IdentityPortInput::BindPublisher(req) => {
            PublisherAuthorityBindingProduct::try_new(PublisherAuthorityBindingConstructorParams {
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
                    envelope_public_key_digest: [TEST_ENVELOPE_DIGEST_BYTE;
                        BYTES64_IDENTIFIER_BYTES],
                    capability_layers: req.capability_layers,
                    replay_keying_mode: req.replay_keying_mode,
                },
            })
            .map(IdentityPortOutput::PublisherBound)
        }
        IdentityPortInput::CommitEscrow(req) => {
            EscrowIdentityCommitmentProduct::try_new(EscrowIdentityCommitmentConstructorParams {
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
            })
            .map(IdentityPortOutput::EscrowCommitted)
        }
        IdentityPortInput::ConstructDid(req) => {
            let decoded_anchor = req
                .did_document_anchor
                .decode_receipt(DidDocumentAnchorReceiptParams {
                    accepted_form: req.did_document_anchor.form_descriptor(),
                })
                .map_err(IdentityDeclarationError::KeyCommitment)?;
            let on_chain_jcs_digest = match decoded_anchor {
                DidDocumentAnchorView::OnChainJcsDigest(inner) => inner.jcs_anchor_digest,
                DidDocumentAnchorView::W3cCidRfc9964AkpProfile(inner) => inner.jcs_anchor_digest,
                DidDocumentAnchorView::W3cCidMultikeyDocument(inner) => inner.jcs_anchor_digest,
            };
            DidAnchorRecordProduct::try_new(DidAnchorRecordConstructorParams {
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
            .map(IdentityPortOutput::DidConstructed)
        }
        IdentityPortInput::VerifyDid(req) => {
            let decoded = req
                .did_record
                .decode_receipt(DidAnchorRecordReceiptParams {
                    accepted_form: req.did_record.form_descriptor(),
                })?;
            if decoded.principal_id != req.expected_principal_id
                || decoded.on_chain_jcs_digest != req.expected_on_chain_jcs_digest
            {
                return Err(IdentityDeclarationError::DidAnchorDigestMismatch);
            }
            Ok(IdentityPortOutput::DidVerified(req.did_record))
        }
    }
}

fn execute_port(
    declaration: &IdentityMemberDeclaration,
    params: IdentityPortParams,
    payload: IdentityCallPayload,
    fault_mode: FaultMode,
) -> Result<IdentityPortOutput, IdentityError> {
    let op = params.plan_params.operation;
    let admission = admit_identity_composition(
        &IdentityAcceptanceDeps {},
        IdentityAcceptanceParams {
            declaration,
            plan_params: params.plan_params,
        },
        IdentityAcceptancePayload {
            input_slot_forms: payload.input.input_slot_forms(),
        },
    );
    if admission.is_err() {
        return handle_unaccepted_input(op, fault_mode);
    }

    match fault_mode {
        FaultMode::AlwaysMemberSourcePreEffect => {
            let (_, wrapper) = build_secret_single_use_input();
            return Err(IdentityError::from_recoverable_member_source(
                IdentityRecoverableMemberSourceErrorParams {
                    disposition: IdentityRecoverableDisposition::PreEffectFailure,
                    operation: op,
                    capability_layer: IdentityCapabilityLayer::PostQuantumAnchor,
                    recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
                    member_source: Box::new(build_stub_identity_member_error(
                        StubIdentityMemberErrorOverrides {
                            reason: Some("injected-member-fault".to_owned()),
                        },
                    )),
                    unconsumed_single_use_inputs: vec![wrapper],
                },
            ));
        }
        FaultMode::WrongOutputOperation => {
            return match op {
                IdentityOperationKind::BindPublisherAuthority => {
                    Ok(IdentityPortOutput::EscrowCommitted(
                        build_escrow_identity_commitment_product(Default::default()),
                    ))
                }
                IdentityOperationKind::CommitZeroMaintainerEscrow
                | IdentityOperationKind::ConstructDidAnchor
                | IdentityOperationKind::VerifyDidAnchor => Ok(IdentityPortOutput::PublisherBound(
                    build_publisher_authority_binding_product(Default::default()),
                )),
            };
        }
        FaultMode::WrongOutputFormDescriptor => {
            return match op {
                IdentityOperationKind::BindPublisherAuthority => Ok(
                    IdentityPortOutput::PublisherBound(build_publisher_authority_binding_product(
                        PublisherAuthorityBindingConstructorParamsOverrides {
                            form_descriptor: Some(
                                PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
                            ),
                            view: None,
                        },
                    )),
                ),
                IdentityOperationKind::CommitZeroMaintainerEscrow => Ok(
                    IdentityPortOutput::EscrowCommitted(build_escrow_identity_commitment_product(
                        EscrowIdentityCommitmentConstructorParamsOverrides {
                            form_descriptor: Some(
                                EscrowIdentityCommitmentFormDescriptor::CoexistingEscrowDeployment,
                            ),
                            view: None,
                        },
                    )),
                ),
                IdentityOperationKind::ConstructDidAnchor => Ok(
                    IdentityPortOutput::DidConstructed(build_did_anchor_record_product(
                        DidAnchorRecordConstructorParamsOverrides {
                            form_descriptor: Some(
                                DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest,
                            ),
                            view: None,
                        },
                    )),
                ),
                IdentityOperationKind::VerifyDidAnchor => Ok(IdentityPortOutput::DidVerified(
                    build_did_anchor_record_product(DidAnchorRecordConstructorParamsOverrides {
                        form_descriptor: Some(DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest),
                        view: None,
                    }),
                )),
            };
        }
        FaultMode::Normal
        | FaultMode::UnacceptedRetainsSingleUse
        | FaultMode::AlwaysSucceedPublisherBound
        | FaultMode::UnacceptedWrongDisposition
        | FaultMode::UnacceptedWrongRefusalDetailDeclaration
        | FaultMode::UnacceptedOpaqueMemberSource
        | FaultMode::OutsideOrMalformedWrongDisposition
        | FaultMode::OutsideOrMalformedSucceeds
        | FaultMode::OutsideOrMalformedRetainsSingleUse => {}
    }

    match execute_admitted_input(params, payload) {
        Ok(output) => Ok(output),
        Err(decl_err) => match fault_mode {
            FaultMode::OutsideOrMalformedSucceeds => Ok(IdentityPortOutput::PublisherBound(
                build_publisher_authority_binding_product(Default::default()),
            )),
            FaultMode::OutsideOrMalformedWrongDisposition => {
                Err(IdentityError::from_non_recoverable_refusal(
                    IdentityNonRecoverableRefusalErrorParams {
                        disposition: IdentityNonRecoverableDisposition::AmbiguousInFlight,
                        operation: op,
                        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
                        recovery_action: IdentityRecoveryAction::RetryWithFreshIdempotencyKey,
                        detail: IdentityRecoverableRefusalDetail::Declaration(decl_err),
                    },
                ))
            }
            FaultMode::OutsideOrMalformedRetainsSingleUse => {
                let (_, wrapper) = build_secret_single_use_input();
                Err(make_value_refusal(
                    op,
                    IdentityRecoverableRefusalDetail::Declaration(decl_err),
                    vec![wrapper],
                ))
            }
            FaultMode::Normal
            | FaultMode::WrongOutputOperation
            | FaultMode::WrongOutputFormDescriptor
            | FaultMode::AlwaysMemberSourcePreEffect
            | FaultMode::UnacceptedRetainsSingleUse
            | FaultMode::AlwaysSucceedPublisherBound
            | FaultMode::UnacceptedWrongDisposition
            | FaultMode::UnacceptedWrongRefusalDetailDeclaration
            | FaultMode::UnacceptedOpaqueMemberSource => Err(make_value_refusal(
                op,
                IdentityRecoverableRefusalDetail::Declaration(decl_err),
                Vec::new(),
            )),
        },
    }
}

impl IIdentityPort for ConfigurableIdentityPort {
    fn invoke<'a>(
        &'a self,
        params: IdentityPortParams,
        payload: IdentityCallPayload,
    ) -> IdentityPortCallFuture<'a> {
        self.invoke_count.fetch_add(1, Ordering::SeqCst);
        let result = execute_port(&self.declaration, params, payload, self.fault_mode);
        Box::pin(async move { result })
    }
}

pub(super) fn deps_for_port(
    declaration: IdentityMemberDeclaration,
    fault_mode: FaultMode,
) -> (IdentityCallDeps, Arc<AtomicUsize>) {
    let identifier = declaration.identifier();
    let count = Arc::new(AtomicUsize::new(0));
    let port: Arc<dyn IIdentityPort> = Arc::new(ConfigurableIdentityPort::new(
        declaration,
        fault_mode,
        Arc::clone(&count),
    ));
    let deps = build_identity_call_deps(IdentityCallDepsOverrides {
        members: Some(BTreeMap::from([(identifier, port)])),
    });
    (deps, count)
}

pub(super) fn build_complete_publisher_cases(
    declaration: &IdentityMemberDeclaration,
) -> Vec<IdentityContractCase> {
    let mut cases = Vec::new();
    if declaration
        .supported_operations()
        .contains(&IdentityOperationKind::BindPublisherAuthority)
    {
        for &binding_form in declaration.accepted_publisher_binding_forms() {
            cases.push(IdentityContractCase {
                plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
                    operation: Some(IdentityOperationKind::BindPublisherAuthority),
                    authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                    chain_forms: Some(binding_form.chain_forms()),
                    ..IdentityPlanParamsOverrides::default()
                }),
                call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
                    idempotency_key: None,
                    input: Some(IdentityPortInput::BindPublisher(
                        build_publisher_authority_binding_request(
                            PublisherAuthorityBindingRequestOverrides {
                                binding_form: Some(binding_form),
                                ..PublisherAuthorityBindingRequestOverrides::default()
                            },
                        ),
                    )),
                }),
            });
        }
    }
    for &chain_forms in declaration.accepted_chain_forms() {
        for &did_anchor_form in declaration.accepted_did_anchor_forms() {
            let did_record_form = DidAnchorRecordFormDescriptor::from_chain_and_did_form(
                chain_forms,
                did_anchor_form,
            );
            if declaration
                .supported_operations()
                .contains(&IdentityOperationKind::ConstructDidAnchor)
            {
                cases.push(IdentityContractCase {
                    plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
                        operation: Some(IdentityOperationKind::ConstructDidAnchor),
                        authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                        chain_forms: Some(chain_forms),
                        ..IdentityPlanParamsOverrides::default()
                    }),
                    call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
                        idempotency_key: None,
                        input: Some(IdentityPortInput::ConstructDid(
                            build_did_anchor_construction_request(
                                DidAnchorConstructionRequestOverrides {
                                    did_record_form: Some(did_record_form),
                                    ..DidAnchorConstructionRequestOverrides::default()
                                },
                            ),
                        )),
                    }),
                });
            }
            if declaration
                .supported_operations()
                .contains(&IdentityOperationKind::VerifyDidAnchor)
            {
                let did_record =
                    build_did_anchor_record_product(DidAnchorRecordConstructorParamsOverrides {
                        form_descriptor: Some(did_record_form),
                        view: None,
                    });
                cases.push(IdentityContractCase {
                    plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
                        operation: Some(IdentityOperationKind::VerifyDidAnchor),
                        authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                        chain_forms: Some(chain_forms),
                        ..IdentityPlanParamsOverrides::default()
                    }),
                    call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
                        idempotency_key: None,
                        input: Some(IdentityPortInput::VerifyDid(
                            build_did_anchor_verification_request(
                                DidAnchorVerificationRequestOverrides {
                                    did_record: Some(did_record),
                                    ..DidAnchorVerificationRequestOverrides::default()
                                },
                            ),
                        )),
                    }),
                });
            }
        }
    }
    cases
}

pub(super) fn build_complete_escrow_cases(
    declaration: &IdentityMemberDeclaration,
) -> Vec<IdentityContractCase> {
    let mut cases = Vec::new();
    for &chain_forms in declaration.accepted_chain_forms() {
        for &escrow_form in declaration.accepted_escrow_forms() {
            cases.push(IdentityContractCase {
                plan_params: build_identity_plan_params(IdentityPlanParamsOverrides {
                    operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
                    authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                    chain_forms: Some(chain_forms),
                    ..IdentityPlanParamsOverrides::default()
                }),
                call_payload: build_identity_call_payload(IdentityCallPayloadOverrides {
                    idempotency_key: None,
                    input: Some(IdentityPortInput::CommitEscrow(
                        build_zero_maintainer_escrow_request(
                            ZeroMaintainerEscrowRequestOverrides {
                                escrow_form: Some(escrow_form),
                                ..ZeroMaintainerEscrowRequestOverrides::default()
                            },
                        ),
                    )),
                }),
            });
        }
    }
    cases
}
