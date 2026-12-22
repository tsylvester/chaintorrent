//! Unit tests for [`IIdentityStagePort`] `dyn`-compatibility, `Send + Sync`, zero `Sized` bound, `Send`-future borrowing, cancel safety, and `Fresh` / `ResumeByKey` dispatch across [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, ExecutionStageIdempotencyKey, IdempotencyScopeKind,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyProductReceiptParams, PopStatementProductReceiptParams,
    build_envelope_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentReceiptParams,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParams, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    BoundIdentityOutput, DeviceRegistryMutationOutput, IdentityDevicePermission,
    IdentityDeviceRole, IdentityLocalPurgeTarget, IdentityStageFieldInheritance,
    IdentityStageFreshInput, IdentityStageInputSlot, IdentityStageInvocationEnvelope,
    IdentityStageMemberDeclaration, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, IdentityStageOutput,
    IdentityStageOutputField, IdentityStageOutputFormBundle,
    IdentityStageOutputFormBundleConstructorParams, IdentityStageOutputFormDescriptor,
    IdentityStagePayload, IdentityStagePayloadOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, IdentityStagePortParams,
    IdentityStagePortParamsOverrides, IdentityStageUnconsumedInputs,
    PairedReaderEnvelopeSyncOutput, PairedReaderEnvelopeSyncOutputConstructorParams,
    PurgedRevokedDeviceOutput, PurgedRevokedDeviceOutputConstructorParams, RecoveredIdentityOutput,
    RegisteredEnvelopeKeysOutput, RevokedDeviceOutput, RotatePqKeyCommitmentFreshInputOverrides,
    RotatePqKeyCommitmentPlanParamsOverrides, RotatedAuthorityOutput,
    RotatedAuthorityOutputConstructorParams, RotatedPqKeyCommitmentOutput, UpgradedCustodyOutput,
    UpgradedCustodyOutputConstructorParams, build_identity_stage_member_declaration,
    build_identity_stage_payload, build_identity_stage_plan_parameters,
    build_identity_stage_port_params, build_rotate_pq_key_commitment_fresh_input,
    build_rotate_pq_key_commitment_plan_params,
};
use crate::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStageFailedCapability,
    IdentityStagePreEffectRefusalDetail, IdentityStagePreEffectRefusalParams,
    IdentityStagePreEffectRefusalParamsOverrides, IdentityStageSettledOrInFlightRefusalDetail,
    IdentityStageSettledOrInFlightRefusalParams, build_identity_stage_error,
};

use super::interface::IIdentityStagePort;
use super::interface_types::{IdentityStageCallFuture, IdentityStageCallReturn};

fn assert_send_sync_unsized<T: Send + Sync + ?Sized>() {}

fn assert_send_sync_sized<T: Send + Sync>() {}

fn assert_send_future_output<F, Out>()
where
    F: Future<Output = Out> + Send,
{
}

pub(super) fn poll_immediate(mut future: IdentityStageCallFuture<'_>) -> IdentityStageCallReturn {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(result) => result,
        Poll::Pending => {
            panic!("in-memory IIdentityStagePort future unexpectedly returned Poll::Pending")
        }
    }
}

fn make_output_bundle(
    operation_kind: IdentityStageOperationKind,
    principal_form: PrincipalIdFormDescriptor,
) -> IdentityStageOutputFormBundle {
    IdentityStageOutputFormBundle::try_new(IdentityStageOutputFormBundleConstructorParams {
        operation_kind,
        output_form: IdentityStageOutputFormDescriptor::from_operation_kind(operation_kind),
        principal_form,
        inherited_fields: BTreeSet::from([IdentityStageFieldInheritance {
            output_field: IdentityStageOutputField::PrincipalForm,
            inherited_from_slot: IdentityStageInputSlot::Principal,
        }]),
    })
    .expect("valid output form bundle")
}

fn invoke_with_declaration<'a>(
    declaration: &'a IdentityStageMemberDeclaration,
    settled: Option<&'a Mutex<BTreeMap<ExecutionStageIdempotencyKey, IdentityStageOutput>>>,
    params: IdentityStagePortParams,
    payload: IdentityStagePayload,
) -> IdentityStageCallFuture<'a> {
    let operation = params.plan_params.operation_kind();
    let supports_op = declaration.accepted_operations().contains(&operation);
    let supports_chain = declaration
        .accepted_chain_forms()
        .contains(&params.plan_params.chain_forms());
    let principal_form = params.plan_params.expected_principal_form();
    Box::pin(async move {
        let _child_key = payload
            .idempotency_key
            .into_stage_idempotency_key()
            .derive_child(ChildIdempotencyKeyParams {
                child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                child_identity_label: operation.name().as_bytes(),
                issued_at_unix_millis: payload.idempotency_key.issued_at_unix_millis(),
            })
            .expect("deterministic child key derivation succeeds");

        let input = match payload.envelope {
            IdentityStageInvocationEnvelope::ResumeByKey => {
                let maybe_output = settled.and_then(|map| {
                    map.lock()
                        .expect("test mutex not poisoned")
                        .get(&payload.idempotency_key)
                        .cloned()
                });
                return maybe_output.ok_or_else(|| {
                    IdentityStageError::settled_or_in_flight_refusal(
                        IdentityStageSettledOrInFlightRefusalParams {
                            detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                            failed_capability: IdentityStageFailedCapability::from_operation_kind(
                                operation,
                            ),
                        },
                    )
                });
            }
            IdentityStageInvocationEnvelope::Fresh(input) => *input,
        };

        if !supports_op || !supports_chain || input.operation_kind() != operation {
            return Err(IdentityStageError::pre_effect_refusal(
                IdentityStagePreEffectRefusalParams {
                    detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                        operation,
                        expected_slot: IdentityStageInputSlot::SignedIntent,
                    },
                    unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
                },
            ));
        }

        let output_form_bundle = make_output_bundle(operation, principal_form);
        let output = match input {
            IdentityStageFreshInput::BindIdentity(req) => {
                req.principal
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: req.principal.form_descriptor(),
                    })
                    .expect("valid principal receipt");
                req.signed_intent
                    .decode_receipt(SignedIntentReceiptParams {
                        accepted_form: req.signed_intent.form_descriptor(),
                    })
                    .expect("valid signed intent receipt");
                req.handshake_key_commitment
                    .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                        accepted_form: req.handshake_key_commitment.form_descriptor(),
                    })
                    .expect("valid handshake receipt");
                req.pq_key_commitment
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: req.pq_key_commitment.form_descriptor(),
                    })
                    .expect("valid pq key receipt");
                req.did_document_anchor
                    .decode_receipt(DidDocumentAnchorReceiptParams {
                        accepted_form: req.did_document_anchor.form_descriptor(),
                    })
                    .expect("valid did anchor receipt");
                IdentityStageOutput::BoundIdentity(BoundIdentityOutput {
                    principal: req.principal,
                    handshake_key_commitment: req.handshake_key_commitment,
                    pq_key_commitment: req.pq_key_commitment,
                    did_document_anchor: req.did_document_anchor,
                    output_form_bundle,
                })
            }
            IdentityStageFreshInput::RegisterEnvelopeKeys(req) => {
                req.envelope_public_key
                    .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                        accepted_form: req.envelope_public_key.form_descriptor(),
                    })
                    .expect("valid recipient envelope public key receipt");
                req.pop_statement
                    .decode_receipt(PopStatementProductReceiptParams {
                        accepted_form: req.pop_statement.form_descriptor(),
                    })
                    .expect("valid pop statement receipt");
                req.compatibility_statement
                    .decode_receipt(CompatibilityStatementReceiptParams {
                        accepted_form: req.compatibility_statement.form_descriptor(),
                    })
                    .expect("valid compatibility statement receipt");
                IdentityStageOutput::RegisteredEnvelopeKeys(RegisteredEnvelopeKeysOutput {
                    principal: req.principal,
                    envelope_public_key: req.envelope_public_key,
                    output_form_bundle,
                })
            }
            IdentityStageFreshInput::RotatePqKeyCommitment(req) => {
                req.current_pq_key_commitment
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: req.current_pq_key_commitment.form_descriptor(),
                    })
                    .expect("valid current pq key receipt");
                req.next_pq_key_commitment
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: req.next_pq_key_commitment.form_descriptor(),
                    })
                    .expect("valid next pq key receipt");
                IdentityStageOutput::RotatedPqKeyCommitment(RotatedPqKeyCommitmentOutput {
                    principal: req.principal,
                    pq_key_commitment: req.next_pq_key_commitment,
                    output_form_bundle,
                })
            }
            IdentityStageFreshInput::CoordinateQ17gPairing(req) => {
                let out = PairedReaderEnvelopeSyncOutput::try_new(
                    PairedReaderEnvelopeSyncOutputConstructorParams {
                        principal: req.principal().clone(),
                        pairwise_envelope: build_envelope_product(
                            EnvelopeProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                                ),
                                view: None,
                            },
                        ),
                        output_form_bundle,
                    },
                )
                .expect("valid pairwise sync output");
                IdentityStageOutput::PairedReaderEnvelopeSync(out)
            }
            IdentityStageFreshInput::AdmitDevice(req) => {
                IdentityStageOutput::AdmittedDevice(DeviceRegistryMutationOutput {
                    principal: req.principal,
                    device_key_commitment: req.device_key_commitment,
                    target_device_role: IdentityDeviceRole::Reader,
                    active_permissions: BTreeSet::from([
                        IdentityDevicePermission::OperationalIntent,
                        IdentityDevicePermission::GrantAndDelivery,
                    ]),
                    output_form_bundle,
                })
            }
            IdentityStageFreshInput::RescopeDevice(req) => {
                IdentityStageOutput::RescopedDevice(DeviceRegistryMutationOutput {
                    principal: req.principal,
                    device_key_commitment: req.device_key_commitment,
                    target_device_role: IdentityDeviceRole::Reader,
                    active_permissions: BTreeSet::from([
                        IdentityDevicePermission::ReadAuthorizationAssertion,
                    ]),
                    output_form_bundle,
                })
            }
            IdentityStageFreshInput::RevokeDevice(req) => {
                IdentityStageOutput::RevokedDevice(RevokedDeviceOutput {
                    principal: req.principal,
                    device_key_commitment: req.device_key_commitment,
                    revocation_tier: SettlementTierIdentifier::Hard,
                    output_form_bundle,
                })
            }
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(req) => {
                let out = PurgedRevokedDeviceOutput::try_new(
                    PurgedRevokedDeviceOutputConstructorParams {
                        principal: req.principal().clone(),
                        device_key_commitment: req.device_key_commitment().clone(),
                        purged_targets: BTreeSet::from([
                            IdentityLocalPurgeTarget::PersistedEnvelopes,
                            IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                            IdentityLocalPurgeTarget::MemoryOnlyTransientMaterial,
                        ]),
                        output_form_bundle,
                    },
                )
                .expect("valid purged revoked device output");
                IdentityStageOutput::PurgedRevokedDevice(out)
            }
            IdentityStageFreshInput::UpgradeCustodyInPlace(req) => {
                let prev = req.previous_adapter_version();
                let out = UpgradedCustodyOutput::try_new(UpgradedCustodyOutputConstructorParams {
                    principal: req.principal().clone(),
                    retired_previous_adapter_version: prev,
                    active_adapter_version: prev.saturating_add(1),
                    output_form_bundle,
                })
                .expect("valid upgraded custody output");
                IdentityStageOutput::UpgradedCustody(out)
            }
            IdentityStageFreshInput::RecoverIdentity(req) => {
                IdentityStageOutput::RecoveredIdentity(RecoveredIdentityOutput {
                    principal: req.principal,
                    pq_key_commitment: req.pq_key_commitment,
                    envelope_public_key: req.recipient_envelope_public_key,
                    output_form_bundle,
                })
            }
            IdentityStageFreshInput::RotateAuthority(req) => {
                let out =
                    RotatedAuthorityOutput::try_new(RotatedAuthorityOutputConstructorParams {
                        previous_authority: req.current_authority().clone(),
                        successor_authority: req.successor_authority().clone(),
                        successor_pq_key_commitment: req.successor_pq_key_commitment().clone(),
                        preserved_parameter_set: req.preserved_parameter_set().clone(),
                        preserved_suite: req.preserved_suite().clone(),
                        preserved_deployment: req.preserved_deployment().clone(),
                        output_form_bundle,
                    })
                    .expect("valid rotated authority output");
                IdentityStageOutput::RotatedAuthority(out)
            }
        };

        if let Some(map) = settled {
            map.lock()
                .expect("test mutex not poisoned")
                .insert(payload.idempotency_key, output.clone());
        }
        Ok(output)
    })
}

pub(super) struct DeclarativeIdentityStagePort {
    pub(super) declaration: IdentityStageMemberDeclaration,
    pub(super) settled: Mutex<BTreeMap<ExecutionStageIdempotencyKey, IdentityStageOutput>>,
}

impl IIdentityStagePort for DeclarativeIdentityStagePort {
    fn invoke<'a>(
        &'a self,
        params: IdentityStagePortParams,
        payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        invoke_with_declaration(&self.declaration, Some(&self.settled), params, payload)
    }
}

struct BorrowedDeclarationPort<'a> {
    declaration: &'a IdentityStageMemberDeclaration,
}

impl IIdentityStagePort for BorrowedDeclarationPort<'_> {
    fn invoke<'a>(
        &'a self,
        params: IdentityStagePortParams,
        payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        invoke_with_declaration(self.declaration, None, params, payload)
    }
}

struct UnsizedStagePort<T: ?Sized>(T);

impl IIdentityStagePort for UnsizedStagePort<[u8]> {
    fn invoke<'a>(
        &'a self,
        params: IdentityStagePortParams,
        payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        let operation = params.plan_params.operation_kind();
        let has_tag = !self.0.is_empty();
        let unconsumed_inputs = match payload.envelope {
            IdentityStageInvocationEnvelope::Fresh(input) => {
                input.into_unconsumed_single_use_inputs()
            }
            IdentityStageInvocationEnvelope::ResumeByKey => {
                crate::declaration::IdentityStageUnconsumedInputs::None
            }
        };
        Box::pin(async move {
            let expected_slot = if has_tag {
                IdentityStageInputSlot::Principal
            } else {
                IdentityStageInputSlot::SignedIntent
            };
            Err(IdentityStageError::pre_effect_refusal(
                IdentityStagePreEffectRefusalParams {
                    detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                        operation,
                        expected_slot,
                    },
                    unconsumed_inputs,
                },
            ))
        })
    }
}

fn invoke_via_unsized<'a, T: IIdentityStagePort + ?Sized>(
    port: &'a T,
    params: IdentityStagePortParams,
    payload: IdentityStagePayload,
) -> IdentityStageCallFuture<'a> {
    port.invoke(params, payload)
}

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, X33
/// Contract: IIdentityStagePort is dyn-compatible, Send + Sync, imposes zero Sized bound on implementers, and returns IdentityStageCallFuture<'a>: Future<Output = IdentityStageCallReturn> + Send pollable on another thread.
/// Arrange: Arc<dyn IIdentityStagePort>, an unsized Box<UnsizedStagePort<[u8]>> implementer dispatched via a ?Sized generic helper, independent expected ValueRefusal error and expected unconsumed SignedIntentProduct, and default BindIdentity port params and payload.
/// Act: verify compile-time Send + Sync + ?Sized and Future + Send bounds across dyn IIdentityStagePort, Box<dyn IIdentityStagePort>, Arc<dyn IIdentityStagePort>, and IdentityStageCallFuture<'_>, invoke through the unsized UnsizedStagePort<[u8]> implementer, and move an Arc<dyn IIdentityStagePort> invocation across std::thread::spawn.
/// Assert: the unsized implementer returns the whole expected ValueRefusal ReceiptFormRefusal IdentityStageError with intact SignedIntentProduct recovered under constant-time equality, and the cross-thread Send future resolves to Ok(IdentityStageOutput::BoundIdentity(_)).
#[test]
fn i_identity_stage_port_satisfies_dyn_compatibility_send_sync_unsized_and_send_future_contract() {
    // Arrange
    let unsized_box: Box<UnsizedStagePort<[u8]>> = Box::new(UnsizedStagePort([0x55_u8; 4]));
    let shared_port: Arc<dyn IIdentityStagePort> = Arc::new(DeclarativeIdentityStagePort {
        declaration: build_identity_stage_member_declaration(
            IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
        ),
        settled: Mutex::new(BTreeMap::new()),
    });
    let params = build_identity_stage_port_params(IdentityStagePortParamsOverrides::default());
    let payload = build_identity_stage_payload(IdentityStagePayloadOverrides::default());
    let expected_unsized_unconsumed = IdentityStageUnconsumedInputs::SignedIntent(Box::new(
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
    ));
    let expected_unsized_err =
        build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
            detail: Some(IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::BindIdentity,
                expected_slot: IdentityStageInputSlot::Principal,
            }),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            ))),
        });

    // Act
    assert_send_sync_unsized::<dyn IIdentityStagePort>();
    assert_send_sync_sized::<Box<dyn IIdentityStagePort>>();
    assert_send_sync_sized::<Arc<dyn IIdentityStagePort>>();
    assert_send_future_output::<IdentityStageCallFuture<'_>, IdentityStageCallReturn>();

    let unsized_err = poll_immediate(invoke_via_unsized(
        unsized_box.as_ref(),
        build_identity_stage_port_params(IdentityStagePortParamsOverrides::default()),
        build_identity_stage_payload(IdentityStagePayloadOverrides::default()),
    ))
    .expect_err("UnsizedStagePort returns ValueRefusal");
    let worker_port = Arc::clone(&shared_port);
    let worker_outcome = thread::spawn(move || poll_immediate(worker_port.invoke(params, payload)))
        .join()
        .expect("worker thread completes cleanly");

    // Assert
    assert_eq!(unsized_err, expected_unsized_err);
    assert_eq!(
        unsized_err.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        unsized_err.into_unconsumed_inputs(),
        expected_unsized_unconsumed
    );
    let bound = worker_outcome.expect("cross-thread Send future resolves to BoundIdentity");
    assert_eq!(
        bound.form_descriptor(),
        IdentityStageOutputFormDescriptor::BoundIdentity
    );
} // i_identity_stage_port_satisfies_dyn_compatibility_send_sync_unsized_and_send_future_contract

/// Covers: IW-01, IW-03, IW-07, LC-13, X33
/// Contract: IdentityStageCallFuture<'a> borrows non-'static &'a self without imposing a 'static bound on implementers and dispatches ChainPq RotatePqKeyCommitment under ProtocolBytes64, PqNativeMlDsa87, and RotationCounter.
/// Arrange: a stack-local IdentityStageMemberDeclaration borrowed by BorrowedDeclarationPort<'_>, ChainPq RotatePqKeyCommitment plan parameters, and a matching Fresh payload.
/// Act: dispatch invoke through &dyn IIdentityStagePort and poll the borrowed future to completion.
/// Assert: plan_params projects ProtocolBytes64, PqNativeMlDsa87, and RotationCounter, and the borrowed future resolves to Ok(RotatedPqKeyCommitment) with RotationGuardedMlDsa87 form and ProtocolBytes64 output form bundle.
#[test]
fn i_identity_stage_port_borrows_non_static_receiver_for_chain_pq_rotation() {
    // Arrange
    let local_declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let implementer = BorrowedDeclarationPort {
        declaration: &local_declaration,
    };
    let port: &dyn IIdentityStagePort = &implementer;
    let plan_params = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(
                    RotatePqKeyCommitmentPlanParamsOverrides::default(),
                ),
            )),
            ..IdentityStagePlanParametersConstructorParamsOverrides::default()
        },
    );
    let params = build_identity_stage_port_params(IdentityStagePortParamsOverrides {
        plan_params: Some(plan_params.clone()),
    });
    let payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_fresh_input(
                    RotatePqKeyCommitmentFreshInputOverrides::default(),
                ),
            ),
        ))),
        ..IdentityStagePayloadOverrides::default()
    });

    // Act
    let output = poll_immediate(port.invoke(params, payload))
        .expect("borrowed ChainPq RotatePqKeyCommitment succeeds");

    // Assert
    assert_eq!(
        plan_params.expected_principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        plan_params.expected_signed_intent_form(),
        Some(SignedIntentFormDescriptor::PqNativeMlDsa87)
    );
    assert_eq!(
        plan_params.expected_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::RotationCounter)
    );
    assert_eq!(
        output.form_descriptor(),
        IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment
    );
    match output {
        IdentityStageOutput::RotatedPqKeyCommitment(rotated) => {
            assert_eq!(
                rotated.pq_key_commitment.form_descriptor(),
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
            );
            assert_eq!(
                rotated.output_form_bundle.principal_form(),
                PrincipalIdFormDescriptor::ProtocolBytes64
            );
        }
        IdentityStageOutput::BoundIdentity(_)
        | IdentityStageOutput::RegisteredEnvelopeKeys(_)
        | IdentityStageOutput::PairedReaderEnvelopeSync(_)
        | IdentityStageOutput::AdmittedDevice(_)
        | IdentityStageOutput::RescopedDevice(_)
        | IdentityStageOutput::RevokedDevice(_)
        | IdentityStageOutput::PurgedRevokedDevice(_)
        | IdentityStageOutput::UpgradedCustody(_)
        | IdentityStageOutput::RecoveredIdentity(_)
        | IdentityStageOutput::RotatedAuthority(_) => {
            panic!("expected RotatedPqKeyCommitment output")
        }
    }
} // i_identity_stage_port_borrows_non_static_receiver_for_chain_pq_rotation
