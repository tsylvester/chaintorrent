//! Unit tests for `dyn IEnvelopePort` (`&dyn`, `Box<dyn>`, and `Arc<dyn>`, `Send + Sync`) dynamic dispatch across recipient and `Q17g` pairwise channel lifecycles.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::credential_forms::CredentialProductFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    PairwiseDeviceBindingPopViewOverrides, PopStatementFormDescriptor,
    PopStatementProductConstructorParamsOverrides, PopStatementView,
    build_pairwise_device_binding_pop_view, build_pop_statement_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, InitialPqKeyCommitmentViewOverrides,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    build_initial_pq_key_commitment_view, build_pq_key_commitment,
};

use crate::declaration::{
    EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation, MIN_KEY_GENERATION_SEED_BYTES,
    PairwiseGenerateKeysPlanParamsOverrides, PairwiseHpkeKemId,
    PairwiseSyncedSecretsFormDescriptor, PairwiseUnwrapPlanParamsOverrides,
    PairwiseVerifyPopPlanParamsOverrides, PairwiseWrapPlanParamsOverrides,
    VerifiedPopFormDescriptor, build_pairwise_generate_keys_plan_params,
    build_pairwise_unwrap_plan_params, build_pairwise_verify_pop_plan_params,
    build_pairwise_wrap_plan_params,
};
use crate::error::{
    EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause, EnvelopeErrorConstructorParams,
    EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail, EnvelopeSlotFormDescriptor,
    EnvelopeUnconsumedSingleUseInputs, SampleEnvelopeMemberError,
    SampleEnvelopeMemberErrorOverrides, build_sample_envelope_member_error,
};

use super::test_dispatch_and_recovery::{
    DeterministicTestEnvelopePort, assert_send_future_and_poll_two_step,
};
use super::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParamsOverrides, EnvelopeGenerateKeysPayloadOverrides,
    EnvelopeGenerateKeysPlanParams, EnvelopeUnwrapInput, EnvelopeUnwrapInvocation,
    EnvelopeUnwrapOutput, EnvelopeUnwrapParamsOverrides, EnvelopeUnwrapPayloadOverrides,
    EnvelopeUnwrapPlanParams, EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation,
    EnvelopeVerifyPopOutput, EnvelopeVerifyPopParamsOverrides, EnvelopeVerifyPopPayloadOverrides,
    EnvelopeVerifyPopPlanParams, EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapOutput,
    EnvelopeWrapParamsOverrides, EnvelopeWrapPayloadOverrides, EnvelopeWrapPlanParams,
    IEnvelopePort, PairwiseGenerateKeysInputOverrides, PairwiseUnwrapInputOverrides,
    PairwiseVerifyPopInputOverrides, PairwiseVerifyPopOutput, PairwiseWrapInputOverrides,
    RecipientGenerateKeysInputOverrides, RecipientUnwrapInputOverrides,
    RecipientVerifyPopInputOverrides, RecipientVerifyPopOutput, RecipientWrapInputOverrides,
    build_envelope_generate_keys_params, build_envelope_generate_keys_payload,
    build_envelope_unwrap_params, build_envelope_unwrap_payload, build_envelope_verify_pop_params,
    build_envelope_verify_pop_payload, build_envelope_wrap_params, build_envelope_wrap_payload,
    build_pairwise_generate_keys_input, build_pairwise_unwrap_input,
    build_pairwise_verify_pop_input, build_pairwise_wrap_input,
    build_recipient_generate_keys_input, build_recipient_unwrap_input,
    build_recipient_verify_pop_input, build_recipient_wrap_input,
};

/// Covers: CR-04, LC-08
/// Contract: IEnvelopePort dispatches dynamically across &dyn IEnvelopePort, Box<dyn IEnvelopePort>, and Arc<dyn IEnvelopePort> (Send + Sync across OS threads), resolving multi-poll Send CallFutures across generate_keys, verify_pop (emitting typed RecipientRegistration witnesses and refusing mismatched bindings with ValueRefusal), wrap (recording SingleUseCommitReceipt), and unwrap (yielding MemoryOnly CredentialProduct).
/// Arrange: a DeterministicTestEnvelopePort for MlweCat5 exposed via &dyn IEnvelopePort, Box<dyn IEnvelopePort>, and Arc<dyn IEnvelopePort>, plus default recipient inputs and a counterfactual mismatched PrincipalId for verify_pop.
/// Act: invoke generate_keys through &dyn IEnvelopePort, verify_pop (both matching and mismatched principal) through Box<dyn IEnvelopePort>, and wrap plus unwrap on a spawned std::thread::scope worker through Arc<dyn IEnvelopePort>.
/// Assert: generate_keys returns CustodyProtected ModuleLweCat5Recipient keys and MlweCat5T1ShortKeyPop, matching verify_pop returns VerifiedPopFormDescriptor::RecipientRegistration while mismatched principal fails closed with ValueRefusal and downcastable SampleEnvelopeMemberError, wrap commits AssetScope coins under OutputEmission, and unwrap yields MemoryOnly C12MpCat5Asset credential refusing expose_for_custody.
#[test]
fn dyn_envelope_port_dispatches_recipient_lifecycle_across_ref_box_and_arc_handles() {
    // Arrange
    let concrete = DeterministicTestEnvelopePort::new(EnvelopeIdentifier::MlweCat5);
    let dyn_ref: &dyn IEnvelopePort = &concrete;
    let boxed_port: Box<dyn IEnvelopePort> = Box::new(DeterministicTestEnvelopePort::new(
        EnvelopeIdentifier::MlweCat5,
    ));
    let arc_port: Arc<dyn IEnvelopePort> = Arc::new(DeterministicTestEnvelopePort::new(
        EnvelopeIdentifier::MlweCat5,
    ));

    let recipient_keygen_in =
        build_recipient_generate_keys_input(RecipientGenerateKeysInputOverrides::default());
    let mismatched_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x9F_u8; 20]),
            }),
        )),
    });
    let expected_member_err =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlweCat5),
            operation: Some(EnvelopeOperation::VerifyPop),
        });
    let expected_verify_refusal = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
        disposition: EnvelopeDisposition::ValueRefusal,
        cause: EnvelopeErrorCause::from_member_error(expected_member_err.clone()),
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
    })
    .expect("valid expected verify_pop refusal");

    // Act
    let keygen_res = assert_send_future_and_poll_two_step(dyn_ref.generate_keys(
        build_envelope_generate_keys_params(EnvelopeGenerateKeysParamsOverrides::default()),
        build_envelope_generate_keys_payload(EnvelopeGenerateKeysPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::RecipientDelivery(recipient_keygen_in.clone()),
            )),
        }),
    ));
    let EnvelopeGenerateKeysOutput::RecipientDelivery(keygen_out) =
        keygen_res.expect("recipient generate_keys succeeds")
    else {
        panic!("expected RecipientDelivery generate_keys output");
    };

    let verify_ok_res = assert_send_future_and_poll_two_step(boxed_port.verify_pop(
        build_envelope_verify_pop_params(EnvelopeVerifyPopParamsOverrides::default()),
        build_envelope_verify_pop_payload(EnvelopeVerifyPopPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::RecipientDelivery(build_recipient_verify_pop_input(
                    RecipientVerifyPopInputOverrides {
                        recipient_public_key: Some(keygen_out.generated_public_key.clone()),
                        pop_statement: Some(keygen_out.registration_pop.clone()),
                        compatibility_suite: Some(recipient_keygen_in.compatibility_suite.clone()),
                        recipient_principal: Some(recipient_keygen_in.recipient_principal.clone()),
                        signer_key_commitment: Some(
                            recipient_keygen_in.signer_key_commitment.clone(),
                        ),
                    },
                )),
            )),
        }),
    ));
    let verify_mismatch_err = assert_send_future_and_poll_two_step(boxed_port.verify_pop(
        build_envelope_verify_pop_params(EnvelopeVerifyPopParamsOverrides::default()),
        build_envelope_verify_pop_payload(EnvelopeVerifyPopPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::RecipientDelivery(build_recipient_verify_pop_input(
                    RecipientVerifyPopInputOverrides {
                        recipient_public_key: Some(keygen_out.generated_public_key.clone()),
                        pop_statement: Some(keygen_out.registration_pop.clone()),
                        compatibility_suite: Some(recipient_keygen_in.compatibility_suite.clone()),
                        recipient_principal: Some(mismatched_principal),
                        signer_key_commitment: Some(
                            recipient_keygen_in.signer_key_commitment.clone(),
                        ),
                    },
                )),
            )),
        }),
    ))
    .expect_err("mismatched principal must fail verify_pop closed");

    let (wrap_out, unwrap_out) = std::thread::scope(|scope| {
        let worker_port = Arc::clone(&arc_port);
        let generated_pk = keygen_out.generated_public_key.clone();
        let generated_sk = keygen_out.generated_secret_key.clone();
        scope
            .spawn(move || {
                let wrap_res = assert_send_future_and_poll_two_step(worker_port.wrap(
                    build_envelope_wrap_params(EnvelopeWrapParamsOverrides::default()),
                    build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
                        idempotency_key: None,
                        invocation: Some(EnvelopeWrapInvocation::Fresh(Box::new(
                            EnvelopeWrapInput::RecipientDelivery(build_recipient_wrap_input(
                                RecipientWrapInputOverrides {
                                    recipient_public_key: Some(generated_pk.clone()),
                                    ..RecipientWrapInputOverrides::default()
                                },
                            )),
                        ))),
                    }),
                ))
                .expect("recipient wrap succeeds");
                let EnvelopeWrapOutput::RecipientDelivery(rec_wrap) = wrap_res else {
                    panic!("expected RecipientDelivery wrap output");
                };
                let unwrap_res = assert_send_future_and_poll_two_step(worker_port.unwrap(
                    build_envelope_unwrap_params(EnvelopeUnwrapParamsOverrides::default()),
                    build_envelope_unwrap_payload(EnvelopeUnwrapPayloadOverrides {
                        idempotency_key: None,
                        invocation: Some(EnvelopeUnwrapInvocation::Fresh(
                            EnvelopeUnwrapInput::RecipientDelivery(build_recipient_unwrap_input(
                                RecipientUnwrapInputOverrides {
                                    recipient_secret_key: Some(generated_sk),
                                    recipient_public_key: Some(generated_pk),
                                    parameter_set_digest: None,
                                    wrapped_envelope: Some(rec_wrap.wrapped_envelope.clone()),
                                },
                            )),
                        )),
                    }),
                ))
                .expect("recipient unwrap succeeds");
                let EnvelopeUnwrapOutput::RecipientDelivery(rec_unwrap) = unwrap_res else {
                    panic!("expected RecipientDelivery unwrap output");
                };
                (rec_wrap, rec_unwrap)
            })
            .join()
            .expect("scoped worker thread panicked")
    });

    // Assert
    assert_eq!(
        keygen_out.generated_public_key.form_descriptor(),
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        keygen_out.generated_secret_key.form_descriptor(),
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        keygen_out
            .generated_secret_key
            .form_descriptor()
            .custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert_eq!(
        keygen_out.registration_pop.form_descriptor(),
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
    );
    assert_eq!(
        verify_ok_res.expect("matching verify_pop succeeds"),
        EnvelopeVerifyPopOutput::RecipientDelivery(RecipientVerifyPopOutput {
            verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                signer_commitment_form:
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            recipient_public_key: keygen_out.generated_public_key,
            compatibility_suite: recipient_keygen_in.compatibility_suite,
            recipient_principal: recipient_keygen_in.recipient_principal,
            signer_key_commitment: recipient_keygen_in.signer_key_commitment,
        })
    );
    assert_eq!(verify_mismatch_err, expected_verify_refusal);
    assert_eq!(
        verify_mismatch_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(
        wrap_out.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        wrap_out.wrap_coins_commit_receipt.form_descriptor.scope(),
        SingleUseScope::AssetScope
    );
    assert_eq!(
        unwrap_out.decrypted_credential.form_descriptor(),
        CredentialProductFormDescriptor::C12MpCat5Asset
    );
    assert!(
        unwrap_out
            .decrypted_credential
            .expose_for_custody()
            .is_err()
    );
} // dyn_envelope_port_dispatches_recipient_lifecycle_across_ref_box_and_arc_handles

/// Covers: IW-05
/// Contract: Q17g PairwiseDevicePairing dynamic dispatch emits MemoryOnly EphemeralPairingSecret dk_pair keys without registration_pop, refuses HolderSeed key-generation seeds fail-closed, verifies PairwiseDeviceBinding witnesses while refusing anchor mismatches, wraps RecipientEnvelopeSecret bundles with Unscoped commit receipts, and unwraps CustodyProtected RecipientEnvelopeSecretBundle outputs.
/// Arrange: a DeterministicTestEnvelopePort for MlKem1024 exposed via &dyn IEnvelopePort, Box<dyn IEnvelopePort>, and Arc<dyn IEnvelopePort>, an admitted 32-byte DerivedKeyMaterial seed, a disallowed 32-byte HolderSeed, and a counterfactual mismatched reader InitialMlDsa87Anchor commitment.
/// Act: invoke pairwise generate_keys (admitted seed and disallowed HolderSeed), pairwise verify_pop (matching and mismatched reader_pq_anchor), pairwise wrap, and pairwise unwrap.
/// Assert: HolderSeed seed fails closed with SlotFormMismatch ValueRefusal, admitted generate_keys yields MemoryOnly EphemeralPairingSecret dk_pair refusing expose_for_custody, matching verify_pop returns PairwiseDeviceBinding while mismatched anchor fails closed with ValueRefusal and downcastable SampleEnvelopeMemberError, wrap records Unscoped OutputEmission commit receipt, and unwrap returns CustodyProtected RecipientEnvelopeSecretBundle.
#[test]
fn dyn_envelope_port_dispatches_pairwise_device_pairing_lifecycle_and_refuses_holder_seed() {
    // Arrange
    let concrete = DeterministicTestEnvelopePort::new(EnvelopeIdentifier::MlKem1024);
    let dyn_ref: &dyn IEnvelopePort = &concrete;
    let boxed_port: Box<dyn IEnvelopePort> = Box::new(DeterministicTestEnvelopePort::new(
        EnvelopeIdentifier::MlKem1024,
    ));
    let arc_port: Arc<dyn IEnvelopePort> = Arc::new(DeterministicTestEnvelopePort::new(
        EnvelopeIdentifier::MlKem1024,
    ));

    let pairwise_keygen_params =
        build_envelope_generate_keys_params(EnvelopeGenerateKeysParamsOverrides {
            plan_params: Some(EnvelopeGenerateKeysPlanParams::PairwiseDevicePairing(
                build_pairwise_generate_keys_plan_params(
                    PairwiseGenerateKeysPlanParamsOverrides::default(),
                ),
            )),
        });
    let holder_seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: MIN_KEY_GENERATION_SEED_BYTES,
    };
    let disallowed_holder_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(holder_seed_form),
        secret_bytes: None,
    });
    let expected_holder_seed_refusal = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
        disposition: EnvelopeDisposition::ValueRefusal,
        cause: EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReceiptFormRefusal {
            reason: EnvelopeReceiptRefusalReason::SlotFormMismatch {
                expected_slot: EnvelopeInputSlot::KeyGenerationSeed,
                received_form: EnvelopeSlotFormDescriptor::Secret(holder_seed_form),
                violated_relation: None,
            },
        }),
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
    })
    .expect("valid expected HolderSeed refusal");

    let pairwise_in =
        build_pairwise_generate_keys_input(PairwiseGenerateKeysInputOverrides::default());
    let bound_pop = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
        view: Some(PopStatementView::MlKem1024PairwiseDeviceBinding(
            build_pairwise_device_binding_pop_view(PairwiseDeviceBindingPopViewOverrides {
                reader_pq_key_commitment: Some(pairwise_in.reader_pq_anchor.clone()),
                ..PairwiseDeviceBindingPopViewOverrides::default()
            }),
        )),
    });
    let wrong_reader_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: Some(PqKeyCommitmentView::InitialAnchor(
            build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                scheme_id: None,
                commitment: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let expected_wrong_anchor_member_err =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlKem1024),
            operation: Some(EnvelopeOperation::VerifyPop),
        });
    let expected_wrong_anchor_refusal = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
        disposition: EnvelopeDisposition::ValueRefusal,
        cause: EnvelopeErrorCause::from_member_error(expected_wrong_anchor_member_err.clone()),
        unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
    })
    .expect("valid expected pairwise verify_pop refusal");

    // Act
    let holder_seed_err = assert_send_future_and_poll_two_step(dyn_ref.generate_keys(
        pairwise_keygen_params,
        build_envelope_generate_keys_payload(EnvelopeGenerateKeysPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::PairwiseDevicePairing(
                    build_pairwise_generate_keys_input(PairwiseGenerateKeysInputOverrides {
                        key_generation_seed: Some(disallowed_holder_seed),
                        reader_pq_anchor: None,
                    }),
                ),
            )),
        }),
    ))
    .expect_err("HolderSeed must be refused on pairwise generate_keys");

    let keygen_res = assert_send_future_and_poll_two_step(dyn_ref.generate_keys(
        pairwise_keygen_params,
        build_envelope_generate_keys_payload(EnvelopeGenerateKeysPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeGenerateKeysInvocation::Fresh(
                EnvelopeGenerateKeysInput::PairwiseDevicePairing(pairwise_in.clone()),
            )),
        }),
    ))
    .expect("admitted pairwise generate_keys succeeds");
    let EnvelopeGenerateKeysOutput::PairwiseDevicePairing(pair_keys) = keygen_res else {
        panic!("expected PairwiseDevicePairing generate_keys output");
    };

    let pairwise_verify_params =
        build_envelope_verify_pop_params(EnvelopeVerifyPopParamsOverrides {
            plan_params: Some(EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(
                build_pairwise_verify_pop_plan_params(
                    PairwiseVerifyPopPlanParamsOverrides::default(),
                ),
            )),
        });
    let verify_ok = assert_send_future_and_poll_two_step(boxed_port.verify_pop(
        pairwise_verify_params,
        build_envelope_verify_pop_payload(EnvelopeVerifyPopPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::PairwiseDevicePairing(build_pairwise_verify_pop_input(
                    PairwiseVerifyPopInputOverrides {
                        recipient_public_key: Some(pair_keys.generated_public_key.clone()),
                        pop_statement: Some(bound_pop.clone()),
                        reader_pq_anchor: Some(pairwise_in.reader_pq_anchor.clone()),
                    },
                )),
            )),
        }),
    ))
    .expect("matching pairwise verify_pop succeeds");

    let verify_wrong_anchor_err = assert_send_future_and_poll_two_step(boxed_port.verify_pop(
        pairwise_verify_params,
        build_envelope_verify_pop_payload(EnvelopeVerifyPopPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::PairwiseDevicePairing(build_pairwise_verify_pop_input(
                    PairwiseVerifyPopInputOverrides {
                        recipient_public_key: Some(pair_keys.generated_public_key.clone()),
                        pop_statement: Some(bound_pop),
                        reader_pq_anchor: Some(wrong_reader_anchor),
                    },
                )),
            )),
        }),
    ))
    .expect_err("mismatched reader_pq_anchor must fail verify_pop closed");

    let wrap_res = assert_send_future_and_poll_two_step(arc_port.wrap(
        build_envelope_wrap_params(EnvelopeWrapParamsOverrides {
            plan_params: Some(EnvelopeWrapPlanParams::PairwiseDevicePairing(
                build_pairwise_wrap_plan_params(PairwiseWrapPlanParamsOverrides::default()),
            )),
        }),
        build_envelope_wrap_payload(EnvelopeWrapPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::PairwiseDevicePairing(build_pairwise_wrap_input(
                    PairwiseWrapInputOverrides {
                        recipient_public_key: Some(pair_keys.generated_public_key.clone()),
                        ..PairwiseWrapInputOverrides::default()
                    },
                )),
            ))),
        }),
    ))
    .expect("pairwise wrap succeeds");
    let EnvelopeWrapOutput::PairwiseDevicePairing(pair_wrap) = wrap_res else {
        panic!("expected PairwiseDevicePairing wrap output");
    };

    let unwrap_res = assert_send_future_and_poll_two_step(arc_port.unwrap(
        build_envelope_unwrap_params(EnvelopeUnwrapParamsOverrides {
            plan_params: Some(EnvelopeUnwrapPlanParams::PairwiseDevicePairing(
                build_pairwise_unwrap_plan_params(PairwiseUnwrapPlanParamsOverrides::default()),
            )),
        }),
        build_envelope_unwrap_payload(EnvelopeUnwrapPayloadOverrides {
            idempotency_key: None,
            invocation: Some(EnvelopeUnwrapInvocation::Fresh(
                EnvelopeUnwrapInput::PairwiseDevicePairing(build_pairwise_unwrap_input(
                    PairwiseUnwrapInputOverrides {
                        recipient_secret_key: Some(pair_keys.generated_secret_key.clone()),
                        recipient_public_key: Some(pair_keys.generated_public_key.clone()),
                        wrapped_envelope: Some(pair_wrap.wrapped_envelope),
                        ..PairwiseUnwrapInputOverrides::default()
                    },
                )),
            )),
        }),
    ))
    .expect("pairwise unwrap succeeds");
    let EnvelopeUnwrapOutput::PairwiseDevicePairing(pair_unwrap) = unwrap_res else {
        panic!("expected PairwiseDevicePairing unwrap output");
    };

    // Assert
    assert_eq!(holder_seed_err, expected_holder_seed_refusal);
    assert_eq!(
        pair_keys
            .generated_secret_key
            .form_descriptor()
            .secret_material_kind(),
        SecretMaterialKind::EphemeralPairingSecret
    );
    assert_eq!(
        pair_keys
            .generated_secret_key
            .form_descriptor()
            .custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    assert!(pair_keys.generated_secret_key.expose_for_custody().is_err());
    assert_eq!(
        verify_ok,
        EnvelopeVerifyPopOutput::PairwiseDevicePairing(PairwiseVerifyPopOutput {
            verified_pop_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
                hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
                reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            recipient_public_key: pair_keys.generated_public_key,
            reader_pq_anchor: pairwise_in.reader_pq_anchor,
        })
    );
    assert_eq!(verify_wrong_anchor_err, expected_wrong_anchor_refusal);
    assert_eq!(
        verify_wrong_anchor_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_wrong_anchor_member_err)
    );
    assert_eq!(
        pair_wrap.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        pair_wrap.wrap_coins_commit_receipt.form_descriptor.scope(),
        SingleUseScope::Unscoped
    );
    assert_eq!(
        pair_unwrap.synced_secrets_form,
        PairwiseSyncedSecretsFormDescriptor::RecipientEnvelopeSecretBundle
    );
    assert_eq!(
        pair_unwrap
            .synced_envelope_secrets
            .form_descriptor()
            .custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert!(
        pair_unwrap
            .synced_envelope_secrets
            .expose_for_custody()
            .is_ok()
    );
} // dyn_envelope_port_dispatches_pairwise_device_pairing_lifecycle_and_refuses_holder_seed
