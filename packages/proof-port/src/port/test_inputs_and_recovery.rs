//! Unit tests proving `into_unconsumed_inputs` pre-effect move recovery and object-safe `IDeliveryProofPort` dynamic dispatch.

use std::task::{Context, Poll, Waker};

use protocol_products::credential_forms::{
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    build_reissue_witness_product,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    build_envelope_secret_key_product,
};

use crate::declaration::DeliveryProofOperationKind;
use crate::error::{
    DeliveryProofError, DeliveryProofErrorConstructorParams, DeliveryProofErrorContextOverrides,
    DeliveryProofFailureEnvelope, DeliveryProofSampleMemberError,
    DeliveryProofSampleMemberErrorOverrides, DeliveryProofUnconsumedInputs,
    DeliveryProofUnconsumedInputsOverrides, build_delivery_proof_error_context,
    build_delivery_proof_sample_member_error, build_delivery_proof_unconsumed_inputs,
};

use super::{
    DeliveryProofInvocationEnvelope, DeliveryProofPortBox, DeliveryProofPortRef,
    IDeliveryProofPort, ProveMintInputOverrides, ProveMintParams, ProveMintParamsOverrides,
    ProveMintPayload, ProveMintPayloadOverrides, ProveMintPortFuture, ProveTransferInputOverrides,
    ProveTransferParams, ProveTransferParamsOverrides, ProveTransferPayload,
    ProveTransferPayloadOverrides, ProveTransferPortFuture, VerifyDeliveryInputOverrides,
    VerifyDeliveryParams, VerifyDeliveryParamsOverrides, VerifyDeliveryPayload,
    VerifyDeliveryPayloadOverrides, VerifyDeliveryPortFuture, build_prove_mint_input,
    build_prove_mint_params, build_prove_mint_payload, build_prove_transfer_input,
    build_prove_transfer_params, build_prove_transfer_payload, build_verify_delivery_input,
    build_verify_delivery_params, build_verify_delivery_payload,
};

struct RefusingDeliveryProofPort;

impl IDeliveryProofPort for RefusingDeliveryProofPort {
    fn prove_mint<'a>(
        &'a self,
        _params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        Box::pin(async move {
            Err(DeliveryProofError::new(
                DeliveryProofErrorConstructorParams {
                    context: build_delivery_proof_error_context(
                        DeliveryProofErrorContextOverrides {
                            operation: Some(Some(DeliveryProofOperationKind::ProveMint)),
                            purpose: Some(Some(DeliveryPurpose::Mint)),
                            verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
                            ..DeliveryProofErrorContextOverrides::default()
                        },
                    ),
                    envelope: DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                        source: Box::new(build_delivery_proof_sample_member_error(
                            DeliveryProofSampleMemberErrorOverrides {
                                operation: Some(DeliveryProofOperationKind::ProveMint),
                                sample_sequence: Some(17),
                                ..DeliveryProofSampleMemberErrorOverrides::default()
                            },
                        )),
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                },
            ))
        })
    }

    fn prove_transfer<'a>(
        &'a self,
        _params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        Box::pin(async move {
            Err(DeliveryProofError::new(
                DeliveryProofErrorConstructorParams {
                    context: build_delivery_proof_error_context(
                        DeliveryProofErrorContextOverrides {
                            operation: Some(Some(DeliveryProofOperationKind::ProveTransfer)),
                            purpose: Some(Some(DeliveryPurpose::Resale)),
                            verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
                            ..DeliveryProofErrorContextOverrides::default()
                        },
                    ),
                    envelope: DeliveryProofFailureEnvelope::PreEffectWithMember {
                        source: Box::new(build_delivery_proof_sample_member_error(
                            DeliveryProofSampleMemberErrorOverrides {
                                operation: Some(DeliveryProofOperationKind::ProveTransfer),
                                sample_sequence: Some(29),
                                ..DeliveryProofSampleMemberErrorOverrides::default()
                            },
                        )),
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                },
            ))
        })
    }

    fn verify<'a>(
        &'a self,
        _params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        Box::pin(async move {
            Err(DeliveryProofError::new(
                DeliveryProofErrorConstructorParams {
                    context: build_delivery_proof_error_context(
                        DeliveryProofErrorContextOverrides {
                            operation: Some(Some(DeliveryProofOperationKind::Verify)),
                            purpose: Some(Some(DeliveryPurpose::Mint)),
                            verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
                            ..DeliveryProofErrorContextOverrides::default()
                        },
                    ),
                    envelope: DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                        source: Box::new(build_delivery_proof_sample_member_error(
                            DeliveryProofSampleMemberErrorOverrides {
                                operation: Some(DeliveryProofOperationKind::Verify),
                                sample_sequence: Some(41),
                                ..DeliveryProofSampleMemberErrorOverrides::default()
                            },
                        )),
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                },
            ))
        })
    }
}

/// Covers: CD-01, CD-02, CR-09, BRANCH-INTO-UNCONSUMED-INPUTS-PROVE-STAGE
/// Contract: into_unconsumed_inputs() on ProveMintInput, ProveMintPayload, ProveTransferInput, ProveTransferPayload, and proving DeliveryProofInvocationEnvelope arms moves single-use witness and wrap-coins wrappers intact into DeliveryProofUnconsumedInputs while dropping public products and any author_envelope_secret_key.
/// Arrange: ProveMintInput, ProveTransferInput with author_envelope_secret_key: Some(...), proving envelopes, and a boxed RefusingDeliveryProofPort invoked via DeliveryProofPortRef on prove_mint and prove_transfer.
/// Act: consume direct inputs/envelopes via into_unconsumed_inputs() and poll dynamically dispatched prove_mint and prove_transfer refusals to extract their unconsumed inputs.
/// Assert: every recovered DeliveryProofUnconsumedInputs equals the expected single-use witness and wrap-coins bundle in form and secret content, outer DeliveryProofError matches whole-error equality, and opaque member errors downcast to the exact DeliveryProofSampleMemberError.
#[test]
fn prove_stage_containers_and_port_refusals_recover_single_use_witness_and_wrap_coins_intact() {
    // Arrange
    let mint_input = build_prove_mint_input(ProveMintInputOverrides::default());
    let mint_envelope = DeliveryProofInvocationEnvelope::ProveMint(build_prove_mint_input(
        ProveMintInputOverrides::default(),
    ));
    let transfer_with_secret = build_prove_transfer_input(ProveTransferInputOverrides {
        author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
                view: None,
            },
        ))),
        ..ProveTransferInputOverrides::default()
    });
    let transfer_envelope = DeliveryProofInvocationEnvelope::ProveTransfer(
        build_prove_transfer_input(ProveTransferInputOverrides::default()),
    );

    let boxed_port: DeliveryProofPortBox = Box::new(RefusingDeliveryProofPort);
    let port_ref: DeliveryProofPortRef<'_> = boxed_port.as_ref();
    let mut task_cx = Context::from_waker(Waker::noop());

    let expected_mint_bundle =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            credential: Some(None),
            single_use_wrapper: Some(None),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });
    let expected_transfer_bundle =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
                    view: None,
                },
            ))),
            credential: Some(None),
            single_use_wrapper: Some(None),
            ..DeliveryProofUnconsumedInputsOverrides::default()
        });

    // Act
    let recovered_mint_input = mint_input.into_unconsumed_inputs();
    let recovered_mint_envelope = mint_envelope.into_unconsumed_inputs();
    let recovered_transfer_input = transfer_with_secret.into_unconsumed_inputs();
    let recovered_transfer_envelope = transfer_envelope.into_unconsumed_inputs();

    let mut mint_future = port_ref.prove_mint(
        build_prove_mint_params(ProveMintParamsOverrides::default()),
        build_prove_mint_payload(ProveMintPayloadOverrides::default()),
    );
    let Poll::Ready(Err(mint_error)) = mint_future.as_mut().poll(&mut task_cx) else {
        panic!("refusing prove_mint future resolves synchronously to Err");
    };

    let mut transfer_future = port_ref.prove_transfer(
        build_prove_transfer_params(ProveTransferParamsOverrides::default()),
        build_prove_transfer_payload(ProveTransferPayloadOverrides {
            input: Some(build_prove_transfer_input(ProveTransferInputOverrides {
                author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
                ))),
                ..ProveTransferInputOverrides::default()
            })),
            ..ProveTransferPayloadOverrides::default()
        }),
    );
    let Poll::Ready(Err(transfer_error)) = transfer_future.as_mut().poll(&mut task_cx) else {
        panic!("refusing prove_transfer future resolves synchronously to Err");
    };

    // Assert
    assert_eq!(recovered_mint_input, expected_mint_bundle);
    assert_eq!(recovered_mint_envelope, expected_mint_bundle);
    assert_eq!(recovered_transfer_input, expected_transfer_bundle);
    assert_eq!(recovered_transfer_envelope, expected_transfer_bundle);

    let expected_mint_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            operation: Some(DeliveryProofOperationKind::ProveMint),
            sample_sequence: Some(17),
            ..DeliveryProofSampleMemberErrorOverrides::default()
        });
    let expected_outer_mint_error = DeliveryProofError::new(DeliveryProofErrorConstructorParams {
        context: build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
            operation: Some(Some(DeliveryProofOperationKind::ProveMint)),
            purpose: Some(Some(DeliveryPurpose::Mint)),
            verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
            ..DeliveryProofErrorContextOverrides::default()
        }),
        envelope: DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(expected_mint_member.clone()),
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides {
                    credential: Some(None),
                    single_use_wrapper: Some(None),
                    ..DeliveryProofUnconsumedInputsOverrides::default()
                },
            ),
        },
    });
    assert_eq!(mint_error, expected_outer_mint_error);
    assert_eq!(
        mint_error.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&expected_mint_member)
    );
    assert_eq!(mint_error.into_unconsumed_inputs(), expected_mint_bundle);

    let expected_transfer_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            operation: Some(DeliveryProofOperationKind::ProveTransfer),
            sample_sequence: Some(29),
            ..DeliveryProofSampleMemberErrorOverrides::default()
        });
    let expected_outer_transfer_error =
        DeliveryProofError::new(DeliveryProofErrorConstructorParams {
            context: build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
                operation: Some(Some(DeliveryProofOperationKind::ProveTransfer)),
                purpose: Some(Some(DeliveryPurpose::Resale)),
                verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
                ..DeliveryProofErrorContextOverrides::default()
            }),
            envelope: DeliveryProofFailureEnvelope::PreEffectWithMember {
                source: Box::new(expected_transfer_member.clone()),
                unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                    DeliveryProofUnconsumedInputsOverrides {
                        witness: Some(Some(build_reissue_witness_product(
                            ReissueWitnessProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                                ),
                                view: None,
                            },
                        ))),
                        credential: Some(None),
                        single_use_wrapper: Some(None),
                        ..DeliveryProofUnconsumedInputsOverrides::default()
                    },
                ),
            },
        });
    assert_eq!(transfer_error, expected_outer_transfer_error);
    assert_eq!(
        transfer_error.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&expected_transfer_member)
    );
    assert_eq!(
        transfer_error.into_unconsumed_inputs(),
        expected_transfer_bundle
    );
} // prove_stage_containers_and_port_refusals_recover_single_use_witness_and_wrap_coins_intact

/// Covers: CR-09, BRANCH-INTO-UNCONSUMED-INPUTS-VERIFY-STAGE
/// Contract: into_unconsumed_inputs() on VerifyDeliveryInput, VerifyDeliveryPayload, and DeliveryProofInvocationEnvelope::Verify drops public products and returns DeliveryProofUnconsumedInputs::none().
/// Arrange: VerifyDeliveryInput, VerifyDeliveryPayload, DeliveryProofInvocationEnvelope::Verify, and a boxed RefusingDeliveryProofPort invoked via DeliveryProofPortRef::verify.
/// Act: consume direct verification containers via into_unconsumed_inputs() and poll the refusing verify future to extract its unconsumed inputs.
/// Assert: every recovered bundle equals DeliveryProofUnconsumedInputs::none(), outer DeliveryProofError matches whole-error equality, and downcast_member_source recovers the exact DeliveryProofSampleMemberError.
#[test]
fn verify_stage_containers_and_port_refusal_return_empty_unconsumed_inputs() {
    // Arrange
    let verify_input = build_verify_delivery_input(VerifyDeliveryInputOverrides::default());
    let verify_payload = build_verify_delivery_payload(VerifyDeliveryPayloadOverrides::default());
    let verify_envelope = DeliveryProofInvocationEnvelope::Verify(build_verify_delivery_input(
        VerifyDeliveryInputOverrides::default(),
    ));
    let boxed_port: DeliveryProofPortBox = Box::new(RefusingDeliveryProofPort);
    let port_ref: DeliveryProofPortRef<'_> = boxed_port.as_ref();
    let mut task_cx = Context::from_waker(Waker::noop());

    // Act
    let recovered_input = verify_input.into_unconsumed_inputs();
    let recovered_payload = verify_payload.into_unconsumed_inputs();
    let recovered_envelope = verify_envelope.into_unconsumed_inputs();
    let mut verify_future = port_ref.verify(
        build_verify_delivery_params(VerifyDeliveryParamsOverrides::default()),
        build_verify_delivery_payload(VerifyDeliveryPayloadOverrides::default()),
    );
    let Poll::Ready(Err(verify_error)) = verify_future.as_mut().poll(&mut task_cx) else {
        panic!("refusing verify future resolves synchronously to Err");
    };

    // Assert
    let empty_bundle = DeliveryProofUnconsumedInputs::none();
    assert_eq!(recovered_input, empty_bundle);
    assert_eq!(recovered_payload, empty_bundle);
    assert_eq!(recovered_envelope, empty_bundle);

    let expected_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            operation: Some(DeliveryProofOperationKind::Verify),
            sample_sequence: Some(41),
            ..DeliveryProofSampleMemberErrorOverrides::default()
        });
    let expected_outer = DeliveryProofError::new(DeliveryProofErrorConstructorParams {
        context: build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
            operation: Some(Some(DeliveryProofOperationKind::Verify)),
            purpose: Some(Some(DeliveryPurpose::Mint)),
            verifier_form: Some(Some(VerifierForm::Lnp22VeCat5RegimeB)),
            ..DeliveryProofErrorContextOverrides::default()
        }),
        envelope: DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(expected_member.clone()),
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        },
    });
    assert_eq!(verify_error, expected_outer);
    assert_eq!(
        verify_error.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&expected_member)
    );
    assert_eq!(verify_error.into_unconsumed_inputs(), empty_bundle);
} // verify_stage_containers_and_port_refusal_return_empty_unconsumed_inputs
