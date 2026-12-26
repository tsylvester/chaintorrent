//! Unit tests for form-descriptor-only `Debug` / `Display` rendering and test-configuration constant-time equality across [`DeliveryProofCallPayload`] and [`DeliveryProofCallCase`], plus [`DeliveryProofReferencePort`] canonical execution and fault injection.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::credential_forms::{
    C12MpMintWitnessMaterialViewOverrides, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    ReissueWitnessView, build_c12_mp_mint_witness_material_view, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{DeliveryProofFormDescriptor, DeliveryPurpose};
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofOperationKind, DeliveryProofStagePlanParamsOverrides,
    build_delivery_proof_stage_plan_params,
};
use crate::error::{
    DeliveryProofErrorOverrides, DeliveryProofFailureEnvelope, DeliveryProofSampleMemberError,
    DeliveryProofSampleMemberErrorOverrides, build_delivery_proof_error,
    build_delivery_proof_sample_member_error,
};
use crate::port::{
    DeliveryProofExecutionContextOverrides, DeliveryProofInvocationEnvelope, IDeliveryProofPort,
    ProveMintInputOverrides, ProveMintParamsOverrides, ProveMintPayloadOverrides,
    ProveTransferParamsOverrides, ProveTransferPayloadOverrides,
    build_delivery_proof_execution_context, build_prove_mint_input, build_prove_mint_params,
    build_prove_mint_payload, build_prove_transfer_params, build_prove_transfer_payload,
};

use super::mock::block_on_future;
use super::{
    BuildValidEnvelopeParamsOverrides, BuildValidEnvelopePayloadOverrides,
    DeliveryProofCallCaseOverrides, DeliveryProofCallParamsOverrides, DeliveryProofCallPayload,
    DeliveryProofCallPayloadOverrides, DeliveryProofReferenceFaultMode,
    DeliveryProofReferencePortConstructorParamsOverrides, IDeliveryProofValidSampleSource,
    ProtocolProductsValidSampleSource, build_build_valid_envelope_params,
    build_build_valid_envelope_payload, build_delivery_proof_call_case,
    build_delivery_proof_call_params, build_delivery_proof_call_payload,
    build_delivery_proof_reference_port,
};

/// Covers: CR-09@v3, BRANCH-CALL-PAYLOAD-DIAGNOSTIC-RENDERING
/// Contract: Debug and Display on DeliveryProofCallPayload and DeliveryProofCallCase render execution context and closed form-descriptor summaries without emitting wrapped secret bytes.
/// Arrange: a ProveMint witness containing repeated ASCII marker "TOP_SECRET_WITNESS_MARKER_777777" embedded inside a DeliveryProofCallCase.
/// Act: format case.payload and case with both std::fmt::Debug and std::fmt::Display.
/// Assert: Debug and Display strings contain closed form-descriptor spellings ("c12_mp_cat5_asset_mint", "prove_mint") and omit the ASCII secret marker.
#[test]
fn call_payload_and_case_render_form_descriptors_without_exposing_secret_bytes() {
    // Arrange
    let marker = b"TOP_SECRET_WITNESS_MARKER_777777";
    let mut secret_bytes = Vec::with_capacity(MIN_C12_MP_CREDENTIAL_E_REST_BYTES);
    while secret_bytes.len() < MIN_C12_MP_CREDENTIAL_E_REST_BYTES {
        secret_bytes.extend_from_slice(marker);
    }
    secret_bytes.truncate(MIN_C12_MP_CREDENTIAL_E_REST_BYTES);
    let e_rest = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
        }),
        secret_bytes: Some(secret_bytes),
    });
    let witness = build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
        view: Some(ReissueWitnessView::C12MpCat5AssetMint(
            build_c12_mp_mint_witness_material_view(C12MpMintWitnessMaterialViewOverrides {
                parameter_set_digest: None,
                credential_e_rest: Some(e_rest),
            }),
        )),
    });
    let mint_input = build_prove_mint_input(ProveMintInputOverrides {
        witness: Some(witness),
        ..Default::default()
    });
    let payload = build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
        context: None,
        envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(mint_input)),
    });
    let case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: None,
        payload: Some(payload),
    });

    // Act
    let payload_debug = format!("{:?}", case.payload);
    let payload_display = format!("{}", case.payload);
    let case_debug = format!("{case:?}");
    let case_display = format!("{case}");

    // Assert
    assert!(payload_debug.contains("DeliveryProofCallPayload"));
    assert!(payload_display.contains("c12_mp_cat5_asset_mint"));
    assert!(case_debug.contains("DeliveryProofCallCase"));
    assert!(case_display.contains("member=lnp22_ve_cat5"));
    assert!(!payload_debug.contains("TOP_SECRET_WITNESS_MARKER"));
    assert!(!payload_display.contains("TOP_SECRET_WITNESS_MARKER"));
    assert!(!case_debug.contains("TOP_SECRET_WITNESS_MARKER"));
    assert!(!case_display.contains("TOP_SECRET_WITNESS_MARKER"));
} // call_payload_and_case_render_form_descriptors_without_exposing_secret_bytes

/// Covers: CR-09@v3, BRANCH-CALL-PAYLOAD-TEST-EQUALITY
/// Contract: under test configuration, PartialEq::eq on DeliveryProofCallPayload and DeliveryProofCallCase returns true when parameters, context, and secret/single-use products match and false when any field or secret payload differs.
/// Arrange: two identical built DeliveryProofCallCase instances, one case differing in sample_seed secret payload bytes, one differing in execution context, and one differing in DeliveryProofCallParams.
/// Act: compare the baseline payload and case against the matching and differing instances via PartialEq::eq.
/// Assert: identical instances compare equal, while secret-byte, context, and parameter differences each compare unequal.
#[test]
fn call_payload_and_case_test_equality_compares_params_context_and_secret_wrappers() {
    // Arrange
    let base_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let matching_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let base_env_params = build_build_valid_envelope_params(BuildValidEnvelopeParamsOverrides {
        identifier: Some(base_case.params.identifier),
        plan_params: Some(base_case.params.plan_params),
    });
    let different_secret_payload: DeliveryProofCallPayload =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
            context: Some(base_case.payload.context),
            envelope: Some(ProtocolProductsValidSampleSource.build_valid_envelope(
                base_env_params,
                build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides {
                    sample_seed: Some(99_u64),
                }),
            )),
        });
    let different_context_payload =
        build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides {
            context: Some(build_delivery_proof_execution_context(
                DeliveryProofExecutionContextOverrides {
                    input_fingerprint: Some(None),
                    ..Default::default()
                },
            )),
            envelope: Some(ProtocolProductsValidSampleSource.build_valid_envelope(
                base_env_params,
                build_build_valid_envelope_payload(BuildValidEnvelopePayloadOverrides::default()),
            )),
        });
    let different_params_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::Lnp22VeCat3),
                plan_params: Some(base_case.params.plan_params),
            },
        )),
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides::default(),
        )),
    });

    // Act
    let payload_matches = base_case.payload == matching_case.payload;
    let case_matches = base_case == matching_case;
    let secret_differs = base_case.payload == different_secret_payload;
    let context_differs = base_case.payload == different_context_payload;
    let params_differ = base_case == different_params_case;

    // Assert
    assert!(payload_matches);
    assert!(case_matches);
    assert!(!secret_differs);
    assert!(!context_differs);
    assert!(!params_differ);
} // call_payload_and_case_test_equality_compares_params_context_and_secret_wrappers

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-REFERENCE-PORT-EXECUTION-AND-FAULTS
/// Contract: DeliveryProofReferencePort executes Canonical receipt validation (refusing cross-slot ParameterSetDigest mismatches with ValueRefusal, DeliveryProofSampleMemberError, and intact single-use recovery before committing) and injects PreEffectMemberFailure, ValueRefusalMemberFailure, MismatchedEmittedProofForm, and MismatchedAuthorSecretUsage across IDeliveryProofPort methods.
/// Arrange: DeliveryProofReferencePort instances across Canonical, PreEffectMemberFailure, ValueRefusalMemberFailure, MismatchedEmittedProofForm, and MismatchedAuthorSecretUsage, plus a cross-slot digest-mismatched ProveMintPayload from build_prove_mint_payload(Default), a coherent valid ProveMintPayload, and a coherent unchained Lnp22VeCat5 ProveTransferPayload.
/// Act: inspect canonical_port.declaration().identifier() and canonical_port.fault_mode(), and invoke IDeliveryProofPort::prove_mint across Canonical (valid and cross-slot mismatched), PreEffectMemberFailure, ValueRefusalMemberFailure, and MismatchedEmittedProofForm, plus IDeliveryProofPort::prove_transfer under MismatchedAuthorSecretUsage.
/// Assert: canonical_port reports identifier Lnp22VeCat5 and fault_mode Canonical; Canonical valid succeeds with OutputEmission receipts; Canonical cross-slot mismatch returns ValueRefusalWithMember (sequence 4) preserving unconsumed witness and wrap_coins; PreEffectMemberFailure returns PreEffectWithMember (sequence 1) preserving unconsumed inputs; ValueRefusalMemberFailure returns ValueRefusalWithMember (sequence 2) preserving unconsumed inputs; MismatchedEmittedProofForm emits Lnp22VeCat3RegimeB on an Lnp22VeCat5 stage; MismatchedAuthorSecretUsage reports Some(ModuleLweCat5Recipient) on unchained Lnp22VeCat5 ProveTransfer.
#[test]
fn reference_port_enforces_canonical_cross_slot_decode_and_injects_all_fault_modes() {
    // Arrange
    let canonical_port = build_delivery_proof_reference_port(
        DeliveryProofReferencePortConstructorParamsOverrides::default(),
    );

    let pre_effect_port =
        build_delivery_proof_reference_port(DeliveryProofReferencePortConstructorParamsOverrides {
            declaration: None,
            fault_mode: Some(DeliveryProofReferenceFaultMode::PreEffectMemberFailure),
        });
    let value_refusal_port =
        build_delivery_proof_reference_port(DeliveryProofReferencePortConstructorParamsOverrides {
            declaration: None,
            fault_mode: Some(DeliveryProofReferenceFaultMode::ValueRefusalMemberFailure),
        });
    let mismatched_proof_port =
        build_delivery_proof_reference_port(DeliveryProofReferencePortConstructorParamsOverrides {
            declaration: None,
            fault_mode: Some(DeliveryProofReferenceFaultMode::MismatchedEmittedProofForm),
        });
    let mismatched_author_port =
        build_delivery_proof_reference_port(DeliveryProofReferencePortConstructorParamsOverrides {
            declaration: None,
            fault_mode: Some(DeliveryProofReferenceFaultMode::MismatchedAuthorSecretUsage),
        });
    let mint_params = build_prove_mint_params(ProveMintParamsOverrides::default());

    let valid_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let valid_mint_payload = match valid_case.payload.envelope {
        DeliveryProofInvocationEnvelope::ProveMint(input) => {
            build_prove_mint_payload(ProveMintPayloadOverrides {
                context: Some(valid_case.payload.context),
                input: Some(input),
            })
        }
        DeliveryProofInvocationEnvelope::ProveTransfer(_)
        | DeliveryProofInvocationEnvelope::Verify(_) => {
            build_prove_mint_payload(ProveMintPayloadOverrides::default())
        }
    };
    let mismatched_digest_payload = build_prove_mint_payload(ProveMintPayloadOverrides::default());
    let expected_mismatched_recovery =
        build_prove_mint_payload(ProveMintPayloadOverrides::default()).into_unconsumed_inputs();
    let expected_mismatched_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            member_identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            operation: Some(DeliveryProofOperationKind::ProveMint),
            sample_sequence: Some(4_u32),
        });
    let expected_mismatched_outer = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(valid_case.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(expected_mismatched_member.clone()),
            unconsumed_inputs: build_prove_mint_payload(ProveMintPayloadOverrides::default())
                .into_unconsumed_inputs(),
        }),
    });

    let pre_effect_payload = build_prove_mint_payload(ProveMintPayloadOverrides::default());
    let expected_pre_recovery =
        build_prove_mint_payload(ProveMintPayloadOverrides::default()).into_unconsumed_inputs();
    let expected_pre_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            member_identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            operation: Some(DeliveryProofOperationKind::ProveMint),
            sample_sequence: Some(1_u32),
        });
    let expected_pre_outer = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(valid_case.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::PreEffectWithMember {
            source: Box::new(expected_pre_member.clone()),
            unconsumed_inputs: build_prove_mint_payload(ProveMintPayloadOverrides::default())
                .into_unconsumed_inputs(),
        }),
    });

    let value_refusal_payload = build_prove_mint_payload(ProveMintPayloadOverrides::default());
    let expected_val_recovery =
        build_prove_mint_payload(ProveMintPayloadOverrides::default()).into_unconsumed_inputs();
    let expected_val_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            member_identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
            operation: Some(DeliveryProofOperationKind::ProveMint),
            sample_sequence: Some(2_u32),
        });
    let expected_val_outer = build_delivery_proof_error(DeliveryProofErrorOverrides {
        context: Some(valid_case.params.error_context()),
        envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(expected_val_member.clone()),
            unconsumed_inputs: build_prove_mint_payload(ProveMintPayloadOverrides::default())
                .into_unconsumed_inputs(),
        }),
    });

    let fault_proof_case =
        build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
    let fault_proof_payload = match fault_proof_case.payload.envelope {
        DeliveryProofInvocationEnvelope::ProveMint(input) => {
            build_prove_mint_payload(ProveMintPayloadOverrides {
                context: Some(fault_proof_case.payload.context),
                input: Some(input),
            })
        }
        DeliveryProofInvocationEnvelope::ProveTransfer(_)
        | DeliveryProofInvocationEnvelope::Verify(_) => {
            build_prove_mint_payload(ProveMintPayloadOverrides::default())
        }
    };
    let transfer_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: Some(build_delivery_proof_call_params(
            DeliveryProofCallParamsOverrides {
                identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::ProveTransfer),
                        purpose: Some(DeliveryPurpose::Resale),
                        ..Default::default()
                    },
                )),
            },
        )),
        payload: None,
    });
    let transfer_params = build_prove_transfer_params(ProveTransferParamsOverrides {
        plan_params: Some(transfer_case.params.plan_params),
    });
    let fault_transfer_payload = match transfer_case.payload.envelope {
        DeliveryProofInvocationEnvelope::ProveTransfer(input) => {
            build_prove_transfer_payload(ProveTransferPayloadOverrides {
                context: Some(transfer_case.payload.context),
                input: Some(input),
            })
        }
        DeliveryProofInvocationEnvelope::ProveMint(_)
        | DeliveryProofInvocationEnvelope::Verify(_) => {
            build_prove_transfer_payload(ProveTransferPayloadOverrides::default())
        }
    };

    // Act
    let canonical_identifier = canonical_port.declaration().identifier();
    let canonical_fault_mode = canonical_port.fault_mode();
    let canonical_ok = block_on_future(canonical_port.prove_mint(mint_params, valid_mint_payload))
        .expect("coherent valid ProveMintPayload succeeds on Canonical reference port");
    let digest_mismatch_err =
        block_on_future(canonical_port.prove_mint(mint_params, mismatched_digest_payload))
            .expect_err("cross-slot ParameterSetDigest mismatch must fail on Canonical port");
    let pre_err = block_on_future(pre_effect_port.prove_mint(mint_params, pre_effect_payload))
        .expect_err("PreEffectMemberFailure must return PreEffectFailure");
    let val_err =
        block_on_future(value_refusal_port.prove_mint(mint_params, value_refusal_payload))
            .expect_err("ValueRefusalMemberFailure must return ValueRefusal");
    let bad_proof_ok =
        block_on_future(mismatched_proof_port.prove_mint(mint_params, fault_proof_payload))
            .expect("MismatchedEmittedProofForm emits wrong-descriptor proof from port");
    let bad_author_ok = block_on_future(
        mismatched_author_port.prove_transfer(transfer_params, fault_transfer_payload),
    )
    .expect("MismatchedAuthorSecretUsage emits mismatched author secret usage from port");

    // Assert
    assert_eq!(canonical_identifier, DeliveryProofIdentifier::Lnp22VeCat5);
    assert_eq!(
        canonical_fault_mode,
        DeliveryProofReferenceFaultMode::Canonical
    );
    assert_eq!(
        canonical_ok.proof_form(),
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
    );
    assert_eq!(
        canonical_ok.witness_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        canonical_ok.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(digest_mismatch_err, expected_mismatched_outer);
    assert_eq!(
        digest_mismatch_err.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&expected_mismatched_member)
    );
    assert_eq!(
        digest_mismatch_err.into_unconsumed_inputs(),
        expected_mismatched_recovery
    );
    assert_eq!(pre_err, expected_pre_outer);
    assert_eq!(
        pre_err.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&expected_pre_member)
    );
    assert_eq!(pre_err.into_unconsumed_inputs(), expected_pre_recovery);
    assert_eq!(val_err, expected_val_outer);
    assert_eq!(
        val_err.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&expected_val_member)
    );
    assert_eq!(val_err.into_unconsumed_inputs(), expected_val_recovery);
    assert_eq!(
        bad_proof_ok.proof_form(),
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
    );
    assert_eq!(
        bad_author_ok.used_author_envelope_secret_key,
        Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient)
    );
} // reference_port_enforces_canonical_cross_slot_decode_and_injects_all_fault_modes
