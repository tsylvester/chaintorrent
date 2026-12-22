//! Unit tests covering [`FirstFinderDurableBootstrapInput`], [`FirstFinderStageResumeByKeyInput`], and [`FirstFinderStagePortPayload`] in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token, build_input_fingerprint,
};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    WrappedPieceGroupKeyFormDescriptor, WrappedPieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_piece_group_key_product, build_wrapped_piece_group_key_product,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexForm, GroupIndexProductOverrides, build_group_index_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::FirstFinderCheckpointKind;

use super::{
    DeploymentBootstrapInputOverrides, EscrowKemAndDeliveryInputOverrides,
    FirstFinderDurableBootstrapInput, FirstFinderDurableBootstrapInputConstructorParamsOverrides,
    FirstFinderStageFreshInput, FirstFinderStageInvocationEnvelope, FirstFinderStageInvocationKind,
    FirstFinderStagePortPayload, FirstFinderStagePortPayloadParamsOverrides,
    FirstFinderStagePortValidationError, FirstFinderStageResumeByKeyInput,
    FirstFinderStageResumeByKeyInputParamsOverrides, RegistrationAndSeedingInputOverrides,
    build_deployment_bootstrap_input, build_escrow_kem_and_delivery_input,
    build_first_finder_durable_bootstrap_input,
    build_first_finder_durable_bootstrap_input_constructor_params,
    build_first_finder_stage_port_payload_params,
    build_first_finder_stage_resume_by_key_input_params, build_foreground_ingest_input,
    build_registration_and_seeding_input,
};

/// Covers: FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-DURABLE-BOOTSTRAP-CROSS-SLOT-DISAGREEMENT, BRANCH-DURABLE-BOOTSTRAP-VALID, BRANCH-DURABLE-BOOTSTRAP-RECOVER-UNCONSUMED-INPUTS
/// Contract: FirstFinderDurableBootstrapInput::try_new enforces cross-slot group count, counter layout, and commitment scheme parity, admits valid bundles with into_parts, and infallibly recovers all eight single-use inputs via into_unconsumed_inputs.
/// Arrange: three cross-slot mismatch bundles (group count, counter layout, commitment scheme) plus two valid durable bootstrap bundles.
/// Act: invoke try_new across all mismatches, destructure one valid bundle via into_parts, and recover single-use inputs from the second via into_unconsumed_inputs.
/// Assert: all three cross-slot mismatches return exact errors, into_parts preserves all four slots, and into_unconsumed_inputs recovers all 8 single-use items with total_count == 8.
#[test]
fn durable_bootstrap_cross_slot_checks_and_unconsumed_recovery() {
    // Arrange
    let two_group_dep = build_deployment_bootstrap_input(DeploymentBootstrapInputOverrides {
        group_indices: Some(vec![
            build_group_index_product(GroupIndexProductOverrides {
                form: Some(GroupIndexForm::EvmAbi),
                ..Default::default()
            }),
            build_group_index_product(GroupIndexProductOverrides {
                form: Some(GroupIndexForm::EvmAbi),
                ..Default::default()
            }),
        ]),
        piece_group_keys: Some(vec![
            build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    ..Default::default()
                },
            ),
            build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    });
    let group_mismatch = build_first_finder_durable_bootstrap_input_constructor_params(
        FirstFinderDurableBootstrapInputConstructorParamsOverrides {
            deployment_bootstrap: Some(two_group_dep),
            ..Default::default()
        },
    );
    let layout_mismatch = build_first_finder_durable_bootstrap_input_constructor_params(
        FirstFinderDurableBootstrapInputConstructorParamsOverrides {
            escrow_kem_and_delivery: Some(build_escrow_kem_and_delivery_input(
                EscrowKemAndDeliveryInputOverrides {
                    wrapped_piece_group_keys: Some(vec![build_wrapped_piece_group_key_product(
                        WrappedPieceGroupKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
                            ),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let scheme_mismatch = build_first_finder_durable_bootstrap_input_constructor_params(
        FirstFinderDurableBootstrapInputConstructorParamsOverrides {
            registration_and_seeding: Some(build_registration_and_seeding_input(
                RegistrationAndSeedingInputOverrides {
                    ciphertext_locators: Some(vec![build_swarm_locator_product(
                        SwarmLocatorProductConstructorParamsOverrides {
                            form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                                codec_kind: SwarmCodecKind::EvmAbi,
                            }),
                            ..Default::default()
                        },
                    )]),
                    sidecar_locators: Some(vec![build_swarm_locator_product(
                        SwarmLocatorProductConstructorParamsOverrides {
                            form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                                codec_kind: SwarmCodecKind::EvmAbi,
                            }),
                            ..Default::default()
                        },
                    )]),
                    initial_candidate_peers: Some(Vec::new()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let valid_for_parts = build_first_finder_durable_bootstrap_input(Default::default());
    let valid_for_recovery = build_first_finder_durable_bootstrap_input(Default::default());

    // Act
    let parts = valid_for_parts.into_parts();
    let recovered = valid_for_recovery.into_unconsumed_inputs();
    let recovered_count = recovered.total_count();
    let recovered_parts = recovered.into_parts();

    // Assert
    assert_eq!(
        FirstFinderDurableBootstrapInput::try_new(group_mismatch),
        Err(
            FirstFinderStagePortValidationError::CrossSlotGroupCountDisagreement {
                deployment_group_count: 2,
                sidecar_group_count: 1,
            }
        )
    );
    assert_eq!(
        FirstFinderDurableBootstrapInput::try_new(layout_mismatch),
        Err(
            FirstFinderStagePortValidationError::CrossSlotCounterLayoutDisagreement {
                deployment_layout: CounterLayout::SixtyFourIvSixtyFour,
                sidecar_layout: CounterLayout::NinetySixIvThirtyTwo,
            }
        )
    );
    assert_eq!(
        FirstFinderDurableBootstrapInput::try_new(scheme_mismatch),
        Err(
            FirstFinderStagePortValidationError::CrossSlotCommitmentSchemeDisagreement {
                deployment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(parts.deployment_bootstrap.piece_group_keys().len(), 1);
    assert_eq!(parts.escrow_kem_and_delivery.sidecar_entries().len(), 1);
    assert_eq!(recovered_count, 8);
    assert!(recovered_parts.deployment_id_allocation.is_some());
    assert!(recovered_parts.payload_cipher_iv.is_some());
    assert!(recovered_parts.issuance_secret.is_some());
    assert!(recovered_parts.mint_reissue_witness.is_some());
    assert!(recovered_parts.self_grant_wrap_coins.is_some());
    assert_eq!(recovered_parts.piece_group_keys.len(), 1);
    assert_eq!(recovered_parts.encapsulated_keys.len(), 1);
    assert_eq!(recovered_parts.signed_intents.len(), 1);
} // durable_bootstrap_cross_slot_checks_and_unconsumed_recovery

/// Covers: FF-03, FF-07, BRANCH-RESUME-BY-KEY-VALID, BRANCH-PORT-PAYLOAD-FRESH, BRANCH-PORT-PAYLOAD-RESUME-BY-KEY
/// Contract: FirstFinderStageResumeByKeyInput::from_validated and FirstFinderStagePortPayload::from_validated infallibly wrap optional resume metadata and Fresh/ResumeByKey envelopes, projecting exact invocation_kind and destructuring via into_parts.
/// Arrange: populated resume metadata, a Fresh(ForegroundIngest) payload, and a ResumeByKey payload sharing a StageExecution idempotency key.
/// Act: construct both payloads via from_validated, inspect accessors and invocation_kind(), and destructure both via into_parts().
/// Assert: Fresh reports FirstFinderStageInvocationKind::Fresh, ResumeByKey reports FirstFinderStageInvocationKind::ResumeByKey, and all fields round-trip unchanged.
#[test]
fn resume_by_key_and_port_payload_fresh_and_resume_envelopes() {
    // Arrange
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let resume = FirstFinderStageResumeByKeyInput::from_validated(
        build_first_finder_stage_resume_by_key_input_params(
            FirstFinderStageResumeByKeyInputParamsOverrides {
                fencing_token: Some(Some(token)),
                expected_input_fingerprint: Some(Some(fp)),
                last_observed_checkpoint: Some(Some(
                    FirstFinderCheckpointKind::CanonicalDeploymentRegistered,
                )),
            },
        ),
    );
    let key = build_execution_stage_idempotency_key(Default::default());
    let fresh_payload = FirstFinderStagePortPayload::from_validated(
        build_first_finder_stage_port_payload_params(FirstFinderStagePortPayloadParamsOverrides {
            idempotency_key: Some(key),
            envelope: Some(FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::ForegroundIngest(Box::new(
                    build_foreground_ingest_input(Default::default()),
                )),
            )),
        }),
    );
    let resume_payload = FirstFinderStagePortPayload::from_validated(
        build_first_finder_stage_port_payload_params(FirstFinderStagePortPayloadParamsOverrides {
            idempotency_key: Some(key),
            envelope: Some(FirstFinderStageInvocationEnvelope::ResumeByKey(resume)),
        }),
    );

    // Act
    let fresh_kind = fresh_payload.invocation_kind();
    let resume_kind = resume_payload.invocation_kind();
    let fresh_parts = fresh_payload.into_parts();
    let resume_parts = resume_payload.into_parts();

    // Assert
    assert_eq!(resume.fencing_token(), Some(token));
    assert_eq!(resume.expected_input_fingerprint(), Some(fp));
    assert_eq!(
        resume.last_observed_checkpoint(),
        Some(FirstFinderCheckpointKind::CanonicalDeploymentRegistered)
    );
    assert_eq!(fresh_kind, FirstFinderStageInvocationKind::Fresh);
    assert_eq!(resume_kind, FirstFinderStageInvocationKind::ResumeByKey);
    assert_eq!(fresh_parts.idempotency_key, key);
    assert_eq!(
        fresh_parts.envelope.kind(),
        FirstFinderStageInvocationKind::Fresh
    );
    assert_eq!(resume_parts.idempotency_key, key);
    assert_eq!(
        resume_parts.envelope.kind(),
        FirstFinderStageInvocationKind::ResumeByKey
    );
} // resume_by_key_and_port_payload_fresh_and_resume_envelopes
