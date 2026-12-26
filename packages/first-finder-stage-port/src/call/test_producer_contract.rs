//! Unit tests for `run_first_finder_stage_producer_contract` batch limits, pre-run acceptance, payload-bundle alignment, and passing aggregation in [`super`].

use std::collections::BTreeSet;

use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::acceptance::{
    FirstFinderStageCompositionRefusal, FirstFinderStageInputFormBundleOverrides,
    build_first_finder_stage_input_form_bundle,
};
use crate::declaration::{
    DeploymentBootstrapInputFormOverrides, EscrowKemAndDeliveryInputFormOverrides,
    FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderDeclaredSlotKind,
    FirstFinderStageFinalityMode, FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration,
    ForegroundIngestInputFormOverrides, RegistrationAndSeedingInputFormOverrides,
    build_deployment_bootstrap_input_form, build_escrow_kem_and_delivery_input_form,
    build_foreground_ingest_input_form, build_registration_and_seeding_input_form,
};
use crate::port::{
    BootstrapCheckpointRecordedOutputOverrides, BootstrapCompletedOutputOverrides,
    FirstFinderDurableBootstrapInputOverrides, FirstFinderStageFreshInput,
    FirstFinderStageInvocationEnvelope, FirstFinderStageInvocationKind,
    FirstFinderStageLifecycleAction, FirstFinderStageOutput, FirstFinderStagePortPayloadOverrides,
    FirstFinderStagePortValidationError, FirstFinderStageResumeByKeyInputOverrides,
    ForegroundCasServedOutputOverrides, build_bootstrap_checkpoint_recorded_output,
    build_bootstrap_completed_output, build_first_finder_durable_bootstrap_input,
    build_first_finder_stage_port_payload, build_first_finder_stage_resume_by_key_input,
    build_foreground_cas_served_output,
};

use super::interface::{
    FirstFinderStageContractSection, FirstFinderStageContractViolation, MAX_CONTRACT_RUNNER_CASES,
};
use super::mock::{
    FirstFinderStageContractDepsOverrides, FirstFinderStageProducerContractCaseOverrides,
    FirstFinderStageProducerContractParamsOverrides,
    FirstFinderStageProducerContractPayloadOverrides, build_first_finder_stage_contract_deps,
    build_first_finder_stage_producer_contract_case,
    build_first_finder_stage_producer_contract_params,
    build_first_finder_stage_producer_contract_payload,
};
use super::run_first_finder_stage_producer_contract;
use super::test::{ScriptedStagePort, assert_send, build_deps_with_bootstrap, poll_ready_once};

/// Covers: FF-01@v3, FF-03@v3, BRANCH-PRODUCER-CONTRACT-INVALID-BATCH
/// Contract: run_first_finder_stage_producer_contract refuses empty batches, batches exceeding MAX_CONTRACT_RUNNER_CASES (256), and cases with invalid (phase, lifecycle_action) port params ahead of stage dispatch.
/// Arrange: empty batch, 257-case batch, and a single case targeting Terminal EscrowRaceRegistration with FinalizeProvisional.
/// Act: run run_first_finder_stage_producer_contract on each invalid batch.
/// Assert: empty returns EmptyCaseBatch { ProducerAccepted }, 257 returns CaseBatchExceedsMaximum { ProducerAccepted, 257, 256 }, and invalid action returns InvalidPortParams { ProducerAccepted, 0, .. }.
#[test]
fn producer_contract_refuses_empty_oversized_and_invalid_param_batches() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let call_deps = build_deps_with_bootstrap(ScriptedStagePort::returning_foreground_served());
    let contract_deps =
        build_first_finder_stage_contract_deps(&call_deps, FirstFinderStageContractDepsOverrides);
    let params = build_first_finder_stage_producer_contract_params(
        &declaration,
        FirstFinderStageProducerContractParamsOverrides::default(),
    );

    let empty_payload = build_first_finder_stage_producer_contract_payload(
        FirstFinderStageProducerContractPayloadOverrides {
            cases: Some(Vec::new()),
        },
    );
    let oversized_cases = (0..=MAX_CONTRACT_RUNNER_CASES)
        .map(|_| {
            build_first_finder_stage_producer_contract_case(
                FirstFinderStageProducerContractCaseOverrides::default(),
            )
        })
        .collect();
    let oversized_payload = build_first_finder_stage_producer_contract_payload(
        FirstFinderStageProducerContractPayloadOverrides {
            cases: Some(oversized_cases),
        },
    );
    let invalid_params_payload = build_first_finder_stage_producer_contract_payload(
        FirstFinderStageProducerContractPayloadOverrides {
            cases: Some(vec![build_first_finder_stage_producer_contract_case(
                FirstFinderStageProducerContractCaseOverrides {
                    target_phase: Some(FirstFinderBootstrapPhase::EscrowRaceRegistration),
                    lifecycle_action: Some(FirstFinderStageLifecycleAction::FinalizeProvisional),
                    ..FirstFinderStageProducerContractCaseOverrides::default()
                },
            )]),
        },
    );

    // Act
    let empty_err = poll_ready_once(run_first_finder_stage_producer_contract(
        &contract_deps,
        params.clone(),
        empty_payload,
    ))
    .expect_err("empty batch must fail");
    let oversized_err = poll_ready_once(run_first_finder_stage_producer_contract(
        &contract_deps,
        params.clone(),
        oversized_payload,
    ))
    .expect_err("oversized batch must fail");
    let invalid_err = poll_ready_once(run_first_finder_stage_producer_contract(
        &contract_deps,
        params,
        invalid_params_payload,
    ))
    .expect_err("disallowed finality action must fail");

    // Assert
    assert_eq!(
        empty_err,
        FirstFinderStageContractViolation::EmptyCaseBatch {
            section: FirstFinderStageContractSection::ProducerAccepted,
        }
    );
    assert_eq!(
        oversized_err,
        FirstFinderStageContractViolation::CaseBatchExceedsMaximum {
            section: FirstFinderStageContractSection::ProducerAccepted,
            actual_count: 257,
            max_count: MAX_CONTRACT_RUNNER_CASES,
        }
    );
    assert_eq!(
        invalid_err,
        FirstFinderStageContractViolation::InvalidPortParams {
            section: FirstFinderStageContractSection::ProducerAccepted,
            case_index: 0,
            error: Box::new(
                FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
                    phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
                    finality_mode: FirstFinderStageFinalityMode::Terminal,
                    lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
                },
            ),
        }
    );
} // producer_contract_refuses_empty_oversized_and_invalid_param_batches

/// Covers: FF-01@v3, FF-04@v3, FF-05@v3, FF-06@v3, FF-07@v3, CR-05@v3, BRANCH-PRODUCER-CONTRACT-ACCEPTANCE-OR-PAYLOAD-MISMATCH
/// Contract: run_first_finder_stage_producer_contract returns AcceptedCaseRefused when acceptance refuses a case and PayloadFormBundleMismatch naming the exact mismatched slot across ForegroundIngest, DeploymentBootstrap, EscrowKemAndDelivery, and RegistrationAndSeeding.
/// Arrange: one acceptance-refused case plus four accepted cases whose Fresh payload disagrees with case.input_forms on each of the four declared input slots in turn.
/// Act: run run_first_finder_stage_producer_contract on each case.
/// Assert: acceptance failure returns AcceptedCaseRefused and each slot mismatch returns PayloadFormBundleMismatch with the exact FirstFinderDeclaredSlotKind.
#[test]
fn producer_contract_detects_acceptance_refusal_and_payload_slot_mismatches() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let call_deps = build_deps_with_bootstrap(ScriptedStagePort::returning_foreground_served());
    let contract_deps =
        build_first_finder_stage_contract_deps(&call_deps, FirstFinderStageContractDepsOverrides);
    let params = build_first_finder_stage_producer_contract_params(
        &declaration,
        FirstFinderStageProducerContractParamsOverrides::default(),
    );

    let refused_case = build_first_finder_stage_producer_contract_case(
        FirstFinderStageProducerContractCaseOverrides {
            input_forms: Some(build_first_finder_stage_input_form_bundle(
                FirstFinderStageInputFormBundleOverrides {
                    deployment_bootstrap: Some(build_deployment_bootstrap_input_form(
                        DeploymentBootstrapInputFormOverrides {
                            origin: Some(
                                FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
                            ),
                            ..DeploymentBootstrapInputFormOverrides::default()
                        },
                    )),
                    ..FirstFinderStageInputFormBundleOverrides::default()
                },
            )),
            ..FirstFinderStageProducerContractCaseOverrides::default()
        },
    );

    let merkle_stream_reg_form =
        build_registration_and_seeding_input_form(RegistrationAndSeedingInputFormOverrides {
            ciphertext_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            sidecar_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            ..RegistrationAndSeedingInputFormOverrides::default()
        });
    let fg_mismatch_bundle =
        build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
            foreground_ingest: Some(build_foreground_ingest_input_form(
                ForegroundIngestInputFormOverrides {
                    plaintext_root_form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    ..ForegroundIngestInputFormOverrides::default()
                },
            )),
            ..FirstFinderStageInputFormBundleOverrides::default()
        });
    let dep_mismatch_bundle =
        build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
            deployment_bootstrap: Some(build_deployment_bootstrap_input_form(
                DeploymentBootstrapInputFormOverrides {
                    piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        extent_width: ExtentWireWidth::TwoFiftySix,
                    }),
                    ..DeploymentBootstrapInputFormOverrides::default()
                },
            )),
            registration_and_seeding: Some(merkle_stream_reg_form),
            ..FirstFinderStageInputFormBundleOverrides::default()
        });
    let alt_statement = DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset;
    let escrow_mismatch_bundle =
        build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
            escrow_kem_and_delivery: Some(build_escrow_kem_and_delivery_input_form(
                EscrowKemAndDeliveryInputFormOverrides {
                    self_grant_statement_form: Some(alt_statement),
                    self_grant_proof_form: Some(alt_statement.expected_proof_form()),
                    ..EscrowKemAndDeliveryInputFormOverrides::default()
                },
            )),
            registration_and_seeding: Some(merkle_stream_reg_form),
            ..FirstFinderStageInputFormBundleOverrides::default()
        });
    let reg_mismatch_bundle =
        build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
            registration_and_seeding: Some(build_registration_and_seeding_input_form(
                RegistrationAndSeedingInputFormOverrides {
                    ciphertext_locator_form: Some(
                        SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: SwarmCodecKind::EvmAbi,
                        },
                    ),
                    sidecar_locator_form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..RegistrationAndSeedingInputFormOverrides::default()
                },
            )),
            ..FirstFinderStageInputFormBundleOverrides::default()
        });

    let durable_payload = || {
        build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
            envelope: Some(FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::DurableBootstrap(Box::new(
                    build_first_finder_durable_bootstrap_input(
                        FirstFinderDurableBootstrapInputOverrides::default(),
                    ),
                )),
            )),
            ..FirstFinderStagePortPayloadOverrides::default()
        })
    };

    // Act
    let refused_err = poll_ready_once(run_first_finder_stage_producer_contract(
        &contract_deps,
        params.clone(),
        build_first_finder_stage_producer_contract_payload(
            FirstFinderStageProducerContractPayloadOverrides {
                cases: Some(vec![refused_case]),
            },
        ),
    ))
    .expect_err("acceptance refusal must fail producer contract");

    let slot_cases = [
        (
            params.clone(),
            fg_mismatch_bundle,
            build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides::default()),
            FirstFinderDeclaredSlotKind::ForegroundIngest,
        ),
        (
            params.clone(),
            dep_mismatch_bundle,
            durable_payload(),
            FirstFinderDeclaredSlotKind::DeploymentBootstrap,
        ),
        (
            params.clone(),
            escrow_mismatch_bundle,
            durable_payload(),
            FirstFinderDeclaredSlotKind::EscrowKemAndDelivery,
        ),
        (
            params,
            reg_mismatch_bundle,
            durable_payload(),
            FirstFinderDeclaredSlotKind::RegistrationAndSeeding,
        ),
    ];

    // Assert
    assert_eq!(
        refused_err,
        FirstFinderStageContractViolation::AcceptedCaseRefused {
            section: FirstFinderStageContractSection::ProducerAccepted,
            case_index: 0,
            refusal: Box::new(
                FirstFinderStageCompositionRefusal::BootstrapOriginConflict {
                    plan_origin: FirstFinderBootstrapOrigin::DirectOnMiss,
                    slot_origin: FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
                }
            ),
        }
    );
    for (case_params, bundle, payload, expected_slot) in slot_cases {
        let mismatch_err = poll_ready_once(run_first_finder_stage_producer_contract(
            &contract_deps,
            case_params,
            build_first_finder_stage_producer_contract_payload(
                FirstFinderStageProducerContractPayloadOverrides {
                    cases: Some(vec![build_first_finder_stage_producer_contract_case(
                        FirstFinderStageProducerContractCaseOverrides {
                            input_forms: Some(bundle),
                            payload: Some(payload),
                            ..FirstFinderStageProducerContractCaseOverrides::default()
                        },
                    )]),
                },
            ),
        ))
        .expect_err("slot mismatch must fail producer contract");
        assert_eq!(
            mismatch_err,
            FirstFinderStageContractViolation::PayloadFormBundleMismatch {
                section: FirstFinderStageContractSection::ProducerAccepted,
                case_index: 0,
                slot_kind: expected_slot,
            }
        );
    }
} // producer_contract_detects_acceptance_refusal_and_payload_slot_mismatches

/// Covers: FF-01@v3, FF-02@v3, FF-03@v3, FF-04@v3, FF-05@v3, FF-06@v3, FF-07@v3, FF-08@v3, FF-09@v3, CR-05@v3, BRANCH-PRODUCER-CONTRACT-PASS
/// Contract: run_first_finder_stage_producer_contract aggregates verified case count, distinct emitted output forms, and distinct exercised invocation kinds when all accepted cases conform.
/// Arrange: a conformant scripted port emitting ForegroundCasServed, BootstrapCompleted, and BootstrapCheckpointRecorded across three cases covering Fresh(ForegroundIngest), Fresh(DurableBootstrap), and ResumeByKey.
/// Act: invoke run_first_finder_stage_producer_contract, verify Send future, and poll to completion.
/// Assert: Ok report records Bootstrap, verified_case_count == 3, all three emitted output forms, and {Fresh, ResumeByKey}.
#[test]
fn producer_contract_passes_and_aggregates_all_output_forms_and_invocation_kinds() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let fg_output =
        build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default());
    let comp_output =
        build_bootstrap_completed_output(BootstrapCompletedOutputOverrides::default());
    let cp_output = build_bootstrap_checkpoint_recorded_output(
        BootstrapCheckpointRecordedOutputOverrides::default(),
    );
    let expected_forms = BTreeSet::from([
        fg_output.output_form(),
        comp_output.output_form(),
        cp_output.output_form(),
    ]);

    let port = ScriptedStagePort::from_handler(move |_params, payload| match payload.envelope() {
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::ForegroundIngest(_),
        ) => Ok(FirstFinderStageOutput::ForegroundCasServed(Box::new(
            fg_output.clone(),
        ))),
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(_),
        ) => Ok(FirstFinderStageOutput::BootstrapCompleted(Box::new(
            comp_output.clone(),
        ))),
        FirstFinderStageInvocationEnvelope::ResumeByKey(_) => Ok(
            FirstFinderStageOutput::BootstrapCheckpointRecorded(Box::new(cp_output.clone())),
        ),
    });
    let call_deps = build_deps_with_bootstrap(port);
    let contract_deps =
        build_first_finder_stage_contract_deps(&call_deps, FirstFinderStageContractDepsOverrides);
    let params = build_first_finder_stage_producer_contract_params(
        &declaration,
        FirstFinderStageProducerContractParamsOverrides::default(),
    );
    let durable_input = build_first_finder_durable_bootstrap_input(
        FirstFinderDurableBootstrapInputOverrides::default(),
    );
    let durable_bundle =
        build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
            registration_and_seeding: Some(
                durable_input.registration_and_seeding().form_descriptor(),
            ),
            ..FirstFinderStageInputFormBundleOverrides::default()
        });
    let payload = build_first_finder_stage_producer_contract_payload(
        FirstFinderStageProducerContractPayloadOverrides {
            cases: Some(vec![
                build_first_finder_stage_producer_contract_case(
                    FirstFinderStageProducerContractCaseOverrides::default(),
                ),
                build_first_finder_stage_producer_contract_case(
                    FirstFinderStageProducerContractCaseOverrides {
                        target_phase: Some(FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant),
                        input_forms: Some(durable_bundle),
                        payload: Some(build_first_finder_stage_port_payload(
                            FirstFinderStagePortPayloadOverrides {
                                envelope: Some(FirstFinderStageInvocationEnvelope::Fresh(
                                    FirstFinderStageFreshInput::DurableBootstrap(Box::new(
                                        durable_input,
                                    )),
                                )),
                                ..FirstFinderStagePortPayloadOverrides::default()
                            },
                        )),
                        ..FirstFinderStageProducerContractCaseOverrides::default()
                    },
                ),
                build_first_finder_stage_producer_contract_case(
                    FirstFinderStageProducerContractCaseOverrides {
                        target_phase: Some(FirstFinderBootstrapPhase::EscrowRaceRegistration),
                        payload: Some(build_first_finder_stage_port_payload(
                            FirstFinderStagePortPayloadOverrides {
                                envelope: Some(FirstFinderStageInvocationEnvelope::ResumeByKey(
                                    build_first_finder_stage_resume_by_key_input(
                                        FirstFinderStageResumeByKeyInputOverrides::default(),
                                    ),
                                )),
                                ..FirstFinderStagePortPayloadOverrides::default()
                            },
                        )),
                        ..FirstFinderStageProducerContractCaseOverrides::default()
                    },
                ),
            ]),
        },
    );

    // Act
    let fut = run_first_finder_stage_producer_contract(&contract_deps, params, payload);
    assert_send(&fut);
    let report = poll_ready_once(fut).expect("conformant producer batch must pass");

    // Assert
    assert_eq!(report.identifier, FirstFinderStageIdentifier::Bootstrap);
    assert_eq!(report.verified_case_count, 3);
    assert_eq!(report.verified_output_forms, expected_forms);
    assert_eq!(
        report.verified_invocation_kinds,
        BTreeSet::from([
            FirstFinderStageInvocationKind::Fresh,
            FirstFinderStageInvocationKind::ResumeByKey,
        ])
    );
} // producer_contract_passes_and_aggregates_all_output_forms_and_invocation_kinds
