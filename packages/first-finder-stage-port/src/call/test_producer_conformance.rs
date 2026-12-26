//! Unit tests for `run_first_finder_stage_producer_contract` invocation error, output-form disagreement, and owning receipt-decoder conformance failures in [`super`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, UpstreamAttestationPresence,
    arb_malformed_deployment_hash_card_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, IntervalIndexFormDescriptor, arb_malformed_deployment_id,
    arb_malformed_interval_index,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, arb_malformed_envelope_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, arb_malformed_merkle_root_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, arb_malformed_swarm_locator_product_for_form,
};

use crate::acceptance::{
    FirstFinderStageInputFormBundleOverrides, build_first_finder_stage_input_form_bundle,
};
use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderStageMemberDeclaration,
    RegistrationAndSeedingInputFormOverrides, build_registration_and_seeding_input_form,
};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderRecoveryAction,
    FirstFinderStageCauseKind, FirstFinderStageDisposition, FirstFinderStageError,
    FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
};
use crate::port::{
    BootstrapCompletedOutputOverrides, FirstFinderStageOutput, ForegroundCasServedOutputOverrides,
    build_bootstrap_completed_output, build_foreground_cas_served_output,
};

use super::interface::{
    FirstFinderStageContractSection, FirstFinderStageContractViolation,
    FirstFinderStageEmittedProductSlot,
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
use super::test::{
    ScriptedStagePort, SyntheticMemberError, build_deps_with_bootstrap, poll_ready_once,
};

fn sample_deterministic<T: std::fmt::Debug>(strategy: proptest::strategy::BoxedStrategy<T>) -> T {
    let mut runner = TestRunner::deterministic();
    strategy
        .new_tree(&mut runner)
        .expect("deterministic strategy tree must generate")
        .current()
}

/// Covers: FF-01@v3, FF-02@v3, FF-04@v3, FF-05@v3, FF-07@v3, FF-08@v3, CR-05@v3, BRANCH-PRODUCER-CONTRACT-INVOCATION-OR-OUTPUT-CONFORMANCE-FAILURE
/// Contract: run_first_finder_stage_producer_contract reports AcceptedInvocationFailed on member error, EmittedOutputFormDisagreement on mismatched output form, and EmittedProductConformanceFailed naming the exact product slot when any emitted product fails decode_receipt.
/// Arrange: failing port, output-form-disagreeing port, and nine ports emitting malformed products from protocol-products arb_malformed_* generators across ForegroundPlaintextRoot and all eight BootstrapCompleted product slots.
/// Act: run run_first_finder_stage_producer_contract against each defective port.
/// Assert: each defective port yields the exact expected FirstFinderStageContractViolation and FirstFinderStageEmittedProductSlot.
#[test]
fn producer_contract_detects_invocation_error_form_disagreement_and_malformed_products() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let params = build_first_finder_stage_producer_contract_params(
        &declaration,
        FirstFinderStageProducerContractParamsOverrides::default(),
    );

    let failing_deps = build_deps_with_bootstrap(ScriptedStagePort::from_handler(|p, _| {
        Err(FirstFinderStageError::from_validated(
            FirstFinderValidatedErrorParams {
                phase: p.target_phase(),
                failed_capability: FirstFinderFailedCapability::UpstreamIngest,
                recovery_action: FirstFinderRecoveryAction::RetryWithFreshInputs,
                payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                    disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                    source: Box::new(SyntheticMemberError { code: 9 }),
                    unconsumed_inputs: None,
                },
            },
        ))
    }));
    let failing_contract_deps = build_first_finder_stage_contract_deps(
        &failing_deps,
        FirstFinderStageContractDepsOverrides,
    );
    let fail_err = poll_ready_once(run_first_finder_stage_producer_contract(
        &failing_contract_deps,
        params.clone(),
        build_first_finder_stage_producer_contract_payload(
            FirstFinderStageProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("member failure must fail producer contract");
    assert_eq!(
        fail_err,
        FirstFinderStageContractViolation::AcceptedInvocationFailed {
            section: FirstFinderStageContractSection::ProducerAccepted,
            case_index: 0,
            disposition: FirstFinderStageDisposition::PreEffectFailure,
            phase: FirstFinderBootstrapPhase::ForegroundCasServe,
            failed_capability: FirstFinderFailedCapability::UpstreamIngest,
            cause_kind: FirstFinderStageCauseKind::MemberSource,
        }
    );

    let wrong_form_deps = build_deps_with_bootstrap(ScriptedStagePort::from_handler(|_, _| {
        Ok(FirstFinderStageOutput::ForegroundCasServed(Box::new(
            build_foreground_cas_served_output(ForegroundCasServedOutputOverrides {
                upstream_attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
                ..ForegroundCasServedOutputOverrides::default()
            }),
        )))
    }));
    let wrong_form_contract_deps = build_first_finder_stage_contract_deps(
        &wrong_form_deps,
        FirstFinderStageContractDepsOverrides,
    );
    let form_err = poll_ready_once(run_first_finder_stage_producer_contract(
        &wrong_form_contract_deps,
        params.clone(),
        build_first_finder_stage_producer_contract_payload(
            FirstFinderStageProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("output form mismatch must fail producer contract");
    let expected_fg_form =
        build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default())
            .output_form();
    let actual_wrong_fg_form =
        build_foreground_cas_served_output(ForegroundCasServedOutputOverrides {
            upstream_attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
            ..ForegroundCasServedOutputOverrides::default()
        })
        .output_form();
    assert_eq!(
        form_err,
        FirstFinderStageContractViolation::EmittedOutputFormDisagreement {
            section: FirstFinderStageContractSection::ProducerAccepted,
            case_index: 0,
            expected_form: Box::new(expected_fg_form),
            actual_form: Box::new(actual_wrong_fg_form),
        }
    );

    let malformed_outputs: Vec<(FirstFinderStageOutput, FirstFinderStageEmittedProductSlot)> = vec![
        (
            FirstFinderStageOutput::ForegroundCasServed(Box::new(
                build_foreground_cas_served_output(ForegroundCasServedOutputOverrides {
                    plaintext_root: Some(sample_deterministic(arb_malformed_merkle_root_product(
                        MerkleRootForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                    ))),
                    ..ForegroundCasServedOutputOverrides::default()
                }),
            )),
            FirstFinderStageEmittedProductSlot::ForegroundPlaintextRoot,
        ),
        (
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                BootstrapCompletedOutputOverrides {
                    deployment_id: Some(sample_deterministic(arb_malformed_deployment_id(
                        DeploymentIdFormDescriptor::CanonicalBytes64,
                    ))),
                    ..BootstrapCompletedOutputOverrides::default()
                },
            ))),
            FirstFinderStageEmittedProductSlot::BootstrapDeploymentId,
        ),
        (
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                BootstrapCompletedOutputOverrides {
                    hash_card: Some(sample_deterministic(
                        arb_malformed_deployment_hash_card_product(
                            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        ),
                    )),
                    ..BootstrapCompletedOutputOverrides::default()
                },
            ))),
            FirstFinderStageEmittedProductSlot::BootstrapHashCard,
        ),
        (
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                BootstrapCompletedOutputOverrides {
                    ciphertext_root: Some(sample_deterministic(arb_malformed_merkle_root_product(
                        MerkleRootForm::Ciphertext {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                    ))),
                    ..BootstrapCompletedOutputOverrides::default()
                },
            ))),
            FirstFinderStageEmittedProductSlot::BootstrapCiphertextRoot,
        ),
        (
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                BootstrapCompletedOutputOverrides {
                    sidecar_root: Some(sample_deterministic(arb_malformed_merkle_root_product(
                        MerkleRootForm::Sidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                    ))),
                    ..BootstrapCompletedOutputOverrides::default()
                },
            ))),
            FirstFinderStageEmittedProductSlot::BootstrapSidecarRoot,
        ),
        (
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                BootstrapCompletedOutputOverrides {
                    ciphertext_locators: Some(vec![sample_deterministic(
                        arb_malformed_swarm_locator_product_for_form(
                            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: SwarmCodecKind::EvmAbi,
                            },
                        ),
                    )]),
                    ..BootstrapCompletedOutputOverrides::default()
                },
            ))),
            FirstFinderStageEmittedProductSlot::BootstrapCiphertextLocator,
        ),
        (
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                BootstrapCompletedOutputOverrides {
                    sidecar_locators: Some(vec![sample_deterministic(
                        arb_malformed_swarm_locator_product_for_form(
                            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: SwarmCodecKind::EvmAbi,
                            },
                        ),
                    )]),
                    ..BootstrapCompletedOutputOverrides::default()
                },
            ))),
            FirstFinderStageEmittedProductSlot::BootstrapSidecarLocator,
        ),
        (
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                BootstrapCompletedOutputOverrides {
                    self_grant_envelope: Some(sample_deterministic(
                        arb_malformed_envelope_product(
                            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                        ),
                    )),
                    ..BootstrapCompletedOutputOverrides::default()
                },
            ))),
            FirstFinderStageEmittedProductSlot::BootstrapSelfGrantEnvelope,
        ),
        (
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                BootstrapCompletedOutputOverrides {
                    self_grant_interval: Some(sample_deterministic(arb_malformed_interval_index(
                        IntervalIndexFormDescriptor::GenesisZero,
                    ))),
                    ..BootstrapCompletedOutputOverrides::default()
                },
            ))),
            FirstFinderStageEmittedProductSlot::BootstrapSelfGrantInterval,
        ),
    ];

    let aligned_bundle =
        build_first_finder_stage_input_form_bundle(FirstFinderStageInputFormBundleOverrides {
            registration_and_seeding: Some(build_registration_and_seeding_input_form(
                RegistrationAndSeedingInputFormOverrides {
                    ciphertext_locator_form: Some(
                        SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: SwarmCodecKind::EvmAbi,
                        },
                    ),
                    sidecar_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..RegistrationAndSeedingInputFormOverrides::default()
                },
            )),
            ..FirstFinderStageInputFormBundleOverrides::default()
        });

    // Act & Assert
    for (bad_output, expected_slot) in malformed_outputs {
        let deps = build_deps_with_bootstrap(ScriptedStagePort::from_handler(move |_, _| {
            Ok(bad_output.clone())
        }));
        let contract_deps =
            build_first_finder_stage_contract_deps(&deps, FirstFinderStageContractDepsOverrides);
        let err = poll_ready_once(run_first_finder_stage_producer_contract(
            &contract_deps,
            params.clone(),
            build_first_finder_stage_producer_contract_payload(
                FirstFinderStageProducerContractPayloadOverrides {
                    cases: Some(vec![build_first_finder_stage_producer_contract_case(
                        FirstFinderStageProducerContractCaseOverrides {
                            input_forms: Some(aligned_bundle),
                            ..FirstFinderStageProducerContractCaseOverrides::default()
                        },
                    )]),
                },
            ),
        ))
        .expect_err("malformed emitted product must fail decode_receipt conformance");
        assert_eq!(
            err,
            FirstFinderStageContractViolation::EmittedProductConformanceFailed {
                section: FirstFinderStageContractSection::ProducerAccepted,
                case_index: 0,
                product_slot: expected_slot,
            }
        );
    }
} // producer_contract_detects_invocation_error_form_disagreement_and_malformed_products
