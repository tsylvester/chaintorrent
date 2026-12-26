//! Unit tests covering every branch and all 14 conformance defects of [`super::run_consumption_stage_producer_contract`].

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root_product,
};

use crate::acceptance::ConsumptionStageCompositionRefusal;
use crate::declaration::{
    ConsumptionOperationKind, ConsumptionStageIdentifier, ConsumptionStageInput,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides, ConsumptionStagePayloadOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides,
    PieceAcquisitionReceiptFormParamsOverrides, PreDecapsulationReceiptFormParamsOverrides,
    UnwrapAndDecryptGroupInputOverrides, build_consumption_stage_member_declaration,
    build_consumption_stage_payload, build_consumption_stage_plan_params,
    build_piece_acquisition_receipt_form_descriptor,
    build_pre_decapsulation_receipt_form_descriptor, build_unwrap_and_decrypt_group_input,
};
use crate::error::ConsumptionStageDisposition;

use super::interface_contract::{
    ConsumptionStageConformanceDefect, ConsumptionStageContractCheck, ConsumptionStageContractError,
};
use super::mock::{
    ConsumptionStageCallDepsOverrides, ConsumptionStageContractDepsOverrides,
    ConsumptionStageProducerCaseOverrides, ConsumptionStageProducerContractParamsOverrides,
    ConsumptionStageProducerContractPayloadOverrides, build_consumption_stage_call_deps,
    build_consumption_stage_contract_deps, build_consumption_stage_producer_case,
    build_consumption_stage_producer_contract_params,
    build_consumption_stage_producer_contract_payload,
};
use super::run_consumption_stage_producer_contract;
use super::test_support_port::{
    PortFaultMode, ReferenceConsumptionStagePort, block_on_future, make_deps_with_port,
    plan_aligned_attempt_context,
};

/// Covers: EC-03@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE
/// Contract: run_consumption_stage_producer_contract refuses empty cases with EmptyContractCases and partial coverage with the lowest uncovered ConsumptionOperationKind in ascending Ord order.
/// Arrange: conforming member and declaration admitting all three operations; one empty payload and one payload covering only AuthorizeAttempt.
/// Act: run run_consumption_stage_producer_contract on both payloads.
/// Assert: empty payload returns EmptyContractCases and partial payload returns MissingAcceptedOperationCoverage { missing_operation: UnwrapCredentialAndDecryptGroup }.
#[test]
fn producer_contract_refuses_empty_and_incomplete_operation_coverage() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_conforming());
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_producer_contract_params(Default::default());

    // Act
    let empty_res = block_on_future(run_consumption_stage_producer_contract(
        &deps,
        params,
        build_consumption_stage_producer_contract_payload(
            ConsumptionStageProducerContractPayloadOverrides {
                cases: Some(Vec::new()),
            },
        ),
    ));
    let partial_res = block_on_future(run_consumption_stage_producer_contract(
        &deps,
        params,
        build_consumption_stage_producer_contract_payload(
            ConsumptionStageProducerContractPayloadOverrides {
                cases: Some(vec![build_consumption_stage_producer_case(
                    Default::default(),
                )]),
            },
        ),
    ));

    // Assert
    assert_eq!(
        empty_res,
        Err(ConsumptionStageContractError::EmptyContractCases)
    );
    assert_eq!(
        partial_res,
        Err(
            ConsumptionStageContractError::MissingAcceptedOperationCoverage {
                missing_operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
            }
        )
    );
} // producer_contract_refuses_empty_and_incomplete_operation_coverage

/// Covers: EC-03@v3, BRANCH-PRODUCER-CONTRACT-UNSELECTED-IDENTIFIER
/// Contract: run_consumption_stage_producer_contract refuses running against an unregistered member identifier.
/// Arrange: empty ConsumptionStageCallDeps with full 3-operation producer payload.
/// Act: invoke run_consumption_stage_producer_contract.
/// Assert: resolves to Err(UnselectedContractIdentifier { identifier: ReadPath }).
#[test]
fn producer_contract_refuses_unselected_identifier() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides::default());
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_producer_contract_params(
        ConsumptionStageProducerContractParamsOverrides {
            identifier: Some(ConsumptionStageIdentifier::ReadPath),
        },
    );
    let payload = build_consumption_stage_producer_contract_payload(Default::default());

    // Act
    let res = block_on_future(run_consumption_stage_producer_contract(
        &deps, params, payload,
    ));

    // Assert
    assert_eq!(
        res,
        Err(
            ConsumptionStageContractError::UnselectedContractIdentifier {
                identifier: ConsumptionStageIdentifier::ReadPath,
            }
        )
    );
} // producer_contract_refuses_unselected_identifier

/// Covers: EC-03@v3, EC-06@v3, CR-08@v3, BRANCH-PRODUCER-CONTRACT-INPUT-REJECTED-BY-ACCEPTANCE
/// Contract: run_consumption_stage_producer_contract rejects producer cases not admitted by declaration via ProducerInputRejectedByAcceptance with Error::source() pointing to the refusal.
/// Arrange: declaration restricting accepted_hash_card_forms to FirstFinderEscrowPublic while default producer cases use ExplicitPublisherPublicRightsHolder.
/// Act: invoke run_consumption_stage_producer_contract.
/// Assert: resolves to Err(ProducerInputRejectedByAcceptance { case_index: 0, .. }) whose Error::source() is Some.
#[test]
fn producer_contract_rejects_unadmitted_input_by_acceptance() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides {
            accepted_hash_card_forms: Some(BTreeSet::from([
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            ])),
            ..Default::default()
        },
    );
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::None,
    ));
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_producer_contract_params(Default::default());
    let payload = build_consumption_stage_producer_contract_payload(Default::default());

    // Act
    let res = block_on_future(run_consumption_stage_producer_contract(
        &deps, params, payload,
    ));

    // Assert
    let expected_refusal = ConsumptionStageCompositionRefusal::HashCardFormNotAccepted {
        form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
    };
    let err = res.expect_err("unadmitted case must be rejected");
    assert_eq!(
        err,
        ConsumptionStageContractError::ProducerInputRejectedByAcceptance {
            case_index: 0,
            refusal: expected_refusal.clone(),
        }
    );
    assert_eq!(
        err.source()
            .and_then(|s| s.downcast_ref::<ConsumptionStageCompositionRefusal>()),
        Some(&expected_refusal)
    );
} // producer_contract_rejects_unadmitted_input_by_acceptance

/// Covers: EC-03@v3, XA-06@v3, XA-10@v3, BRANCH-PRODUCER-CONTRACT-CALL-FAILED
/// Contract: run_consumption_stage_producer_contract reports ProducerCallFailed when an admitted case fails through call_consumption_stage.
/// Arrange: ReturnOpaqueMemberError port and valid 3-operation producer payload.
/// Act: invoke run_consumption_stage_producer_contract.
/// Assert: resolves to Err(ProducerCallFailed { case_index: 0, has_member_source: true, .. }).
#[test]
fn producer_contract_reports_producer_call_failed() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::ReturnOpaqueMemberError,
    ));
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_producer_contract_params(Default::default());
    let payload = build_consumption_stage_producer_contract_payload(Default::default());

    // Act
    let res = block_on_future(run_consumption_stage_producer_contract(
        &deps, params, payload,
    ));

    // Assert
    assert_eq!(
        res,
        Err(ConsumptionStageContractError::ProducerCallFailed {
            case_index: 0,
            disposition: ConsumptionStageDisposition::PreEffectFailure,
            refusal_detail: None,
            has_member_source: true,
        })
    );
} // producer_contract_reports_producer_call_failed

/// Covers: EC-04@v3, EC-05@v3, EC-06@v3, EC-07@v3, EC-08@v3, CR-01@v3, CR-07@v3, XA-06@v3, BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-VIOLATION
/// Contract: run_consumption_stage_producer_contract detects every single non-secret ConsumptionStageConformanceDefect across AuthorizeAttempt, UnwrapCredentialAndDecryptGroup, and EvaluateIntervalZeroization.
/// Arrange: table of all 13 non-secret ConsumptionStageConformanceDefect variants injected into ReferenceConsumptionStagePort.
/// Act: run run_consumption_stage_producer_contract for each injected defect.
/// Assert: every run returns Err(ProducerOutputConformanceViolation { check: ProducerOutputFormConformance, defect }) matching the injected defect.
#[test]
fn producer_contract_detects_every_output_conformance_defect() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let params = build_consumption_stage_producer_contract_params(Default::default());
    let defects = [
        (
            ConsumptionStageConformanceDefect::AuthorizationPageOffsetMismatch,
            0,
        ),
        (
            ConsumptionStageConformanceDefect::AuthorizationResultCountExceedsLimit,
            0,
        ),
        (
            ConsumptionStageConformanceDefect::AuthorizationContextBindingMismatch,
            0,
        ),
        (
            ConsumptionStageConformanceDefect::AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice,
            0,
        ),
        (
            ConsumptionStageConformanceDefect::AuthorizedDecisionBelowMinimumTier,
            0,
        ),
        (
            ConsumptionStageConformanceDefect::DecryptDeploymentIdReceiptInvalid,
            1,
        ),
        (
            ConsumptionStageConformanceDefect::DecryptDeploymentOrGroupBindingMismatch,
            1,
        ),
        (
            ConsumptionStageConformanceDefect::DecryptPieceRangeCountMismatch,
            1,
        ),
        (
            ConsumptionStageConformanceDefect::DecryptPlaintextDisclosureModeMismatch,
            1,
        ),
        (
            ConsumptionStageConformanceDefect::DecryptPlaintextSliceReceiptInvalid,
            1,
        ),
        (
            ConsumptionStageConformanceDefect::DecryptPlaintextRootBindingMismatch,
            1,
        ),
        (
            ConsumptionStageConformanceDefect::IntervalZeroizationActionMismatch,
            2,
        ),
        (
            ConsumptionStageConformanceDefect::IntervalRetainedSingleUseFormsMismatch,
            2,
        ),
    ];

    // Act & Assert
    for (defect, expected_case_index) in defects {
        let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
            declaration.clone(),
            PortFaultMode::InjectConformanceDefect(defect),
        ));
        let deps = build_consumption_stage_contract_deps(
            &call_deps,
            &declaration,
            ConsumptionStageContractDepsOverrides::default(),
        );
        let payload = build_consumption_stage_producer_contract_payload(Default::default());
        let res = block_on_future(run_consumption_stage_producer_contract(
            &deps, params, payload,
        ));
        assert_eq!(
            res,
            Err(
                ConsumptionStageContractError::ProducerOutputConformanceViolation {
                    case_index: expected_case_index,
                    check: ConsumptionStageContractCheck::ProducerOutputFormConformance,
                    defect,
                }
            )
        );
    }
} // producer_contract_detects_every_output_conformance_defect

/// Covers: EC-08@v3, CR-07@v3, BRANCH-PRODUCER-CONTRACT-SECRET-LEAK-IN-DIAGNOSTICS
/// Contract: run_consumption_stage_producer_contract detects raw MemoryOnly single-use secret bytes leaked in output Debug diagnostics.
/// Arrange: Absent-mode UnwrapCredentialAndDecryptGroup producer case paired with LeakSecretInAbsentPlaintextOutput port.
/// Act: invoke run_consumption_stage_producer_contract.
/// Assert: resolves to Err(ProducerOutputConformanceViolation { check: ProducerSecretFreeDiagnostics, defect: SecretMaterialLeakedInDiagnostics }).
#[test]
fn producer_contract_detects_secret_leak_in_output_diagnostics() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([
                ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
            ])),
            ..Default::default()
        },
    );
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::LeakSecretInAbsentPlaintextOutput,
    ));
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let pre_decap = build_pre_decapsulation_receipt_form_descriptor(
        PreDecapsulationReceiptFormParamsOverrides {
            hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential),
            ..Default::default()
        },
    );
    let absent_acq = build_piece_acquisition_receipt_form_descriptor(
        PieceAcquisitionReceiptFormParamsOverrides {
            commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
            plaintext_root_form: Some(MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            plaintext_outboard_form: Some(None),
            verification_secret_form: Some(None),
            ..Default::default()
        },
    );
    let plan_params =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            pre_decapsulation_form: Some(pre_decap),
            acquisition_form: Some(absent_acq),
            ..Default::default()
        });
    let hash_card = protocol_products::compatibility_suite::build_deployment_hash_card_product(
        protocol_products::compatibility_suite::DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential),
            ..Default::default()
        },
    );
    let statement =
        protocol_products::compatibility_suite::build_compatibility_statement_product(
            protocol_products::compatibility_suite::CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                ),
                view: None,
            },
        );
    let release_set =
        protocol_products::compatibility_suite::build_release_compatibility_set_product(
            protocol_products::compatibility_suite::ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(
                    protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                view: None,
            },
        );
    let piece_geometry = protocol_products::piece_geometry::build_piece_geometry_product(
        protocol_products::piece_geometry::PieceGeometryProductOverrides {
            form: Some(
                protocol_products::piece_geometry::PieceGeometryForm::EvmAbi {
                    counter_layout:
                        protocol_products::piece_geometry::CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: protocol_products::piece_geometry::ExtentWireWidth::SixtyFour,
                },
            ),
            ..Default::default()
        },
    );
    let group_index = protocol_products::piece_geometry::build_group_index_product(
        protocol_products::piece_geometry::GroupIndexProductOverrides {
            form: Some(protocol_products::piece_geometry::GroupIndexForm::EvmAbi),
            ..Default::default()
        },
    );
    let parameter_set = protocol_products::credential_forms::build_parameter_set_product(
        protocol_products::credential_forms::ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(
                protocol_products::credential_forms::ParameterSetFormDescriptor::C12MpCat5Asset,
            ),
            view: None,
        },
    );
    let envelope = protocol_products::envelope_and_pop_forms::build_envelope_product(
        protocol_products::envelope_and_pop_forms::EnvelopeProductConstructorParamsOverrides {
            form_descriptor: Some(
                protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            ),
            view: None,
        },
    );
    let envelope_secret_key =
        protocol_products::envelope_and_pop_forms::build_envelope_secret_key_product(
            protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(
                    protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                ),
                view: None,
            },
        );
    let sidecar_entry = protocol_products::capsule_and_key_forms::build_sidecar_entry_product(
        protocol_products::capsule_and_key_forms::SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(
                protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            ),
            view: None,
        },
    );
    let absent_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextAbsent {
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        view: None,
    });
    let payload = build_consumption_stage_producer_contract_payload(
        ConsumptionStageProducerContractPayloadOverrides {
            cases: Some(vec![build_consumption_stage_producer_case(
                ConsumptionStageProducerCaseOverrides {
                    plan_params: Some(plan_params),
                    payload: Some(build_consumption_stage_payload(
                        ConsumptionStagePayloadOverrides {
                            input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
                                Box::new(build_unwrap_and_decrypt_group_input(
                                    UnwrapAndDecryptGroupInputOverrides {
                                        attempt_context: Some(plan_aligned_attempt_context()),
                                        hash_card: Some(hash_card),
                                        compatibility_statement: Some(statement),
                                        release_compatibility_set: Some(release_set),
                                        piece_geometry: Some(piece_geometry),
                                        group_index: Some(group_index),
                                        parameter_set: Some(parameter_set),
                                        envelope: Some(envelope),
                                        envelope_secret_key: Some(envelope_secret_key),
                                        sidecar_entry: Some(sidecar_entry),
                                        plaintext_root: Some(absent_root),
                                        plaintext_outboard: Some(None),
                                        verification_secret: Some(None),
                                        ..Default::default()
                                    },
                                )),
                            )),
                            ..Default::default()
                        },
                    )),
                },
            )]),
        },
    );
    let params = build_consumption_stage_producer_contract_params(Default::default());

    // Act
    let res = block_on_future(run_consumption_stage_producer_contract(
        &deps, params, payload,
    ));

    // Assert
    assert_eq!(
        res,
        Err(
            ConsumptionStageContractError::ProducerOutputConformanceViolation {
                case_index: 0,
                check: ConsumptionStageContractCheck::ProducerSecretFreeDiagnostics,
                defect: ConsumptionStageConformanceDefect::SecretMaterialLeakedInDiagnostics,
            }
        )
    );
} // producer_contract_detects_secret_leak_in_output_diagnostics

/// Covers: EC-03@v3, EC-04@v3, EC-05@v3, EC-06@v3, EC-07@v3, EC-08@v3, CR-01@v3, CR-04@v3, CR-07@v3, CR-08@v3, XA-06@v3, XA-10@v3, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_consumption_stage_producer_contract succeeds on a conforming member covering all three operations and returns verified case count and operation set.
/// Arrange: conforming ReferenceConsumptionStagePort and default 3-operation producer payload.
/// Act: invoke run_consumption_stage_producer_contract.
/// Assert: resolves to Ok with cases_verified == 3 and verified_operations equal to all three ConsumptionOperationKind variants.
#[test]
fn producer_contract_succeeds_across_all_accepted_operations() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_conforming());
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_producer_contract_params(Default::default());
    let payload = build_consumption_stage_producer_contract_payload(Default::default());

    // Act
    let res = block_on_future(run_consumption_stage_producer_contract(
        &deps, params, payload,
    ));

    // Assert
    let summary = res.expect("conforming member must pass producer contract");
    assert_eq!(summary.cases_verified, 3);
    assert_eq!(
        summary.verified_operations,
        ConsumptionOperationKind::ALL.into_iter().collect()
    );
} // producer_contract_succeeds_across_all_accepted_operations
