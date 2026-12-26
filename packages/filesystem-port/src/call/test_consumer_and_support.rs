//! Unit tests for [`super::run_filesystem_consumer_contract`], [`super::MockFilesystemPort`] simulation modes, and all `test-support` builders and function mocks.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use crate::acceptance::FilesystemCompositionRefusal;
use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, ContentShardingLayout,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemStageErrorContextOverrides, SyntheticFilesystemMemberError, build_filesystem_error,
    build_filesystem_stage_error_context, build_synthetic_filesystem_member_error,
};
use crate::port::SharedFilesystemPortRef;

use super::test::poll_ready;
use super::{
    CallFilesystemDepsOverrides, FilesystemConsumerContractError,
    FilesystemConsumerContractParamsOverrides, FilesystemConsumerContractPayloadOverrides,
    FilesystemContractCheckKind, MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
    MAX_FILESYSTEM_CONTRACT_STAGE_PLANS, MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
    MockFilesystemPortMode, MockFilesystemPortOverrides, build_call_filesystem_deps,
    build_filesystem_consumer_contract_params, build_filesystem_consumer_contract_payload,
    build_mock_filesystem_port, run_filesystem_consumer_contract,
};

/// Covers: SI-05@v3, BRANCH-CONSUMER-CONTRACT-PRECONDITION-OR-ADMISSION-REFUSAL
/// Contract: run_filesystem_consumer_contract rejects unregistered members, out-of-bounds sample counts, empty or oversized stage-plan sequences, and declaration-unadmitted stage plans ahead of consumer execution.
/// Arrange: empty deps map, zero and 257 sample counts, empty and 65-item plan sequences, and an out-of-scope CustodyKeyringStore plan against a ConfigurationStore declaration.
/// Act: invoke run_filesystem_consumer_contract across all six precondition and admission refusal cases.
/// Assert: returns UnregisteredMember, SampleCaseCountOutOfBounds (0 and 257), EmptyAdmittedStagePlans, StagePlanCountExceedsMaximum, and PlanNotAdmittedByDeclaration.
#[test]
fn consumer_contract_refuses_invalid_preconditions_and_unadmitted_plans() {
    // Arrange
    let declaration = build_filesystem_declaration(Default::default());
    let mock_port = build_mock_filesystem_port(Default::default());
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let empty_deps = build_call_filesystem_deps(
        &declaration,
        port_ref,
        CallFilesystemDepsOverrides {
            members: Some(BTreeMap::new()),
        },
    );
    let default_params = build_filesystem_consumer_contract_params(Default::default());
    let default_payload = build_filesystem_consumer_contract_payload(Default::default());
    let default_plan = build_filesystem_stage_plan_params(Default::default());
    let custody_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        ..Default::default()
    });

    // Act
    let unregistered = poll_ready(run_filesystem_consumer_contract(
        &empty_deps,
        default_params,
        default_payload.clone(),
    ));
    let zero_samples = poll_ready(run_filesystem_consumer_contract(
        &deps,
        build_filesystem_consumer_contract_params(FilesystemConsumerContractParamsOverrides {
            sample_case_count: Some(0),
            ..Default::default()
        }),
        default_payload.clone(),
    ));
    let over_samples = poll_ready(run_filesystem_consumer_contract(
        &deps,
        build_filesystem_consumer_contract_params(FilesystemConsumerContractParamsOverrides {
            sample_case_count: Some(MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES + 1),
            ..Default::default()
        }),
        default_payload,
    ));
    let empty_plans = poll_ready(run_filesystem_consumer_contract(
        &deps,
        default_params,
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(Vec::new()),
        }),
    ));
    let over_plans = poll_ready(run_filesystem_consumer_contract(
        &deps,
        default_params,
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![default_plan; MAX_FILESYSTEM_CONTRACT_STAGE_PLANS + 1]),
        }),
    ));
    let unadmitted_plan = poll_ready(run_filesystem_consumer_contract(
        &deps,
        default_params,
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![custody_plan]),
        }),
    ));

    // Assert
    assert_eq!(
        unregistered,
        Err(FilesystemConsumerContractError::UnregisteredMember {
            identifier: FilesystemIdentifier::Os,
        })
    );
    assert_eq!(
        zero_samples,
        Err(
            FilesystemConsumerContractError::SampleCaseCountOutOfBounds {
                actual_count: 0,
                min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
            }
        )
    );
    assert_eq!(
        over_samples,
        Err(
            FilesystemConsumerContractError::SampleCaseCountOutOfBounds {
                actual_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES + 1,
                min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
            }
        )
    );
    assert_eq!(
        empty_plans,
        Err(FilesystemConsumerContractError::EmptyAdmittedStagePlans)
    );
    assert_eq!(
        over_plans,
        Err(
            FilesystemConsumerContractError::StagePlanCountExceedsMaximum {
                actual_count: MAX_FILESYSTEM_CONTRACT_STAGE_PLANS + 1,
                max_count: MAX_FILESYSTEM_CONTRACT_STAGE_PLANS,
            }
        )
    );
    assert_eq!(
        unadmitted_plan,
        Err(
            FilesystemConsumerContractError::PlanNotAdmittedByDeclaration {
                plan_params: custody_plan,
                refusal: FilesystemCompositionRefusal::HolderScopeMismatch {
                    declared_scope: FilesystemHolderScope::ConfigurationStore,
                    requested_scope: FilesystemHolderScope::CustodyKeyringStore,
                },
            }
        )
    );
} // consumer_contract_refuses_invalid_preconditions_and_unadmitted_plans

/// Covers: SI-05@v3, PR-04@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-AT-BOUND-REJECTED@v2, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-DESCRIPTOR-OR-OUTSIDE-BOUND-VIOLATION
/// Contract: run_filesystem_consumer_contract surfaces AcceptedInputRejected when an accepted or at-bound input fails, UnacceptedDescriptorAdmitted when direct IFilesystemPort::invoke admits an unaccepted closed descriptor, WrongFailureDisposition when a refusal returns non-ValueRefusal, and MissingSingleUseRecovery when unconsumed wrappers are dropped.
/// Arrange: MockFilesystemPort instances configured in PropagateSyntheticMemberFailure, AdmitUnacceptedOrOutsideBound, and DropRecoveryOrWrongDisposition (both without and with a SingleUseWrapper stage plan).
/// Act: execute run_filesystem_consumer_contract against all four defective port configurations.
/// Assert: returns AcceptedInputRejected, UnacceptedDescriptorAdmitted, WrongFailureDisposition, and MissingSingleUseRecovery respectively.
#[test]
fn consumer_contract_catches_rejected_accepted_inputs_unaccepted_admissions_and_recovery_defects() {
    // Arrange
    let base_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        max_payload_bytes: Some(256),
        ..Default::default()
    });
    let base_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(base_write)),
                ..Default::default()
            },
        )),
        max_io_bytes: Some(256),
        ..Default::default()
    });
    let base_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([base_write])),
        max_supported_io_bytes: Some(1_024),
        max_supported_deadline_millis: Some(10_000),
        ..Default::default()
    });
    let params =
        build_filesystem_consumer_contract_params(FilesystemConsumerContractParamsOverrides {
            sample_case_count: Some(2),
            ..Default::default()
        });
    let base_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![base_plan]),
        });

    let fail_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(base_decl.clone()),
        mode: Some(MockFilesystemPortMode::PropagateSyntheticMemberFailure),
        ..Default::default()
    });
    let fail_ref: SharedFilesystemPortRef<'_> = &fail_port;
    let fail_deps = build_call_filesystem_deps(&base_decl, fail_ref, Default::default());

    let lax_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(base_decl.clone()),
        mode: Some(MockFilesystemPortMode::AdmitUnacceptedOrOutsideBound),
        ..Default::default()
    });
    let lax_ref: SharedFilesystemPortRef<'_> = &lax_port;
    let lax_deps = build_call_filesystem_deps(&base_decl, lax_ref, Default::default());

    let wrong_disp_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(base_decl.clone()),
        mode: Some(MockFilesystemPortMode::DropRecoveryOrWrongDisposition),
        ..Default::default()
    });
    let wrong_disp_ref: SharedFilesystemPortRef<'_> = &wrong_disp_port;
    let wrong_disp_deps =
        build_call_filesystem_deps(&base_decl, wrong_disp_ref, Default::default());

    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let su_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        optional_single_use_input: Some(Some(su_form)),
        max_payload_bytes: Some(256),
        ..Default::default()
    });
    let su_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(su_write)),
                single_use_input_form: Some(Some(su_form)),
                ..Default::default()
            },
        )),
        max_io_bytes: Some(256),
        ..Default::default()
    });
    let su_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([su_write])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        max_supported_io_bytes: Some(1_024),
        max_supported_deadline_millis: Some(10_000),
        ..Default::default()
    });
    let drop_rec_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(su_decl.clone()),
        mode: Some(MockFilesystemPortMode::DropRecoveryOrWrongDisposition),
        ..Default::default()
    });
    let drop_rec_ref: SharedFilesystemPortRef<'_> = &drop_rec_port;
    let drop_rec_deps = build_call_filesystem_deps(&su_decl, drop_rec_ref, Default::default());
    let su_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![su_plan]),
        });
    let expected_synthetic = build_synthetic_filesystem_member_error(Default::default());
    let mut first_cid = [0x51_u8; 32];
    first_cid[0] = 0x50_u8;
    let mut first_sid = [0x3C_u8; 64];
    first_sid[..32].copy_from_slice(&first_cid);
    first_sid[32..40].copy_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    let first_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some(first_cid),
        stage_identity_digest: Some(first_sid),
        issued_at_unix_millis: Some(1_700_000_000_001),
        ..Default::default()
    });
    let first_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let expected_rejected_accepted = FilesystemConsumerContractError::AcceptedInputRejected {
        check_kind: FilesystemContractCheckKind::StagePlanAdmission,
        plan_params: base_plan,
        error: Box::new(build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::PreEffectFailure),
            stage_context: Some(build_filesystem_stage_error_context(
                FilesystemStageErrorContextOverrides {
                    holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                    operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                    optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                    optional_idempotency_key: Some(Some(first_key)),
                    optional_fencing_token: Some(Some(first_token)),
                    ..Default::default()
                },
            )),
            cause: Some(FilesystemErrorCause::MemberSource(Box::new(
                expected_synthetic.clone(),
            ))),
            optional_recovered_inputs: Some(None),
        })),
    };

    // Act
    let rejected_accepted = poll_ready(run_filesystem_consumer_contract(
        &fail_deps,
        params,
        base_payload.clone(),
    ));
    let admitted_unaccepted = poll_ready(run_filesystem_consumer_contract(
        &lax_deps,
        params,
        base_payload.clone(),
    ));
    let wrong_disposition = poll_ready(run_filesystem_consumer_contract(
        &wrong_disp_deps,
        params,
        base_payload,
    ));
    let missing_recovery = poll_ready(run_filesystem_consumer_contract(
        &drop_rec_deps,
        params,
        su_payload,
    ));

    // Assert
    let actual_rejected =
        rejected_accepted.expect_err("failing port must reject accepted consumer sample");
    assert_eq!(actual_rejected, expected_rejected_accepted);
    if let FilesystemConsumerContractError::AcceptedInputRejected { ref error, .. } =
        actual_rejected
    {
        assert_eq!(
            error.downcast_member_source_ref::<SyntheticFilesystemMemberError>(),
            Some(&expected_synthetic)
        );
    }
    assert_eq!(
        admitted_unaccepted,
        Err(
            FilesystemConsumerContractError::UnacceptedDescriptorAdmitted {
                check_kind: FilesystemContractCheckKind::UnacceptedDescriptorRefusal,
                plan_params: base_plan,
            }
        )
    );
    assert_eq!(
        wrong_disposition,
        Err(FilesystemConsumerContractError::WrongFailureDisposition {
            check_kind: FilesystemContractCheckKind::UnacceptedDescriptorRefusal,
            expected: FilesystemDisposition::ValueRefusal,
            actual: FilesystemDisposition::PreEffectFailure,
        })
    );
    assert_eq!(
        missing_recovery,
        Err(FilesystemConsumerContractError::MissingSingleUseRecovery {
            check_kind: FilesystemContractCheckKind::SingleUseInputMoveRecovery,
            plan_params: su_plan,
        })
    );
} // consumer_contract_catches_rejected_accepted_inputs_unaccepted_admissions_and_recovery_defects

/// Covers: SI-05@v3, PR-04@v3, BRANCH-CONSUMER-CONTRACT-MALFORMED-PRODUCT-OR-VALUE-RECOVERY-VIOLATION, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-CONFORMANT@v2
/// Contract: run_filesystem_consumer_contract surfaces MalformedEncodingAdmitted when direct IFilesystemPort::invoke skips receipt-decoder or cross-slot value checks, and returns Ok(FilesystemConsumerContractSuccessReturn) when all accepted combinations, unaccepted descriptors, boundary probes, and malformed/mismatched product value refusals pass across call_filesystem and IFilesystemPort::invoke.
/// Arrange: IdentityPartitioned + SingleUseDeploymentId ConfigurationStore stage plan and PlaintextCasStore ContentAddressedMerkle stage plan, tested against AdmitMalformedOrMismatchedValue and ConformantEcho MockFilesystemPort instances.
/// Act: execute run_filesystem_consumer_contract against the malformed-admitting port and against conformant identity-partitioned and CAS ports.
/// Assert: malformed-admitting port fails with MalformedEncodingAdmitted, and both conformant ports return Ok with positive verified_accepted_cases, verified_unaccepted_descriptor_refusals, verified_boundary_cases, and verified_malformed_value_refusals.
#[test]
fn consumer_contract_detects_malformed_product_admissions_and_verifies_conformant_ports() {
    // Arrange
    let su_dep_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let id_path = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        optional_deployment_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        max_relative_depth: 3,
    };
    let id_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        optional_single_use_input: Some(Some(su_dep_form)),
        max_payload_bytes: Some(256),
        ..Default::default()
    });
    let id_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(id_path),
                principal_permission_form: Some(id_write.target_permission()),
                atomic_write_form: Some(Some(id_write)),
                single_use_input_form: Some(Some(su_dep_form)),
                merkle_root_form: Some(None),
            },
        )),
        max_io_bytes: Some(256),
        ..Default::default()
    });
    let id_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        admitted_path_forms: Some(BTreeSet::from([id_path])),
        admitted_atomic_write_forms: Some(BTreeSet::from([id_write])),
        admitted_single_use_forms: Some(BTreeSet::from([su_dep_form])),
        max_supported_io_bytes: Some(1_024),
        max_supported_deadline_millis: Some(10_000),
        ..Default::default()
    });
    let params =
        build_filesystem_consumer_contract_params(FilesystemConsumerContractParamsOverrides {
            sample_case_count: Some(2),
            ..Default::default()
        });
    let id_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![id_plan]),
        });

    let bad_val_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(id_decl.clone()),
        mode: Some(MockFilesystemPortMode::AdmitMalformedOrMismatchedValue),
        ..Default::default()
    });
    let bad_val_ref: SharedFilesystemPortRef<'_> = &bad_val_port;
    let bad_val_deps = build_call_filesystem_deps(&id_decl, bad_val_ref, Default::default());

    let ok_id_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(id_decl.clone()),
        ..Default::default()
    });
    let ok_id_ref: SharedFilesystemPortRef<'_> = &ok_id_port;
    let ok_id_deps = build_call_filesystem_deps(&id_decl, ok_id_ref, Default::default());

    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cas_path = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let cas_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        required_merkle_root_form: Some(Some(merkle_form)),
        max_payload_bytes: Some(256),
        ..Default::default()
    });
    let resumable = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        crash_repetition_policy: Some(FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence),
        ..Default::default()
    });
    let cas_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(cas_path),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(Some(cas_write)),
                single_use_input_form: Some(None),
                merkle_root_form: Some(Some(merkle_form)),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
        max_io_bytes: Some(256),
        ..Default::default()
    });
    let cas_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        admitted_path_forms: Some(BTreeSet::from([cas_path])),
        admitted_atomic_write_forms: Some(BTreeSet::from([cas_write])),
        admitted_finality_declarations: Some(BTreeSet::from([resumable])),
        max_supported_io_bytes: Some(1_024),
        max_supported_deadline_millis: Some(10_000),
        ..Default::default()
    });
    let cas_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(cas_decl.clone()),
        ..Default::default()
    });
    let cas_ref: SharedFilesystemPortRef<'_> = &cas_port;
    let cas_deps = build_call_filesystem_deps(&cas_decl, cas_ref, Default::default());
    let cas_payload =
        build_filesystem_consumer_contract_payload(FilesystemConsumerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![cas_plan]),
        });

    // Act
    let malformed_admitted = poll_ready(run_filesystem_consumer_contract(
        &bad_val_deps,
        params,
        id_payload.clone(),
    ));
    let id_summary = poll_ready(run_filesystem_consumer_contract(
        &ok_id_deps,
        params,
        id_payload,
    ))
    .expect("conformant IdentityPartitioned port must pass consumer contract");
    let cas_summary = poll_ready(run_filesystem_consumer_contract(
        &cas_deps,
        params,
        cas_payload,
    ))
    .expect("conformant PlaintextCasStore port must pass consumer contract");

    // Assert
    assert_eq!(
        malformed_admitted,
        Err(FilesystemConsumerContractError::MalformedEncodingAdmitted {
            check_kind: FilesystemContractCheckKind::MalformedProductValueRefusal,
            plan_params: id_plan,
        })
    );
    assert!(id_summary.verified_accepted_cases > 0);
    assert!(id_summary.verified_unaccepted_descriptor_refusals > 0);
    assert!(id_summary.verified_boundary_cases > 0);
    assert!(id_summary.verified_malformed_value_refusals > 0);
    assert!(cas_summary.verified_accepted_cases > 0);
    assert!(cas_summary.verified_unaccepted_descriptor_refusals > 0);
    assert!(cas_summary.verified_boundary_cases > 0);
    assert!(cas_summary.verified_malformed_value_refusals > 0);
} // consumer_contract_detects_malformed_product_admissions_and_verifies_conformant_ports
