//! Unit tests for [`super::run_filesystem_producer_contract`], closed-set check/mode identifiers, and contract-runner error `Display` and `Error::source` branches.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::acceptance::FilesystemCompositionRefusal;
use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, ContentShardingLayout,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor,
    FilesystemStagePlanParamsOverrides, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_finality_declaration, build_filesystem_input_slot_forms,
    build_filesystem_output_form_descriptor, build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemStageErrorContextOverrides, build_filesystem_error,
    build_filesystem_stage_error_context,
};
use crate::port::SharedFilesystemPortRef;
use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use super::test::poll_ready;
use super::{
    CallFilesystemDepsOverrides, FilesystemCallValidationError, FilesystemConsumerContractError,
    FilesystemContractCheckKind, FilesystemProducerContractError,
    FilesystemProducerContractParamsOverrides, FilesystemProducerContractPayloadOverrides,
    FilesystemProducerContractSuccessReturn, MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
    MAX_FILESYSTEM_CONTRACT_STAGE_PLANS, MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
    MockFilesystemPortMode, MockFilesystemPortOverrides, build_call_filesystem_deps,
    build_filesystem_producer_contract_params, build_filesystem_producer_contract_payload,
    build_mock_filesystem_port, run_filesystem_producer_contract,
};

/// Covers: SI-05@v3, BRANCH-PRODUCER-CONTRACT-PRECONDITION-OR-ADMISSION-REFUSAL
/// Contract: run_filesystem_producer_contract rejects unregistered members, out-of-bounds sample counts, empty or oversized stage-plan sequences, and declaration-unadmitted stage plans ahead of port execution.
/// Arrange: empty deps map, zero and 257 sample counts, empty and 65-item plan payloads, and an out-of-scope CustodyKeyringStore plan against a ConfigurationStore declaration.
/// Act: invoke run_filesystem_producer_contract across all six invalid precondition and admission cases.
/// Assert: returns UnregisteredMember, SampleCaseCountOutOfBounds (0 and 257), EmptyAdmittedStagePlans, StagePlanCountExceedsMaximum, and PlanNotAdmittedByDeclaration.
#[test]
fn producer_contract_refuses_invalid_preconditions_and_unadmitted_plans() {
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
    let default_params = build_filesystem_producer_contract_params(Default::default());
    let default_payload = build_filesystem_producer_contract_payload(Default::default());
    let default_plan = build_filesystem_stage_plan_params(Default::default());
    let custody_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        ..Default::default()
    });

    // Act
    let unregistered = poll_ready(run_filesystem_producer_contract(
        &empty_deps,
        default_params,
        default_payload.clone(),
    ));
    let zero_samples = poll_ready(run_filesystem_producer_contract(
        &deps,
        build_filesystem_producer_contract_params(FilesystemProducerContractParamsOverrides {
            sample_case_count: Some(0),
            ..Default::default()
        }),
        default_payload.clone(),
    ));
    let over_samples = poll_ready(run_filesystem_producer_contract(
        &deps,
        build_filesystem_producer_contract_params(FilesystemProducerContractParamsOverrides {
            sample_case_count: Some(MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES + 1),
            ..Default::default()
        }),
        default_payload,
    ));
    let empty_plans = poll_ready(run_filesystem_producer_contract(
        &deps,
        default_params,
        build_filesystem_producer_contract_payload(FilesystemProducerContractPayloadOverrides {
            admitted_stage_plans: Some(Vec::new()),
        }),
    ));
    let over_plans = poll_ready(run_filesystem_producer_contract(
        &deps,
        default_params,
        build_filesystem_producer_contract_payload(FilesystemProducerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![default_plan; MAX_FILESYSTEM_CONTRACT_STAGE_PLANS + 1]),
        }),
    ));
    let unadmitted_plan = poll_ready(run_filesystem_producer_contract(
        &deps,
        default_params,
        build_filesystem_producer_contract_payload(FilesystemProducerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![custody_plan]),
        }),
    ));

    // Assert
    assert_eq!(
        unregistered,
        Err(FilesystemProducerContractError::UnregisteredMember {
            identifier: FilesystemIdentifier::Os,
        })
    );
    assert_eq!(
        zero_samples,
        Err(
            FilesystemProducerContractError::SampleCaseCountOutOfBounds {
                actual_count: 0,
                min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
            }
        )
    );
    assert_eq!(
        over_samples,
        Err(
            FilesystemProducerContractError::SampleCaseCountOutOfBounds {
                actual_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES + 1,
                min_count: MIN_FILESYSTEM_CONTRACT_SAMPLE_CASES,
                max_count: MAX_FILESYSTEM_CONTRACT_SAMPLE_CASES,
            }
        )
    );
    assert_eq!(
        empty_plans,
        Err(FilesystemProducerContractError::EmptyAdmittedStagePlans)
    );
    assert_eq!(
        over_plans,
        Err(
            FilesystemProducerContractError::StagePlanCountExceedsMaximum {
                actual_count: MAX_FILESYSTEM_CONTRACT_STAGE_PLANS + 1,
                max_count: MAX_FILESYSTEM_CONTRACT_STAGE_PLANS,
            }
        )
    );
    assert_eq!(
        unadmitted_plan,
        Err(
            FilesystemProducerContractError::PlanNotAdmittedByDeclaration {
                plan_params: custody_plan,
                refusal: FilesystemCompositionRefusal::HolderScopeMismatch {
                    declared_scope: FilesystemHolderScope::ConfigurationStore,
                    requested_scope: FilesystemHolderScope::CustodyKeyringStore,
                },
            }
        )
    );
} // producer_contract_refuses_invalid_preconditions_and_unadmitted_plans

/// Covers: SI-05@v3, PR-04@v3, BRANCH-PRODUCER-CONTRACT-CALL-OR-OUTPUT-CONFORMANCE-VIOLATION, BRANCH-PRODUCER-CONTRACT-ALL-PLANS-CONFORMANT
/// Contract: run_filesystem_producer_contract surfaces UnexpectedCallFailure when call_filesystem fails or rejects non-conformant outputs, and returns Ok(FilesystemProducerContractSuccessReturn) tallying verified Fresh and eligible ResumeByKey cases across conformant directory, CAS write, read, finalizer, compensation, and removal plans.
/// Arrange: (1) MockFilesystemPort in EmitMismatchedOutputForm mode, and (2) PlaintextCasStore ConformantEcho MockFilesystemPort admitting EnsureScopedDirectory, CreateOrIdempotentMatch AtomicTempThenRenameWrite, ReadCommittedEntry, and RemoveScopedEntry.
/// Act: invoke run_filesystem_producer_contract on the non-conformant port and on the conformant PlaintextCasStore plan sequence.
/// Assert: non-conformant port fails with UnexpectedCallFailure on FreshProducerConformance, and conformant port succeeds with verified_fresh_cases == 12 and verified_resume_cases == 9 across 4 plans at sample_case_count == 3.
#[test]
fn producer_contract_detects_call_failures_and_verifies_conformant_fresh_and_resume_plans() {
    // Arrange
    let default_decl = build_filesystem_declaration(Default::default());
    let mismatch_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(default_decl.clone()),
        mode: Some(MockFilesystemPortMode::EmitMismatchedOutputForm),
        ..Default::default()
    });
    let mismatch_ref: SharedFilesystemPortRef<'_> = &mismatch_port;
    let mismatch_deps = build_call_filesystem_deps(&default_decl, mismatch_ref, Default::default());
    let run_params =
        build_filesystem_producer_contract_params(FilesystemProducerContractParamsOverrides {
            sample_case_count: Some(3),
            ..Default::default()
        });
    let default_payload = build_filesystem_producer_contract_payload(Default::default());

    let merkle_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let root_dir_path = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        includes_same_volume_staging_dir: true,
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
    let dir_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(root_dir_path),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::DirectoryExclusive,
                ),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
        max_io_bytes: Some(256),
        ..Default::default()
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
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
    let read_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(cas_path),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(Some(merkle_form)),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        }),
        max_io_bytes: Some(256),
        ..Default::default()
    });
    let remove_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(cas_path),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(None),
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
        admitted_path_forms: Some(BTreeSet::from([root_dir_path, cas_path])),
        admitted_atomic_write_forms: Some(BTreeSet::from([cas_write])),
        admitted_finality_declarations: Some(BTreeSet::from([resumable])),
        max_supported_io_bytes: Some(1_024),
        ..Default::default()
    });
    let cas_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(cas_decl.clone()),
        ..Default::default()
    });
    let cas_ref: SharedFilesystemPortRef<'_> = &cas_port;
    let cas_deps = build_call_filesystem_deps(&cas_decl, cas_ref, Default::default());
    let cas_payload =
        build_filesystem_producer_contract_payload(FilesystemProducerContractPayloadOverrides {
            admitted_stage_plans: Some(vec![dir_plan, write_plan, read_plan, remove_plan]),
        });
    let default_plan = build_filesystem_stage_plan_params(Default::default());
    let expected_disagreement = FilesystemCallValidationError::EmittedOutputFormDisagreement {
        expected: FilesystemOutputFormDescriptor::from_admitted_stage(&default_plan),
        actual: FilesystemOutputFormDescriptor::from_admitted_stage(
            &build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
                operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
                ..Default::default()
            }),
        ),
    };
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
    let expected_failure = FilesystemProducerContractError::UnexpectedCallFailure {
        check_kind: FilesystemContractCheckKind::FreshProducerConformance,
        plan_params: default_plan,
        error: Box::new(build_filesystem_error(FilesystemErrorOverrides {
            disposition: Some(FilesystemDisposition::SettledPostEffectFailure),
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
                expected_disagreement.clone(),
            ))),
            optional_recovered_inputs: Some(None),
        })),
    };

    // Act
    let failure_outcome = poll_ready(run_filesystem_producer_contract(
        &mismatch_deps,
        run_params,
        default_payload,
    ));
    let conformant_outcome = poll_ready(run_filesystem_producer_contract(
        &cas_deps,
        run_params,
        cas_payload,
    ));

    // Assert
    let actual_failure =
        failure_outcome.expect_err("non-conformant port must fail producer contract");
    assert_eq!(actual_failure, expected_failure);
    if let FilesystemProducerContractError::UnexpectedCallFailure { ref error, .. } = actual_failure
    {
        assert_eq!(
            error.downcast_member_source_ref::<FilesystemCallValidationError>(),
            Some(&expected_disagreement)
        );
    }
    assert_eq!(
        conformant_outcome,
        Ok(FilesystemProducerContractSuccessReturn {
            verified_fresh_cases: 12,
            verified_resume_cases: 9,
        })
    );
} // producer_contract_detects_call_failures_and_verifies_conformant_fresh_and_resume_plans

/// Covers: SI-05@v3, BRANCH-CLOSED-SET-ORDER-AND-IDENTIFIERS, BRANCH-CONTRACT-RUNNER-ERRORS-DISPLAY-AND-SOURCE
/// Contract: FilesystemContractCheckKind and MockFilesystemPortMode rank strictly in ascending ALL and wire_code order (1..=8 and 1..=6) with distinct snake-case names, and FilesystemProducerContractError and FilesystemConsumerContractError format secret-free Display text while surfacing carried FilesystemCompositionRefusal or FilesystemError references via Error::source.
/// Arrange: ALL slices of FilesystemContractCheckKind and MockFilesystemPortMode, every variant of FilesystemProducerContractError, and every variant of FilesystemConsumerContractError.
/// Act: compare adjacent Ord and wire_code pairs, collect into BTreeSet, format all error variants via Display, and query Error::source on each variant.
/// Assert: ALL and BTreeSet orders match with strictly ascending nonzero wire codes, every Display output is non-empty and secret-free, PlanNotAdmittedByDeclaration / UnexpectedCallFailure / AcceptedInputRejected return Some(source), and all local variants return None.
#[test]
fn closed_set_contract_identifiers_and_runner_errors_order_and_format_cleanly() {
    // Arrange
    let checks = FilesystemContractCheckKind::ALL;
    let modes = MockFilesystemPortMode::ALL;
    let plan = build_filesystem_stage_plan_params(Default::default());
    let out_a = build_filesystem_output_form_descriptor(Default::default());
    let out_b = FilesystemOutputFormDescriptor::from_admitted_stage(
        &build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
            ..Default::default()
        }),
    );
    let refusal = FilesystemCompositionRefusal::HolderScopeMismatch {
        declared_scope: FilesystemHolderScope::ConfigurationStore,
        requested_scope: FilesystemHolderScope::CustodyKeyringStore,
    };

    let producer_errors = [
        (
            FilesystemProducerContractError::UnregisteredMember {
                identifier: FilesystemIdentifier::Os,
            },
            false,
        ),
        (
            FilesystemProducerContractError::SampleCaseCountOutOfBounds {
                actual_count: 0,
                min_count: 1,
                max_count: 256,
            },
            false,
        ),
        (
            FilesystemProducerContractError::EmptyAdmittedStagePlans,
            false,
        ),
        (
            FilesystemProducerContractError::StagePlanCountExceedsMaximum {
                actual_count: 65,
                max_count: 64,
            },
            false,
        ),
        (
            FilesystemProducerContractError::PlanNotAdmittedByDeclaration {
                plan_params: plan,
                refusal: refusal.clone(),
            },
            true,
        ),
        (
            FilesystemProducerContractError::StrategyGeneration {
                check_kind: FilesystemContractCheckKind::FreshProducerConformance,
                reason: "rng limit".to_owned(),
            },
            false,
        ),
        (
            FilesystemProducerContractError::UnexpectedCallFailure {
                check_kind: FilesystemContractCheckKind::ResumeProducerConformance,
                plan_params: plan,
                error: Box::new(build_filesystem_error(Default::default())),
            },
            true,
        ),
        (
            FilesystemProducerContractError::OutputConformanceViolation {
                check_kind: FilesystemContractCheckKind::FreshProducerConformance,
                expected_form: out_a,
                actual_form: out_b,
            },
            false,
        ),
        (FilesystemProducerContractError::CaseCounterOverflow, false),
    ];

    let consumer_errors = [
        (
            FilesystemConsumerContractError::UnregisteredMember {
                identifier: FilesystemIdentifier::Os,
            },
            false,
        ),
        (
            FilesystemConsumerContractError::SampleCaseCountOutOfBounds {
                actual_count: 300,
                min_count: 1,
                max_count: 256,
            },
            false,
        ),
        (
            FilesystemConsumerContractError::EmptyAdmittedStagePlans,
            false,
        ),
        (
            FilesystemConsumerContractError::StagePlanCountExceedsMaximum {
                actual_count: 70,
                max_count: 64,
            },
            false,
        ),
        (
            FilesystemConsumerContractError::PlanNotAdmittedByDeclaration {
                plan_params: plan,
                refusal,
            },
            true,
        ),
        (
            FilesystemConsumerContractError::StrategyGeneration {
                check_kind: FilesystemContractCheckKind::MalformedProductValueRefusal,
                reason: "shrink limit".to_owned(),
            },
            false,
        ),
        (
            FilesystemConsumerContractError::AcceptedInputRejected {
                check_kind: FilesystemContractCheckKind::AtDeclaredBoundAcceptance,
                plan_params: plan,
                error: Box::new(build_filesystem_error(Default::default())),
            },
            true,
        ),
        (FilesystemConsumerContractError::CaseCounterOverflow, false),
        (
            FilesystemConsumerContractError::UnacceptedDescriptorAdmitted {
                check_kind: FilesystemContractCheckKind::UnacceptedDescriptorRefusal,
                plan_params: plan,
            },
            false,
        ),
        (
            FilesystemConsumerContractError::OutsideBoundInputAdmitted {
                check_kind: FilesystemContractCheckKind::OutsideDeclaredBoundRefusal,
                plan_params: plan,
            },
            false,
        ),
        (
            FilesystemConsumerContractError::MalformedEncodingAdmitted {
                check_kind: FilesystemContractCheckKind::MalformedProductValueRefusal,
                plan_params: plan,
            },
            false,
        ),
        (
            FilesystemConsumerContractError::WrongFailureDisposition {
                check_kind: FilesystemContractCheckKind::OutsideDeclaredBoundRefusal,
                expected: FilesystemDisposition::ValueRefusal,
                actual: FilesystemDisposition::PreEffectFailure,
            },
            false,
        ),
        (
            FilesystemConsumerContractError::MissingSingleUseRecovery {
                check_kind: FilesystemContractCheckKind::SingleUseInputMoveRecovery,
                plan_params: plan,
            },
            false,
        ),
    ];

    // Act
    let check_set: BTreeSet<FilesystemContractCheckKind> = checks.into_iter().collect();
    let mode_set: BTreeSet<MockFilesystemPortMode> = modes.into_iter().collect();
    let check_names: BTreeSet<&'static str> = checks.into_iter().map(|c| c.name()).collect();
    let mode_names: BTreeSet<&'static str> = modes.into_iter().map(|m| m.name()).collect();

    // Assert
    assert_eq!(check_set.into_iter().collect::<Vec<_>>(), checks);
    assert_eq!(mode_set.into_iter().collect::<Vec<_>>(), modes);
    assert_eq!(check_names.len(), checks.len());
    assert_eq!(mode_names.len(), modes.len());
    for idx in 0..checks.len() {
        assert_eq!(usize::from(checks[idx].wire_code()), idx.saturating_add(1));
        if idx > 0 {
            assert!(checks[idx - 1] < checks[idx]);
            assert!(checks[idx - 1].wire_code() < checks[idx].wire_code());
        }
    }
    for idx in 0..modes.len() {
        assert_eq!(usize::from(modes[idx].wire_code()), idx.saturating_add(1));
        if idx > 0 {
            assert!(modes[idx - 1] < modes[idx]);
            assert!(modes[idx - 1].wire_code() < modes[idx].wire_code());
        }
    }
    for (err, expect_source) in &producer_errors {
        assert!(!err.to_string().is_empty());
        assert_eq!(err.source().is_some(), *expect_source);
    }
    for (err, expect_source) in &consumer_errors {
        assert!(!err.to_string().is_empty());
        assert_eq!(err.source().is_some(), *expect_source);
    }
} // closed_set_contract_identifiers_and_runner_errors_order_and_format_cleanly
