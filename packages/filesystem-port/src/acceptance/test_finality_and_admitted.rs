//! Unit tests for [`super::accept_filesystem_stage`] finality admission, nested compensable saga-leg refusal, crash-repetition admission, and `PlaintextCasStore` `CtMerkle512_4kV1` admitted-stage output projection.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, ContentShardingLayout,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemInputSlot, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};

use super::{
    AcceptFilesystemStageParamsOverrides, AcceptFilesystemStagePayloadOverrides,
    FilesystemCompositionRefusal, accept_filesystem_stage, build_accept_filesystem_stage_deps,
    build_accept_filesystem_stage_params, build_accept_filesystem_stage_payload,
};

/// Covers: PR-04, BRANCH-ACCEPT-FINALITY-NOT-ADMITTED
/// Contract: when plan_params.effect_declaration() is Irreversible(finality) absent from declaration.admitted_finality_declarations(), accept_filesystem_stage returns Err(FinalityNotAdmitted).
/// Arrange: ConfigurationStore declaration admitting only Resumable finality, paired with default Compensable AtomicTempThenRenameWrite stage plan.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(FinalityNotAdmitted { finality }) carrying the unadmitted Compensable finality declaration.
#[test]
fn accept_filesystem_stage_refuses_finality_not_admitted() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let resumable_only =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            ..Default::default()
        });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_finality_declarations: Some(BTreeSet::from([resumable_only])),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(Default::default());
    let expected_finality = build_filesystem_finality_declaration(Default::default());
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(Default::default());

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::FinalityNotAdmitted {
            finality: expected_finality,
        })
    );
} // accept_filesystem_stage_refuses_finality_not_admitted

/// Covers: PR-04, BRANCH-ACCEPT-NESTED-COMPENSABLE-ON-SAGA-LEG-REFUSED
/// Contract: FinalizeProvisionalWrite and CompensateProvisionalWrite stages carrying Compensable finality return Err(NestedCompensableFinalityOnSagaLeg).
/// Arrange: default ConfigurationStore declaration admitting Compensable finality and two saga-leg stage plans declaring Compensable finality.
/// Act: evaluate accept_filesystem_stage on FinalizeProvisionalWrite and CompensateProvisionalWrite.
/// Assert: both return Err(NestedCompensableFinalityOnSagaLeg { operation_kind }).
#[test]
fn accept_filesystem_stage_refuses_nested_compensable_finality_on_saga_legs() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let compensable = FilesystemEffectDeclaration::Irreversible(
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            ..Default::default()
        }),
    );

    // Act & Assert
    for operation_kind in [
        FilesystemOperationKind::FinalizeProvisionalWrite,
        FilesystemOperationKind::CompensateProvisionalWrite,
    ] {
        let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            operation_kind: Some(operation_kind),
            effect_declaration: Some(compensable),
            ..Default::default()
        });
        let params = build_accept_filesystem_stage_params(
            &declaration,
            AcceptFilesystemStageParamsOverrides {
                plan_params: Some(stage_plan),
            },
        );
        let payload =
            build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
                atomic_write_form: Some(None),
                ..Default::default()
            });
        // Act
        let result = accept_filesystem_stage(&deps, params, payload);
        // Assert
        assert_eq!(
            result,
            Err(
                FilesystemCompositionRefusal::NestedCompensableFinalityOnSagaLeg { operation_kind }
            )
        );
    }
} // accept_filesystem_stage_refuses_nested_compensable_finality_on_saga_legs

/// Covers: PR-04, BRANCH-ACCEPT-CRASH-REPETITION-NOT-ADMITTED
/// Contract: IdempotentTargetConvergence crash-repetition policy with plan_params.admits_crash_repetition() == false returns Err(CrashRepetitionNotAdmitted).
/// Arrange: ConfigurationStore declaration and EnsureScopedDirectory stage plan carrying Resumable IdempotentTargetConvergence finality with admits_crash_repetition set to false.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(CrashRepetitionNotAdmitted { operation_kind: EnsureScopedDirectory, policy: IdempotentTargetConvergence }).
#[test]
fn accept_filesystem_stage_refuses_unadmitted_crash_repetition_policy() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let convergence_finality =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            ),
            ..Default::default()
        });
    let root_path = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        includes_same_volume_staging_dir: true,
    };
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(
            convergence_finality,
        )),
        admits_crash_repetition: Some(false),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        target_path_form: Some(root_path),
        principal_permission_form: Some(PrincipalPermissionFormDescriptor::DirectoryExclusive),
        atomic_write_form: Some(None),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::CrashRepetitionNotAdmitted {
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        })
    );
} // accept_filesystem_stage_refuses_unadmitted_crash_repetition_policy

/// Covers: SI-05, PR-04, BRANCH-ACCEPT-STAGE-ADMITTED
/// Contract: when member declaration, stage plan, postures, finality, crash repetition, and all received slot descriptors agree, accept_filesystem_stage returns Ok(FilesystemOutputFormDescriptor) with slot inheritance provenance.
/// Arrange: PlaintextCasStore declaration and Resumable CreateOrIdempotentMatch AtomicTempThenRenameWrite stage plan verified under CtMerkle512_4kV1 TwoPrefixLevels.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Ok(output) with AtomicTempThenRenameWrite operation, PlaintextCasStore, ContentAddressedMerkle path, ImmutableReadOnlyFile permission, 65_536 max_output_bytes, PlaintextPublic Merkle root form, Resumable effect, None single-use custody inheritance, and TargetPath/PrincipalPermission/AtomicWritePayload/MerkleCommitmentRoot inheritance slots.
#[test]
fn accept_filesystem_stage_admits_plaintext_cas_ct_merkle_atomic_write() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let cas_declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        ..Default::default()
    });
    let expected_merkle_form = MerkleRootForm::PlaintextPublic {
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
        required_merkle_root_form: Some(Some(expected_merkle_form)),
        max_payload_bytes: Some(65_536),
        ..Default::default()
    });
    let resumable_effect = FilesystemEffectDeclaration::Irreversible(
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            ),
            ..Default::default()
        }),
    );
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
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
                merkle_root_form: Some(Some(expected_merkle_form)),
            },
        )),
        effect_declaration: Some(resumable_effect),
        admits_crash_repetition: Some(true),
        max_io_bytes: Some(65_536),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &cas_declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        target_path_form: Some(cas_path),
        principal_permission_form: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        atomic_write_form: Some(Some(cas_write)),
        merkle_root_form: Some(Some(expected_merkle_form)),
        execution_scope_kind: Some(Some(IdempotencyScopeKind::StageExecution)),
        ..Default::default()
    });

    // Act
    let output = accept_filesystem_stage(&deps, params, payload)
        .expect("PlaintextCasStore CtMerkle512_4kV1 atomic write stage is admitted");

    // Assert
    assert_eq!(
        output.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert_eq!(
        output.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(output.committed_path_form(), cas_path);
    assert_eq!(
        output.applied_permission_form(),
        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
    );
    assert_eq!(output.max_output_bytes(), 65_536);
    assert_eq!(
        output.verified_merkle_root_form(),
        Some(expected_merkle_form)
    );
    assert_eq!(output.effect_declaration(), resumable_effect);
    assert_eq!(
        output.path_inherited_from(),
        FilesystemInputSlot::TargetPath
    );
    assert_eq!(
        output.permission_inherited_from(),
        FilesystemInputSlot::PrincipalPermission
    );
    assert_eq!(
        output.payload_bounds_inherited_from(),
        Some(FilesystemInputSlot::AtomicWritePayload)
    );
    assert_eq!(output.single_use_custody_inherited_from(), None);
    assert_eq!(
        output.merkle_root_inherited_from(),
        Some(FilesystemInputSlot::MerkleCommitmentRoot)
    );
} // accept_filesystem_stage_admits_plaintext_cas_ct_merkle_atomic_write
