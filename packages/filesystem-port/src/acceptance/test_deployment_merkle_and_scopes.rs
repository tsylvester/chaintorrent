//! Unit tests for [`super::accept_filesystem_stage`] single-use deployment disagreement, Merkle commitment root mismatch, execution-scope confinement, staging-temp scope agreement, and identity-partitioned custody/saga-leg stage admissions.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclarationOverrides, FilesystemHolderScope,
    FilesystemInputSlot, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_input_slot_forms,
    build_filesystem_stage_plan_params,
};

use super::{
    AcceptFilesystemStageParamsOverrides, AcceptFilesystemStagePayloadOverrides,
    FilesystemCompositionRefusal, accept_filesystem_stage, build_accept_filesystem_stage_deps,
    build_accept_filesystem_stage_params, build_accept_filesystem_stage_payload,
};

/// Covers: SI-05, BRANCH-ACCEPT-SINGLE-USE-DEPLOYMENT-DISAGREEMENT
/// Contract: when deployment_id_form is Some(deployment_form) and single_use_input_form is PublicUnscoped(DeploymentId) disagreeing with deployment_form.single_use_form_descriptor(), accept_filesystem_stage returns Err(SingleUseDeploymentFormDisagreement).
/// Arrange: IdentityPartitioned ConfigurationStore write carrying DeploymentIdFormDescriptor::CanonicalBytes64 alongside a 32-byte PublicUnscoped DeploymentId token (differing from CanonicalBytes64's 65-byte single_use_form_descriptor).
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(SingleUseDeploymentFormDisagreement { deployment_form: CanonicalBytes64, single_use_form }).
#[test]
fn accept_filesystem_stage_refuses_single_use_deployment_form_disagreement() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let deployment_form = DeploymentIdFormDescriptor::CanonicalBytes64;
    let disagreeing_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: 32,
    };
    let partitioned_path = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        optional_deployment_form: Some(deployment_form),
        max_relative_depth: 3,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        optional_single_use_input: Some(Some(disagreeing_single_use)),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_path_forms: Some(BTreeSet::from([partitioned_path])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([disagreeing_single_use])),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(partitioned_path),
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(disagreeing_single_use)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        target_path_form: Some(partitioned_path),
        atomic_write_form: Some(Some(write_form)),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement {
                deployment_form,
                single_use_form: disagreeing_single_use,
            }
        )
    );
} // accept_filesystem_stage_refuses_single_use_deployment_form_disagreement

/// Covers: PR-04, BRANCH-ACCEPT-MERKLE-ROOT-FORM-MISMATCH
/// Contract: when payload.merkle_root_form differs from expected_input_forms().merkle_root_form(), accept_filesystem_stage returns Err(MerkleRootFormMismatch).
/// Arrange: PlaintextCasStore stage plan expecting PlaintextPublic(FieldFrame) and payload carrying PlaintextAbsent(FieldFrame).
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(MerkleRootFormMismatch { expected: Some(PlaintextPublic), received: Some(PlaintextAbsent) }).
#[test]
fn accept_filesystem_stage_refuses_merkle_root_form_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let cas_declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(&cas_declaration, Default::default());
    let expected_merkle = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let received_merkle = MerkleRootForm::PlaintextAbsent {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cas_slots = params.plan_params.expected_input_forms();
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        target_path_form: Some(cas_slots.target_path_form()),
        principal_permission_form: Some(cas_slots.principal_permission_form()),
        atomic_write_form: Some(cas_slots.atomic_write_form()),
        merkle_root_form: Some(Some(received_merkle)),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::MerkleRootFormMismatch {
            expected: Some(expected_merkle),
            received: Some(received_merkle),
        })
    );
} // accept_filesystem_stage_refuses_merkle_root_form_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID
/// Contract: SagaRun is refused on all filesystem operations, FinalizeProvisionalWrite refuses scopes other than SagaFinalizer, CompensateProvisionalWrite refuses scopes other than SagaCompensation, and primary stage operations refuse SagaFinalizer and SagaCompensation.
/// Arrange: default ConfigurationStore declaration and a nine-case table covering disallowed (FilesystemOperationKind, IdempotencyScopeKind) combinations.
/// Act: evaluate accept_filesystem_stage for each disallowed execution scope.
/// Assert: each case returns Err(InvalidExecutionScopeForOperation { operation_kind, execution_scope }).
#[test]
fn accept_filesystem_stage_refuses_invalid_execution_scope_for_operation() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let declaration = build_filesystem_declaration(Default::default());
    let cases = [
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: AtomicTempThenRenameWrite + SagaRun",
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            IdempotencyScopeKind::SagaRun,
        ),
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: AtomicTempThenRenameWrite + SagaFinalizer",
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            IdempotencyScopeKind::SagaFinalizer,
        ),
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: ReadCommittedEntry + SagaCompensation",
            FilesystemOperationKind::ReadCommittedEntry,
            IdempotencyScopeKind::SagaCompensation,
        ),
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: FinalizeProvisionalWrite + StageExecution",
            FilesystemOperationKind::FinalizeProvisionalWrite,
            IdempotencyScopeKind::StageExecution,
        ),
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: FinalizeProvisionalWrite + InnerFamilyCall",
            FilesystemOperationKind::FinalizeProvisionalWrite,
            IdempotencyScopeKind::InnerFamilyCall,
        ),
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: FinalizeProvisionalWrite + SagaCompensation",
            FilesystemOperationKind::FinalizeProvisionalWrite,
            IdempotencyScopeKind::SagaCompensation,
        ),
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: CompensateProvisionalWrite + StageExecution",
            FilesystemOperationKind::CompensateProvisionalWrite,
            IdempotencyScopeKind::StageExecution,
        ),
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: CompensateProvisionalWrite + InnerFamilyCall",
            FilesystemOperationKind::CompensateProvisionalWrite,
            IdempotencyScopeKind::InnerFamilyCall,
        ),
        (
            "BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID: CompensateProvisionalWrite + SagaFinalizer",
            FilesystemOperationKind::CompensateProvisionalWrite,
            IdempotencyScopeKind::SagaFinalizer,
        ),
    ];

    // Act & Assert
    for (label, operation_kind, execution_scope) in cases {
        let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            operation_kind: Some(operation_kind),
            ..Default::default()
        });
        let slots = stage_plan.expected_input_forms();
        let params = build_accept_filesystem_stage_params(
            &declaration,
            AcceptFilesystemStageParamsOverrides {
                plan_params: Some(stage_plan),
            },
        );
        let payload =
            build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
                target_path_form: Some(slots.target_path_form()),
                principal_permission_form: Some(slots.principal_permission_form()),
                atomic_write_form: Some(slots.atomic_write_form()),
                execution_scope_kind: Some(Some(execution_scope)),
                ..Default::default()
            });
        // Act
        let result = accept_filesystem_stage(&deps, params, payload);
        // Assert
        assert_eq!(
            result,
            Err(
                FilesystemCompositionRefusal::InvalidExecutionScopeForOperation {
                    operation_kind,
                    execution_scope,
                }
            ),
            "{label}"
        );
    }
} // accept_filesystem_stage_refuses_invalid_execution_scope_for_operation

/// Covers: SI-05, BRANCH-ACCEPT-STAGING-TEMP-SCOPE-MISMATCH
/// Contract: when execution_scope_kind is valid for operation_kind and target_path_form is SameVolumeStagingTemp { scope_kind: path_scope, .. } with path_scope != execution_scope, accept_filesystem_stage returns Err(StagingTempScopeMismatch).
/// Arrange: RemoveScopedEntry stage over SameVolumeStagingTemp(StageExecution) evaluated under InnerFamilyCall execution_scope_kind.
/// Act: evaluate accept_filesystem_stage.
/// Assert: returns Err(StagingTempScopeMismatch { path_scope: StageExecution, execution_scope: InnerFamilyCall }).
#[test]
fn accept_filesystem_stage_refuses_staging_temp_scope_mismatch() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let staging_path = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        scope_kind: IdempotencyScopeKind::StageExecution,
    };
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_path_forms: Some(BTreeSet::from([staging_path])),
        ..Default::default()
    });
    let stage_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(staging_path),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(None),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(stage_plan),
        },
    );
    let payload = build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
        target_path_form: Some(staging_path),
        principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
        atomic_write_form: Some(None),
        execution_scope_kind: Some(Some(IdempotencyScopeKind::InnerFamilyCall)),
        ..Default::default()
    });

    // Act
    let result = accept_filesystem_stage(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(FilesystemCompositionRefusal::StagingTempScopeMismatch {
            path_scope: IdempotencyScopeKind::StageExecution,
            execution_scope: IdempotencyScopeKind::InnerFamilyCall,
        })
    );
} // accept_filesystem_stage_refuses_staging_temp_scope_mismatch

/// Covers: SI-05, BRANCH-ACCEPT-STAGE-ADMITTED
/// Contract: IdentityPartitioned CustodyKeyringStore custody-secret write with aligned SingleUseDeploymentId and StageExecution scope, plus FinalizeProvisionalWrite under SagaFinalizer and CompensateProvisionalWrite under SagaCompensation, are admitted.
/// Arrange: CustodyKeyringStore declaration admitting IdentityPartitioned(ProtocolBytes64, CanonicalBytes64), CustodyProtectedSecret(IdentitySigningKey), and CanonicalBytes64.single_use_form_descriptor().
/// Act: evaluate accept_filesystem_stage on the custody write stage, FinalizeProvisionalWrite leg, and CompensateProvisionalWrite leg.
/// Assert: write stage projects the IdentityPartitioned committed path form and SingleUseToken inheritance provenance, and the finalizer and compensation saga legs return FinalizeProvisionalWrite and CompensateProvisionalWrite output descriptors.
#[test]
fn accept_filesystem_stage_admits_identity_partitioned_custody_secret_single_use_and_saga_legs() {
    // Arrange
    let deps = build_accept_filesystem_stage_deps(Default::default());
    let deployment_form = DeploymentIdFormDescriptor::CanonicalBytes64;
    let single_use_form = deployment_form.single_use_form_descriptor();
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 64,
    };
    let partitioned_path = FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        optional_deployment_form: Some(deployment_form),
        max_relative_depth: 3,
    };
    let finalizer_temp = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        scope_kind: IdempotencyScopeKind::SagaFinalizer,
    };
    let compensation_temp = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
        holder_scope: FilesystemHolderScope::CustodyKeyringStore,
        scope_kind: IdempotencyScopeKind::SagaCompensation,
    };
    let custody_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret { secret_form }),
        optional_single_use_input: Some(Some(single_use_form)),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        admitted_path_forms: Some(BTreeSet::from([
            partitioned_path,
            finalizer_temp,
            compensation_temp,
        ])),
        admitted_atomic_write_forms: Some(BTreeSet::from([custody_write])),
        admitted_single_use_forms: Some(BTreeSet::from([single_use_form])),
        ..Default::default()
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(partitioned_path),
                atomic_write_form: Some(Some(custody_write)),
                single_use_input_form: Some(Some(single_use_form)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let write_params = build_accept_filesystem_stage_params(
        &declaration,
        AcceptFilesystemStageParamsOverrides {
            plan_params: Some(write_plan),
        },
    );
    let write_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            target_path_form: Some(partitioned_path),
            atomic_write_form: Some(Some(custody_write)),
            execution_scope_kind: Some(Some(IdempotencyScopeKind::StageExecution)),
            ..Default::default()
        });

    let finalizer_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::FinalizeProvisionalWrite),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(finalizer_temp),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(None),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let finalizer_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            target_path_form: Some(finalizer_temp),
            principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
            atomic_write_form: Some(None),
            execution_scope_kind: Some(Some(IdempotencyScopeKind::SagaFinalizer)),
            ..Default::default()
        });

    let compensation_plan =
        build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
            operation_kind: Some(FilesystemOperationKind::CompensateProvisionalWrite),
            expected_input_forms: Some(build_filesystem_input_slot_forms(
                FilesystemInputSlotFormsOverrides {
                    target_path_form: Some(compensation_temp),
                    principal_permission_form: Some(
                        PrincipalPermissionFormDescriptor::FileReadWrite,
                    ),
                    atomic_write_form: Some(None),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let compensation_payload =
        build_accept_filesystem_stage_payload(AcceptFilesystemStagePayloadOverrides {
            target_path_form: Some(compensation_temp),
            principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
            atomic_write_form: Some(None),
            execution_scope_kind: Some(Some(IdempotencyScopeKind::SagaCompensation)),
            ..Default::default()
        });

    // Act
    let write_output = accept_filesystem_stage(&deps, write_params, write_payload)
        .expect("identity-partitioned custody secret write is admitted");
    let finalizer_output = accept_filesystem_stage(
        &deps,
        build_accept_filesystem_stage_params(
            &declaration,
            AcceptFilesystemStageParamsOverrides {
                plan_params: Some(finalizer_plan),
            },
        ),
        finalizer_payload,
    )
    .expect("SagaFinalizer FinalizeProvisionalWrite leg is admitted");
    let compensation_output = accept_filesystem_stage(
        &deps,
        build_accept_filesystem_stage_params(
            &declaration,
            AcceptFilesystemStageParamsOverrides {
                plan_params: Some(compensation_plan),
            },
        ),
        compensation_payload,
    )
    .expect("SagaCompensation CompensateProvisionalWrite leg is admitted");

    // Assert
    assert_eq!(write_output.committed_path_form(), partitioned_path);
    assert_eq!(
        write_output.single_use_custody_inherited_from(),
        Some(FilesystemInputSlot::SingleUseToken)
    );
    assert_eq!(
        finalizer_output.operation_kind(),
        FilesystemOperationKind::FinalizeProvisionalWrite
    );
    assert_eq!(
        compensation_output.operation_kind(),
        FilesystemOperationKind::CompensateProvisionalWrite
    );
} // accept_filesystem_stage_admits_identity_partitioned_custody_secret_single_use_and_saga_legs
