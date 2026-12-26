//! Unit tests for [`super::IFilesystemPortContractFixtureController`] on [`super::FilesystemPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides,
    FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemStagePlanParamsOverrides,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_finality_declaration, build_filesystem_input_slot_forms,
    build_filesystem_stage_plan_params, build_staging_temp_key_descriptor,
};
use crate::error::{
    FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemNonEmptyStageRecovery, FilesystemPreCustodyDisposition, FilesystemRecoveredInputs,
    FilesystemStageErrorContext, FilesystemStageErrorContextNewParams,
    FilesystemStageOperationContext, FilesystemStageRecoveredInputsParams,
    FilesystemStageScopeContext,
};
use crate::port::{
    FilesystemEntryKind, FilesystemFreshInputOverrides, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemPortCallParamsOverrides,
    FilesystemPortCallPayloadOverrides, FilesystemTargetPathOverrides, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayloadOverrides, IFilesystemPort,
    ScopedRelativePathOverrides, StagingArtifactRole, build_filesystem_fresh_input,
    build_filesystem_port_call_params, build_filesystem_port_call_payload,
    build_filesystem_target_path, build_filesystem_write_payload, build_scoped_relative_path,
};

use super::test_harness::{assert_pre_custody_member_error, poll_ready};
use super::{
    ContractStagingArtifactObservation, ContractStagingArtifactSeeded, ContractTargetCorrupted,
    CorruptContractTargetParamsOverrides, CorruptContractTargetPayloadOverrides,
    FilesystemContractCorruptionKind, FilesystemPortSubstituteConstructorParamsOverrides,
    IFilesystemPortContractFixtureController, InspectContractStagingArtifactParamsOverrides,
    InspectContractStagingArtifactPayloadOverrides, SeedContractStagingArtifactParamsOverrides,
    SeedContractStagingArtifactPayloadOverrides, SubstituteFilesystemMemberError,
    build_corrupt_contract_target_params, build_corrupt_contract_target_payload,
    build_filesystem_port_substitute, build_inspect_contract_staging_artifact_params,
    build_inspect_contract_staging_artifact_payload, build_seed_contract_staging_artifact_params,
    build_seed_contract_staging_artifact_payload,
};

/// Covers: SI-05@v3, PR-04@v3, BRANCH-FIXTURE-SEED-STAGING-INVALID-POSTURE-OR-BYTES, BRANCH-FIXTURE-SEED-AND-INSPECT-STAGING-ARTIFACT, BRANCH-FIXTURE-CORRUPT-TARGET-SCOPE-OR-MISSING-REFUSAL, BRANCH-FIXTURE-CORRUPT-TARGET-APPLIED
/// Contract: IFilesystemPortContractFixtureController refuses invalid staging permissions, disallowed custody secrets, MemoryOnly secrets (preserving unconsumed SecretWrapper recovery), and cross-scope/missing/staging/directory corruptions while applying valid staging seeds, inspections, byte truncations, and permission widenings.
/// Arrange: ConfigurationStore substitute with one committed regular file and one committed directory plus a CustodyKeyringStore substitute for custody secret checks.
/// Act: exercise invalid and valid seed_staging_artifact, inspect_staging_artifact, and corrupt_target_or_permission calls.
/// Assert: refusals return ValueRefusal with expected downcastable member/secret errors and intact recovered SecretWrapper, while valid staging and corruption operations update virtual state accurately.
#[test]
fn fixture_controller_enforces_staging_and_corruption_invariants() {
    // Arrange
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        ..Default::default()
    });
    let resumable = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        ..Default::default()
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_form)),
                ..Default::default()
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
        ..Default::default()
    });
    let sub = build_filesystem_port_substitute(Default::default());
    let staging_key = build_staging_temp_key_descriptor(Default::default());
    let mem_only_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 8,
        }),
        secret_bytes: Some(vec![0x7E_u8; 8]),
    });
    let custody_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: 8,
        }),
        secret_bytes: Some(vec![0x4D_u8; 8]),
    });
    let custody_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        ..Default::default()
    });
    let custody_sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(custody_decl),
            ..Default::default()
        });
    let file_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/target.bin".to_owned()),
            }),
        }),
    });
    let missing_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/absent.bin".to_owned()),
            }),
        }),
    });
    let foreign_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            max_relative_depth: 2,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });
    let staging_target = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::SameVolumeStagingTemp {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            scope_kind: IdempotencyScopeKind::StageExecution,
            staging_key: staging_key.clone(),
            artifact_role: StagingArtifactRole::StagingTemp,
        }),
    });
    let root_dir_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: true,
        }),
    });

    let write_payload = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(write_form),
        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
            b"valid-committed-bytes".to_vec(),
        )),
    });
    let fresh = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        directive: Some(FilesystemFreshOperationDirective::AtomicWrite),
        target_path: Some(file_path.clone()),
        optional_write_payload: Some(Some(write_payload)),
        ..Default::default()
    });
    let _ = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(write_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(build_stage_idempotency_key(Default::default())),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(fresh)),
            ..Default::default()
        }),
    ))
    .expect("committed target write succeeds");

    // Act
    let bad_dir_perm = poll_ready(sub.seed_staging_artifact(
        build_seed_contract_staging_artifact_params(SeedContractStagingArtifactParamsOverrides {
            staging_key: Some(staging_key.clone()),
            applied_permission: Some(PrincipalPermissionFormDescriptor::DirectoryExclusive),
            ..Default::default()
        }),
        build_seed_contract_staging_artifact_payload(SeedContractStagingArtifactPayloadOverrides {
            content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                b"abc".to_vec(),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("directory posture refused on staging file");
    let bad_scope_secret = poll_ready(sub.seed_staging_artifact(
        build_seed_contract_staging_artifact_params(SeedContractStagingArtifactParamsOverrides {
            staging_key: Some(staging_key.clone()),
            ..Default::default()
        }),
        build_seed_contract_staging_artifact_payload(SeedContractStagingArtifactPayloadOverrides {
            content: Some(FilesystemWriteContent::CustodyProtectedSecret(
                custody_secret.clone(),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("ConfigurationStore refuses CustodyProtectedSecret staging");
    let bad_mem_only = poll_ready(custody_sub.seed_staging_artifact(
        build_seed_contract_staging_artifact_params(SeedContractStagingArtifactParamsOverrides {
            staging_key: Some(staging_key.clone()),
            ..Default::default()
        }),
        build_seed_contract_staging_artifact_payload(SeedContractStagingArtifactPayloadOverrides {
            content: Some(FilesystemWriteContent::CustodyProtectedSecret(
                mem_only_secret.clone(),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("MemoryOnly secret refused on staging");
    let absent_obs = poll_ready(sub.inspect_staging_artifact(
        build_inspect_contract_staging_artifact_params(
            InspectContractStagingArtifactParamsOverrides {
                staging_key: Some(staging_key.clone()),
                artifact_role: Some(StagingArtifactRole::StagingTemp),
            },
        ),
        build_inspect_contract_staging_artifact_payload(
            InspectContractStagingArtifactPayloadOverrides,
        ),
    ))
    .expect("inspect absent staging succeeds");
    let seeded = poll_ready(sub.seed_staging_artifact(
        build_seed_contract_staging_artifact_params(SeedContractStagingArtifactParamsOverrides {
            staging_key: Some(staging_key.clone()),
            ..Default::default()
        }),
        build_seed_contract_staging_artifact_payload(SeedContractStagingArtifactPayloadOverrides {
            content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                b"staged-data".to_vec(),
            )),
            ..Default::default()
        }),
    ))
    .expect("valid staging seed succeeds");
    let present_obs = poll_ready(sub.inspect_staging_artifact(
        build_inspect_contract_staging_artifact_params(
            InspectContractStagingArtifactParamsOverrides {
                staging_key: Some(staging_key),
                artifact_role: Some(StagingArtifactRole::StagingTemp),
            },
        ),
        build_inspect_contract_staging_artifact_payload(
            InspectContractStagingArtifactPayloadOverrides,
        ),
    ))
    .expect("inspect present staging succeeds");
    let bad_foreign = poll_ready(sub.corrupt_target_or_permission(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            target_byte_length: Some(2),
            ..Default::default()
        }),
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(foreign_path),
        }),
    ))
    .expect_err("cross-scope corruption refused");
    let bad_over_max = poll_ready(sub.corrupt_target_or_permission(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            target_byte_length: Some(MAX_ATOMIC_WRITE_PAYLOAD_BYTES + 1),
            ..Default::default()
        }),
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(file_path.clone()),
        }),
    ))
    .expect_err("oversized byte length refused");
    let bad_staging = poll_ready(sub.corrupt_target_or_permission(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            target_byte_length: Some(2),
            ..Default::default()
        }),
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(staging_target),
        }),
    ))
    .expect_err("staging path refused for corruption");
    let bad_missing = poll_ready(sub.corrupt_target_or_permission(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            target_byte_length: Some(2),
            ..Default::default()
        }),
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(missing_path),
        }),
    ))
    .expect_err("missing path refused for corruption");
    let bad_dir_trunc = poll_ready(sub.corrupt_target_or_permission(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            target_byte_length: Some(2),
            ..Default::default()
        }),
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(root_dir_path),
        }),
    ))
    .expect_err("directory truncation refused");
    let trunc_ok = poll_ready(sub.corrupt_target_or_permission(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            target_byte_length: Some(3),
            ..Default::default()
        }),
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(file_path.clone()),
        }),
    ))
    .expect("regular file truncation succeeds");
    let widen_ok = poll_ready(sub.corrupt_target_or_permission(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            corruption_kind: Some(
                FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal,
            ),
            target_byte_length: Some(0),
        }),
        build_corrupt_contract_target_payload(CorruptContractTargetPayloadOverrides {
            target_path: Some(file_path),
        }),
    ))
    .expect("permission widening succeeds");

    // Assert
    let cfg_seed_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: None,
        },
        operation: FilesystemStageOperationContext::UnkeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    let custody_seed_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::CustodyKeyring,
            optional_principal_id: None,
        },
        operation: FilesystemStageOperationContext::UnkeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    let cfg_corrupt_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: None,
        },
        operation: FilesystemStageOperationContext::ReadCommittedEntry {
            optional_idempotency_key: None,
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    assert_pre_custody_member_error(
        bad_dir_perm,
        cfg_seed_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::FixtureStagingPermissionDisallowed {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        },
        None,
        None,
    );
    assert_pre_custody_member_error(
        bad_scope_secret,
        cfg_seed_ctx,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::FixtureCustodySecretDisallowedForScope {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
        },
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::CustodySecret {
                    custody_secret_payload: custody_secret.clone(),
                },
            },
        )),
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::CustodySecret {
                    custody_secret_payload: custody_secret,
                },
            },
        )),
    );
    assert_pre_custody_member_error(
        bad_mem_only,
        custody_seed_ctx,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::DecryptedCredential,
        },
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::CustodySecret {
                    custody_secret_payload: mem_only_secret.clone(),
                },
            },
        )),
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::CustodySecret {
                    custody_secret_payload: mem_only_secret,
                },
            },
        )),
    );
    assert_eq!(absent_obs, ContractStagingArtifactObservation::Absent);
    assert_eq!(
        seeded,
        ContractStagingArtifactSeeded {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            byte_length: 11,
        }
    );
    assert_eq!(
        present_obs,
        ContractStagingArtifactObservation::Present { byte_length: 11 }
    );
    assert_pre_custody_member_error(
        bad_foreign,
        cfg_corrupt_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::FixtureScopeChangeForbidden {
            confined_scope: FilesystemHolderScope::ConfigurationStore,
            requested_scope: FilesystemHolderScope::CustodyKeyringStore,
        },
        None,
        None,
    );
    assert_pre_custody_member_error(
        bad_over_max,
        cfg_corrupt_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::FixturePayloadBytesExceedMaximum {
            actual_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES + 1,
            max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        },
        None,
        None,
    );
    assert_pre_custody_member_error(
        bad_staging,
        cfg_corrupt_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::FixtureStagingTargetUnsupportedForCorruption {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
        },
        None,
        None,
    );
    assert_pre_custody_member_error(
        bad_missing,
        cfg_corrupt_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::FixtureTargetAbsentForCorruption {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
        },
        None,
        None,
    );
    assert_pre_custody_member_error(
        bad_dir_trunc,
        cfg_corrupt_ctx,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::EntryKindConflict {
            expected: FilesystemEntryKind::RegularFile,
            actual: FilesystemEntryKind::Directory,
        },
        None,
        None,
    );
    assert_eq!(
        trunc_ok,
        ContractTargetCorrupted {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            corruption_kind: FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes,
        }
    );
    assert_eq!(
        widen_ok,
        ContractTargetCorrupted {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            corruption_kind: FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal,
        }
    );
} // fixture_controller_enforces_staging_and_corruption_invariants
