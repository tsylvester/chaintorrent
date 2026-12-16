//! Unit tests for `CompensableWiringDescriptor::try_new`, `FilesystemFinalityDeclaration::try_new`, and `FilesystemInputSlotForms::try_new` in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use super::{
    AtomicWriteFormDescriptorOverrides, CompensableActionKind, CompensableWiringDescriptor,
    CompensableWiringDescriptorOverrides, CompensableWiringDescriptorParamsOverrides,
    ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemDeclarationError,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParamsOverrides,
    FilesystemFinalityMode, FilesystemHolderScope, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParamsOverrides, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_compensable_wiring_descriptor, build_compensable_wiring_descriptor_params,
    build_filesystem_finality_declaration_params, build_filesystem_input_slot_forms_params,
};

/// Covers: SI-05, PR-04, BRANCH-COMPENSABLE-WIRING-INVALID-FINALIZER, BRANCH-COMPENSABLE-WIRING-INVALID-COMPENSATION, BRANCH-COMPENSABLE-WIRING-VALID
/// Contract: CompensableWiringDescriptor::try_new requires (SagaFinalizer, RetireProvisionalBackup) on the finalizer leg and (SagaCompensation, RestoreSnapshotOrRemoveTarget) on the compensation leg.
/// Arrange: valid default wiring parameters plus wrong finalizer scope/action and wrong compensation scope/action variations.
/// Act: invoke CompensableWiringDescriptor::try_new on each parameter set.
/// Assert: valid parameters succeed with exact accessors, wrong finalizer returns InvalidCompensableFinalizerWiring, and wrong compensation returns InvalidCompensableCompensationWiring.
#[test]
fn compensable_wiring_descriptor_enforces_exact_finalizer_and_compensation_legs() {
    // Arrange
    let valid_params = build_compensable_wiring_descriptor_params(
        CompensableWiringDescriptorParamsOverrides::default(),
    );
    let wrong_finalizer_scope =
        build_compensable_wiring_descriptor_params(CompensableWiringDescriptorParamsOverrides {
            finalizer_scope: Some(IdempotencyScopeKind::StageExecution),
            ..Default::default()
        });
    let wrong_finalizer_action =
        build_compensable_wiring_descriptor_params(CompensableWiringDescriptorParamsOverrides {
            finalizer_action: Some(CompensableActionKind::RestoreSnapshotOrRemoveTarget),
            ..Default::default()
        });
    let wrong_comp_scope =
        build_compensable_wiring_descriptor_params(CompensableWiringDescriptorParamsOverrides {
            compensation_scope: Some(IdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        });
    let wrong_comp_action =
        build_compensable_wiring_descriptor_params(CompensableWiringDescriptorParamsOverrides {
            compensation_action: Some(CompensableActionKind::RetireProvisionalBackup),
            ..Default::default()
        });

    // Act
    let valid = CompensableWiringDescriptor::try_new(valid_params)
        .expect("default compensable wiring params are admitted");

    // Assert
    assert_eq!(valid.finalizer_scope(), IdempotencyScopeKind::SagaFinalizer);
    assert_eq!(
        valid.finalizer_action(),
        CompensableActionKind::RetireProvisionalBackup
    );
    assert_eq!(
        valid.compensation_scope(),
        IdempotencyScopeKind::SagaCompensation
    );
    assert_eq!(
        valid.compensation_action(),
        CompensableActionKind::RestoreSnapshotOrRemoveTarget
    );
    assert_eq!(
        CompensableWiringDescriptor::try_new(wrong_finalizer_scope),
        Err(
            FilesystemDeclarationError::InvalidCompensableFinalizerWiring {
                scope: IdempotencyScopeKind::StageExecution,
                action: CompensableActionKind::RetireProvisionalBackup,
            }
        )
    );
    assert_eq!(
        CompensableWiringDescriptor::try_new(wrong_finalizer_action),
        Err(
            FilesystemDeclarationError::InvalidCompensableFinalizerWiring {
                scope: IdempotencyScopeKind::SagaFinalizer,
                action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
            }
        )
    );
    assert_eq!(
        CompensableWiringDescriptor::try_new(wrong_comp_scope),
        Err(
            FilesystemDeclarationError::InvalidCompensableCompensationWiring {
                scope: IdempotencyScopeKind::SagaFinalizer,
                action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
            }
        )
    );
    assert_eq!(
        CompensableWiringDescriptor::try_new(wrong_comp_action),
        Err(
            FilesystemDeclarationError::InvalidCompensableCompensationWiring {
                scope: IdempotencyScopeKind::SagaCompensation,
                action: CompensableActionKind::RetireProvisionalBackup,
            }
        )
    );
} // compensable_wiring_descriptor_enforces_exact_finalizer_and_compensation_legs

/// Covers: SI-05, PR-04, BRANCH-FINALITY-REFUSAL-AFTER-EFFECT-WITHOUT-REFUSAL-CAPABILITY, BRANCH-FINALITY-COMPENSABLE-MISSING-WIRING, BRANCH-FINALITY-RESUMABLE-CARRIES-COMPENSABLE-WIRING, BRANCH-FINALITY-RESUMABLE-CANNOT-REFUSE-AFTER-EFFECT, BRANCH-FINALITY-DECLARATION-VALID
/// Contract: FilesystemFinalityDeclaration::try_new rejects contradictory refusal flags, requires wiring on Compensable, forbids wiring and post-effect refusal on Resumable, and admits valid Compensable and Resumable declarations.
/// Arrange: valid Compensable (with post-effect refusal) and Resumable parameters plus four invalid wiring/refusal combinations.
/// Act: invoke FilesystemFinalityDeclaration::try_new on each parameter set.
/// Assert: valid Compensable and Resumable declarations preserve all six fields, and each invalid set returns its exact FilesystemDeclarationError variant.
#[test]
fn finality_declaration_enforces_wiring_and_post_effect_refusal_rules() {
    // Arrange
    let wiring =
        build_compensable_wiring_descriptor(CompensableWiringDescriptorOverrides::default());
    let valid_comp = build_filesystem_finality_declaration_params(
        FilesystemFinalityDeclarationParamsOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            compensable_wiring: Some(Some(wiring)),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
            ),
            outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
            can_refuse_after_admission: Some(true),
            refusal_can_follow_effect: Some(true),
        },
    );
    let valid_res = build_filesystem_finality_declaration_params(
        FilesystemFinalityDeclarationParamsOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            compensable_wiring: Some(None),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            ),
            outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
            can_refuse_after_admission: Some(true),
            refusal_can_follow_effect: Some(false),
        },
    );
    let contradictory_refusal = build_filesystem_finality_declaration_params(
        FilesystemFinalityDeclarationParamsOverrides {
            can_refuse_after_admission: Some(false),
            refusal_can_follow_effect: Some(true),
            ..Default::default()
        },
    );
    let comp_missing_wiring = build_filesystem_finality_declaration_params(
        FilesystemFinalityDeclarationParamsOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            compensable_wiring: Some(None),
            ..Default::default()
        },
    );
    let res_with_wiring = build_filesystem_finality_declaration_params(
        FilesystemFinalityDeclarationParamsOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            compensable_wiring: Some(Some(wiring)),
            ..Default::default()
        },
    );
    let res_refuse_after_effect = build_filesystem_finality_declaration_params(
        FilesystemFinalityDeclarationParamsOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            compensable_wiring: Some(None),
            can_refuse_after_admission: Some(true),
            refusal_can_follow_effect: Some(true),
            ..Default::default()
        },
    );

    // Act
    let comp = FilesystemFinalityDeclaration::try_new(valid_comp)
        .expect("Compensable with wiring and post-effect refusal is valid");
    let res = FilesystemFinalityDeclaration::try_new(valid_res)
        .expect("Resumable without wiring and without post-effect refusal is valid");

    // Assert
    assert_eq!(comp.finality_mode(), FilesystemFinalityMode::Compensable);
    assert_eq!(comp.compensable_wiring(), Some(wiring));
    assert_eq!(
        comp.crash_repetition_policy(),
        FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey
    );
    assert_eq!(
        comp.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert!(comp.can_refuse_after_admission());
    assert!(comp.refusal_can_follow_effect());

    assert_eq!(res.finality_mode(), FilesystemFinalityMode::Resumable);
    assert_eq!(res.compensable_wiring(), None);
    assert_eq!(
        res.crash_repetition_policy(),
        FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence
    );
    assert_eq!(
        res.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert!(res.can_refuse_after_admission());
    assert!(!res.refusal_can_follow_effect());

    assert_eq!(
        FilesystemFinalityDeclaration::try_new(contradictory_refusal),
        Err(FilesystemDeclarationError::RefusalAfterEffectWithoutPostAdmissionRefusal)
    );
    assert_eq!(
        FilesystemFinalityDeclaration::try_new(comp_missing_wiring),
        Err(FilesystemDeclarationError::CompensableFinalityMissingWiring)
    );
    assert_eq!(
        FilesystemFinalityDeclaration::try_new(res_with_wiring),
        Err(FilesystemDeclarationError::ResumableFinalityCarriesCompensableWiring)
    );
    assert_eq!(
        FilesystemFinalityDeclaration::try_new(res_refuse_after_effect),
        Err(FilesystemDeclarationError::ResumableFinalityCannotRefuseAfterEffect)
    );
} // finality_declaration_enforces_wiring_and_post_effect_refusal_rules

/// Covers: SI-05, PR-04, BRANCH-INPUT-SLOTS-PATH-FORM-INVALID, BRANCH-INPUT-SLOTS-PERMISSION-DISALLOWED-FOR-SCOPE, BRANCH-INPUT-SLOTS-ROOT-DIRECTORY-REQUIRES-DIRECTORY-EXCLUSIVE, BRANCH-INPUT-SLOTS-SINGLE-USE-MEMORY-ONLY-REFUSED, BRANCH-INPUT-SLOTS-ATOMIC-WRITE-CROSS-SLOT-MISMATCH, BRANCH-INPUT-SLOTS-NON-WRITE-MERKLE-SLOT-MISMATCH, BRANCH-INPUT-SLOTS-VALID
/// Contract: FilesystemInputSlotForms::try_new validates target_path_form, enforces permission posture and RootDirectory exclusivity, rejects memory-only single-use tokens, and enforces exact cross-slot agreement across path, permission, single-use, Merkle-root, and atomic-write slots.
/// Arrange: valid write and non-write input slot bundles alongside targeted single-field cross-slot disagreements.
/// Act: invoke FilesystemInputSlotForms::try_new on each valid and invalid parameter bundle.
/// Assert: valid bundles preserve all five slot fields, and each invalid bundle returns its exact FilesystemDeclarationError variant.
#[test]
fn input_slot_forms_enforce_path_permission_memory_only_and_cross_slot_agreement() {
    // Arrange
    let single_use_token = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 64,
    };
    let cas_merkle = MerkleRootForm::PlaintextPublic {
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
        optional_single_use_input: Some(Some(single_use_token)),
        required_merkle_root_form: Some(Some(cas_merkle)),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
        ..Default::default()
    });
    let valid_cas_slots_params =
        build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
            target_path_form: Some(cas_path),
            principal_permission_form: Some(
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            ),
            atomic_write_form: Some(Some(cas_write)),
            single_use_input_form: Some(Some(single_use_token)),
            merkle_root_form: Some(Some(cas_merkle)),
        });
    let valid_non_write_cas_params =
        build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
            target_path_form: Some(cas_path),
            principal_permission_form: Some(
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            ),
            atomic_write_form: Some(None),
            single_use_input_form: Some(Some(single_use_token)),
            merkle_root_form: Some(Some(cas_merkle)),
        });

    let cfg_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
        optional_single_use_input: Some(Some(single_use_token)),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
        ..Default::default()
    });
    let cipher_bao_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::CiphertextStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        required_merkle_root_form: Some(Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        })),
        ..Default::default()
    });

    let refusal_cases = [
        (
            "invalid path depth 0",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    max_relative_depth: 0,
                }),
                atomic_write_form: Some(None),
                ..Default::default()
            }),
            FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 },
        ),
        (
            "disallowed ProjectConfigReadWrite on strict store",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    max_relative_depth: 2,
                }),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
                ),
                atomic_write_form: Some(None),
                ..Default::default()
            }),
            FilesystemDeclarationError::PermissionDisallowedForHolderScope {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                permission_form: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
            },
        ),
        (
            "RootDirectory with non-DirectoryExclusive permission",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::RootDirectory {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    includes_same_volume_staging_dir: true,
                }),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(None),
                ..Default::default()
            }),
            FilesystemDeclarationError::RootDirectoryRequiresDirectoryExclusivePermission {
                actual_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
        ),
        (
            "non-write memory-only single-use token",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                atomic_write_form: Some(None),
                single_use_input_form: Some(Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 32,
                    },
                })),
                ..Default::default()
            }),
            FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::VerificationSecret,
            },
        ),
        (
            "write scope disagrees with path scope",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::TemporaryDirectory,
                    max_relative_depth: 2,
                }),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(Some(cfg_write)),
                single_use_input_form: Some(Some(single_use_token)),
                merkle_root_form: Some(None),
            }),
            FilesystemDeclarationError::InputSlotScopeMismatch {
                path_scope: FilesystemHolderScope::TemporaryDirectory,
                write_scope: FilesystemHolderScope::ConfigurationStore,
            },
        ),
        (
            "write permission disagrees with slot permission",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    max_relative_depth: 2,
                }),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(Some(cfg_write)),
                single_use_input_form: Some(Some(single_use_token)),
                merkle_root_form: Some(None),
            }),
            FilesystemDeclarationError::AtomicWriteSlotPermissionMismatch {
                slot_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                write_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            },
        ),
        (
            "write single-use disagrees with slot single-use",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    max_relative_depth: 2,
                }),
                principal_permission_form: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
                atomic_write_form: Some(Some(cfg_write)),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            }),
            FilesystemDeclarationError::AtomicWriteSlotSingleUseMismatch {
                slot_single_use: None,
                write_single_use: Some(single_use_token),
            },
        ),
        (
            "write Merkle root disagrees with slot Merkle root",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(cas_path),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(Some(cas_write)),
                single_use_input_form: Some(Some(single_use_token)),
                merkle_root_form: Some(None),
            }),
            FilesystemDeclarationError::AtomicWriteSlotMerkleRootMismatch {
                slot_merkle_root_form: None,
                expected_merkle_root_form: Some(cas_merkle),
            },
        ),
        (
            "ContentAddressedMerkle scheme disagrees with write MerkleRootForm",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::ContentAddressedMerkle {
                    holder_scope: FilesystemHolderScope::CiphertextStore,
                    object_role: MerkleObjectRole::Ciphertext,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    sharding_layout: ContentShardingLayout::SinglePrefixTier,
                }),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(Some(cipher_bao_write)),
                single_use_input_form: Some(None),
                merkle_root_form: Some(cipher_bao_write.required_merkle_root_form()),
            }),
            FilesystemDeclarationError::AtomicWriteSlotMerkleRootMismatch {
                slot_merkle_root_form: cipher_bao_write.required_merkle_root_form(),
                expected_merkle_root_form: cipher_bao_write.required_merkle_root_form(),
            },
        ),
        (
            "non-write Merkle slot without matching ContentAddressedMerkle path",
            build_filesystem_input_slot_forms_params(FilesystemInputSlotFormsParamsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::PlaintextCasStore,
                    max_relative_depth: 3,
                }),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                ),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(Some(cas_merkle)),
            }),
            FilesystemDeclarationError::AtomicWriteSlotMerkleRootMismatch {
                slot_merkle_root_form: Some(cas_merkle),
                expected_merkle_root_form: None,
            },
        ),
    ];

    // Act
    let valid_cas = FilesystemInputSlotForms::try_new(valid_cas_slots_params)
        .expect("aligned CAS write input slots are valid");
    let valid_non_write = FilesystemInputSlotForms::try_new(valid_non_write_cas_params)
        .expect("aligned CAS non-write input slots are valid");

    // Assert
    assert_eq!(valid_cas.target_path_form(), cas_path);
    assert_eq!(
        valid_cas.principal_permission_form(),
        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
    );
    assert_eq!(valid_cas.atomic_write_form(), Some(cas_write));
    assert_eq!(valid_cas.single_use_input_form(), Some(single_use_token));
    assert_eq!(valid_cas.merkle_root_form(), Some(cas_merkle));
    assert_eq!(valid_non_write.atomic_write_form(), None);
    assert_eq!(valid_non_write.merkle_root_form(), Some(cas_merkle));

    for (label, params, expected_error) in refusal_cases {
        assert_eq!(
            FilesystemInputSlotForms::try_new(params),
            Err(expected_error),
            "case: {label}"
        );
    }
} // input_slot_forms_enforce_path_permission_memory_only_and_cross_slot_agreement
