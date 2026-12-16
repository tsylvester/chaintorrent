//! Unit tests for `FilesystemOutputFormDescriptor::from_admitted_stage` inheritance provenance and `FilesystemDeclaration::try_new` validation in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use super::{
    AtomicWriteFormDescriptorOverrides, ContentShardingLayout, FilesystemCrashRepetitionPolicy,
    FilesystemDeclaration, FilesystemDeclarationError, FilesystemDeclarationParamsOverrides,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlot, FilesystemInputSlotFormsOverrides,
    FilesystemOperationKind, FilesystemOutputFormDescriptor, FilesystemPathFormDescriptor,
    FilesystemStagePlanParamsOverrides, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_DECLARED_ATOMIC_WRITE_FORMS, MAX_DECLARED_FILESYSTEM_PATH_FORMS,
    MAX_DECLARED_FINALITY_MODES, MAX_DECLARED_SINGLE_USE_FORMS,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration_params, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};

/// Covers: SI-05, PR-04, BRANCH-OUTPUT-FORM-INHERITANCE-PROJECTION
/// Contract: FilesystemOutputFormDescriptor::from_admitted_stage projects stage operation, scope, path, permission, byte ceiling, Merkle root form, effect declaration, and exact FilesystemInputSlot provenance for present and absent optional slots.
/// Arrange: one CAS atomic-write stage plan carrying atomic-write, single-use, and Merkle-root slots, and one directory stage plan carrying neither atomic-write, single-use, nor Merkle-root slots.
/// Act: derive FilesystemOutputFormDescriptor::from_admitted_stage on both stage plans.
/// Assert: projected operation, scope, path, permission, byte ceiling, Merkle root form, and effect declaration match the stage plan, path and permission provenance always record TargetPath and PrincipalPermission, and payload_bounds, single_use_custody, and merkle_root provenance record Some(slot) when present and None when absent.
#[test]
fn output_form_descriptor_projects_fields_and_exact_slot_inheritance_provenance() {
    // Arrange
    let single_use_token = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 96,
    };
    let cas_merkle = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cas_write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        target_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        optional_single_use_input: Some(Some(single_use_token)),
        required_merkle_root_form: Some(Some(cas_merkle)),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
        max_payload_bytes: Some(8_192),
        ..Default::default()
    });
    let cas_slots = build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
        target_path_form: Some(FilesystemPathFormDescriptor::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
        }),
        principal_permission_form: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        atomic_write_form: Some(Some(cas_write)),
        single_use_input_form: Some(Some(single_use_token)),
        merkle_root_form: Some(Some(cas_merkle)),
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        expected_input_forms: Some(cas_slots),
        max_io_bytes: Some(8_192),
        ..Default::default()
    });
    let dir_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        max_io_bytes: Some(0),
        ..Default::default()
    });

    // Act
    let write_out = FilesystemOutputFormDescriptor::from_admitted_stage(&write_plan);
    let dir_out = FilesystemOutputFormDescriptor::from_admitted_stage(&dir_plan);

    // Assert
    assert_eq!(
        write_out.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert_eq!(
        write_out.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(
        write_out.committed_path_form(),
        cas_slots.target_path_form()
    );
    assert_eq!(
        write_out.applied_permission_form(),
        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
    );
    assert_eq!(write_out.max_output_bytes(), 8_192);
    assert_eq!(write_out.verified_merkle_root_form(), Some(cas_merkle));
    assert_eq!(
        write_out.effect_declaration(),
        write_plan.effect_declaration()
    );
    assert_eq!(
        write_out.path_inherited_from(),
        FilesystemInputSlot::TargetPath
    );
    assert_eq!(
        write_out.permission_inherited_from(),
        FilesystemInputSlot::PrincipalPermission
    );
    assert_eq!(
        write_out.payload_bounds_inherited_from(),
        Some(FilesystemInputSlot::AtomicWritePayload)
    );
    assert_eq!(
        write_out.single_use_custody_inherited_from(),
        Some(FilesystemInputSlot::SingleUseToken)
    );
    assert_eq!(
        write_out.merkle_root_inherited_from(),
        Some(FilesystemInputSlot::MerkleCommitmentRoot)
    );

    assert_eq!(
        dir_out.operation_kind(),
        FilesystemOperationKind::EnsureScopedDirectory
    );
    assert_eq!(dir_out.max_output_bytes(), 0);
    assert_eq!(dir_out.verified_merkle_root_form(), None);
    assert_eq!(
        dir_out.path_inherited_from(),
        FilesystemInputSlot::TargetPath
    );
    assert_eq!(
        dir_out.permission_inherited_from(),
        FilesystemInputSlot::PrincipalPermission
    );
    assert_eq!(dir_out.payload_bounds_inherited_from(), None);
    assert_eq!(dir_out.single_use_custody_inherited_from(), None);
    assert_eq!(dir_out.merkle_root_inherited_from(), None);
} // output_form_descriptor_projects_fields_and_exact_slot_inheritance_provenance

/// Covers: SI-05, PR-04, BRANCH-DECLARATION-OPERATIONS-EMPTY, BRANCH-DECLARATION-PATH-FORMS-INVALID-OR-SCOPE, BRANCH-DECLARATION-PERMISSION-FORMS-INVALID, BRANCH-DECLARATION-CEILINGS-OUT-OF-BOUNDS, BRANCH-DECLARATION-ATOMIC-WRITE-FORMS-INVALID, BRANCH-DECLARATION-SINGLE-USE-FORMS-INVALID, BRANCH-DECLARATION-FINALITY-DECLARATIONS-INVALID, BRANCH-DECLARATION-VALID
/// Contract: FilesystemDeclaration::try_new enforces non-empty bounded BTreeSet collections confined strictly to holder_scope, member I/O and deadline ceilings, write-form presence and ceiling containment, non-MemoryOnly single-use forms, and finality presence on irreversible operations.
/// Arrange: valid read-only and mutating member declaration parameter sets alongside targeted single-violation overrides for every refusal branch and capacity bound.
/// Act: invoke FilesystemDeclaration::try_new on each valid and invalid parameter set.
/// Assert: valid declarations retain all ten fields with zero inner selections, and each invalid parameter set returns its exact FilesystemDeclarationError variant.
#[test]
fn filesystem_declaration_enforces_single_scope_confinement_bounds_and_operation_requirements() {
    // Arrange
    let valid_params =
        build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides::default());
    let read_only_params =
        build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
            admitted_operations: Some(BTreeSet::from([
                FilesystemOperationKind::ReadCommittedEntry,
            ])),
            admitted_atomic_write_forms: Some(BTreeSet::new()),
            admitted_finality_declarations: Some(BTreeSet::new()),
            ..Default::default()
        });

    let oversized_paths: BTreeSet<FilesystemPathFormDescriptor> = (0_u8..16_u8)
        .flat_map(|i| {
            let depth = i + 1;
            [
                FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    max_relative_depth: depth,
                },
                FilesystemPathFormDescriptor::IdentityPartitioned {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    optional_deployment_form: None,
                    max_relative_depth: depth,
                },
                FilesystemPathFormDescriptor::IdentityPartitioned {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    optional_deployment_form: None,
                    max_relative_depth: depth,
                },
            ]
        })
        .take(MAX_DECLARED_FILESYSTEM_PATH_FORMS + 1)
        .collect();
    let max_writes_u64 =
        u64::try_from(MAX_DECLARED_ATOMIC_WRITE_FORMS).expect("write forms ceiling fits in u64");
    let oversized_writes: BTreeSet<_> = (1_u64..=(max_writes_u64 + 1))
        .map(|bytes| {
            build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
                max_payload_bytes: Some(bytes),
                ..Default::default()
            })
        })
        .collect();
    let oversized_single_use: BTreeSet<_> = (1_usize..=(MAX_DECLARED_SINGLE_USE_FORMS + 1))
        .map(
            |declared_byte_length| SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length,
            },
        )
        .collect();
    let mut oversized_finalities = BTreeSet::new();
    for mode in FilesystemFinalityMode::ALL {
        for policy in FilesystemCrashRepetitionPolicy::ALL {
            for &(can_refuse, after_effect) in &[(false, false), (true, false), (true, true)] {
                if mode == FilesystemFinalityMode::Resumable && after_effect {
                    continue;
                }
                oversized_finalities.insert(build_filesystem_finality_declaration(
                    FilesystemFinalityDeclarationOverrides {
                        finality_mode: Some(mode),
                        crash_repetition_policy: Some(policy),
                        can_refuse_after_admission: Some(can_refuse),
                        refusal_can_follow_effect: Some(after_effect),
                        ..Default::default()
                    },
                ));
            }
        }
    }
    assert!(oversized_finalities.len() > MAX_DECLARED_FINALITY_MODES);

    let refusal_cases = [
        (
            "empty operations",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_operations: Some(BTreeSet::new()),
                ..Default::default()
            }),
            FilesystemDeclarationError::EmptyAdmittedOperations,
        ),
        (
            "empty path forms",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_path_forms: Some(BTreeSet::new()),
                ..Default::default()
            }),
            FilesystemDeclarationError::EmptyAdmittedPathForms,
        ),
        (
            "path forms exceed maximum",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_path_forms: Some(oversized_paths),
                ..Default::default()
            }),
            FilesystemDeclarationError::AdmittedPathFormsExceedMaximum {
                actual_count: MAX_DECLARED_FILESYSTEM_PATH_FORMS + 1,
                max_count: MAX_DECLARED_FILESYSTEM_PATH_FORMS,
            },
        ),
        (
            "invalid path form in declaration",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_path_forms: Some(BTreeSet::from([
                    FilesystemPathFormDescriptor::NamedRelativeEntry {
                        holder_scope: FilesystemHolderScope::ConfigurationStore,
                        max_relative_depth: 0,
                    },
                ])),
                ..Default::default()
            }),
            FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 },
        ),
        (
            "path form scope mismatch",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_path_forms: Some(BTreeSet::from([
                    FilesystemPathFormDescriptor::NamedRelativeEntry {
                        holder_scope: FilesystemHolderScope::TemporaryDirectory,
                        max_relative_depth: 2,
                    },
                ])),
                ..Default::default()
            }),
            FilesystemDeclarationError::DeclarationPathFormScopeMismatch {
                declaration_scope: FilesystemHolderScope::ConfigurationStore,
                path_form_scope: FilesystemHolderScope::TemporaryDirectory,
            },
        ),
        (
            "empty permission forms",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_permission_forms: Some(BTreeSet::new()),
                ..Default::default()
            }),
            FilesystemDeclarationError::EmptyAdmittedPermissionForms,
        ),
        (
            "disallowed permission form for strict scope",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_permission_forms: Some(BTreeSet::from([
                    PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
                ])),
                ..Default::default()
            }),
            FilesystemDeclarationError::PermissionDisallowedForHolderScope {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                permission_form: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
            },
        ),
        (
            "zero max_supported_io_bytes",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                max_supported_io_bytes: Some(0),
                ..Default::default()
            }),
            FilesystemDeclarationError::MaxIoBytesOutOfBounds {
                actual_bytes: 0,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
        ),
        (
            "zero max_supported_deadline_millis",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                max_supported_deadline_millis: Some(0),
                ..Default::default()
            }),
            FilesystemDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: 0,
                min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "atomic write forms exceed maximum",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_atomic_write_forms: Some(oversized_writes),
                ..Default::default()
            }),
            FilesystemDeclarationError::AdmittedAtomicWriteFormsExceedMaximum {
                actual_count: MAX_DECLARED_ATOMIC_WRITE_FORMS + 1,
                max_count: MAX_DECLARED_ATOMIC_WRITE_FORMS,
            },
        ),
        (
            "missing atomic write forms when write operation admitted",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_atomic_write_forms: Some(BTreeSet::new()),
                ..Default::default()
            }),
            FilesystemDeclarationError::MissingAdmittedAtomicWriteForms,
        ),
        (
            "atomic write form scope mismatch",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_atomic_write_forms: Some(BTreeSet::from([
                    build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
                        holder_scope: Some(FilesystemHolderScope::TemporaryDirectory),
                        ..Default::default()
                    }),
                ])),
                ..Default::default()
            }),
            FilesystemDeclarationError::DeclarationAtomicWriteScopeMismatch {
                declaration_scope: FilesystemHolderScope::ConfigurationStore,
                write_form_scope: FilesystemHolderScope::TemporaryDirectory,
            },
        ),
        (
            "atomic write form exceeds member max_supported_io_bytes",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                max_supported_io_bytes: Some(1_024),
                admitted_atomic_write_forms: Some(BTreeSet::from([
                    build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
                        max_payload_bytes: Some(2_048),
                        ..Default::default()
                    }),
                ])),
                ..Default::default()
            }),
            FilesystemDeclarationError::MaxIoBytesOutOfBounds {
                actual_bytes: 2_048,
                max_bytes: 1_024,
            },
        ),
        (
            "single-use forms exceed maximum",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_single_use_forms: Some(oversized_single_use),
                ..Default::default()
            }),
            FilesystemDeclarationError::AdmittedSingleUseFormsExceedMaximum {
                actual_count: MAX_DECLARED_SINGLE_USE_FORMS + 1,
                max_count: MAX_DECLARED_SINGLE_USE_FORMS,
            },
        ),
        (
            "memory-only single-use form in declaration",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_single_use_forms: Some(BTreeSet::from([
                    SingleUseFormDescriptor::EntitlementScoped {
                        secret_form: SecretFormDescriptor::CipherState {
                            declared_byte_length: 32,
                        },
                    },
                ])),
                ..Default::default()
            }),
            FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::CipherState,
            },
        ),
        (
            "finality declarations exceed maximum",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_finality_declarations: Some(oversized_finalities.clone()),
                ..Default::default()
            }),
            FilesystemDeclarationError::AdmittedFinalityDeclarationsExceedMaximum {
                actual_count: oversized_finalities.len(),
                max_count: MAX_DECLARED_FINALITY_MODES,
            },
        ),
        (
            "missing finality declarations when irreversible operation admitted",
            build_filesystem_declaration_params(FilesystemDeclarationParamsOverrides {
                admitted_finality_declarations: Some(BTreeSet::new()),
                ..Default::default()
            }),
            FilesystemDeclarationError::MissingAdmittedFinalityDeclarations,
        ),
    ];

    // Act
    let decl = FilesystemDeclaration::try_new(valid_params)
        .expect("default member declaration parameters are valid");
    let read_only_decl = FilesystemDeclaration::try_new(read_only_params)
        .expect("read-only declaration without writes or finality is valid");

    // Assert
    assert_eq!(decl.identifier(), FilesystemIdentifier::Os);
    assert_eq!(
        decl.holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(decl.admitted_operations().len(), 6);
    assert!(!decl.admitted_path_forms().is_empty());
    assert!(!decl.admitted_permission_forms().is_empty());
    assert!(!decl.admitted_atomic_write_forms().is_empty());
    assert!(decl.admitted_single_use_forms().is_empty());
    assert!(!decl.admitted_finality_declarations().is_empty());
    assert_eq!(
        decl.max_supported_io_bytes(),
        MAX_ATOMIC_WRITE_PAYLOAD_BYTES
    );
    assert_eq!(
        decl.max_supported_deadline_millis(),
        MAX_FILESYSTEM_CALL_DEADLINE_MILLIS
    );
    assert!(read_only_decl.admitted_finality_declarations().is_empty());

    for (label, params, expected_error) in refusal_cases {
        assert_eq!(
            FilesystemDeclaration::try_new(params),
            Err(expected_error),
            "case: {label}"
        );
    }
} // filesystem_declaration_enforces_single_scope_confinement_bounds_and_operation_requirements
