//! Multi-sample deterministic seeded `proptest` strategies (`arb_*`) for [`super::FilesystemInputSlotForms`], [`super::FilesystemStagePlanParams`], and [`super::FilesystemDeclaration`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use super::interface::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    ContentShardingLayout, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemEffectDeclaration, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_DECLARED_ATOMIC_WRITE_FORMS, MAX_DECLARED_FILESYSTEM_PATH_FORMS,
    MAX_DECLARED_FINALITY_MODES, MAX_DECLARED_SINGLE_USE_FORMS,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, PrincipalPermissionFormDescriptor,
};
use super::mock_proptest::{
    arb_atomic_write_form_for_scope, arb_filesystem_finality_declaration, arb_from_slice,
    arb_path_form_for_scope, arb_persistable_single_use_form,
    arb_principal_permission_form_descriptor_for_scope,
};

fn arb_non_root_path_form_matching_write(
    write_form: AtomicWriteFormDescriptor,
) -> BoxedStrategy<FilesystemPathFormDescriptor> {
    let holder_scope = write_form.holder_scope();
    match write_form.required_merkle_root_form() {
        Some(root_form) => {
            let object_role = root_form.role();
            let commitment_scheme = root_form
                .scheme_id()
                .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
            let sharding_layout = if holder_scope == FilesystemHolderScope::PlaintextCasStore {
                ContentShardingLayout::TwoPrefixLevels
            } else {
                ContentShardingLayout::SinglePrefixTier
            };
            arb_path_form_for_scope(holder_scope)
                .prop_map(move |candidate| match candidate {
                    FilesystemPathFormDescriptor::RootDirectory { .. }
                    | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. } => {
                        FilesystemPathFormDescriptor::ContentAddressedMerkle {
                            holder_scope,
                            object_role,
                            commitment_scheme,
                            sharding_layout,
                        }
                    }
                    FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                    | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                    | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => candidate,
                })
                .boxed()
        }
        None => arb_path_form_for_scope(holder_scope)
            .prop_map(move |candidate| match candidate {
                FilesystemPathFormDescriptor::RootDirectory { .. } => {
                    FilesystemPathFormDescriptor::NamedRelativeEntry {
                        holder_scope,
                        max_relative_depth: 1,
                    }
                }
                FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
                | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => candidate,
            })
            .boxed(),
    }
}

fn arb_non_write_input_slot_forms_for_scope(
    holder_scope: FilesystemHolderScope,
) -> BoxedStrategy<FilesystemInputSlotForms> {
    (
        arb_path_form_for_scope(holder_scope),
        arb_principal_permission_form_descriptor_for_scope(holder_scope),
        prop_oneof![Just(None), arb_persistable_single_use_form().prop_map(Some),],
        arb_from_slice(&MerkleCodecKind::ALL),
        any::<bool>(),
    )
        .prop_map(
            |(path_form, candidate_perm, single_use_input_form, codec_kind, include_merkle)| {
                let principal_permission_form = match path_form {
                    FilesystemPathFormDescriptor::RootDirectory { .. } => {
                        PrincipalPermissionFormDescriptor::DirectoryExclusive
                    }
                    FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                    | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                    | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
                    | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => candidate_perm,
                };
                let merkle_root_form = if include_merkle {
                    match path_form {
                        FilesystemPathFormDescriptor::ContentAddressedMerkle {
                            object_role: MerkleObjectRole::Plaintext,
                            ..
                        } => Some(MerkleRootForm::PlaintextPublic { codec_kind }),
                        FilesystemPathFormDescriptor::ContentAddressedMerkle {
                            object_role: MerkleObjectRole::Ciphertext,
                            commitment_scheme,
                            ..
                        } => Some(MerkleRootForm::Ciphertext {
                            scheme_id: commitment_scheme,
                            codec_kind,
                        }),
                        FilesystemPathFormDescriptor::ContentAddressedMerkle {
                            object_role: MerkleObjectRole::Sidecar,
                            commitment_scheme,
                            ..
                        } => Some(MerkleRootForm::Sidecar {
                            scheme_id: commitment_scheme,
                            codec_kind,
                        }),
                        FilesystemPathFormDescriptor::ContentAddressedMerkle {
                            object_role: MerkleObjectRole::ClaimSet,
                            ..
                        }
                        | FilesystemPathFormDescriptor::RootDirectory { .. }
                        | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                        | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => None,
                    }
                } else {
                    None
                };
                FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form,
                    atomic_write_form: None,
                    single_use_input_form,
                    merkle_root_form,
                })
                .expect("generated non-write FilesystemInputSlotFormsParams are valid")
            },
        )
        .boxed()
}

fn arb_write_input_slot_forms_for_scope(
    holder_scope: FilesystemHolderScope,
) -> BoxedStrategy<FilesystemInputSlotForms> {
    arb_atomic_write_form_for_scope(holder_scope)
        .prop_flat_map(|write_form| {
            arb_non_root_path_form_matching_write(write_form).prop_map(move |target_path_form| {
                FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
                    target_path_form,
                    principal_permission_form: write_form.target_permission(),
                    atomic_write_form: Some(write_form),
                    single_use_input_form: write_form.optional_single_use_input(),
                    merkle_root_form: write_form.required_merkle_root_form(),
                })
                .expect(
                    "generated write FilesystemInputSlotFormsParams satisfy cross-slot invariants",
                )
            })
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy covering valid write and non-write [`FilesystemInputSlotForms`] across all holder scopes and cross-slot relations.
pub fn arb_filesystem_input_slot_forms() -> BoxedStrategy<FilesystemInputSlotForms> {
    let mut arms = Vec::new();
    for scope in FilesystemHolderScope::ALL {
        arms.push(arb_non_write_input_slot_forms_for_scope(scope));
        arms.push(arb_write_input_slot_forms_for_scope(scope));
    }
    Union::new(arms).boxed()
}

fn arb_deadline_millis() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_FILESYSTEM_CALL_DEADLINE_MILLIS),
        Just(MAX_FILESYSTEM_CALL_DEADLINE_MILLIS),
        MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy covering every valid [`FilesystemStagePlanParams`] across all operations, scopes, effects, byte bounds, and deadlines.
pub fn arb_filesystem_stage_plan_params() -> BoxedStrategy<FilesystemStagePlanParams> {
    (
        arb_from_slice(&FilesystemHolderScope::ALL),
        arb_from_slice(&FilesystemOperationKind::ALL),
        any::<bool>(),
        arb_deadline_millis(),
    )
        .prop_flat_map(
            |(holder_scope, operation_kind, admits_crash_repetition, call_deadline_millis)| {
                match operation_kind {
                    FilesystemOperationKind::ReadCommittedEntry => (
                        arb_non_write_input_slot_forms_for_scope(holder_scope),
                        any::<bool>(),
                        prop_oneof![
                            Just(MIN_ATOMIC_WRITE_MAX_BYTES),
                            Just(MAX_ATOMIC_WRITE_PAYLOAD_BYTES),
                            MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                        ],
                    )
                        .prop_map(
                            move |(expected_input_forms, can_refuse_after_admission, max_io_bytes)| {
                                FilesystemStagePlanParams::try_new(
                                    FilesystemStagePlanParamsConstructorParams {
                                        holder_scope,
                                        operation_kind,
                                        expected_input_forms,
                                        effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                                            can_refuse_after_admission,
                                        },
                                        admits_crash_repetition,
                                        max_io_bytes,
                                        call_deadline_millis,
                                    },
                                )
                                .expect("generated ReadCommittedEntry stage plan is valid")
                            },
                        )
                        .boxed(),
                    FilesystemOperationKind::AtomicTempThenRenameWrite => (
                        arb_filesystem_finality_declaration(),
                        arb_atomic_write_form_for_scope(holder_scope),
                    )
                        .prop_flat_map(move |(finality, base_write_form)| {
                            let adjusted_write = if finality.finality_mode()
                                == FilesystemFinalityMode::Compensable
                                && base_write_form.replacement_policy()
                                    != AtomicTargetReplacementPolicy::ProvisionalBackupSwap
                            {
                                AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                                    holder_scope: base_write_form.holder_scope(),
                                    target_permission: base_write_form.target_permission(),
                                    replacement_policy:
                                        AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                                    payload_persistence: base_write_form.payload_persistence(),
                                    optional_single_use_input: base_write_form
                                        .optional_single_use_input(),
                                    required_merkle_root_form: base_write_form
                                        .required_merkle_root_form(),
                                    settled_output_custody: base_write_form
                                        .settled_output_custody(),
                                    max_payload_bytes: base_write_form.max_payload_bytes(),
                                })
                                .expect("adjusting replacement_policy to ProvisionalBackupSwap preserves validity")
                            } else {
                                base_write_form
                            };
                            arb_non_root_path_form_matching_write(adjusted_write).prop_map(
                                move |target_path_form| {
                                    let expected_input_forms = FilesystemInputSlotForms::try_new(
                                        FilesystemInputSlotFormsParams {
                                            target_path_form,
                                            principal_permission_form: adjusted_write
                                                .target_permission(),
                                            atomic_write_form: Some(adjusted_write),
                                            single_use_input_form: adjusted_write
                                                .optional_single_use_input(),
                                            merkle_root_form: adjusted_write
                                                .required_merkle_root_form(),
                                        },
                                    )
                                    .expect("aligned write input slots are valid");
                                    FilesystemStagePlanParams::try_new(
                                        FilesystemStagePlanParamsConstructorParams {
                                            holder_scope,
                                            operation_kind,
                                            expected_input_forms,
                                            effect_declaration:
                                                FilesystemEffectDeclaration::Irreversible(finality),
                                            admits_crash_repetition,
                                            max_io_bytes: adjusted_write.max_payload_bytes(),
                                            call_deadline_millis,
                                        },
                                    )
                                    .expect("generated AtomicTempThenRenameWrite stage plan is valid")
                                },
                            )
                        })
                        .boxed(),
                    FilesystemOperationKind::EnsureScopedDirectory
                    | FilesystemOperationKind::FinalizeProvisionalWrite
                    | FilesystemOperationKind::CompensateProvisionalWrite
                    | FilesystemOperationKind::RemoveScopedEntry => (
                        arb_non_write_input_slot_forms_for_scope(holder_scope),
                        arb_filesystem_finality_declaration(),
                        prop_oneof![
                            Just(0_u64),
                            Just(MIN_ATOMIC_WRITE_MAX_BYTES),
                            Just(MAX_ATOMIC_WRITE_PAYLOAD_BYTES),
                            0_u64..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                        ],
                    )
                        .prop_map(move |(expected_input_forms, finality, max_io_bytes)| {
                            FilesystemStagePlanParams::try_new(
                                FilesystemStagePlanParamsConstructorParams {
                                    holder_scope,
                                    operation_kind,
                                    expected_input_forms,
                                    effect_declaration: FilesystemEffectDeclaration::Irreversible(
                                        finality,
                                    ),
                                    admits_crash_repetition,
                                    max_io_bytes,
                                    call_deadline_millis,
                                },
                            )
                            .expect("generated mutating non-write stage plan is valid")
                        })
                        .boxed(),
                }
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy covering every valid [`FilesystemDeclaration`] across member identifiers, holder scopes, bounded `BTreeSet` forms, and ceilings.
pub fn arb_filesystem_declaration() -> BoxedStrategy<FilesystemDeclaration> {
    (
        arb_from_slice(&FilesystemIdentifier::ALL),
        arb_from_slice(&FilesystemHolderScope::ALL),
        collection::btree_set(arb_from_slice(&FilesystemOperationKind::ALL), 1..=6),
        arb_deadline_millis(),
    )
        .prop_flat_map(
            |(identifier, holder_scope, admitted_operations, max_supported_deadline_millis)| {
                let min_writes = usize::from(
                    admitted_operations
                        .contains(&FilesystemOperationKind::AtomicTempThenRenameWrite),
                );
                let min_finality = usize::from(
                    admitted_operations
                        .iter()
                        .copied()
                        .any(FilesystemOperationKind::is_irreversible_mutation),
                );
                (
                    collection::btree_set(
                        arb_path_form_for_scope(holder_scope),
                        1..=MAX_DECLARED_FILESYSTEM_PATH_FORMS.min(6),
                    ),
                    collection::btree_set(
                        arb_principal_permission_form_descriptor_for_scope(holder_scope),
                        1..=4,
                    ),
                    collection::btree_set(
                        arb_atomic_write_form_for_scope(holder_scope),
                        min_writes..=MAX_DECLARED_ATOMIC_WRITE_FORMS.min(4),
                    ),
                    collection::btree_set(
                        arb_persistable_single_use_form(),
                        0..=MAX_DECLARED_SINGLE_USE_FORMS.min(4),
                    ),
                    collection::btree_set(
                        arb_filesystem_finality_declaration(),
                        min_finality..=MAX_DECLARED_FINALITY_MODES.min(4),
                    ),
                    prop_oneof![
                        Just(MIN_ATOMIC_WRITE_MAX_BYTES),
                        Just(MAX_ATOMIC_WRITE_PAYLOAD_BYTES),
                        MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                    ],
                )
                    .prop_map(
                        move |(
                            admitted_path_forms,
                            admitted_permission_forms,
                            admitted_atomic_write_forms,
                            admitted_single_use_forms,
                            admitted_finality_declarations,
                            candidate_ceiling,
                        )| {
                            let max_write_bytes = admitted_atomic_write_forms
                                .iter()
                                .map(AtomicWriteFormDescriptor::max_payload_bytes)
                                .max()
                                .unwrap_or(MIN_ATOMIC_WRITE_MAX_BYTES);
                            let max_supported_io_bytes = candidate_ceiling.max(max_write_bytes);
                            FilesystemDeclaration::try_new(FilesystemDeclarationParams {
                                identifier,
                                holder_scope,
                                admitted_operations: admitted_operations.clone(),
                                admitted_path_forms,
                                admitted_permission_forms,
                                admitted_atomic_write_forms,
                                admitted_single_use_forms,
                                admitted_finality_declarations,
                                max_supported_io_bytes,
                                max_supported_deadline_millis,
                            })
                            .expect("generated FilesystemDeclarationParams satisfy all bounds")
                        },
                    )
            },
        )
        .boxed()
}
