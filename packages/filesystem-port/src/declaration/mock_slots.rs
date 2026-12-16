//! Reusable `test-support` builders for [`super::FilesystemInputSlotFormsParams`] and [`super::FilesystemInputSlotForms`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleObjectRole, MerkleRootForm};

use super::interface::{
    AtomicWriteFormDescriptor, FilesystemHolderScope, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor,
};
use super::mock::{
    AtomicWriteFormDescriptorOverrides, DEFAULT_HOLDER_SCOPE, build_atomic_write_form_descriptor,
    default_merkle_root_form_for_scope, default_path_form_for_scope,
};

/// Optional field overrides for [`build_filesystem_input_slot_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemInputSlotFormsParamsOverrides {
    /// Optional replacement [`FilesystemPathFormDescriptor`].
    pub target_path_form: Option<FilesystemPathFormDescriptor>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub principal_permission_form: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `atomic_write_form`.
    pub atomic_write_form: Option<Option<AtomicWriteFormDescriptor>>,
    /// Optional replacement `single_use_input_form`.
    pub single_use_input_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `merkle_root_form`.
    pub merkle_root_form: Option<Option<MerkleRootForm>>,
}

/// Builds a valid [`FilesystemInputSlotFormsParams`] with cross-slot aligned defaults.
#[must_use]
pub fn build_filesystem_input_slot_forms_params(
    overrides: FilesystemInputSlotFormsParamsOverrides,
) -> FilesystemInputSlotFormsParams {
    let atomic_write_form =
        overrides
            .atomic_write_form
            .unwrap_or_else(|| match overrides.target_path_form {
                Some(FilesystemPathFormDescriptor::RootDirectory { .. }) => None,
                Some(path_form) => {
                    let scope = path_form.holder_scope();
                    let default_perm = overrides.principal_permission_form.unwrap_or(match scope {
                        FilesystemHolderScope::PlaintextCasStore
                        | FilesystemHolderScope::CiphertextStore => {
                            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
                        }
                        FilesystemHolderScope::ConfigurationStore
                        | FilesystemHolderScope::JobAndIdempotencyStore
                        | FilesystemHolderScope::IpcEndpointDirectory
                        | FilesystemHolderScope::LogsAndMetricsStore
                        | FilesystemHolderScope::TemporaryDirectory
                        | FilesystemHolderScope::CustodyKeyringStore
                        | FilesystemHolderScope::ServiceLifecycleStore
                        | FilesystemHolderScope::PackageManagerConfigScope => {
                            PrincipalPermissionFormDescriptor::FileReadWrite
                        }
                    });
                    let aligned_merkle = match path_form {
                        FilesystemPathFormDescriptor::ContentAddressedMerkle {
                            object_role,
                            commitment_scheme,
                            ..
                        } => match object_role {
                            MerkleObjectRole::Plaintext => Some(MerkleRootForm::PlaintextPublic {
                                codec_kind: MerkleCodecKind::FieldFrame,
                            }),
                            MerkleObjectRole::Ciphertext => Some(MerkleRootForm::Ciphertext {
                                scheme_id: commitment_scheme,
                                codec_kind: MerkleCodecKind::FieldFrame,
                            }),
                            MerkleObjectRole::Sidecar => Some(MerkleRootForm::Sidecar {
                                scheme_id: commitment_scheme,
                                codec_kind: MerkleCodecKind::FieldFrame,
                            }),
                            MerkleObjectRole::ClaimSet => Some(MerkleRootForm::ClaimSet {
                                codec_kind: MerkleCodecKind::FieldFrame,
                            }),
                        },
                        FilesystemPathFormDescriptor::RootDirectory { .. }
                        | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                        | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => {
                            default_merkle_root_form_for_scope(scope)
                        }
                    };
                    if default_perm.is_directory_posture()
                        || !default_perm.is_admitted_for_holder_scope(scope)
                    {
                        None
                    } else {
                        Some(build_atomic_write_form_descriptor(
                            AtomicWriteFormDescriptorOverrides {
                                holder_scope: Some(scope),
                                target_permission: Some(default_perm),
                                optional_single_use_input: overrides.single_use_input_form,
                                required_merkle_root_form: Some(
                                    overrides.merkle_root_form.unwrap_or(aligned_merkle),
                                ),
                                ..Default::default()
                            },
                        ))
                    }
                }
                None => Some(build_atomic_write_form_descriptor(
                    AtomicWriteFormDescriptorOverrides {
                        target_permission: overrides
                            .principal_permission_form
                            .filter(|p| !p.is_directory_posture()),
                        optional_single_use_input: overrides.single_use_input_form,
                        required_merkle_root_form: overrides.merkle_root_form,
                        ..Default::default()
                    },
                )),
            });
    let default_scope = atomic_write_form.map_or(DEFAULT_HOLDER_SCOPE, |w| w.holder_scope());
    let target_path_form = overrides
        .target_path_form
        .unwrap_or_else(|| default_path_form_for_scope(default_scope));
    let default_permission = match (target_path_form, atomic_write_form) {
        (FilesystemPathFormDescriptor::RootDirectory { .. }, _) => {
            PrincipalPermissionFormDescriptor::DirectoryExclusive
        }
        (_, Some(w)) => w.target_permission(),
        (_, None) => PrincipalPermissionFormDescriptor::FileReadWrite,
    };
    let principal_permission_form = overrides
        .principal_permission_form
        .unwrap_or(default_permission);
    let single_use_input_form = overrides
        .single_use_input_form
        .unwrap_or_else(|| atomic_write_form.and_then(|w| w.optional_single_use_input()));
    let merkle_root_form = overrides.merkle_root_form.unwrap_or_else(|| {
        if let Some(w) = atomic_write_form {
            w.required_merkle_root_form()
        } else {
            match target_path_form {
                FilesystemPathFormDescriptor::ContentAddressedMerkle {
                    object_role: MerkleObjectRole::Plaintext,
                    ..
                } => Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                FilesystemPathFormDescriptor::ContentAddressedMerkle {
                    object_role: MerkleObjectRole::Ciphertext,
                    commitment_scheme,
                    ..
                } => Some(MerkleRootForm::Ciphertext {
                    scheme_id: commitment_scheme,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                FilesystemPathFormDescriptor::ContentAddressedMerkle {
                    object_role: MerkleObjectRole::Sidecar,
                    commitment_scheme,
                    ..
                } => Some(MerkleRootForm::Sidecar {
                    scheme_id: commitment_scheme,
                    codec_kind: MerkleCodecKind::FieldFrame,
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
        }
    });
    FilesystemInputSlotFormsParams {
        target_path_form,
        principal_permission_form,
        atomic_write_form,
        single_use_input_form,
        merkle_root_form,
    }
}

/// Optional field overrides for [`build_filesystem_input_slot_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemInputSlotFormsOverrides {
    /// Optional replacement [`FilesystemPathFormDescriptor`].
    pub target_path_form: Option<FilesystemPathFormDescriptor>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub principal_permission_form: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `atomic_write_form`.
    pub atomic_write_form: Option<Option<AtomicWriteFormDescriptor>>,
    /// Optional replacement `single_use_input_form`.
    pub single_use_input_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `merkle_root_form`.
    pub merkle_root_form: Option<Option<MerkleRootForm>>,
}

/// Builds a valid [`FilesystemInputSlotForms`] via [`FilesystemInputSlotForms::try_new`].
#[must_use]
pub fn build_filesystem_input_slot_forms(
    overrides: FilesystemInputSlotFormsOverrides,
) -> FilesystemInputSlotForms {
    FilesystemInputSlotForms::try_new(build_filesystem_input_slot_forms_params(
        FilesystemInputSlotFormsParamsOverrides {
            target_path_form: overrides.target_path_form,
            principal_permission_form: overrides.principal_permission_form,
            atomic_write_form: overrides.atomic_write_form,
            single_use_input_form: overrides.single_use_input_form,
            merkle_root_form: overrides.merkle_root_form,
        },
    ))
    .expect("built FilesystemInputSlotFormsParams satisfy cross-slot invariants")
}
