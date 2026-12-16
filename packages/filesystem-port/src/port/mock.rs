//! Reusable `test-support` builders (`*Overrides` and `build_*`) for [`super`] relative-path, target-path, write-payload, slot-descriptor, fresh-input, resume-input, and port-call types.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdView,
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView, build_deployment_id,
    build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    build_merkle_root, build_merkle_root_product,
};

use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemHolderScope, FilesystemPathFormDescriptor,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor, StagingTempKeyDescriptorOverrides,
    build_atomic_write_form_descriptor, build_staging_temp_key_descriptor,
};

use super::interface::{
    ContentAddressedArtifactKind, FilesystemReceivedSlotDescriptors, FilesystemTargetPath,
    FilesystemTargetPathParams, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayload, FilesystemWritePayloadParams, ScopedRelativePath,
    ScopedRelativePathParams, StagingArtifactRole,
};

const DEFAULT_RELATIVE_PATH: &str = "configs/daemon.toml";
pub(super) const DEFAULT_WRITE_BYTES: &[u8] = b"chaintorrent-default-atomic-payload";

pub(super) fn build_merkle_root_for_scheme(
    scheme_id: CommitmentSchemeId,
    fill_byte: u8,
) -> protocol_products::merkle_commitment::MerkleRoot {
    let non_zero = if fill_byte == 0_u8 {
        0x42_u8
    } else {
        fill_byte
    };
    let bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [non_zero; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            buf[..32].fill(non_zero);
            buf
        }
    };
    build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(scheme_id),
        bytes: Some(bytes),
    })
}

pub(super) fn build_merkle_root_product_for_form(
    form: MerkleRootForm,
    fill_byte: u8,
) -> MerkleRootProduct {
    let view = match form {
        MerkleRootForm::PlaintextPublic { .. } => MerkleRootView::PlaintextPublic {
            root: build_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, fill_byte),
        },
        MerkleRootForm::PlaintextKeyed { scheme_id, .. } => MerkleRootView::PlaintextKeyed {
            scheme_id,
            root: build_merkle_root_for_scheme(scheme_id, fill_byte),
        },
        MerkleRootForm::PlaintextAbsent { .. } => MerkleRootView::PlaintextAbsent,
        MerkleRootForm::Ciphertext { scheme_id, .. } => MerkleRootView::Ciphertext {
            scheme_id,
            root: build_merkle_root_for_scheme(scheme_id, fill_byte),
        },
        MerkleRootForm::Sidecar { scheme_id, .. } => MerkleRootView::Sidecar {
            scheme_id,
            root: build_merkle_root_for_scheme(scheme_id, fill_byte),
        },
        MerkleRootForm::ClaimSet { .. } => MerkleRootView::ClaimSet {
            root: build_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, fill_byte),
        },
    };
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_target_path_matching_form(
    path_form: FilesystemPathFormDescriptor,
) -> FilesystemTargetPath {
    let spec = match path_form {
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir,
        } => FilesystemTargetPathSpec::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir,
        },
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope,
            max_relative_depth,
        } => {
            let raw = if max_relative_depth >= 2 {
                DEFAULT_RELATIVE_PATH.to_owned()
            } else {
                "daemon.toml".to_owned()
            };
            FilesystemTargetPathSpec::NamedRelativeEntry {
                holder_scope,
                max_relative_depth,
                relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                    raw_relative_path: Some(raw),
                }),
            }
        }
        FilesystemPathFormDescriptor::IdentityPartitioned {
            holder_scope,
            principal_form,
            optional_deployment_form,
            max_relative_depth,
        } => {
            let principal_view = match principal_form {
                PrincipalIdFormDescriptor::EvmBytes20 => {
                    PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
                    })
                }
                PrincipalIdFormDescriptor::ProtocolBytes64 => {
                    PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
                    })
                }
            };
            let principal_id = build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_form),
                view: Some(principal_view),
            });
            let optional_deployment_id = optional_deployment_form.map(|dep_form| {
                build_deployment_id(DeploymentIdConstructorParamsOverrides {
                    form_descriptor: Some(dep_form),
                    view: Some(DeploymentIdView {
                        bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
                    }),
                })
            });
            let raw = if max_relative_depth >= 2 {
                DEFAULT_RELATIVE_PATH.to_owned()
            } else {
                "state.bin".to_owned()
            };
            FilesystemTargetPathSpec::IdentityPartitioned {
                holder_scope,
                principal_id,
                optional_deployment_id,
                max_relative_depth,
                relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                    raw_relative_path: Some(raw),
                }),
            }
        }
        FilesystemPathFormDescriptor::ContentAddressedMerkle {
            holder_scope,
            object_role,
            commitment_scheme,
            sharding_layout,
        } => FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope,
            object_role,
            sharding_layout,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: build_merkle_root_for_scheme(commitment_scheme, 0xAB_u8),
        },
        FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope,
            scope_kind,
        } => {
            let key = build_stage_idempotency_key(
                boundary_wrappers::idempotency_primitives::StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(scope_kind),
                    ..Default::default()
                },
            );
            FilesystemTargetPathSpec::SameVolumeStagingTemp {
                holder_scope,
                scope_kind,
                staging_key: build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
                    idempotency_key: Some(key),
                    fencing_token: None,
                }),
                artifact_role: StagingArtifactRole::StagingTemp,
            }
        }
    };
    FilesystemTargetPath::try_new(FilesystemTargetPathParams { spec })
        .expect("target path constructed from valid FilesystemPathFormDescriptor is valid")
}

/// Optional field overrides for [`build_scoped_relative_path_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScopedRelativePathParamsOverrides {
    /// Optional replacement `raw_relative_path`.
    pub raw_relative_path: Option<String>,
}

/// Builds a valid [`ScopedRelativePathParams`] with canonical `'/'`-separated relative path defaults.
#[must_use]
pub fn build_scoped_relative_path_params(
    overrides: ScopedRelativePathParamsOverrides,
) -> ScopedRelativePathParams {
    ScopedRelativePathParams {
        raw_relative_path: overrides
            .raw_relative_path
            .unwrap_or_else(|| DEFAULT_RELATIVE_PATH.to_owned()),
    }
}

/// Optional field overrides for [`build_scoped_relative_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScopedRelativePathOverrides {
    /// Optional replacement `raw_relative_path`.
    pub raw_relative_path: Option<String>,
}

/// Builds a valid [`ScopedRelativePath`] via [`ScopedRelativePath::try_new`].
#[must_use]
pub fn build_scoped_relative_path(overrides: ScopedRelativePathOverrides) -> ScopedRelativePath {
    ScopedRelativePath::try_new(build_scoped_relative_path_params(
        ScopedRelativePathParamsOverrides {
            raw_relative_path: overrides.raw_relative_path,
        },
    ))
    .expect("built ScopedRelativePathParams satisfy relative-path invariants")
}

/// Optional field overrides for [`build_filesystem_target_path_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FilesystemTargetPathParamsOverrides {
    /// Optional replacement [`FilesystemTargetPathSpec`].
    pub spec: Option<FilesystemTargetPathSpec>,
}

/// Builds a valid [`FilesystemTargetPathParams`] defaulting to `ConfigurationStore` `NamedRelativeEntry`.
#[must_use]
pub fn build_filesystem_target_path_params(
    overrides: FilesystemTargetPathParamsOverrides,
) -> FilesystemTargetPathParams {
    FilesystemTargetPathParams {
        spec: overrides
            .spec
            .unwrap_or_else(|| FilesystemTargetPathSpec::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 4_u8,
                relative_path: build_scoped_relative_path(Default::default()),
            }),
    }
}

/// Optional field overrides for [`build_filesystem_target_path`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FilesystemTargetPathOverrides {
    /// Optional replacement [`FilesystemTargetPathSpec`].
    pub spec: Option<FilesystemTargetPathSpec>,
}

/// Builds a valid [`FilesystemTargetPath`] via [`FilesystemTargetPath::try_new`].
#[must_use]
pub fn build_filesystem_target_path(
    overrides: FilesystemTargetPathOverrides,
) -> FilesystemTargetPath {
    FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: overrides.spec,
        },
    ))
    .expect("built FilesystemTargetPathParams satisfy target-path invariants")
}

/// Optional field overrides for [`build_filesystem_write_payload_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemWritePayloadParamsOverrides {
    /// Optional replacement [`AtomicWriteFormDescriptor`].
    pub write_form: Option<AtomicWriteFormDescriptor>,
    /// Optional replacement [`FilesystemWriteContent`].
    pub content: Option<FilesystemWriteContent>,
}

/// Builds a valid [`FilesystemWritePayloadParams`] aligning default `content` with `write_form.payload_persistence()`.
#[must_use]
pub fn build_filesystem_write_payload_params(
    overrides: FilesystemWritePayloadParamsOverrides,
) -> FilesystemWritePayloadParams {
    let write_form = overrides
        .write_form
        .unwrap_or_else(|| build_atomic_write_form_descriptor(Default::default()));
    let content = overrides
        .content
        .unwrap_or_else(|| match write_form.payload_persistence() {
            PayloadPersistenceClass::PublicOrAtRestCiphertext => {
                let cap = usize::try_from(write_form.max_payload_bytes()).unwrap_or(usize::MAX);
                let slice_len = DEFAULT_WRITE_BYTES.len().min(cap);
                FilesystemWriteContent::PublicOrAtRestCiphertext(
                    DEFAULT_WRITE_BYTES.get(..slice_len).unwrap_or(&[]).to_vec(),
                )
            }
            PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => {
                let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(vec![0x5A_u8; secret_form.declared_byte_length()]),
                });
                FilesystemWriteContent::CustodyProtectedSecret(secret)
            }
        });
    FilesystemWritePayloadParams {
        write_form,
        content,
    }
}

/// Optional field overrides for [`build_filesystem_write_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemWritePayloadOverrides {
    /// Optional replacement [`AtomicWriteFormDescriptor`].
    pub write_form: Option<AtomicWriteFormDescriptor>,
    /// Optional replacement [`FilesystemWriteContent`].
    pub content: Option<FilesystemWriteContent>,
}

/// Builds a valid [`FilesystemWritePayload`] via [`FilesystemWritePayload::try_new`].
#[must_use]
pub fn build_filesystem_write_payload(
    overrides: FilesystemWritePayloadOverrides,
) -> FilesystemWritePayload {
    FilesystemWritePayload::try_new(build_filesystem_write_payload_params(
        FilesystemWritePayloadParamsOverrides {
            write_form: overrides.write_form,
            content: overrides.content,
        },
    ))
    .expect("built FilesystemWritePayloadParams satisfy write-payload invariants")
}

/// Optional field overrides for [`build_filesystem_received_slot_descriptors`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemReceivedSlotDescriptorsOverrides {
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

/// Builds a valid [`FilesystemReceivedSlotDescriptors`] with cross-slot-compatible `ConfigurationStore` defaults.
#[must_use]
pub fn build_filesystem_received_slot_descriptors(
    overrides: FilesystemReceivedSlotDescriptorsOverrides,
) -> FilesystemReceivedSlotDescriptors {
    let default_write = build_atomic_write_form_descriptor(Default::default());
    FilesystemReceivedSlotDescriptors {
        target_path_form: overrides.target_path_form.unwrap_or(
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 4_u8,
            },
        ),
        principal_permission_form: overrides
            .principal_permission_form
            .unwrap_or(PrincipalPermissionFormDescriptor::FileReadWrite),
        atomic_write_form: overrides.atomic_write_form.unwrap_or(Some(default_write)),
        single_use_input_form: overrides.single_use_input_form.unwrap_or(None),
        merkle_root_form: overrides.merkle_root_form.unwrap_or(None),
    }
}
