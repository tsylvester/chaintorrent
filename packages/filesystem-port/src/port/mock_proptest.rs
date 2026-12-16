//! Deterministic seeded multi-sample `proptest` strategies (`arb_scoped_relative_path`, `arb_filesystem_target_path`, and `arb_filesystem_write_payload`) for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdView,
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView, build_deployment_id,
    build_principal_id,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemHolderScope, FilesystemPathFormDescriptor, MAX_PATH_SEGMENT_BYTE_LENGTH,
    MAX_RELATIVE_PATH_DEPTH, MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_PATH_SEGMENT_BYTE_LENGTH, MIN_RELATIVE_PATH_DEPTH, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptorOverrides,
    arb_filesystem_path_form_descriptor, build_staging_temp_key_descriptor,
};

use super::interface::{
    ContentAddressedArtifactKind, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams, RESERVED_STAGING_DIRECTORY_SEGMENT, ScopedRelativePath,
    ScopedRelativePathParams, StagingArtifactRole,
};
use super::mock::build_merkle_root_for_scheme;

pub(super) fn arb_from_slice<T: Copy + std::fmt::Debug + 'static>(
    items: &'static [T],
) -> BoxedStrategy<T> {
    let arms: Vec<BoxedStrategy<T>> = items
        .iter()
        .copied()
        .map(|item| Just(item).boxed())
        .collect();
    Union::new(arms).boxed()
}

fn arb_segment_of_len(byte_len: usize) -> BoxedStrategy<String> {
    const SAFE_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
    (0_usize..SAFE_CHARS.len())
        .prop_map(move |idx| {
            let ch = char::from(SAFE_CHARS.get(idx).copied().unwrap_or(b'a'));
            let mut seg = String::with_capacity(byte_len);
            for pos in 0..byte_len {
                if pos == 0 && ch == 't' && byte_len == 3 {
                    seg.push('s');
                } else {
                    seg.push(ch);
                }
            }
            if seg.eq_ignore_ascii_case(RESERVED_STAGING_DIRECTORY_SEGMENT) {
                "data".to_owned()
            } else {
                seg
            }
        })
        .boxed()
}

pub(super) fn arb_scoped_relative_path_up_to_depth(
    max_depth: u8,
) -> BoxedStrategy<ScopedRelativePath> {
    let clamped_max = max_depth.clamp(MIN_RELATIVE_PATH_DEPTH, MAX_RELATIVE_PATH_DEPTH);
    let max_segments = usize::from(clamped_max);
    let depth_strategy = prop_oneof![Just(1_usize), Just(max_segments), 1_usize..=max_segments,];
    depth_strategy
        .prop_flat_map(|depth| {
            let per_segment_cap = if depth <= 3 {
                MAX_PATH_SEGMENT_BYTE_LENGTH
            } else {
                60_usize
            };
            let seg_len = prop_oneof![
                Just(MIN_PATH_SEGMENT_BYTE_LENGTH),
                Just(per_segment_cap),
                MIN_PATH_SEGMENT_BYTE_LENGTH..=per_segment_cap,
            ];
            collection::vec(seg_len.prop_flat_map(arb_segment_of_len), depth)
        })
        .prop_map(|mut segments| {
            if segments
                .first()
                .is_some_and(|first| first.eq_ignore_ascii_case(RESERVED_STAGING_DIRECTORY_SEGMENT))
                && let Some(first) = segments.first_mut()
            {
                *first = "entry".to_owned();
            }
            let mut joined = segments.join("/");
            if joined.len() > MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH {
                joined.truncate(MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH);
                while joined.ends_with('/') || joined.ends_with('.') || joined.ends_with(' ') {
                    joined.pop();
                }
            }
            ScopedRelativePath::try_new(ScopedRelativePathParams {
                raw_relative_path: joined,
            })
            .expect("generated relative path segments satisfy ScopedRelativePath invariants")
        })
        .boxed()
}

/// Deterministic seeded multi-sample `proptest` strategy emitting valid [`ScopedRelativePath`] instances across boundary and interior depths and segment widths.
pub fn arb_scoped_relative_path() -> BoxedStrategy<ScopedRelativePath> {
    arb_scoped_relative_path_up_to_depth(MAX_RELATIVE_PATH_DEPTH)
}

pub(super) fn arb_staging_key_for_scope(
    scope_kind: IdempotencyScopeKind,
) -> BoxedStrategy<crate::declaration::StagingTempKeyDescriptor> {
    (
        1_u8..=255_u8,
        1_u8..=255_u8,
        1_700_000_000_000_u64..=1_700_000_999_999_u64,
        1_u64..=128_u64,
    )
        .prop_map(move |(corr_byte, digest_byte, issued_at, seq)| {
            let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope_kind),
                correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([digest_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(issued_at),
            });
            let token = build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(seq),
            });
            build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
                idempotency_key: Some(key),
                fencing_token: Some(token),
            })
        })
        .boxed()
}

pub(super) fn arb_target_path_for_descriptor(
    descriptor: FilesystemPathFormDescriptor,
) -> BoxedStrategy<FilesystemTargetPath> {
    match descriptor {
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir,
        } => Just(
            FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                spec: FilesystemTargetPathSpec::RootDirectory {
                    holder_scope,
                    includes_same_volume_staging_dir,
                },
            })
            .expect("RootDirectory target path is valid"),
        )
        .boxed(),
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope,
            max_relative_depth,
        } => arb_scoped_relative_path_up_to_depth(max_relative_depth)
            .prop_map(move |relative_path| {
                FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                    spec: FilesystemTargetPathSpec::NamedRelativeEntry {
                        holder_scope,
                        max_relative_depth,
                        relative_path,
                    },
                })
                .expect("NamedRelativeEntry target path within max_relative_depth is valid")
            })
            .boxed(),
        FilesystemPathFormDescriptor::IdentityPartitioned {
            holder_scope,
            principal_form,
            optional_deployment_form,
            max_relative_depth,
        } => (
            1_u8..=255_u8,
            1_u8..=255_u8,
            arb_scoped_relative_path_up_to_depth(max_relative_depth),
        )
            .prop_map(move |(principal_fill, dep_fill, relative_path)| {
                let principal_view = match principal_form {
                    PrincipalIdFormDescriptor::EvmBytes20 => {
                        PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                            bytes: [principal_fill; EVM_PRINCIPAL_ID_BYTES],
                        })
                    }
                    PrincipalIdFormDescriptor::ProtocolBytes64 => {
                        PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                            bytes: [principal_fill; BYTES64_IDENTIFIER_BYTES],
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
                            bytes: [dep_fill; BYTES64_IDENTIFIER_BYTES],
                        }),
                    })
                });
                FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                    spec: FilesystemTargetPathSpec::IdentityPartitioned {
                        holder_scope,
                        principal_id,
                        optional_deployment_id,
                        max_relative_depth,
                        relative_path,
                    },
                })
                .expect("IdentityPartitioned target path is valid")
            })
            .boxed(),
        FilesystemPathFormDescriptor::ContentAddressedMerkle {
            holder_scope,
            object_role,
            commitment_scheme,
            sharding_layout,
        } => (
            arb_from_slice(&ContentAddressedArtifactKind::ALL),
            1_u8..=255_u8,
        )
            .prop_map(move |(artifact_kind, fill_byte)| {
                FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                    spec: FilesystemTargetPathSpec::ContentAddressedMerkle {
                        holder_scope,
                        object_role,
                        sharding_layout,
                        artifact_kind,
                        merkle_root: build_merkle_root_for_scheme(commitment_scheme, fill_byte),
                    },
                })
                .expect("ContentAddressedMerkle target path is valid")
            })
            .boxed(),
        FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope,
            scope_kind,
        } => (
            arb_staging_key_for_scope(scope_kind),
            arb_from_slice(&StagingArtifactRole::ALL),
        )
            .prop_map(move |(staging_key, artifact_role)| {
                FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                    spec: FilesystemTargetPathSpec::SameVolumeStagingTemp {
                        holder_scope,
                        scope_kind,
                        staging_key,
                        artifact_role,
                    },
                })
                .expect("SameVolumeStagingTemp target path with matching scope_kind is valid")
            })
            .boxed(),
    }
}

/// Deterministic seeded multi-sample `proptest` strategy covering all five [`FilesystemTargetPathSpec`] arms across all ten holder scopes.
pub fn arb_filesystem_target_path() -> BoxedStrategy<FilesystemTargetPath> {
    arb_filesystem_path_form_descriptor()
        .prop_flat_map(arb_target_path_for_descriptor)
        .boxed()
}

fn arb_bounded_custody_secret_form() -> BoxedStrategy<SecretFormDescriptor> {
    let byte_len = prop_oneof![
        Just(MIN_SECRET_BYTE_LENGTH),
        Just(32_usize),
        Just(256_usize),
        MIN_SECRET_BYTE_LENGTH..=256_usize,
    ];
    (0_u8..7_u8, byte_len)
        .prop_map(|(selector, declared_byte_length)| match selector {
            0 => SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length,
            },
            1 => SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length,
            },
            2 => SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            },
            3 => SecretFormDescriptor::IssuanceSecret {
                declared_byte_length,
            },
            4 => SecretFormDescriptor::HolderSeed {
                declared_byte_length,
            },
            5 => SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            },
            _ => SecretFormDescriptor::WrappingKey {
                declared_byte_length,
            },
        })
        .boxed()
}

/// Deterministic seeded multi-sample `proptest` strategy covering public/ciphertext and `CustodyProtectedSecret` [`FilesystemWritePayload`] instances across all scopes and permission postures.
pub fn arb_filesystem_write_payload() -> BoxedStrategy<FilesystemWritePayload> {
    let public_arm = (
        arb_from_slice(&FilesystemHolderScope::ALL),
        arb_from_slice(&AtomicTargetReplacementPolicy::ALL),
        arb_from_slice(&MerkleCodecKind::ALL),
        any::<bool>(),
        prop_oneof![
            Just(MIN_ATOMIC_WRITE_MAX_BYTES),
            Just(512_u64),
            1_u64..=512_u64
        ],
    )
        .prop_flat_map(
            |(scope, replacement_policy, codec_kind, alt_merkle, max_bytes)| {
                let perm = match scope {
                    FilesystemHolderScope::PlaintextCasStore
                    | FilesystemHolderScope::CiphertextStore => {
                        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
                    }
                    FilesystemHolderScope::PackageManagerConfigScope => {
                        if alt_merkle {
                            PrincipalPermissionFormDescriptor::ProjectConfigReadWrite
                        } else {
                            PrincipalPermissionFormDescriptor::FileReadWrite
                        }
                    }
                    FilesystemHolderScope::ConfigurationStore
                    | FilesystemHolderScope::JobAndIdempotencyStore
                    | FilesystemHolderScope::IpcEndpointDirectory
                    | FilesystemHolderScope::LogsAndMetricsStore
                    | FilesystemHolderScope::TemporaryDirectory
                    | FilesystemHolderScope::CustodyKeyringStore
                    | FilesystemHolderScope::ServiceLifecycleStore => {
                        PrincipalPermissionFormDescriptor::FileReadWrite
                    }
                };
                let required_merkle_root_form = match scope {
                    FilesystemHolderScope::PlaintextCasStore => {
                        Some(MerkleRootForm::PlaintextPublic { codec_kind })
                    }
                    FilesystemHolderScope::CiphertextStore => {
                        if alt_merkle {
                            Some(MerkleRootForm::Sidecar {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind,
                            })
                        } else {
                            Some(MerkleRootForm::Ciphertext {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind,
                            })
                        }
                    }
                    FilesystemHolderScope::ConfigurationStore
                    | FilesystemHolderScope::JobAndIdempotencyStore
                    | FilesystemHolderScope::IpcEndpointDirectory
                    | FilesystemHolderScope::LogsAndMetricsStore
                    | FilesystemHolderScope::TemporaryDirectory
                    | FilesystemHolderScope::CustodyKeyringStore
                    | FilesystemHolderScope::ServiceLifecycleStore
                    | FilesystemHolderScope::PackageManagerConfigScope => None,
                };
                let write_form =
                    AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                        holder_scope: scope,
                        target_permission: perm,
                        replacement_policy,
                        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
                        optional_single_use_input: None,
                        required_merkle_root_form,
                        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                        max_payload_bytes: max_bytes,
                    })
                    .expect("public AtomicWriteFormDescriptorParams are valid");
                let max_sample = usize::try_from(max_bytes).unwrap_or(512_usize);
                (0_usize..=max_sample)
                    .prop_flat_map(|len| collection::vec(any::<u8>(), len))
                    .prop_map(move |bytes| {
                        FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                            write_form,
                            content: FilesystemWriteContent::PublicOrAtRestCiphertext(bytes),
                        })
                        .expect("public FilesystemWritePayload is valid")
                    })
            },
        )
        .boxed();

    let secret_arm = (
        prop_oneof![
            Just(FilesystemHolderScope::CustodyKeyringStore),
            Just(FilesystemHolderScope::JobAndIdempotencyStore),
        ],
        arb_from_slice(&AtomicTargetReplacementPolicy::ALL),
        arb_bounded_custody_secret_form(),
        1_u8..=255_u8,
    )
        .prop_map(|(scope, replacement_policy, secret_form, fill_byte)| {
            let max_bytes = u64::try_from(secret_form.declared_byte_length()).unwrap_or(256_u64);
            let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                holder_scope: scope,
                target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                replacement_policy,
                payload_persistence: PayloadPersistenceClass::CustodyProtectedSecret {
                    secret_form,
                },
                optional_single_use_input: None,
                required_merkle_root_form: None,
                settled_output_custody: OutputSlotCustodyMode::EncryptedMultiUse,
                max_payload_bytes: max_bytes,
            })
            .expect("custody-secret AtomicWriteFormDescriptorParams are valid");
            let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![fill_byte; secret_form.declared_byte_length()]),
            });
            FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                write_form,
                content: FilesystemWriteContent::CustodyProtectedSecret(secret),
            })
            .expect("custody-secret FilesystemWritePayload is valid")
        })
        .boxed();

    prop_oneof![public_arm, secret_arm].boxed()
}
