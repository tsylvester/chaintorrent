//! Unit tests for [`super::ScopedRelativePath`] validation, Staging-directory disjointness, and [`super::FilesystemTargetPath`] form and projection invariants.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_deployment_id,
    build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleObjectRole,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    ContentShardingLayout, FilesystemDeclarationError, FilesystemHolderScope,
    FilesystemPathFormDescriptor, FilesystemPathFormKind, MAX_PATH_SEGMENT_BYTE_LENGTH,
    MAX_RELATIVE_PATH_DEPTH, MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH, MIN_PATH_SEGMENT_BYTE_LENGTH,
    StagingTempKeyDescriptorOverrides, build_staging_temp_key_descriptor,
};

use super::{
    ContentAddressedArtifactKind, FilesystemPortError, FilesystemTargetPath,
    FilesystemTargetPathParamsOverrides, FilesystemTargetPathSpec, ScopedRelativePath,
    ScopedRelativePathOverrides, ScopedRelativePathParamsOverrides, StagingArtifactRole,
    build_filesystem_target_path_params, build_scoped_relative_path,
    build_scoped_relative_path_params,
};

/// Covers: SI-05@v3, BRANCH-RELATIVE-PATH-EMPTY-OR-EXCEEDS-MAX-BYTES
/// Contract: ScopedRelativePath::try_new rejects empty strings and strings exceeding MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH (1_024) with RelativePathByteLengthOutOfBounds.
/// Arrange: an empty path "" and an oversized 1_025-byte path string.
/// Act: evaluate ScopedRelativePath::try_new on both inputs.
/// Assert: both return Err(RelativePathByteLengthOutOfBounds) carrying exact actual_bytes, min_bytes (1), and max_bytes (1_024).
#[test]
fn scoped_relative_path_refuses_empty_and_oversized_byte_lengths() {
    // Arrange
    let empty = build_scoped_relative_path_params(ScopedRelativePathParamsOverrides {
        raw_relative_path: Some(String::new()),
    });
    let oversized = build_scoped_relative_path_params(ScopedRelativePathParamsOverrides {
        raw_relative_path: Some("a".repeat(1_025)),
    });

    // Act
    let empty_res = ScopedRelativePath::try_new(empty);
    let oversized_res = ScopedRelativePath::try_new(oversized);

    // Assert
    assert_eq!(
        empty_res,
        Err(FilesystemPortError::RelativePathByteLengthOutOfBounds {
            actual_bytes: 0,
            min_bytes: MIN_PATH_SEGMENT_BYTE_LENGTH,
            max_bytes: MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH,
        })
    );
    assert_eq!(
        oversized_res,
        Err(FilesystemPortError::RelativePathByteLengthOutOfBounds {
            actual_bytes: 1_025,
            min_bytes: MIN_PATH_SEGMENT_BYTE_LENGTH,
            max_bytes: MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH,
        })
    );
} // scoped_relative_path_refuses_empty_and_oversized_byte_lengths

/// Covers: SI-05@v3, BRANCH-RELATIVE-PATH-FORBIDDEN-SEPARATOR-OR-CONTROL
/// Contract: ScopedRelativePath::try_new rejects leading '/', trailing '/', '\\', ':', '\0', and ASCII control bytes (<= 0x1F or 0x7F) with RelativePathContainsForbiddenCharacter.
/// Arrange: table of offending path strings paired with their exact offending byte.
/// Act: evaluate ScopedRelativePath::try_new over every offending path.
/// Assert: every case returns Err(RelativePathContainsForbiddenCharacter { offending_byte }).
#[test]
fn scoped_relative_path_refuses_forbidden_separators_and_control_bytes() {
    // Arrange
    let cases: [(&str, u8); 7] = [
        ("/etc/passwd", b'/'),
        ("configs/", b'/'),
        ("configs\\daemon.toml", b'\\'),
        ("C:daemon.toml", b':'),
        ("configs\0secret", b'\0'),
        ("configs\x1Fitem", 0x1F_u8),
        ("configs\x7Fitem", 0x7F_u8),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(raw, expected_byte)| {
            let res = ScopedRelativePath::try_new(build_scoped_relative_path_params(
                ScopedRelativePathParamsOverrides {
                    raw_relative_path: Some((*raw).to_owned()),
                },
            ));
            (res, *expected_byte)
        })
        .collect();

    // Assert
    for (res, expected_byte) in results {
        assert_eq!(
            res,
            Err(
                FilesystemPortError::RelativePathContainsForbiddenCharacter {
                    offending_byte: expected_byte,
                }
            )
        );
    }
} // scoped_relative_path_refuses_forbidden_separators_and_control_bytes

/// Covers: SI-05@v3, BRANCH-RELATIVE-PATH-SEGMENT-BOUNDS-OR-TRAVERSAL
/// Contract: ScopedRelativePath::try_new rejects '//' empty segments, > 255-byte segments, '.' and '..' traversal segments, trailing '.' or ' ' Win32 aliasing segments, and depth > 16.
/// Arrange: table of inputs covering '//', 256-byte segment, '.', '..', trailing '.', trailing ' ', and 17 segments.
/// Act: evaluate ScopedRelativePath::try_new across all seven violation cases.
/// Assert: each violation returns its exact corresponding FilesystemPortError variant.
#[test]
fn scoped_relative_path_refuses_empty_oversized_traversal_trailing_and_excess_depth_segments() {
    // Arrange
    let seg_256 = "x".repeat(256);
    let depth_17 = ["a"; 17].join("/");
    let cases = [
        (
            "alpha//beta".to_owned(),
            FilesystemPortError::EmptyRelativePathSegment,
        ),
        (
            seg_256,
            FilesystemPortError::RelativePathSegmentExceedsMaximum {
                actual_bytes: 256,
                max_bytes: MAX_PATH_SEGMENT_BYTE_LENGTH,
            },
        ),
        (
            "alpha/./beta".to_owned(),
            FilesystemPortError::RelativePathTraversalSegment,
        ),
        (
            "alpha/../beta".to_owned(),
            FilesystemPortError::RelativePathTraversalSegment,
        ),
        (
            "alpha/file.".to_owned(),
            FilesystemPortError::RelativePathTrailingDotOrSpace,
        ),
        (
            "alpha/file /beta".to_owned(),
            FilesystemPortError::RelativePathTrailingDotOrSpace,
        ),
        (
            depth_17,
            FilesystemPortError::RelativePathDepthExceedsMaximum {
                actual_depth: 17,
                max_depth: usize::from(MAX_RELATIVE_PATH_DEPTH),
            },
        ),
    ];

    // Act
    let actual_results: Vec<_> = cases
        .iter()
        .map(|(raw, _)| {
            ScopedRelativePath::try_new(build_scoped_relative_path_params(
                ScopedRelativePathParamsOverrides {
                    raw_relative_path: Some(raw.clone()),
                },
            ))
        })
        .collect();

    // Assert
    for (actual, (_, expected_err)) in actual_results.into_iter().zip(cases.iter()) {
        assert_eq!(actual, Err(expected_err.clone()));
    }
} // scoped_relative_path_refuses_empty_oversized_traversal_trailing_and_excess_depth_segments

/// Covers: SI-05@v3, BRANCH-RELATIVE-PATH-RESERVED-STAGING-ROOT-REFUSED, BRANCH-RELATIVE-PATH-VALID-AND-INSPECTORS
/// Contract: ScopedRelativePath::try_new refuses ASCII case-insensitive leading "tmp" segments while admitting non-leading "tmp" segments and valid 16-segment paths with accurate inspectors and Display.
/// Arrange: reserved leading "tmp" and "tMp/file.bin" paths alongside valid "nested/tmp/file.bin" and 16-segment boundary paths.
/// Act: evaluate ScopedRelativePath::try_new on all four inputs and inspect as_str, segments, depth, byte_length, and Display on the valid outputs.
/// Assert: leading "tmp"/"tMp" return Err(RelativePathCollidesWithStagingDirectory), while non-leading "tmp" and 16-segment paths succeed with exact accessors and Display output.
#[test]
fn scoped_relative_path_reserves_leading_tmp_and_exposes_valid_inspectors() {
    // Arrange
    let depth_16_raw = ["seg"; 16].join("/");

    // Act
    let bare_tmp = ScopedRelativePath::try_new(build_scoped_relative_path_params(
        ScopedRelativePathParamsOverrides {
            raw_relative_path: Some("tmp".to_owned()),
        },
    ));
    let mixed_case_tmp = ScopedRelativePath::try_new(build_scoped_relative_path_params(
        ScopedRelativePathParamsOverrides {
            raw_relative_path: Some("tMp/staged.tmp".to_owned()),
        },
    ));
    let interior_tmp = ScopedRelativePath::try_new(build_scoped_relative_path_params(
        ScopedRelativePathParamsOverrides {
            raw_relative_path: Some("nested/tmp/file.bin".to_owned()),
        },
    ))
    .expect("interior tmp segment does not collide with {holder_root}/tmp/");
    let max_depth = ScopedRelativePath::try_new(build_scoped_relative_path_params(
        ScopedRelativePathParamsOverrides {
            raw_relative_path: Some(depth_16_raw),
        },
    ))
    .expect("16-segment relative path is valid");

    // Assert
    assert_eq!(
        bare_tmp,
        Err(FilesystemPortError::RelativePathCollidesWithStagingDirectory)
    );
    assert_eq!(
        mixed_case_tmp,
        Err(FilesystemPortError::RelativePathCollidesWithStagingDirectory)
    );
    assert_eq!(interior_tmp.as_str(), "nested/tmp/file.bin");
    assert_eq!(interior_tmp.depth(), 3_u8);
    assert_eq!(interior_tmp.byte_length(), 19_usize);
    assert_eq!(
        interior_tmp.segments(),
        &["nested".to_owned(), "tmp".to_owned(), "file.bin".to_owned()]
    );
    assert_eq!(interior_tmp.to_string(), "nested/tmp/file.bin");
    assert_eq!(max_depth.depth(), MAX_RELATIVE_PATH_DEPTH);
    assert_eq!(max_depth.byte_length(), 63_usize);
} // scoped_relative_path_reserves_leading_tmp_and_exposes_valid_inspectors

/// Covers: SI-05@v3, PR-04@v3, BRANCH-TARGET-PATH-DECLARATION-FORM-INVALID, BRANCH-TARGET-PATH-RELATIVE-DEPTH-EXCEEDS-DECLARED-BOUND, BRANCH-TARGET-PATH-STAGING-KEY-SCOPE-MISMATCH
/// Contract: FilesystemTargetPath::try_new propagates FilesystemPathFormDescriptor::validate errors unchanged, refuses relative_path.depth() > max_relative_depth, and refuses staging_key.scope_kind() != scope_kind.
/// Arrange: an invalid Blake3Bao1k PlaintextCasStore ContentAddressedMerkle spec, a depth-3 relative path under max_relative_depth 2 on NamedRelativeEntry and IdentityPartitioned, and a StageExecution staging key paired with SagaFinalizer on SameVolumeStagingTemp.
/// Act: evaluate FilesystemTargetPath::try_new across all four invalid specs.
/// Assert: declaration validation failure propagates inside FilesystemPortError::Declaration, depth overflows return RelativePathExceedsDeclaredFormDepth, and staging scope mismatch returns StagingKeyScopeMismatch.
#[test]
fn target_path_refuses_invalid_form_excess_relative_depth_and_staging_scope_mismatch() {
    // Arrange
    let mut bao_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    bao_bytes[..32].copy_from_slice(&[0x33_u8; 32]);
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: Some(bao_bytes),
    });
    let depth_3 = build_scoped_relative_path(ScopedRelativePathOverrides {
        raw_relative_path: Some("a/b/c".to_owned()),
    });
    let principal_id = build_principal_id(Default::default());
    let stage_exec_key = build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            },
        )),
        fencing_token: None,
    });

    // Act
    let bad_cas = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                object_role: MerkleObjectRole::Plaintext,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
                artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
                merkle_root: bao_root,
            }),
        },
    ));
    let deep_named = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 2_u8,
                relative_path: depth_3.clone(),
            }),
        },
    ));
    let deep_identity = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::IdentityPartitioned {
                holder_scope: FilesystemHolderScope::CustodyKeyringStore,
                principal_id,
                optional_deployment_id: None,
                max_relative_depth: 2_u8,
                relative_path: depth_3,
            }),
        },
    ));
    let bad_staging_scope = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                scope_kind: IdempotencyScopeKind::SagaFinalizer,
                staging_key: stage_exec_key,
                artifact_role: StagingArtifactRole::ProvisionalBackup,
            }),
        },
    ));

    // Assert
    assert_eq!(
        bad_cas,
        Err(FilesystemPortError::Declaration(
            FilesystemDeclarationError::PlaintextCasRequiresCtMerkle512TwoLevel {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            }
        ))
    );
    assert_eq!(
        deep_named,
        Err(FilesystemPortError::RelativePathExceedsDeclaredFormDepth {
            actual_depth: 3_u8,
            declared_max_depth: 2_u8,
        })
    );
    assert_eq!(
        deep_identity,
        Err(FilesystemPortError::RelativePathExceedsDeclaredFormDepth {
            actual_depth: 3_u8,
            declared_max_depth: 2_u8,
        })
    );
    assert_eq!(
        bad_staging_scope,
        Err(FilesystemPortError::StagingKeyScopeMismatch {
            expected_scope: IdempotencyScopeKind::SagaFinalizer,
            actual_scope: IdempotencyScopeKind::StageExecution,
        })
    );
} // target_path_refuses_invalid_form_excess_relative_depth_and_staging_scope_mismatch

/// Covers: SI-05@v3, PR-04@v3, BRANCH-TARGET-PATH-VALID-AND-PROJECTIONS
/// Contract: FilesystemTargetPath::try_new admits all five valid path-spec variants and deterministically projects spec, holder_scope, path_form_kind, path_form_descriptor, optional_principal_id, optional_merkle_root, and derive_merkle_shard_path.
/// Arrange: one valid spec for each of RootDirectory, NamedRelativeEntry, IdentityPartitioned, ContentAddressedMerkle, and SameVolumeStagingTemp.
/// Act: construct all five FilesystemTargetPath values and query all seven accessors on each.
/// Assert: each variant projects its exact FilesystemPathFormDescriptor, optional_principal_id is Some only on IdentityPartitioned, and optional_merkle_root and derive_merkle_shard_path are Some only on ContentAddressedMerkle.
#[test]
fn target_path_constructs_all_five_arms_and_projects_descriptors_and_merkle_shards() {
    // Arrange
    let rel = build_scoped_relative_path(Default::default());
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let deployment = build_deployment_id(Default::default());
    let mut root_bytes = [0x55_u8; MERKLE_ROOT_BYTE_LENGTH];
    root_bytes[0] = 0x1A;
    root_bytes[1] = 0x2B;
    let merkle_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some(root_bytes),
    });
    let staging_key = build_staging_temp_key_descriptor(Default::default());

    // Act
    let root_dir = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::RootDirectory {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                includes_same_volume_staging_dir: true,
            }),
        },
    ))
    .expect("RootDirectory is valid");
    let named = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::LogsAndMetricsStore,
                max_relative_depth: 4_u8,
                relative_path: rel.clone(),
            }),
        },
    ))
    .expect("NamedRelativeEntry is valid");
    let identity = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::IdentityPartitioned {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                principal_id: principal.clone(),
                optional_deployment_id: Some(deployment.clone()),
                max_relative_depth: 4_u8,
                relative_path: rel,
            }),
        },
    ))
    .expect("IdentityPartitioned is valid");
    let cas = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                object_role: MerkleObjectRole::Plaintext,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
                artifact_kind: ContentAddressedArtifactKind::MerkleOutboard,
                merkle_root,
            }),
        },
    ))
    .expect("ContentAddressedMerkle is valid");
    let staging_scope_kind = staging_key.scope_kind();
    let staging = FilesystemTargetPath::try_new(build_filesystem_target_path_params(
        FilesystemTargetPathParamsOverrides {
            spec: Some(FilesystemTargetPathSpec::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                scope_kind: staging_scope_kind,
                staging_key,
                artifact_role: StagingArtifactRole::StagingTemp,
            }),
        },
    ))
    .expect("SameVolumeStagingTemp is valid");

    // Assert
    assert_eq!(
        root_dir.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(
        root_dir.path_form_kind(),
        FilesystemPathFormKind::RootDirectory
    );
    assert_eq!(
        root_dir.path_form_descriptor(),
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            includes_same_volume_staging_dir: true,
        }
    );
    assert_eq!(root_dir.optional_principal_id(), None);
    assert_eq!(root_dir.optional_merkle_root(), None);
    assert_eq!(root_dir.derive_merkle_shard_path(), None);

    assert_eq!(
        named.holder_scope(),
        FilesystemHolderScope::LogsAndMetricsStore
    );
    assert_eq!(
        named.path_form_kind(),
        FilesystemPathFormKind::NamedRelativeEntry
    );
    assert_eq!(
        named.path_form_descriptor(),
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::LogsAndMetricsStore,
            max_relative_depth: 4_u8,
        }
    );
    assert_eq!(named.optional_principal_id(), None);
    assert_eq!(named.optional_merkle_root(), None);
    assert_eq!(named.derive_merkle_shard_path(), None);

    assert_eq!(
        identity.holder_scope(),
        FilesystemHolderScope::JobAndIdempotencyStore
    );
    assert_eq!(
        identity.path_form_kind(),
        FilesystemPathFormKind::IdentityPartitioned
    );
    assert_eq!(
        identity.path_form_descriptor(),
        FilesystemPathFormDescriptor::IdentityPartitioned {
            holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            principal_form: principal.form_descriptor(),
            optional_deployment_form: Some(deployment.form_descriptor()),
            max_relative_depth: 4_u8,
        }
    );
    assert_eq!(identity.optional_principal_id(), Some(&principal));
    assert_eq!(identity.optional_merkle_root(), None);
    assert_eq!(identity.derive_merkle_shard_path(), None);

    assert!(matches!(
        cas.spec(),
        FilesystemTargetPathSpec::ContentAddressedMerkle {
            artifact_kind: ContentAddressedArtifactKind::MerkleOutboard,
            ..
        }
    ));
    assert_eq!(cas.holder_scope(), FilesystemHolderScope::PlaintextCasStore);
    assert_eq!(
        cas.path_form_kind(),
        FilesystemPathFormKind::ContentAddressedMerkle
    );
    assert_eq!(
        cas.path_form_descriptor(),
        FilesystemPathFormDescriptor::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
        }
    );
    assert_eq!(cas.optional_principal_id(), None);
    assert_eq!(cas.optional_merkle_root(), Some(merkle_root));
    let shard = cas
        .derive_merkle_shard_path()
        .expect("ContentAddressedMerkle derives shard path");
    assert_eq!(shard.first_prefix_str(), "1a");
    assert_eq!(shard.second_prefix_str(), Some("2b"));

    assert_eq!(
        staging.holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(
        staging.path_form_kind(),
        FilesystemPathFormKind::SameVolumeStagingTemp
    );
    assert_eq!(
        staging.path_form_descriptor(),
        FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            scope_kind: staging_scope_kind,
        }
    );
    assert_eq!(staging.optional_principal_id(), None);
    assert_eq!(staging.optional_merkle_root(), None);
    assert_eq!(staging.derive_merkle_shard_path(), None);
} // target_path_constructs_all_five_arms_and_projects_descriptors_and_merkle_shards
