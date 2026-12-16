//! Unit tests for `ContentShardingLayout::derive_merkle_shard_path`, `FilesystemPathFormDescriptor::validate`, and `StagingTempKeyDescriptor::from_lease_grant` in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleObjectRole,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::{
    ContentShardingLayout, FilesystemDeclarationError, FilesystemHolderScope,
    FilesystemPathFormDescriptor, FilesystemPathFormKind, HEX_BYTES64_PATH_KEY_BYTE_LENGTH,
    MAX_PATH_SEGMENT_BYTE_LENGTH, MAX_RELATIVE_PATH_DEPTH, MIN_PATH_SEGMENT_BYTE_LENGTH,
    MIN_RELATIVE_PATH_DEPTH, StagingTempKeyDescriptor, StagingTempKeyParamsOverrides,
    build_staging_temp_key_params,
};

/// Covers: PR-04, BRANCH-DERIVE-MERKLE-SHARD-TWO-PREFIX-LEVELS, BRANCH-DERIVE-MERKLE-SHARD-SINGLE-PREFIX-TIER
/// Contract: derive_merkle_shard_path encodes all 64 bytes of MerkleRoot into 128 lowercase ASCII hex characters and exposes two 2-char prefixes under TwoPrefixLevels and one 2-char prefix under SinglePrefixTier.
/// Arrange: CtMerkle512_4kV1 MerkleRoot with leading bytes [0x0F, 0xE2] and trailing byte 0x9C.
/// Act: invoke derive_merkle_shard_path on TwoPrefixLevels and SinglePrefixTier.
/// Assert: root_hex is 128 lowercase hex chars starting with "0fe2" and ending with "9c", TwoPrefixLevels yields ("0f", Some("e2")), and SinglePrefixTier yields ("0f", None).
#[test]
fn derive_merkle_shard_path_projects_lowercase_hex_prefixes_for_both_layouts() {
    // Arrange
    let mut root_bytes = [0x1A_u8; MERKLE_ROOT_BYTE_LENGTH];
    root_bytes[0] = 0x0F;
    root_bytes[1] = 0xE2;
    root_bytes[MERKLE_ROOT_BYTE_LENGTH - 1] = 0x9C;
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some(root_bytes),
    });

    // Act
    let two_tier = ContentShardingLayout::TwoPrefixLevels.derive_merkle_shard_path(&root);
    let one_tier = ContentShardingLayout::SinglePrefixTier.derive_merkle_shard_path(&root);

    // Assert
    assert_eq!(two_tier.layout(), ContentShardingLayout::TwoPrefixLevels);
    assert_eq!(two_tier.first_prefix_str(), "0f");
    assert_eq!(two_tier.second_prefix_str(), Some("e2"));
    assert_eq!(two_tier.root_hex().len(), HEX_BYTES64_PATH_KEY_BYTE_LENGTH);
    assert!(two_tier.root_hex().starts_with("0fe2"));
    assert!(two_tier.root_hex().ends_with("9c"));
    assert!(
        two_tier
            .root_hex()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    assert_eq!(one_tier.layout(), ContentShardingLayout::SinglePrefixTier);
    assert_eq!(one_tier.first_prefix_str(), "0f");
    assert_eq!(one_tier.second_prefix_str(), None);
    assert_eq!(one_tier.root_hex(), two_tier.root_hex());
} // derive_merkle_shard_path_projects_lowercase_hex_prefixes_for_both_layouts

/// Covers: SI-05, PR-04, BRANCH-PATH-FORM-KIND-AND-SCOPE-PROJECTION, BRANCH-PATH-FORM-DEPTH-BELOW-MINIMUM, BRANCH-PATH-FORM-DEPTH-EXCEEDS-MAXIMUM, BRANCH-PATH-FORM-IDENTITY-DISALLOWED-SCOPE, BRANCH-PATH-FORM-PLAINTEXT-CAS-INVALID-SCHEME-OR-LAYOUT, BRANCH-PATH-FORM-CIPHERTEXT-STORE-INVALID-ROLE-OR-LAYOUT, BRANCH-PATH-FORM-CONTENT-ADDRESSING-DISALLOWED-SCOPE, BRANCH-PATH-FORM-STAGING-TEMP-SAGA-RUN-REFUSED, BRANCH-PATH-FORM-VALID
/// Contract: FilesystemPathFormDescriptor projects kind and holder_scope across all five variants, admits valid forms at boundary depths and allowed scopes, and refuses zero/oversized depths, disallowed scopes, invalid Merkle layouts, and SagaRun staging scopes.
/// Arrange: valid samples across all five path form variants plus out-of-bounds depth, disallowed identity/CAS/ciphertext scopes, and SagaRun staging descriptors.
/// Act: evaluate kind(), holder_scope(), and validate() on each valid and invalid path form descriptor.
/// Assert: valid forms return Ok(self) with matching kind and scope projections, and each invalid form returns its exact FilesystemDeclarationError variant.
#[test]
fn path_form_descriptor_validates_depths_scopes_merkle_layouts_and_staging_scopes() {
    // Arrange
    let valid_cases = [
        (
            FilesystemPathFormDescriptor::RootDirectory {
                holder_scope: FilesystemHolderScope::IpcEndpointDirectory,
                includes_same_volume_staging_dir: false,
            },
            FilesystemPathFormKind::RootDirectory,
            FilesystemHolderScope::IpcEndpointDirectory,
        ),
        (
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: MIN_RELATIVE_PATH_DEPTH,
            },
            FilesystemPathFormKind::NamedRelativeEntry,
            FilesystemHolderScope::ConfigurationStore,
        ),
        (
            FilesystemPathFormDescriptor::IdentityPartitioned {
                holder_scope: FilesystemHolderScope::CustodyKeyringStore,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                optional_deployment_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                max_relative_depth: MAX_RELATIVE_PATH_DEPTH,
            },
            FilesystemPathFormKind::IdentityPartitioned,
            FilesystemHolderScope::CustodyKeyringStore,
        ),
        (
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
            FilesystemPathFormKind::ContentAddressedMerkle,
            FilesystemHolderScope::PlaintextCasStore,
        ),
        (
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::CiphertextStore,
                object_role: MerkleObjectRole::Sidecar,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                sharding_layout: ContentShardingLayout::SinglePrefixTier,
            },
            FilesystemPathFormKind::ContentAddressedMerkle,
            FilesystemHolderScope::CiphertextStore,
        ),
        (
            FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                scope_kind: IdempotencyScopeKind::SagaFinalizer,
            },
            FilesystemPathFormKind::SameVolumeStagingTemp,
            FilesystemHolderScope::JobAndIdempotencyStore,
        ),
    ];

    let invalid_cases = [
        (
            "named depth 0",
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 0,
            },
            FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 },
        ),
        (
            "identity depth 17",
            FilesystemPathFormDescriptor::IdentityPartitioned {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                optional_deployment_form: None,
                max_relative_depth: MAX_RELATIVE_PATH_DEPTH + 1,
            },
            FilesystemDeclarationError::PathDepthExceedsMaximum {
                actual_depth: MAX_RELATIVE_PATH_DEPTH + 1,
                max_depth: MAX_RELATIVE_PATH_DEPTH,
            },
        ),
        (
            "identity on LogsAndMetricsStore",
            FilesystemPathFormDescriptor::IdentityPartitioned {
                holder_scope: FilesystemHolderScope::LogsAndMetricsStore,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                optional_deployment_form: None,
                max_relative_depth: 2,
            },
            FilesystemDeclarationError::IdentityPartitionDisallowedForScope {
                holder_scope: FilesystemHolderScope::LogsAndMetricsStore,
            },
        ),
        (
            "plaintext CAS with Blake3Bao1k",
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
            FilesystemDeclarationError::PlaintextCasRequiresCtMerkle512TwoLevel {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
        ),
        (
            "plaintext role on CiphertextStore",
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::CiphertextStore,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
            FilesystemDeclarationError::PlaintextCasRequiresCtMerkle512TwoLevel {
                holder_scope: FilesystemHolderScope::CiphertextStore,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
        ),
        (
            "ClaimSet role on CiphertextStore",
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::CiphertextStore,
                object_role: MerkleObjectRole::ClaimSet,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::SinglePrefixTier,
            },
            FilesystemDeclarationError::InvalidCiphertextStoreMerklePathForm {
                object_role: MerkleObjectRole::ClaimSet,
                sharding_layout: ContentShardingLayout::SinglePrefixTier,
            },
        ),
        (
            "TwoPrefixLevels on CiphertextStore",
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::CiphertextStore,
                object_role: MerkleObjectRole::Ciphertext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
            FilesystemDeclarationError::InvalidCiphertextStoreMerklePathForm {
                object_role: MerkleObjectRole::Ciphertext,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            },
        ),
        (
            "content addressing on ConfigurationStore",
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                object_role: MerkleObjectRole::Ciphertext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::SinglePrefixTier,
            },
            FilesystemDeclarationError::ContentAddressingDisallowedForScope {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
            },
        ),
        (
            "SagaRun staging temp",
            FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp,
        ),
    ];

    // Act
    let mut valid_outcomes = Vec::new();
    for (desc, exp_kind, exp_scope) in valid_cases {
        valid_outcomes.push((
            desc,
            desc.kind(),
            desc.holder_scope(),
            desc.validate(),
            exp_kind,
            exp_scope,
        ));
    }
    let mut invalid_outcomes = Vec::new();
    for (label, desc, exp_err) in invalid_cases {
        invalid_outcomes.push((label, desc.validate(), exp_err));
    }

    // Assert
    for (desc, kind, scope, validated, exp_kind, exp_scope) in valid_outcomes {
        assert_eq!(kind, exp_kind);
        assert_eq!(scope, exp_scope);
        assert_eq!(validated, Ok(desc));
    }
    for (label, validated, exp_err) in invalid_outcomes {
        assert_eq!(validated, Err(exp_err), "case: {label}");
    }
} // path_form_descriptor_validates_depths_scopes_merkle_layouts_and_staging_scopes

/// Covers: SI-05, PR-04, BRANCH-STAGING-TEMP-KEY-SAGA-RUN-REFUSED, BRANCH-STAGING-TEMP-KEY-VALID
/// Contract: StagingTempKeyDescriptor::from_lease_grant refuses SagaRun keys and derives deterministic separator-free .tmp and .bak single-segment filenames within MAX_PATH_SEGMENT_BYTE_LENGTH for stage, inner-call, compensation, and finalizer keys.
/// Arrange: SagaRun StageIdempotencyKey and non-SagaRun StageExecution/SagaCompensation keys paired with FencingToken sequences 7 and 8.
/// Act: call StagingTempKeyDescriptor::from_lease_grant on each key and token combination.
/// Assert: SagaRun returns Err(SagaRunScopeInvalidForStagingTemp), while non-SagaRun keys format "<scope>-<corr_hex>-<digest_prefix16_hex>-f<seq>.tmp/.bak" within 1..=255 bytes with zero path separators and distinct fencing suffixes.
#[test]
fn staging_temp_key_descriptor_refuses_saga_run_and_formats_bounded_fenced_filenames() {
    // Arrange
    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let exec_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0xAB_u8; 32]),
        stage_identity_digest: Some([0xCD_u8; 64]),
        ..Default::default()
    });
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        ..Default::default()
    });
    let token_seven =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(7) });
    let token_eight =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(8) });

    // Act
    let refused = StagingTempKeyDescriptor::from_lease_grant(build_staging_temp_key_params(
        &saga_run_key,
        StagingTempKeyParamsOverrides::default(),
    ));
    let granted_seven = StagingTempKeyDescriptor::from_lease_grant(build_staging_temp_key_params(
        &exec_key,
        StagingTempKeyParamsOverrides {
            fencing_token: Some(token_seven),
        },
    ))
    .expect("StageExecution key produces valid staging temp key descriptor");
    let granted_eight = StagingTempKeyDescriptor::from_lease_grant(build_staging_temp_key_params(
        &exec_key,
        StagingTempKeyParamsOverrides {
            fencing_token: Some(token_eight),
        },
    ))
    .expect("StageExecution key with sequence 8 produces valid staging temp key descriptor");
    let granted_comp = StagingTempKeyDescriptor::from_lease_grant(build_staging_temp_key_params(
        &comp_key,
        StagingTempKeyParamsOverrides {
            fencing_token: Some(token_seven),
        },
    ))
    .expect("SagaCompensation key produces valid staging temp key descriptor");

    // Assert
    assert_eq!(
        refused,
        Err(FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp)
    );
    assert_eq!(
        granted_seven.scope_kind(),
        IdempotencyScopeKind::StageExecution
    );
    assert_eq!(
        granted_comp.scope_kind(),
        IdempotencyScopeKind::SagaCompensation
    );
    let comp_temp_name = granted_comp.staging_temp_file_name();
    assert!(comp_temp_name.starts_with("saga_compensation-"));
    let expected_stem = format!("stage_execution-{}-{}-f7", "ab".repeat(32), "cd".repeat(16));
    assert_eq!(
        granted_seven.staging_temp_file_name(),
        format!("{expected_stem}.tmp")
    );
    assert_eq!(
        granted_seven.provisional_backup_file_name(),
        format!("{expected_stem}.bak")
    );
    assert!(
        (MIN_PATH_SEGMENT_BYTE_LENGTH..=MAX_PATH_SEGMENT_BYTE_LENGTH)
            .contains(&granted_seven.staging_temp_file_name().len())
    );
    assert!(!granted_seven.staging_temp_file_name().contains('/'));
    assert!(!granted_seven.staging_temp_file_name().contains('\\'));
    assert_ne!(
        granted_seven.staging_temp_file_name(),
        granted_eight.staging_temp_file_name()
    );
} // staging_temp_key_descriptor_refuses_saga_run_and_formats_bounded_fenced_filenames
