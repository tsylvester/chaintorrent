//! Unit tests for [`super::FilesystemFreshInput`], [`super::FilesystemResumeInput`], and [`super::FilesystemInvocationEnvelope`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::build_single_use_wrapper;
use protocol_products::deployment_identity::build_single_use_deployment_id;

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclarationError, FilesystemHolderScope,
    FilesystemInputSlot, FilesystemOperationKind, FilesystemPathFormDescriptor,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_staging_temp_key_descriptor,
};

use super::{
    ContentAddressedArtifactKind, FilesystemFreshInput, FilesystemFreshInputErrorOverrides,
    FilesystemFreshInputOverrides, FilesystemFreshInputParamsOverrides,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemPortError, FilesystemResumeInput, FilesystemResumeInputOverrides,
    FilesystemResumeInputParamsOverrides, FilesystemResumeOperationDirective,
    FilesystemSingleUseToken, FilesystemTargetPathOverrides, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadOverrides,
    FilesystemWritePayloadParamsOverrides, build_filesystem_fresh_input,
    build_filesystem_fresh_input_error, build_filesystem_fresh_input_params,
    build_filesystem_resume_input, build_filesystem_resume_input_params,
    build_filesystem_target_path, build_filesystem_write_payload,
    build_filesystem_write_payload_params, build_scoped_relative_path,
};

/// Covers: SI-05@v2, BRANCH-FRESH-INPUT-READ-MEMORY-ONLY-SECRET-FORM-REFUSED@v2, BRANCH-FRESH-INPUT-VALID-AND-RECOVERY-EXTRACTION@v2
/// Contract: FilesystemFreshInput::try_new refuses ReadEntry requesting MemoryOnly secret forms while preserving unconsumed tokens and secrets via FilesystemRecoveredInputs::from_stage_inputs (or None when absent), and admits valid inputs supporting slot projection, into_parts, and into_recovered_inputs across every recovery combination.
/// Arrange: one MemoryOnly ReadEntry carrying both a SingleUseDeploymentId and a CustodyProtectedSecret write payload, one wrapper-free MemoryOnly ReadEntry, one wrapper-free valid fresh input, one SingleUseWrapper-plus-secret valid fresh input, and one CustodySecret-only valid fresh input.
/// Act: evaluate try_new on both refused ReadEntry cases and inspect accessors, into_parts, and into_recovered_inputs on the valid fresh inputs.
/// Assert: wrapper-bearing refused ReadEntry equals expected FilesystemFreshInputError and recovers both wrappers intact while wrapper-free refused ReadEntry yields None on into_recovered_inputs, wrapper-free fresh input yields None on into_recovered_inputs, and both SingleUseWrapper-bearing and CustodySecret-only fresh inputs recover their wrappers intact alongside clean into_parts decomposition.
#[test]
fn fresh_input_refuses_memory_only_read_and_recovers_wrappers_across_error_and_valid_paths() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let expected_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x5A_u8; 16]),
    });
    let secret_write_form =
        build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
            holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
            payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret {
                secret_form,
            }),
            max_payload_bytes: Some(16_u64),
            ..Default::default()
        });
    let secret_payload = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(secret_write_form),
        content: Some(FilesystemWriteContent::CustodyProtectedSecret(
            expected_secret.clone(),
        )),
    });
    let alloc = build_single_use_deployment_id(Default::default());
    let expected_alloc_for_err = build_single_use_deployment_id(Default::default());
    let expected_alloc_for_parts = build_single_use_deployment_id(Default::default());
    let expected_wrapper_for_ok = build_single_use_wrapper(Default::default());
    let expected_err = build_filesystem_fresh_input_error(FilesystemFreshInputErrorOverrides {
        reason: Some(FilesystemPortError::MemoryOnlyReadSecretFormRefused {
            material_kind: SecretMaterialKind::PieceGroupKey,
        }),
        optional_recovered_inputs: Some(Some(crate::error::build_filesystem_recovered_inputs(
            crate::error::FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(Vec::new()),
                single_use_deployment_ids: Some(vec![expected_alloc_for_err]),
                optional_custody_secret_payload: Some(Some(expected_secret.clone())),
            },
        ))),
    });
    let expected_empty_err =
        build_filesystem_fresh_input_error(FilesystemFreshInputErrorOverrides {
            reason: Some(FilesystemPortError::MemoryOnlyReadSecretFormRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }),
            optional_recovered_inputs: Some(None),
        });

    // Act
    let refused = FilesystemFreshInput::try_new(build_filesystem_fresh_input_params(
        FilesystemFreshInputParamsOverrides {
            directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                optional_expected_secret_form: Some(SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 32,
                }),
            }),
            optional_write_payload: Some(Some(secret_payload.clone())),
            optional_single_use_token: Some(Some(FilesystemSingleUseToken::DeploymentAllocation(
                alloc,
            ))),
            ..Default::default()
        },
    ))
    .expect_err("MemoryOnly PieceGroupKey read form must be refused");
    let refused_without_wrappers = FilesystemFreshInput::try_new(
        build_filesystem_fresh_input_params(FilesystemFreshInputParamsOverrides {
            directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                optional_expected_secret_form: Some(SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 16,
                }),
            }),
            optional_write_payload: Some(None),
            optional_single_use_token: Some(None),
            ..Default::default()
        }),
    )
    .expect_err("MemoryOnly DecryptedCredential read form without wrappers must be refused");

    let plain_fresh = build_filesystem_fresh_input(Default::default());
    let wrapper_fresh = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        optional_write_payload: Some(Some(secret_payload.clone())),
        optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
            build_single_use_wrapper(Default::default()),
        ))),
        ..Default::default()
    });
    let secret_only_fresh = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        optional_write_payload: Some(Some(secret_payload)),
        optional_single_use_token: Some(None),
        ..Default::default()
    });
    let parts_fresh = build_filesystem_fresh_input(Default::default());

    // Assert
    assert_eq!(refused, expected_err);
    assert_eq!(
        refused.reason(),
        &FilesystemPortError::MemoryOnlyReadSecretFormRefused {
            material_kind: SecretMaterialKind::PieceGroupKey,
        }
    );
    let err_parts = refused
        .into_recovered_inputs()
        .expect("both SingleUseDeploymentId and SecretWrapper must be recovered")
        .into_parts();
    assert!(err_parts.single_use_wrappers.is_empty());
    assert_eq!(
        err_parts.single_use_deployment_ids,
        vec![expected_alloc_for_parts]
    );
    assert_eq!(
        err_parts.optional_custody_secret_payload,
        Some(expected_secret.clone())
    );
    assert_eq!(refused_without_wrappers, expected_empty_err);
    assert_eq!(refused_without_wrappers.into_recovered_inputs(), None);

    assert_eq!(
        plain_fresh.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert!(plain_fresh.optional_write_payload().is_some());
    assert!(plain_fresh.optional_single_use_token().is_none());
    assert!(plain_fresh.optional_merkle_root().is_none());
    assert_eq!(
        plain_fresh
            .received_slot_descriptors()
            .principal_permission_form,
        plain_fresh.principal_permission()
    );
    assert_eq!(plain_fresh.into_recovered_inputs(), None);

    let ok_parts = wrapper_fresh
        .into_recovered_inputs()
        .expect("wrapper-bearing fresh input yields Some(FilesystemRecoveredInputs)")
        .into_parts();
    assert_eq!(ok_parts.single_use_wrappers, vec![expected_wrapper_for_ok]);
    assert!(ok_parts.single_use_deployment_ids.is_empty());
    assert_eq!(
        ok_parts.optional_custody_secret_payload,
        Some(expected_secret.clone())
    );

    let secret_only_parts = secret_only_fresh
        .into_recovered_inputs()
        .expect("CustodySecret-only fresh input yields Some(FilesystemRecoveredInputs)")
        .into_parts();
    assert!(secret_only_parts.single_use_wrappers.is_empty());
    assert!(secret_only_parts.single_use_deployment_ids.is_empty());
    assert_eq!(
        secret_only_parts.optional_custody_secret_payload,
        Some(expected_secret)
    );

    let parts = parts_fresh.into_parts();
    assert_eq!(
        parts.directive,
        FilesystemFreshOperationDirective::AtomicWrite
    );
} // fresh_input_refuses_memory_only_read_and_recovers_wrappers_across_error_and_valid_paths

/// Covers: SI-05@v2, PR-04@v2, BRANCH-FRESH-INPUT-VALIDATE-RECEIVED-SLOTS-MISMATCH, BRANCH-FRESH-INPUT-VALIDATE-RECEIVED-SLOTS-ADMITTED
/// Contract: FilesystemFreshInput::validate_received_slot_forms rejects persistence-form mismatches and cross-slot declaration violations with slot attribution, and admits cross-slot-consistent fresh inputs.
/// Arrange: one fresh input with a PublicOrAtRestCiphertext write_form carrying CustodyProtectedSecret content, one fresh input with RootDirectory paired with FileReadWrite permission, and one valid ConfigurationStore AtomicWrite fresh input.
/// Act: evaluate validate_received_slot_forms on all three fresh inputs.
/// Assert: persistence mismatch returns WritePayloadPersistenceFormMismatch attributing AtomicWritePayload, RootDirectory permission mismatch returns Declaration(RootDirectoryRequiresDirectoryExclusivePermission) attributing PrincipalPermission, and valid input returns Ok(FilesystemInputSlotForms).
#[test]
fn fresh_input_validates_received_slot_forms_and_attributes_offending_slots() {
    // Arrange
    let public_write_form = build_atomic_write_form_descriptor(Default::default());
    let wrong_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x77_u8; 16]),
    });
    let mismatched_payload = FilesystemWritePayload::try_new(
        build_filesystem_write_payload_params(FilesystemWritePayloadParamsOverrides {
            write_form: Some(public_write_form),
            content: Some(FilesystemWriteContent::CustodyProtectedSecret(wrong_secret)),
        }),
    )
    .expect("pre-receipt payload construction succeeds");
    let bad_persistence_fresh = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        optional_write_payload: Some(Some(mismatched_payload)),
        ..Default::default()
    });
    let root_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: false,
        }),
    });
    let bad_root_perm_fresh = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        directive: Some(FilesystemFreshOperationDirective::EnsureDirectory),
        target_path: Some(root_path),
        principal_permission: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
        optional_write_payload: Some(None),
        ..Default::default()
    });
    let valid_fresh = build_filesystem_fresh_input(Default::default());

    // Act
    let persistence_err = bad_persistence_fresh
        .validate_received_slot_forms()
        .expect_err("persistence mismatch must fail slot validation");
    let root_perm_err = bad_root_perm_fresh
        .validate_received_slot_forms()
        .expect_err("RootDirectory with FileReadWrite must fail slot validation");
    let admitted = valid_fresh
        .validate_received_slot_forms()
        .expect("aligned fresh input must pass slot validation");

    // Assert
    assert_eq!(
        persistence_err,
        FilesystemPortError::WritePayloadPersistenceFormMismatch {
            write_form: public_write_form,
        }
    );
    assert_eq!(
        persistence_err.offending_slot(),
        Some(FilesystemInputSlot::AtomicWritePayload)
    );
    assert_eq!(
        root_perm_err,
        FilesystemPortError::Declaration(
            FilesystemDeclarationError::RootDirectoryRequiresDirectoryExclusivePermission {
                actual_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            }
        )
    );
    assert_eq!(
        root_perm_err.offending_slot(),
        Some(FilesystemInputSlot::PrincipalPermission)
    );
    assert_eq!(
        admitted.target_path_form(),
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4_u8,
        }
    );
} // fresh_input_validates_received_slot_forms_and_attributes_offending_slots

/// Covers: SI-05@v2, PR-04@v2, BRANCH-RESUME-INPUT-EXPECTED-BYTES-EXCEED-MAXIMUM, BRANCH-RESUME-INPUT-CONTENT-ADDRESSED-MISSING-MERKLE-ROOT, BRANCH-RESUME-INPUT-VALID-AND-ENVELOPE-PROJECTIONS
/// Contract: FilesystemResumeInput::try_new refuses expected byte lengths above MAX_ATOMIC_WRITE_PAYLOAD_BYTES and content-addressed AtomicWrite resumptions missing MerkleRootProduct, while FilesystemInvocationEnvelope projects Fresh and ResumeByKey metadata and single-use recovery.
/// Arrange: an AtomicWrite resume exceeding MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PlaintextCasStore and CiphertextStore AtomicWrite resumes with optional_merkle_root = None, a valid CAS AtomicWrite resume with MerkleRootProduct, and a Fresh envelope carrying a SingleUseWrapper.
/// Act: evaluate FilesystemResumeInput::try_new on the invalid and valid cases and inspect FilesystemInvocationEnvelope projections and into_recovered_inputs.
/// Assert: oversized bytes return ResumeExpectedBytesExceedMaximum, missing content-addressed Merkle roots return ContentAddressedResumeRequiresMerkleRoot, valid resume and envelopes project exact operation_kind, target_path, is_resume_by_key, and recovered inputs (Some on Fresh, None on ResumeByKey).
#[test]
fn resume_input_enforces_byte_and_merkle_invariants_and_envelope_projects_custody() {
    // Arrange
    let staging_key = build_staging_temp_key_descriptor(Default::default());
    let cas_target = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: protocol_products::merkle_commitment::MerkleObjectRole::Plaintext,
            sharding_layout: crate::declaration::ContentShardingLayout::TwoPrefixLevels,
            artifact_kind: ContentAddressedArtifactKind::PrimaryArtifact,
            merkle_root: protocol_products::merkle_commitment::build_merkle_root(Default::default()),
        }),
    });
    let cipher_target = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::CiphertextStore,
            max_relative_depth: 3_u8,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });
    let atomic_resume_directive = FilesystemResumeOperationDirective::AtomicWrite {
        prior_staging_key: staging_key.clone(),
        replacement_policy:
            crate::declaration::AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        settled_output_custody:
            boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode::PublicMultiUse,
        optional_expected_byte_length: Some(128_u64),
    };

    // Act
    let over_bytes = FilesystemResumeInput::try_new(build_filesystem_resume_input_params(
        FilesystemResumeInputParamsOverrides {
            directive: Some(FilesystemResumeOperationDirective::AtomicWrite {
                prior_staging_key: staging_key,
                replacement_policy:
                    crate::declaration::AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                settled_output_custody:
                    boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: Some(
                    MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1),
                ),
            }),
            ..Default::default()
        },
    ));
    let cas_missing_merkle = FilesystemResumeInput::try_new(build_filesystem_resume_input_params(
        FilesystemResumeInputParamsOverrides {
            directive: Some(atomic_resume_directive.clone()),
            target_path: Some(cas_target.clone()),
            principal_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
            optional_merkle_root: Some(None),
        },
    ));
    let cipher_missing_merkle = FilesystemResumeInput::try_new(
        build_filesystem_resume_input_params(FilesystemResumeInputParamsOverrides {
            directive: Some(atomic_resume_directive.clone()),
            target_path: Some(cipher_target),
            principal_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
            optional_merkle_root: Some(None),
        }),
    );
    let valid_resume = build_filesystem_resume_input(FilesystemResumeInputOverrides {
        directive: Some(atomic_resume_directive),
        target_path: Some(cas_target.clone()),
        principal_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
        optional_merkle_root: None,
    });
    let expected_token_wrapper = build_single_use_wrapper(Default::default());
    let fresh_with_token = build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
            build_single_use_wrapper(Default::default()),
        ))),
        ..Default::default()
    });
    let fresh_env = FilesystemInvocationEnvelope::Fresh(fresh_with_token);
    let resume_env = FilesystemInvocationEnvelope::ResumeByKey(valid_resume.clone());

    // Assert
    assert_eq!(
        over_bytes,
        Err(FilesystemPortError::ResumeExpectedBytesExceedMaximum {
            actual_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1),
            max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        })
    );
    assert_eq!(
        cas_missing_merkle,
        Err(
            FilesystemPortError::ContentAddressedResumeRequiresMerkleRoot {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
            }
        )
    );
    assert_eq!(
        cipher_missing_merkle,
        Err(
            FilesystemPortError::ContentAddressedResumeRequiresMerkleRoot {
                holder_scope: FilesystemHolderScope::CiphertextStore,
            }
        )
    );
    assert_eq!(valid_resume.target_path(), &cas_target);
    assert_eq!(
        valid_resume.principal_permission(),
        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
    );
    assert!(valid_resume.optional_merkle_root().is_some());
    assert!(!fresh_env.is_resume_by_key());
    assert_eq!(
        fresh_env.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    let fresh_recovered_parts = fresh_env
        .into_recovered_inputs()
        .expect("Fresh envelope recovers single-use wrapper")
        .into_parts();
    assert_eq!(
        fresh_recovered_parts.single_use_wrappers,
        vec![expected_token_wrapper]
    );
    assert!(resume_env.is_resume_by_key());
    assert_eq!(resume_env.target_path(), &cas_target);
    assert_eq!(resume_env.into_recovered_inputs(), None);
} // resume_input_enforces_byte_and_merkle_invariants_and_envelope_projects_custody
