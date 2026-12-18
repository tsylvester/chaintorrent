//! Unit tests for [`super::FilesystemWritePayload`], [`super::FilesystemSingleUseToken`], and directive `operation_kind` projections.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView,
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemHolderScope, FilesystemOperationKind,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PayloadPersistenceClass, build_atomic_write_form_descriptor,
    build_staging_temp_key_descriptor,
};

use super::{
    CompensableRollbackMode, FilesystemFreshOperationDirective, FilesystemMissingEntryPolicy,
    FilesystemPortError, FilesystemResumeOperationDirective, FilesystemSingleUseToken,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParamsOverrides,
    build_filesystem_write_payload_params,
};

/// Covers: PR-04@v2, BRANCH-WRITE-PAYLOAD-EXCEEDS-ABSOLUTE-MAX-BYTES
/// Contract: FilesystemWritePayload::try_new rejects PublicOrAtRestCiphertext slices exceeding MAX_ATOMIC_WRITE_PAYLOAD_BYTES (268_435_456) with WritePayloadExceedsAbsoluteMaximum.
/// Arrange: AtomicWriteFormDescriptor and a zero-initialized Vec<u8> of length 268_435_457.
/// Act: invoke FilesystemWritePayload::try_new.
/// Assert: returns Err(WritePayloadExceedsAbsoluteMaximum { actual_bytes: 268_435_457, max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES }).
#[test]
fn write_payload_refuses_public_bytes_exceeding_absolute_maximum() {
    // Arrange
    let oversized_len = usize::try_from(MAX_ATOMIC_WRITE_PAYLOAD_BYTES)
        .expect("MAX_ATOMIC_WRITE_PAYLOAD_BYTES fits in usize")
        .checked_add(1)
        .expect("incrementing 256 MiB does not overflow usize");
    let oversized_bytes = vec![0_u8; oversized_len];

    // Act
    let result = FilesystemWritePayload::try_new(build_filesystem_write_payload_params(
        FilesystemWritePayloadParamsOverrides {
            content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                oversized_bytes,
            )),
            ..Default::default()
        },
    ));

    // Assert
    assert_eq!(
        result,
        Err(FilesystemPortError::WritePayloadExceedsAbsoluteMaximum {
            actual_bytes: oversized_len,
            max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        })
    );
} // write_payload_refuses_public_bytes_exceeding_absolute_maximum

/// Covers: SI-05@v2, PR-04@v2, BRANCH-WRITE-PAYLOAD-VALID-AND-PERSISTENCE-CHECKS
/// Contract: FilesystemWritePayload::try_new computes payload_byte_length, evaluates matches_persistence_form and is_within_declared_max_bytes, and extracts SecretWrapper on into_optional_secret_wrapper.
/// Arrange: one public payload exceeding its form's max_payload_bytes (64 > 16), one matching CustodyProtectedSecret payload, and one mismatched MemoryOnly SecretWrapper payload.
/// Act: construct all three payloads via try_new, inspect persistence and byte-bound predicates, and consume via into_optional_secret_wrapper.
/// Assert: public payload matches persistence form, fails is_within_declared_max_bytes, and yields None on secret extraction; CustodyProtectedSecret matches both predicates and extracts Some(SecretWrapper); MemoryOnly secret fails matches_persistence_form and still extracts Some(SecretWrapper).
#[test]
fn write_payload_evaluates_persistence_and_byte_bounds_and_extracts_secret_wrappers() {
    // Arrange
    let small_public_form =
        build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
            max_payload_bytes: Some(16_u64),
            ..Default::default()
        });
    let custody_secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let custody_write_form =
        build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
            holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
            payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret {
                secret_form: custody_secret_form,
            }),
            max_payload_bytes: Some(32_u64),
            ..Default::default()
        });
    let matching_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(custody_secret_form),
        secret_bytes: Some(vec![0xAA_u8; 32]),
    });
    let memory_only_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let memory_only_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(memory_only_form),
        secret_bytes: Some(vec![0xBB_u8; 32]),
    });

    // Act
    let public_payload = FilesystemWritePayload::try_new(build_filesystem_write_payload_params(
        FilesystemWritePayloadParamsOverrides {
            write_form: Some(small_public_form),
            content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(vec![
                0x11_u8;
                64
            ])),
        },
    ))
    .expect("64 bytes within 256 MiB absolute ceiling");
    let valid_secret_payload = FilesystemWritePayload::try_new(
        build_filesystem_write_payload_params(FilesystemWritePayloadParamsOverrides {
            write_form: Some(custody_write_form),
            content: Some(FilesystemWriteContent::CustodyProtectedSecret(
                matching_secret.clone(),
            )),
        }),
    )
    .expect("custody secret wrapper constructs valid payload");
    let mismatched_secret_payload = FilesystemWritePayload::try_new(
        build_filesystem_write_payload_params(FilesystemWritePayloadParamsOverrides {
            write_form: Some(custody_write_form),
            content: Some(FilesystemWriteContent::CustodyProtectedSecret(
                memory_only_secret.clone(),
            )),
        }),
    )
    .expect("MemoryOnly secret wrapper is retained pre-receipt for single-use/secret recovery");

    // Assert
    assert_eq!(public_payload.write_form(), small_public_form);
    assert_eq!(public_payload.payload_byte_length(), 64_u64);
    assert!(public_payload.matches_persistence_form());
    assert!(!public_payload.is_within_declared_max_bytes());
    assert!(matches!(
        public_payload.content(),
        FilesystemWriteContent::PublicOrAtRestCiphertext(bytes) if bytes.len() == 64
    ));
    assert_eq!(public_payload.into_optional_secret_wrapper(), None);

    assert_eq!(valid_secret_payload.payload_byte_length(), 32_u64);
    assert!(valid_secret_payload.matches_persistence_form());
    assert!(valid_secret_payload.is_within_declared_max_bytes());
    assert_eq!(
        valid_secret_payload.into_optional_secret_wrapper(),
        Some(matching_secret)
    );

    assert!(!mismatched_secret_payload.matches_persistence_form());
    assert_eq!(
        mismatched_secret_payload.into_optional_secret_wrapper(),
        Some(memory_only_secret)
    );
} // write_payload_evaluates_persistence_and_byte_bounds_and_extracts_secret_wrappers

/// Covers: SI-05@v2, BRANCH-SINGLE-USE-TOKEN-FORM-PROJECTION-AND-TEST-EQ
/// Contract: FilesystemSingleUseToken projects SingleUseFormDescriptor across Wrapper and DeploymentAllocation, renders descriptor-only Debug and Display, and compares via constant-time equality behind test-support.
/// Arrange: matching and differing SingleUseWrapper tokens containing "TOKEN_MARKER_123" and matching and differing SingleUseDeploymentId tokens.
/// Act: inspect single_use_form_descriptor, format Debug and Display, and evaluate equality across same and cross-variant pairs.
/// Assert: descriptors match underlying wrappers, formatted strings omit raw payload marker bytes, matching arms compare equal, and differing or cross-variant arms compare unequal.
#[test]
fn single_use_token_projects_descriptor_formats_metadata_only_and_compares_constant_time() {
    // Arrange
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let w1 = FilesystemSingleUseToken::Wrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(b"TOKEN_MARKER_123".to_vec())),
        },
    ));
    let w1_same = FilesystemSingleUseToken::Wrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(b"TOKEN_MARKER_123".to_vec())),
        },
    ));
    let w2_diff = FilesystemSingleUseToken::Wrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(b"TOKEN_MARKER_999".to_vec())),
        },
    ));
    let d1 = FilesystemSingleUseToken::DeploymentAllocation(build_single_use_deployment_id(
        SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(DeploymentIdView {
                bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        },
    ));
    let d1_same = FilesystemSingleUseToken::DeploymentAllocation(build_single_use_deployment_id(
        SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(DeploymentIdView {
                bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        },
    ));
    let d2_diff = FilesystemSingleUseToken::DeploymentAllocation(build_single_use_deployment_id(
        SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(DeploymentIdView {
                bytes: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        },
    ));

    // Act
    let w_dbg = format!("{w1:?}");
    let w_disp = format!("{w1}");
    let d_dbg = format!("{d1:?}");
    let d_disp = format!("{d1}");

    // Assert
    assert_eq!(w1.single_use_form_descriptor(), su_form);
    assert_eq!(
        d1.single_use_form_descriptor(),
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor()
    );
    assert!(!w_dbg.contains("TOKEN_MARKER_123"));
    assert!(!w_disp.contains("TOKEN_MARKER_123"));
    assert!(d_dbg.contains("SingleUseDeploymentId"));
    assert!(d_disp.contains("SingleUseDeploymentId"));
    assert_eq!(w1, w1_same);
    assert_ne!(w1, w2_diff);
    assert_eq!(d1, d1_same);
    assert_ne!(d1, d2_diff);
    assert_ne!(w1, d1);
    assert_ne!(d1, w1);
} // single_use_token_projects_descriptor_formats_metadata_only_and_compares_constant_time

/// Covers: SI-05@v2, PR-04@v2, BRANCH-DIRECTIVE-OPERATION-KIND-PROJECTION
/// Contract: FilesystemFreshOperationDirective::operation_kind and FilesystemResumeOperationDirective::operation_kind map every closed directive variant to its corresponding FilesystemOperationKind.
/// Arrange: all six fresh directives and all five resume directives.
/// Act: query operation_kind() on each directive.
/// Assert: each directive returns its exact matching FilesystemOperationKind variant.
#[test]
fn fresh_and_resume_directives_project_exact_operation_kinds() {
    // Arrange
    let key = build_staging_temp_key_descriptor(Default::default());
    let fresh_cases = [
        (
            FilesystemFreshOperationDirective::EnsureDirectory,
            FilesystemOperationKind::EnsureScopedDirectory,
        ),
        (
            FilesystemFreshOperationDirective::ReadEntry {
                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                optional_expected_secret_form: None,
            },
            FilesystemOperationKind::ReadCommittedEntry,
        ),
        (
            FilesystemFreshOperationDirective::AtomicWrite,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ),
        (
            FilesystemFreshOperationDirective::FinalizeProvisional {
                provisional_staging_key: key.clone(),
            },
            FilesystemOperationKind::FinalizeProvisionalWrite,
        ),
        (
            FilesystemFreshOperationDirective::CompensateProvisional {
                provisional_staging_key: key.clone(),
                rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
            },
            FilesystemOperationKind::CompensateProvisionalWrite,
        ),
        (
            FilesystemFreshOperationDirective::RemoveEntry,
            FilesystemOperationKind::RemoveScopedEntry,
        ),
    ];
    let resume_cases = [
        (
            FilesystemResumeOperationDirective::EnsureDirectory,
            FilesystemOperationKind::EnsureScopedDirectory,
        ),
        (
            FilesystemResumeOperationDirective::AtomicWrite {
                prior_staging_key: key.clone(),
                replacement_policy:
                    crate::declaration::AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                settled_output_custody:
                    boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: None,
            },
            FilesystemOperationKind::AtomicTempThenRenameWrite,
        ),
        (
            FilesystemResumeOperationDirective::FinalizeProvisional {
                provisional_staging_key: key.clone(),
            },
            FilesystemOperationKind::FinalizeProvisionalWrite,
        ),
        (
            FilesystemResumeOperationDirective::CompensateProvisional {
                provisional_staging_key: key,
                rollback_mode: CompensableRollbackMode::RemoveNewlyCreatedTarget,
            },
            FilesystemOperationKind::CompensateProvisionalWrite,
        ),
        (
            FilesystemResumeOperationDirective::RemoveEntry,
            FilesystemOperationKind::RemoveScopedEntry,
        ),
    ];

    // Act
    let fresh_ops: Vec<_> = fresh_cases
        .iter()
        .map(|(d, _)| d.operation_kind())
        .collect();
    let resume_ops: Vec<_> = resume_cases
        .iter()
        .map(|(d, _)| d.operation_kind())
        .collect();

    // Assert
    for (actual, (_, expected)) in fresh_ops.into_iter().zip(fresh_cases.iter()) {
        assert_eq!(actual, *expected);
    }
    for (actual, (_, expected)) in resume_ops.into_iter().zip(resume_cases.iter()) {
        assert_eq!(actual, *expected);
    }
} // fresh_and_resume_directives_project_exact_operation_kinds
