//! Unit tests for `AtomicWriteFormDescriptor::try_new` invariants in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use super::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor,
    AtomicWriteFormDescriptorParamsOverrides, FilesystemDeclarationError, FilesystemHolderScope,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MIN_ATOMIC_WRITE_MAX_BYTES, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor_params,
};

/// Covers: SI-05, PR-04, BRANCH-ATOMIC-WRITE-DIRECTORY-PERMISSION-REFUSED, BRANCH-ATOMIC-WRITE-PERMISSION-DISALLOWED-FOR-SCOPE, BRANCH-ATOMIC-WRITE-MAX-BYTES-OUT-OF-BOUNDS, BRANCH-ATOMIC-WRITE-MEMORY-ONLY-SECRET-REFUSED, BRANCH-ATOMIC-WRITE-SECRET-ENVELOPE-DISALLOWED-FOR-SCOPE, BRANCH-ATOMIC-WRITE-SINGLE-USE-EXCEEDS-MAX-PAYLOAD, BRANCH-ATOMIC-WRITE-OUTPUT-CUSTODY-MISMATCH, BRANCH-ATOMIC-WRITE-MERKLE-ROOT-FORM-VIOLATION, BRANCH-ATOMIC-WRITE-VALID
/// Contract: AtomicWriteFormDescriptor::try_new enforces file-level scope-admitted permissions, payload byte bounds, memory-only secret exclusion, custody-secret scope confinement, single-use byte ceilings, output-slot custody agreement, and content-addressed MerkleRootForm rules.
/// Arrange: valid custody-secret, CAS, ciphertext, and package-config write parameters plus targeted single-violation overrides for every refusal branch.
/// Act: invoke AtomicWriteFormDescriptor::try_new on each valid and invalid parameter set.
/// Assert: valid descriptors retain exact field accessors and invalid parameter sets return their exact FilesystemDeclarationError variants.
#[test]
fn atomic_write_form_descriptor_enforces_all_permission_secret_custody_and_merkle_invariants() {
    // Arrange
    let custody_secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 64,
    };
    let single_use_public = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 128,
    };
    let valid_custody_write_params =
        build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
            target_permission: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
            replacement_policy: Some(AtomicTargetReplacementPolicy::ProvisionalBackupSwap),
            payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret {
                secret_form: custody_secret_form,
            }),
            optional_single_use_input: Some(Some(single_use_public)),
            required_merkle_root_form: Some(None),
            settled_output_custody: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
            max_payload_bytes: Some(MIN_ATOMIC_WRITE_MAX_BYTES.max(128)),
        });
    let valid_pkg_cfg_params =
        build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::PackageManagerConfigScope),
            target_permission: Some(PrincipalPermissionFormDescriptor::ProjectConfigReadWrite),
            max_payload_bytes: Some(MAX_ATOMIC_WRITE_PAYLOAD_BYTES),
            ..Default::default()
        });
    let valid_cas_params =
        build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
            ..Default::default()
        });
    let valid_ciphertext_params =
        build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::CiphertextStore),
            ..Default::default()
        });

    let refusal_cases = [
        (
            "directory permission",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                target_permission: Some(PrincipalPermissionFormDescriptor::DirectoryExclusive),
                ..Default::default()
            }),
            FilesystemDeclarationError::DirectoryPermissionInvalidForAtomicFileWrite,
        ),
        (
            "project config permission on strict store",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                target_permission: Some(PrincipalPermissionFormDescriptor::ProjectConfigReadWrite),
                ..Default::default()
            }),
            FilesystemDeclarationError::PermissionDisallowedForHolderScope {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                permission_form: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
            },
        ),
        (
            "zero max_payload_bytes",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                max_payload_bytes: Some(0),
                ..Default::default()
            }),
            FilesystemDeclarationError::AtomicWriteMaxBytesOutOfBounds {
                actual_max_bytes: 0,
                min_bytes: MIN_ATOMIC_WRITE_MAX_BYTES,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
        ),
        (
            "oversized max_payload_bytes",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                max_payload_bytes: Some(MAX_ATOMIC_WRITE_PAYLOAD_BYTES + 1),
                ..Default::default()
            }),
            FilesystemDeclarationError::AtomicWriteMaxBytesOutOfBounds {
                actual_max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES + 1,
                min_bytes: MIN_ATOMIC_WRITE_MAX_BYTES,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
        ),
        (
            "memory-only payload persistence secret",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
                payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret {
                    secret_form: SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: 32,
                    },
                }),
                ..Default::default()
            }),
            FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
        ),
        (
            "memory-only single-use input secret",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                optional_single_use_input: Some(Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 32,
                    },
                })),
                ..Default::default()
            }),
            FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        ),
        (
            "custody secret envelope on ConfigurationStore",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret {
                    secret_form: custody_secret_form,
                }),
                ..Default::default()
            }),
            FilesystemDeclarationError::CustodySecretEnvelopeDisallowedForScope {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
            },
        ),
        (
            "single-use byte length exceeds max_payload_bytes",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                optional_single_use_input: Some(Some(single_use_public)),
                max_payload_bytes: Some(64),
                ..Default::default()
            }),
            FilesystemDeclarationError::SingleUseByteLengthExceedsMaxPayload {
                declared_byte_length: 128,
                max_payload_bytes: 64,
            },
        ),
        (
            "output custody disagrees with single-use",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                optional_single_use_input: Some(Some(single_use_public)),
                settled_output_custody: Some(OutputSlotCustodyMode::PublicMultiUse),
                max_payload_bytes: Some(256),
                ..Default::default()
            }),
            FilesystemDeclarationError::OutputCustodyDisagreesWithPersistence {
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
            },
        ),
        (
            "output custody disagrees with secret encryption",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
                payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret {
                    secret_form: custody_secret_form,
                }),
                settled_output_custody: Some(OutputSlotCustodyMode::PublicMultiUse),
                ..Default::default()
            }),
            FilesystemDeclarationError::OutputCustodyDisagreesWithPersistence {
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
            },
        ),
        (
            "PlaintextCasStore missing MerkleRootForm",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
                required_merkle_root_form: Some(None),
                ..Default::default()
            }),
            FilesystemDeclarationError::MissingRequiredMerkleRootForm {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
            },
        ),
        (
            "PlaintextCasStore with PlaintextAbsent",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
                required_merkle_root_form: Some(Some(MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                })),
                ..Default::default()
            }),
            FilesystemDeclarationError::InvalidPlaintextCasMerkleRootForm {
                actual_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
        ),
        (
            "CiphertextStore with ClaimSet MerkleRootForm",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                holder_scope: Some(FilesystemHolderScope::CiphertextStore),
                required_merkle_root_form: Some(Some(MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::FieldFrame,
                })),
                ..Default::default()
            }),
            FilesystemDeclarationError::InvalidCiphertextStoreMerkleRootForm {
                actual_form: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
        ),
        (
            "non-content scope carrying MerkleRootForm",
            build_atomic_write_form_descriptor_params(AtomicWriteFormDescriptorParamsOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                required_merkle_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                })),
                ..Default::default()
            }),
            FilesystemDeclarationError::UnexpectedMerkleRootFormForNonContentScope {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                unexpected_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
        ),
    ];

    // Act
    let admitted_custody = AtomicWriteFormDescriptor::try_new(valid_custody_write_params)
        .expect("valid custody write descriptor is admitted");
    let admitted_pkg_cfg = AtomicWriteFormDescriptor::try_new(valid_pkg_cfg_params)
        .expect("valid package config write descriptor is admitted");
    let admitted_cas = AtomicWriteFormDescriptor::try_new(valid_cas_params)
        .expect("valid CAS write descriptor is admitted");
    let admitted_ciphertext = AtomicWriteFormDescriptor::try_new(valid_ciphertext_params)
        .expect("valid ciphertext write descriptor is admitted");

    // Assert
    assert_eq!(
        admitted_custody.holder_scope(),
        FilesystemHolderScope::CustodyKeyringStore
    );
    assert_eq!(
        admitted_custody.target_permission(),
        PrincipalPermissionFormDescriptor::FileReadWrite
    );
    assert_eq!(
        admitted_custody.replacement_policy(),
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap
    );
    assert_eq!(
        admitted_custody.payload_persistence(),
        PayloadPersistenceClass::CustodyProtectedSecret {
            secret_form: custody_secret_form,
        }
    );
    assert_eq!(
        admitted_custody.optional_single_use_input(),
        Some(single_use_public)
    );
    assert_eq!(admitted_custody.required_merkle_root_form(), None);
    assert_eq!(
        admitted_custody.settled_output_custody(),
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
    );
    assert_eq!(admitted_custody.max_payload_bytes(), 128);
    assert_eq!(
        admitted_pkg_cfg.max_payload_bytes(),
        MAX_ATOMIC_WRITE_PAYLOAD_BYTES
    );
    assert_eq!(
        admitted_cas.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(
        admitted_cas.required_merkle_root_form(),
        Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
    );
    assert_eq!(
        admitted_ciphertext.holder_scope(),
        FilesystemHolderScope::CiphertextStore
    );

    for (label, params, expected_error) in refusal_cases {
        assert_eq!(
            AtomicWriteFormDescriptor::try_new(params),
            Err(expected_error),
            "case: {label}"
        );
    }
} // atomic_write_form_descriptor_enforces_all_permission_secret_custody_and_merkle_invariants
