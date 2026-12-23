//! Private static path, permission, atomic-write, single-use, and finality descriptor builders for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationError, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemPathFormDescriptor, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::{
    OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
    OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH, OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH,
};

pub(super) const STRICT_FILE_PERMISSIONS: [PrincipalPermissionFormDescriptor; 2] = [
    PrincipalPermissionFormDescriptor::FileReadWrite,
    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
];

pub(super) const PACKAGE_CONFIG_FILE_PERMISSIONS: [PrincipalPermissionFormDescriptor; 3] = [
    PrincipalPermissionFormDescriptor::FileReadWrite,
    PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
    PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
];

const WRAPPING_KEY_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::WrappingKey {
    declared_byte_length: OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
};

const HOLDER_SEED_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::HolderSeed {
    declared_byte_length: OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
};

const PUBLISHER_DERIVATION_SEED_SECRET_FORM: SecretFormDescriptor =
    SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_KEY_OR_SEED_BYTE_LENGTH,
    };

const IDENTITY_SIGNING_KEY_SECRET_FORM: SecretFormDescriptor =
    SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH,
    };

const POST_QUANTUM_ANCHOR_KEY_SECRET_FORM: SecretFormDescriptor =
    SecretFormDescriptor::PostQuantumAnchorKey {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH,
    };

const RECIPIENT_ENVELOPE_SECRET_FORM: SecretFormDescriptor =
    SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH,
    };

const ISSUANCE_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::IssuanceSecret {
    declared_byte_length: OS_FILESYSTEM_CUSTODY_PROTOCOL_SECRET_BYTE_LENGTH,
};

pub(super) const ALL_CUSTODY_PROTECTED_SECRET_FORMS: [SecretFormDescriptor; 7] = [
    WRAPPING_KEY_SECRET_FORM,
    HOLDER_SEED_SECRET_FORM,
    PUBLISHER_DERIVATION_SEED_SECRET_FORM,
    IDENTITY_SIGNING_KEY_SECRET_FORM,
    POST_QUANTUM_ANCHOR_KEY_SECRET_FORM,
    RECIPIENT_ENVELOPE_SECRET_FORM,
    ISSUANCE_SECRET_FORM,
];

pub(super) const JOB_STORE_CUSTODY_SECRET_FORMS: [SecretFormDescriptor; 4] = [
    WRAPPING_KEY_SECRET_FORM,
    HOLDER_SEED_SECRET_FORM,
    IDENTITY_SIGNING_KEY_SECRET_FORM,
    ISSUANCE_SECRET_FORM,
];

const CUSTODY_SINGLE_USE_PAIRS: [(SingleUseFormDescriptor, SecretFormDescriptor); 3] = [
    (
        SingleUseFormDescriptor::Unscoped {
            secret_form: WRAPPING_KEY_SECRET_FORM,
        },
        WRAPPING_KEY_SECRET_FORM,
    ),
    (
        SingleUseFormDescriptor::AssetScoped {
            secret_form: ISSUANCE_SECRET_FORM,
        },
        ISSUANCE_SECRET_FORM,
    ),
    (
        SingleUseFormDescriptor::EntitlementScoped {
            secret_form: ISSUANCE_SECRET_FORM,
        },
        ISSUANCE_SECRET_FORM,
    ),
];

pub(super) fn fits_within_max_io(declared_byte_length: usize, max_io_bytes: u64) -> bool {
    u64::try_from(declared_byte_length).is_ok_and(|len| len <= max_io_bytes)
}

pub(super) fn build_base_path_forms(
    holder_scope: FilesystemHolderScope,
) -> BTreeSet<FilesystemPathFormDescriptor> {
    let mut forms = BTreeSet::from([
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir: false,
        },
        FilesystemPathFormDescriptor::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir: true,
        },
        FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope,
            max_relative_depth: OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH,
        },
    ]);
    for exec_scope in ExecutionIdempotencyScopeKind::ALL {
        forms.insert(FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope,
            scope_kind: exec_scope.into_scope_kind(),
        });
    }
    forms
}

pub(super) fn insert_identity_partitioned_path_forms(
    path_forms: &mut BTreeSet<FilesystemPathFormDescriptor>,
    holder_scope: FilesystemHolderScope,
) {
    for principal_form in PrincipalIdFormDescriptor::ALL {
        for optional_deployment_form in [None, Some(DeploymentIdFormDescriptor::CanonicalBytes64)] {
            path_forms.insert(FilesystemPathFormDescriptor::IdentityPartitioned {
                holder_scope,
                principal_form,
                optional_deployment_form,
                max_relative_depth: OS_FILESYSTEM_MAX_RELATIVE_PATH_DEPTH,
            });
        }
    }
}

pub(super) fn build_admitted_permission_forms(
    holder_scope: FilesystemHolderScope,
) -> BTreeSet<PrincipalPermissionFormDescriptor> {
    PrincipalPermissionFormDescriptor::ALL
        .into_iter()
        .filter(|permission| permission.is_admitted_for_holder_scope(holder_scope))
        .collect()
}

pub(super) fn insert_public_multi_use_writes(
    write_forms: &mut BTreeSet<AtomicWriteFormDescriptor>,
    holder_scope: FilesystemHolderScope,
    permissions: &[PrincipalPermissionFormDescriptor],
    required_merkle_root_form: Option<MerkleRootForm>,
    max_payload_bytes: u64,
) -> Result<(), FilesystemDeclarationError> {
    for &target_permission in permissions {
        for replacement_policy in AtomicTargetReplacementPolicy::ALL {
            write_forms.insert(AtomicWriteFormDescriptor::try_new(
                AtomicWriteFormDescriptorParams {
                    holder_scope,
                    target_permission,
                    replacement_policy,
                    payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
                    optional_single_use_input: None,
                    required_merkle_root_form,
                    settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                    max_payload_bytes,
                },
            )?);
        }
    }
    Ok(())
}

pub(super) fn insert_custody_secret_multi_use_writes(
    write_forms: &mut BTreeSet<AtomicWriteFormDescriptor>,
    holder_scope: FilesystemHolderScope,
    secret_forms: &[SecretFormDescriptor],
    max_io_bytes: u64,
) -> Result<(), FilesystemDeclarationError> {
    for &secret_form in secret_forms {
        if !fits_within_max_io(secret_form.declared_byte_length(), max_io_bytes) {
            continue;
        }
        for replacement_policy in AtomicTargetReplacementPolicy::ALL {
            write_forms.insert(AtomicWriteFormDescriptor::try_new(
                AtomicWriteFormDescriptorParams {
                    holder_scope,
                    target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                    replacement_policy,
                    payload_persistence: PayloadPersistenceClass::CustodyProtectedSecret {
                        secret_form,
                    },
                    optional_single_use_input: None,
                    required_merkle_root_form: None,
                    settled_output_custody: OutputSlotCustodyMode::EncryptedMultiUse,
                    max_payload_bytes: max_io_bytes,
                },
            )?);
        }
    }
    Ok(())
}

pub(super) fn insert_custody_secret_single_use_writes(
    write_forms: &mut BTreeSet<AtomicWriteFormDescriptor>,
    single_use_forms: &mut BTreeSet<SingleUseFormDescriptor>,
    holder_scope: FilesystemHolderScope,
    max_io_bytes: u64,
) -> Result<(), FilesystemDeclarationError> {
    for (single_use_form, secret_form) in CUSTODY_SINGLE_USE_PAIRS {
        if !fits_within_max_io(single_use_form.declared_byte_length(), max_io_bytes) {
            continue;
        }
        single_use_forms.insert(single_use_form);
        for replacement_policy in AtomicTargetReplacementPolicy::ALL {
            write_forms.insert(AtomicWriteFormDescriptor::try_new(
                AtomicWriteFormDescriptorParams {
                    holder_scope,
                    target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                    replacement_policy,
                    payload_persistence: PayloadPersistenceClass::CustodyProtectedSecret {
                        secret_form,
                    },
                    optional_single_use_input: Some(single_use_form),
                    required_merkle_root_form: None,
                    settled_output_custody: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                    max_payload_bytes: max_io_bytes,
                },
            )?);
        }
    }
    Ok(())
}

pub(super) fn build_admitted_finality_declarations()
-> Result<BTreeSet<FilesystemFinalityDeclaration>, FilesystemDeclarationError> {
    let compensable_wiring =
        CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
            finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
            finalizer_action: CompensableActionKind::RetireProvisionalBackup,
            compensation_scope: IdempotencyScopeKind::SagaCompensation,
            compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
        })?;
    let mut declarations = BTreeSet::new();
    for crash_repetition_policy in FilesystemCrashRepetitionPolicy::ALL {
        for refusal_can_follow_effect in [false, true] {
            declarations.insert(FilesystemFinalityDeclaration::try_new(
                FilesystemFinalityDeclarationParams {
                    finality_mode: FilesystemFinalityMode::Compensable,
                    compensable_wiring: Some(compensable_wiring),
                    crash_repetition_policy,
                    outcome_record_version: SettlementOutcomeRecordVersion::V1,
                    can_refuse_after_admission: true,
                    refusal_can_follow_effect,
                },
            )?);
        }
        declarations.insert(FilesystemFinalityDeclaration::try_new(
            FilesystemFinalityDeclarationParams {
                finality_mode: FilesystemFinalityMode::Resumable,
                compensable_wiring: None,
                crash_repetition_policy,
                outcome_record_version: SettlementOutcomeRecordVersion::V1,
                can_refuse_after_admission: true,
                refusal_can_follow_effect: false,
            },
        )?);
    }
    Ok(declarations)
}
