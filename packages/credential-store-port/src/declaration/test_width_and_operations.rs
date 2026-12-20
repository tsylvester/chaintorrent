//! Unit tests for `WrappingKeyWidthClass` projections and admissions, finality and crash-repetition policies, and `CredentialStoreOperationKind` classifications in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};

use super::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationError,
    CredentialStoreFinalityMode, CredentialStoreOperationKind, WRAPPING_KEY_256_BYTE_LENGTH,
    WRAPPING_KEY_512_BYTE_LENGTH, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};

fn secret_form_for_kind(kind: SecretMaterialKind, byte_len: usize) -> SecretFormDescriptor {
    match kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: byte_len,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: byte_len,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: byte_len,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: byte_len,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: byte_len,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length: byte_len,
        },
    }
}

/// Covers: IW-04, CR-07, BRANCH-WRAPPING-KEY-WIDTH-PROJECTIONS
/// Contract: WrappingKeyWidthClass projects exact byte lengths (32 and 64), SecretFormDescriptor::WrappingKey, and SingleUseFormDescriptor::Unscoped.
/// Arrange: WrappingKeyWidthClass::Bits256 and WrappingKeyWidthClass::Bits512.
/// Act: invoke declared_byte_length, secret_form_descriptor, and single_use_form_descriptor on both variants.
/// Assert: projected byte lengths and form descriptors match WRAPPING_KEY_256_BYTE_LENGTH and WRAPPING_KEY_512_BYTE_LENGTH exactly.
#[test]
fn wrapping_key_width_projects_exact_lengths_and_descriptors() {
    // Arrange
    let w256 = WrappingKeyWidthClass::Bits256;
    let w512 = WrappingKeyWidthClass::Bits512;

    // Act
    let len_256 = w256.declared_byte_length();
    let len_512 = w512.declared_byte_length();
    let secret_256 = w256.secret_form_descriptor();
    let secret_512 = w512.secret_form_descriptor();
    let single_256 = w256.single_use_form_descriptor();
    let single_512 = w512.single_use_form_descriptor();

    // Assert
    assert_eq!(len_256, 32);
    assert_eq!(len_512, 64);
    assert_eq!(len_256, WRAPPING_KEY_256_BYTE_LENGTH);
    assert_eq!(len_512, WRAPPING_KEY_512_BYTE_LENGTH);
    assert_eq!(
        secret_256,
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }
    );
    assert_eq!(
        secret_512,
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 64,
        }
    );
    assert_eq!(
        single_256,
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        }
    );
    assert_eq!(
        single_512,
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 64,
            },
        }
    );
} // wrapping_key_width_projects_exact_lengths_and_descriptors

/// Covers: IW-04, CR-07, BRANCH-ADMIT-SECRET-FORM-MEMORY-ONLY-REFUSED
/// Contract: admit_secret_form rejects every SecretCustodyClass::MemoryOnly descriptor with MemoryOnlySecretMaterialForbidden carrying its material_kind.
/// Arrange: SecretFormDescriptor built for every MemoryOnly SecretMaterialKind at 32-byte length.
/// Act: pass each descriptor to WrappingKeyWidthClass::admit_secret_form.
/// Assert: every call returns Err(MemoryOnlySecretMaterialForbidden { material_kind }) matching the variant.
#[test]
fn admit_secret_form_refuses_all_memory_only_material_kinds() {
    // Arrange
    let memory_only_kinds: Vec<SecretMaterialKind> = SecretMaterialKind::ALL
        .into_iter()
        .filter(|kind| kind.custody_class() == SecretCustodyClass::MemoryOnly)
        .collect();
    assert!(!memory_only_kinds.is_empty());

    // Act
    let results: Vec<(SecretMaterialKind, _)> = memory_only_kinds
        .into_iter()
        .map(|kind| {
            let descriptor = secret_form_for_kind(kind, WRAPPING_KEY_256_BYTE_LENGTH);
            (kind, WrappingKeyWidthClass::admit_secret_form(descriptor))
        })
        .collect();

    // Assert
    for (material_kind, outcome) in results {
        assert_eq!(
            outcome,
            Err(
                CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                    material_kind
                }
            )
        );
    }
} // admit_secret_form_refuses_all_memory_only_material_kinds

/// Covers: IW-04, BRANCH-ADMIT-SECRET-FORM-NON-WRAPPING-KEY-REFUSED
/// Contract: admit_secret_form rejects every CustodyProtected non-WrappingKey material kind with NonWrappingKeyMaterial.
/// Arrange: SecretFormDescriptor built for every CustodyProtected SecretMaterialKind other than WrappingKey at 32-byte length.
/// Act: pass each descriptor to WrappingKeyWidthClass::admit_secret_form.
/// Assert: every call returns Err(NonWrappingKeyMaterial { material_kind }) matching the variant.
#[test]
fn admit_secret_form_refuses_non_wrapping_custody_protected_kinds() {
    // Arrange
    let non_wrapping_kinds: Vec<SecretMaterialKind> = SecretMaterialKind::ALL
        .into_iter()
        .filter(|kind| {
            kind.custody_class() == SecretCustodyClass::CustodyProtected
                && *kind != SecretMaterialKind::WrappingKey
        })
        .collect();
    assert!(!non_wrapping_kinds.is_empty());

    // Act
    let results: Vec<(SecretMaterialKind, _)> = non_wrapping_kinds
        .into_iter()
        .map(|kind| {
            let descriptor = secret_form_for_kind(kind, WRAPPING_KEY_256_BYTE_LENGTH);
            (kind, WrappingKeyWidthClass::admit_secret_form(descriptor))
        })
        .collect();

    // Assert
    for (material_kind, outcome) in results {
        assert_eq!(
            outcome,
            Err(CredentialStoreDeclarationError::NonWrappingKeyMaterial { material_kind })
        );
    }
} // admit_secret_form_refuses_non_wrapping_custody_protected_kinds

/// Covers: IW-04, BRANCH-ADMIT-SECRET-FORM-UNSUPPORTED-BYTE-LENGTH
/// Contract: admit_secret_form rejects WrappingKey descriptors whose declared_byte_length is neither 32 nor 64.
/// Arrange: SecretFormDescriptor::WrappingKey with lengths 0, 16, 31, 33, 48, 63, and 65.
/// Act: invoke WrappingKeyWidthClass::admit_secret_form on each length.
/// Assert: every call returns Err(UnsupportedWrappingKeyByteLength { declared_byte_length }).
#[test]
fn admit_secret_form_refuses_unsupported_wrapping_key_byte_lengths() {
    // Arrange
    let invalid_lengths = [0_usize, 16, 31, 33, 48, 63, 65];

    // Act
    let outcomes: Vec<(usize, _)> = invalid_lengths
        .into_iter()
        .map(|declared_byte_length| {
            let form = SecretFormDescriptor::WrappingKey {
                declared_byte_length,
            };
            (
                declared_byte_length,
                WrappingKeyWidthClass::admit_secret_form(form),
            )
        })
        .collect();

    // Assert
    for (declared_byte_length, outcome) in outcomes {
        assert_eq!(
            outcome,
            Err(
                CredentialStoreDeclarationError::UnsupportedWrappingKeyByteLength {
                    declared_byte_length
                }
            )
        );
    }
} // admit_secret_form_refuses_unsupported_wrapping_key_byte_lengths

/// Covers: IW-04, BRANCH-ADMIT-SECRET-FORM-VALID
/// Contract: admit_secret_form admits 32-byte and 64-byte WrappingKey descriptors as Bits256 and Bits512.
/// Arrange: 32-byte and 64-byte SecretFormDescriptor::WrappingKey values.
/// Act: invoke WrappingKeyWidthClass::admit_secret_form on both descriptors.
/// Assert: returns Ok(WrappingKeyWidthClass::Bits256) and Ok(WrappingKeyWidthClass::Bits512).
#[test]
fn admit_secret_form_admits_256_and_512_bit_wrapping_keys() {
    // Arrange
    let form_256 = SecretFormDescriptor::WrappingKey {
        declared_byte_length: WRAPPING_KEY_256_BYTE_LENGTH,
    };
    let form_512 = SecretFormDescriptor::WrappingKey {
        declared_byte_length: WRAPPING_KEY_512_BYTE_LENGTH,
    };

    // Act
    let admitted_256 = WrappingKeyWidthClass::admit_secret_form(form_256);
    let admitted_512 = WrappingKeyWidthClass::admit_secret_form(form_512);

    // Assert
    assert_eq!(admitted_256, Ok(WrappingKeyWidthClass::Bits256));
    assert_eq!(admitted_512, Ok(WrappingKeyWidthClass::Bits512));
} // admit_secret_form_admits_256_and_512_bit_wrapping_keys

/// Covers: IW-04, BRANCH-ADMIT-SINGLE-USE-FORM-PUBLIC-REFUSED
/// Contract: admit_single_use_form rejects every PublicUnscoped single-use descriptor with PublicSingleUseMaterial.
/// Arrange: SingleUseFormDescriptor::PublicUnscoped for every PublicSingleUseMaterialKind.
/// Act: invoke WrappingKeyWidthClass::admit_single_use_form on each descriptor.
/// Assert: every call returns Err(CredentialStoreDeclarationError::PublicSingleUseMaterial).
#[test]
fn admit_single_use_form_refuses_public_single_use_material() {
    // Arrange
    let public_forms: Vec<SingleUseFormDescriptor> = PublicSingleUseMaterialKind::ALL
        .into_iter()
        .map(|material_kind| SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length: WRAPPING_KEY_256_BYTE_LENGTH,
        })
        .collect();

    // Act
    let outcomes: Vec<_> = public_forms
        .into_iter()
        .map(WrappingKeyWidthClass::admit_single_use_form)
        .collect();

    // Assert
    for outcome in outcomes {
        assert_eq!(
            outcome,
            Err(CredentialStoreDeclarationError::PublicSingleUseMaterial)
        );
    }
} // admit_single_use_form_refuses_public_single_use_material

/// Covers: IW-04, BRANCH-ADMIT-SINGLE-USE-FORM-SCOPED-REFUSED
/// Contract: admit_single_use_form rejects AssetScoped and EntitlementScoped single-use secret forms with ScopedSingleUseMaterial carrying the exact scope.
/// Arrange: AssetScoped and EntitlementScoped single-use descriptors wrapping a valid 32-byte WrappingKey SecretFormDescriptor.
/// Act: invoke WrappingKeyWidthClass::admit_single_use_form on both descriptors.
/// Assert: returns Err(ScopedSingleUseMaterial { scope: AssetScope }) and Err(ScopedSingleUseMaterial { scope: EntitlementScope }).
#[test]
fn admit_single_use_form_refuses_asset_and_entitlement_scoped_secrets() {
    // Arrange
    let secret_form = WrappingKeyWidthClass::Bits256.secret_form_descriptor();
    let asset_scoped = SingleUseFormDescriptor::AssetScoped { secret_form };
    let entitlement_scoped = SingleUseFormDescriptor::EntitlementScoped { secret_form };

    // Act
    let asset_outcome = WrappingKeyWidthClass::admit_single_use_form(asset_scoped);
    let entitlement_outcome = WrappingKeyWidthClass::admit_single_use_form(entitlement_scoped);

    // Assert
    assert_eq!(
        asset_outcome,
        Err(CredentialStoreDeclarationError::ScopedSingleUseMaterial {
            scope: SingleUseScope::AssetScope,
        })
    );
    assert_eq!(
        entitlement_outcome,
        Err(CredentialStoreDeclarationError::ScopedSingleUseMaterial {
            scope: SingleUseScope::EntitlementScope,
        })
    );
} // admit_single_use_form_refuses_asset_and_entitlement_scoped_secrets

/// Covers: IW-04, CR-07, BRANCH-ADMIT-SINGLE-USE-FORM-DELEGATE-SECRET
/// Contract: admit_single_use_form delegates Unscoped secret descriptors unchanged to admit_secret_form for both valid and refused forms.
/// Arrange: Unscoped single-use descriptors for Bits256, Bits512, MemoryOnly DecryptedCredential, NonWrappingKey HolderSeed, and 48-byte WrappingKey.
/// Act: invoke WrappingKeyWidthClass::admit_single_use_form on each descriptor.
/// Assert: every result matches WrappingKeyWidthClass::admit_secret_form(secret_form) identically.
#[test]
fn admit_single_use_form_delegates_unscoped_secret_form_unchanged() {
    // Arrange
    let secret_forms = [
        WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
        WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 48,
        },
    ];

    // Act
    let delegated: Vec<_> = secret_forms
        .into_iter()
        .map(|secret_form| {
            let direct = WrappingKeyWidthClass::admit_secret_form(secret_form);
            let via_single_use =
                WrappingKeyWidthClass::admit_single_use_form(SingleUseFormDescriptor::Unscoped {
                    secret_form,
                });
            (direct, via_single_use)
        })
        .collect();

    // Assert
    assert_eq!(delegated[0].1, Ok(WrappingKeyWidthClass::Bits256));
    assert_eq!(delegated[1].1, Ok(WrappingKeyWidthClass::Bits512));
    assert_eq!(
        delegated[2].1,
        Err(
            CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }
        )
    );
    assert_eq!(
        delegated[3].1,
        Err(CredentialStoreDeclarationError::NonWrappingKeyMaterial {
            material_kind: SecretMaterialKind::HolderSeed,
        })
    );
    assert_eq!(
        delegated[4].1,
        Err(
            CredentialStoreDeclarationError::UnsupportedWrappingKeyByteLength {
                declared_byte_length: 48,
            }
        )
    );
    for (direct, via_single_use) in delegated {
        assert_eq!(via_single_use, direct);
    }
} // admit_single_use_form_delegates_unscoped_secret_form_unchanged

/// Covers: IW-04, BRANCH-FINALITY-SAGA-WIRING-COMPENSABLE, BRANCH-FINALITY-SAGA-WIRING-RESUMABLE, BRANCH-CRASH-REPETITION-DEDUPLICATED, BRANCH-CRASH-REPETITION-MAY-REPEAT
/// Contract: requires_saga_wiring returns true only for Compensable and requires_plan_crash_repetition_admission returns true only for MayRepeatAfterCrash.
/// Arrange: both CredentialStoreFinalityMode variants and both CredentialStoreCrashRepetitionPolicy variants.
/// Act: query requires_saga_wiring and requires_plan_crash_repetition_admission on each variant.
/// Assert: Compensable is true, Resumable is false, DeduplicatedBySlotId is false, and MayRepeatAfterCrash is true.
#[test]
fn finality_mode_and_crash_repetition_predicates_match_contract() {
    // Arrange
    let compensable = CredentialStoreFinalityMode::Compensable;
    let resumable = CredentialStoreFinalityMode::Resumable;
    let deduplicated = CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId;
    let may_repeat = CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash;

    // Act
    let compensable_wiring = compensable.requires_saga_wiring();
    let resumable_wiring = resumable.requires_saga_wiring();
    let dedup_admission = deduplicated.requires_plan_crash_repetition_admission();
    let repeat_admission = may_repeat.requires_plan_crash_repetition_admission();

    // Assert
    assert!(compensable_wiring);
    assert!(!resumable_wiring);
    assert!(!dedup_admission);
    assert!(repeat_admission);
} // finality_mode_and_crash_repetition_predicates_match_contract

/// Covers: IW-04, CR-07, BRANCH-OPERATION-COMPENSABLE-FRESH-WRITE, BRANCH-OPERATION-READ-ONLY-LOAD, BRANCH-OPERATION-RESUMABLE-TRANSITION
/// Contract: every CredentialStoreOperationKind returns its declared irreversible-effect, finality-mode, single-use consumption, resulting lifecycle state, and custody mode.
/// Arrange: all six closed CredentialStoreOperationKind variants.
/// Act: project all five classification methods across CredentialStoreOperationKind::ALL.
/// Assert: Store/Rotate are Compensable Provisional PublicMultiUse consuming single-use; Load is non-irreversible Active EncryptedMultiUse; Finalize/Compensate/Retire are Resumable PublicMultiUse.
#[test]
fn operation_kind_classifications_match_effect_finality_and_custody_contract() {
    // Arrange
    let expected = [
        (
            CredentialStoreOperationKind::StoreWrappingKey,
            true,
            Some(CredentialStoreFinalityMode::Compensable),
            true,
            WrappingKeySlotLifecycleState::Provisional,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        (
            CredentialStoreOperationKind::LoadWrappingKey,
            false,
            None,
            false,
            WrappingKeySlotLifecycleState::Active,
            OutputSlotCustodyMode::EncryptedMultiUse,
        ),
        (
            CredentialStoreOperationKind::RotateWrappingKey,
            true,
            Some(CredentialStoreFinalityMode::Compensable),
            true,
            WrappingKeySlotLifecycleState::Provisional,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        (
            CredentialStoreOperationKind::FinalizeWrappingKey,
            true,
            Some(CredentialStoreFinalityMode::Resumable),
            false,
            WrappingKeySlotLifecycleState::Active,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        (
            CredentialStoreOperationKind::CompensateWrappingKey,
            true,
            Some(CredentialStoreFinalityMode::Resumable),
            false,
            WrappingKeySlotLifecycleState::CompensatedRemoved,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        (
            CredentialStoreOperationKind::RetireWrappingKey,
            true,
            Some(CredentialStoreFinalityMode::Resumable),
            false,
            WrappingKeySlotLifecycleState::Retired,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
    ];

    // Act
    let actual: Vec<_> = CredentialStoreOperationKind::ALL
        .into_iter()
        .map(|op| {
            (
                op,
                op.performs_irreversible_effect(),
                op.finality_mode(),
                op.consumes_single_use_wrapping_key(),
                op.resulting_slot_state(),
                op.output_custody_mode(),
            )
        })
        .collect();

    // Assert
    assert_eq!(actual, expected);
} // operation_kind_classifications_match_effect_finality_and_custody_contract

/// Covers: IW-04, BRANCH-OPERATION-EXECUTION-SCOPE-ADMITTED, BRANCH-OPERATION-EXECUTION-SCOPE-REFUSED
/// Contract: admits_execution_scope admits exactly the 13 valid (operation, scope) pairs and refuses the 11 incompatible pairs across all 24 combinations.
/// Arrange: complete Cartesian product of CredentialStoreOperationKind::ALL and ExecutionIdempotencyScopeKind::ALL.
/// Act: evaluate op.admits_execution_scope(scope) on all 24 pairs and partition into admitted and refused sets.
/// Assert: admitted set equals the exact 13 declared pairs and refused set equals the exact 11 declared pairs.
#[test]
fn operation_execution_scope_matrix_admits_and_refuses_exact_pairs() {
    // Arrange
    let expected_admitted: BTreeSet<(CredentialStoreOperationKind, ExecutionIdempotencyScopeKind)> =
        BTreeSet::from([
            (
                CredentialStoreOperationKind::StoreWrappingKey,
                ExecutionIdempotencyScopeKind::StageExecution,
            ),
            (
                CredentialStoreOperationKind::StoreWrappingKey,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ),
            (
                CredentialStoreOperationKind::LoadWrappingKey,
                ExecutionIdempotencyScopeKind::StageExecution,
            ),
            (
                CredentialStoreOperationKind::LoadWrappingKey,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ),
            (
                CredentialStoreOperationKind::RotateWrappingKey,
                ExecutionIdempotencyScopeKind::StageExecution,
            ),
            (
                CredentialStoreOperationKind::RotateWrappingKey,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ),
            (
                CredentialStoreOperationKind::FinalizeWrappingKey,
                ExecutionIdempotencyScopeKind::SagaFinalizer,
            ),
            (
                CredentialStoreOperationKind::FinalizeWrappingKey,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ),
            (
                CredentialStoreOperationKind::CompensateWrappingKey,
                ExecutionIdempotencyScopeKind::SagaCompensation,
            ),
            (
                CredentialStoreOperationKind::CompensateWrappingKey,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ),
            (
                CredentialStoreOperationKind::RetireWrappingKey,
                ExecutionIdempotencyScopeKind::StageExecution,
            ),
            (
                CredentialStoreOperationKind::RetireWrappingKey,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ),
            (
                CredentialStoreOperationKind::RetireWrappingKey,
                ExecutionIdempotencyScopeKind::SagaFinalizer,
            ),
        ]);

    // Act
    let mut admitted = BTreeSet::new();
    let mut refused = BTreeSet::new();
    for op in CredentialStoreOperationKind::ALL {
        for scope in ExecutionIdempotencyScopeKind::ALL {
            if op.admits_execution_scope(scope) {
                admitted.insert((op, scope));
            } else {
                refused.insert((op, scope));
            }
        }
    }

    // Assert
    assert_eq!(admitted, expected_admitted);
    assert_eq!(admitted.len(), 13);
    assert_eq!(refused.len(), 11);
    assert!(admitted.is_disjoint(&refused));
} // operation_execution_scope_matrix_admits_and_refuses_exact_pairs
