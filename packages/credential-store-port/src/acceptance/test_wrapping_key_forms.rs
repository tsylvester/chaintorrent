//! Unit tests for invalid single-use wrapping-key form declaration-error surfacing in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};

use crate::declaration::{
    CredentialStoreDeclarationError, CredentialStoreIdentifier,
    CredentialStoreInputSlotFormsOverrides, build_credential_store_input_slot_forms,
};

use super::{
    CredentialStoreAcceptancePayloadOverrides, CredentialStoreCompositionRefusal,
    accept_credential_store, build_credential_store_acceptance_deps,
    build_credential_store_acceptance_params, build_credential_store_acceptance_payload,
};

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM, BRANCH-REFUSAL-SOURCE-DECLARATION
/// Contract: accept_credential_store surfaces CredentialStoreDeclarationError unchanged inside Declaration when WrappingKeyWidthClass::admit_single_use_form rejects the SingleUseWrappingKey input form.
/// Arrange: StoreWrappingKey paired with PublicUnscoped, AssetScoped, EntitlementScoped, MemoryOnly (DecryptedCredential, PieceGroupKey), non-WrappingKey custody (IdentitySigningKey, HolderSeed), and unsupported wrapping-key byte length (16, 48) forms.
/// Act: invoke accept_credential_store for every invalid SingleUseFormDescriptor and downcast Error::source() on each returned refusal.
/// Assert: every call returns Err(Declaration { identifier, source }) matching the exact CredentialStoreDeclarationError and downcasts via std::error::Error::source to that same error.
#[test]
fn invalid_single_use_wrapping_key_forms_surface_declaration_error_unchanged() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let cases = [
        (
            "public_unscoped_signed_intent",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::PublicUnscoped {
                                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                                declared_byte_length: 32,
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::PublicSingleUseMaterial,
        ),
        (
            "asset_scoped_wrapping_key",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::AssetScoped {
                                secret_form: SecretFormDescriptor::WrappingKey {
                                    declared_byte_length: 32,
                                },
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::ScopedSingleUseMaterial {
                scope: SingleUseScope::AssetScope,
            },
        ),
        (
            "entitlement_scoped_wrapping_key",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::EntitlementScoped {
                                secret_form: SecretFormDescriptor::WrappingKey {
                                    declared_byte_length: 32,
                                },
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::ScopedSingleUseMaterial {
                scope: SingleUseScope::EntitlementScope,
            },
        ),
        (
            "memory_only_decrypted_credential",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::DecryptedCredential {
                                    declared_byte_length: 32,
                                },
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        ),
        (
            "memory_only_piece_group_key",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::PieceGroupKey {
                                    declared_byte_length: 32,
                                },
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
        ),
        (
            "non_wrapping_key_identity_signing_key",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::IdentitySigningKey {
                                    declared_byte_length: 32,
                                },
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::NonWrappingKeyMaterial {
                material_kind: SecretMaterialKind::IdentitySigningKey,
            },
        ),
        (
            "non_wrapping_key_holder_seed",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::HolderSeed {
                                    declared_byte_length: 32,
                                },
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::NonWrappingKeyMaterial {
                material_kind: SecretMaterialKind::HolderSeed,
            },
        ),
        (
            "unsupported_wrapping_key_length_16",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::WrappingKey {
                                    declared_byte_length: 16,
                                },
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::UnsupportedWrappingKeyByteLength {
                declared_byte_length: 16,
            },
        ),
        (
            "unsupported_wrapping_key_length_48",
            "BRANCH-ACCEPT-INVALID-SINGLE-USE-WRAPPING-KEY-FORM",
            build_credential_store_acceptance_params(Default::default()),
            build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
                input_forms: Some(build_credential_store_input_slot_forms(
                    CredentialStoreInputSlotFormsOverrides {
                        single_use_wrapping_key_form: Some(Some(
                            SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::WrappingKey {
                                    declared_byte_length: 48,
                                },
                            },
                        )),
                        ..Default::default()
                    },
                )),
            }),
            CredentialStoreDeclarationError::UnsupportedWrappingKeyByteLength {
                declared_byte_length: 48,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, branch_tag, params, payload, expected_source)| {
                (
                    case_name,
                    branch_tag,
                    accept_credential_store(&deps, params, payload),
                    expected_source,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected_source) in outcomes {
        assert_eq!(
            actual,
            Err(CredentialStoreCompositionRefusal::Declaration {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                source: expected_source,
            }),
            "{case_name} ({branch_tag}): refusal mismatch"
        );
        if let Err(refusal) = actual {
            let downcast = refusal
                .source()
                .and_then(|err| err.downcast_ref::<CredentialStoreDeclarationError>());
            assert_eq!(
                downcast,
                Some(&expected_source),
                "{case_name} (BRANCH-REFUSAL-SOURCE-DECLARATION): Error::source downcast mismatch"
            );
        }
    }
} // invalid_single_use_wrapping_key_forms_surface_declaration_error_unchanged
