//! Unit tests proving single-use custody slot eligibility, secret-free formatting, pre-custody move recovery, and encrypted custody records in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_keyed_digest, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use super::interface::{
    CustodyEligibleProtocolProduct, CustodyStorageEnvelope, EncryptedCustodySlotRecord,
    IdempotencyStoreDeclarationError, MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, SingleUseCustodySlot, SingleUseCustodySlotForm,
    SingleUseCustodyValue,
};
use super::mock::{
    EncryptedCustodySlotRecordConstructorParamsOverrides,
    SingleUseCustodySlotConstructorParamsOverrides, SingleUseCustodySlotRejectedErrorOverrides,
    SingleUseCustodyValueOverrides, build_encrypted_custody_slot_record_constructor_params,
    build_single_use_custody_slot, build_single_use_custody_slot_constructor_params,
    build_single_use_custody_slot_rejected_error, build_single_use_custody_value,
};
use super::mock_payload_and_custody::{
    CustodyEligibleProtocolProductOverrides, ProtocolProductCustodySlotParamsOverrides,
    build_custody_eligible_protocol_product, build_protocol_product_custody_slot_params,
};

/// Covers: XA-03@v2, BRANCH-CUSTODY-FORM-MEMORY-ONLY-REFUSED, BRANCH-CUSTODY-FORM-BYTE-LENGTH-OUT-OF-BOUNDS, BRANCH-CUSTODY-FORM-ADMITTED-AND-PROJECTIONS
/// Contract: SingleUseCustodySlotForm refuses MemoryOnly secrets and out-of-bounds RawWrapper lengths, and projects requires_at_rest_encryption and single_use_scope across all five variants.
/// Arrange: MemoryOnly RawWrapper forms, 0-byte and oversized PublicUnscoped forms, and valid RawWrapper, DeploymentAllocation, IssuanceSecret, SignedIntent, and ClaimVoucher forms.
/// Act: evaluate validate_custody_eligibility, requires_at_rest_encryption, and single_use_scope.
/// Assert: MemoryOnly and out-of-bounds forms fail closed while eligible forms return Ok(self) with exact encryption and SingleUseScope projections.
#[test]
fn single_use_custody_slot_form_enforces_custody_class_and_projects_encryption_and_scope() {
    // Arrange
    let memory_only_cases = [
        (
            "BRANCH-CUSTODY-FORM-MEMORY-ONLY-REFUSED: DecryptedCredential",
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
            SecretMaterialKind::DecryptedCredential,
        ),
        (
            "BRANCH-CUSTODY-FORM-MEMORY-ONLY-REFUSED: PieceGroupKey",
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            SecretMaterialKind::PieceGroupKey,
        ),
        (
            "BRANCH-CUSTODY-FORM-MEMORY-ONLY-REFUSED: ProtocolWitness",
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 32,
            },
            SecretMaterialKind::ProtocolWitness,
        ),
    ];

    let zero_len_form =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 0,
        });
    let oversized_len = MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1);
    let oversized_form = SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: oversized_len,
        },
    });
    let projection_cases = [
        (
            SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                },
            }),
            true,
            SingleUseScope::AssetScope,
        ),
        (
            SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: 65,
            }),
            false,
            SingleUseScope::Unscoped,
        ),
        (
            SingleUseCustodySlotForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
            false,
            SingleUseScope::Unscoped,
        ),
        (
            SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
            ),
            true,
            SingleUseScope::EntitlementScope,
        ),
        (
            SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::PqNativeMlDsa87),
            false,
            SingleUseScope::Unscoped,
        ),
        (
            SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
            false,
            SingleUseScope::Unscoped,
        ),
    ];

    for (case_name, secret_form, material_kind) in memory_only_cases {
        let form = SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::AssetScoped {
            secret_form,
        });

        // Act
        let outcome = form.validate_custody_eligibility();

        // Assert
        assert_eq!(
            outcome,
            Err(IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden { material_kind }),
            "{case_name}"
        );
    }

    // Act
    let zero_len_outcome = zero_len_form.validate_custody_eligibility();
    let oversized_outcome = oversized_form.validate_custody_eligibility();

    // Assert
    assert_eq!(
        zero_len_outcome,
        Err(
            IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                actual_bytes: 0,
            }
        )
    );
    assert_eq!(
        oversized_outcome,
        Err(
            IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                actual_bytes: oversized_len,
            }
        )
    );

    for (form, expected_encrypted, expected_scope) in projection_cases {
        // Act
        let eligibility = form.validate_custody_eligibility();
        let requires_encryption = form.requires_at_rest_encryption();
        let projected_scope = form.single_use_scope();

        // Assert
        assert_eq!(eligibility, Ok(form));
        assert_eq!(requires_encryption, expected_encrypted);
        assert_eq!(projected_scope, expected_scope);
    }
} // single_use_custody_slot_form_enforces_custody_class_and_projects_encryption_and_scope

/// Covers: XA-03@v2, BRANCH-CUSTODY-VALUE-FORM-DESCRIPTOR-AND-SAFE-FORMAT@v2, BRANCH-CUSTODY-SLOT-FORM-MISMATCH-RECOVERED, BRANCH-CUSTODY-SLOT-INELIGIBLE-FORM-RECOVERED, BRANCH-CUSTODY-SLOT-VALID-AND-CONSUME
/// Contract: SingleUseCustodyValue and CustodyEligibleProtocolProduct render descriptor-only Debug/Display across all variants, and SingleUseCustodySlot::try_new recovers unconsumed single-use values by move on form mismatch or ineligibility while admitting aligned eligible values.
/// Arrange: all five SingleUseCustodyValue variants (including a secret payload containing ASCII marker "CUSTODY_TOP_SECRET!"), a mismatched slot_form pair, a MemoryOnly slot_form pair, and a valid slot_form pair.
/// Act: inspect slot_form, Debug, and Display; call SingleUseCustodySlot::try_new on mismatch, ineligible, and valid params; downcast Error::source and extract unconsumed values by move.
/// Assert: Debug and Display never leak payload bytes, rejected try_new calls expose IdempotencyStoreDeclarationError via Error::source and return intact unconsumed values by move, and valid try_new transfers ownership once via into_value.
#[test]
fn single_use_custody_value_and_slot_preserve_secret_safety_and_pre_custody_move_recovery() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 19,
    };
    let su_secret_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let marker_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_secret_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"CUSTODY_TOP_SECRET!".to_vec()),
            },
        ))),
    });
    let expected_marker_twin =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_secret_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"CUSTODY_TOP_SECRET!".to_vec()),
                },
            ))),
        });

    let all_variant_forms = [
        SingleUseCustodySlotForm::RawWrapper(su_secret_form),
        SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
        SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
    ];

    let outer_marker_twin = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_secret_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"CUSTODY_TOP_SECRET!".to_vec()),
            },
        ))),
    });
    let wrong_expected_form =
        SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned);
    let expected_mismatch_reason = IdempotencyStoreDeclarationError::CustodySlotFormMismatch {
        expected_form: wrong_expected_form,
        actual_form: SingleUseCustodySlotForm::RawWrapper(su_secret_form),
    };
    let expected_mismatch_err =
        build_single_use_custody_slot_rejected_error(SingleUseCustodySlotRejectedErrorOverrides {
            reason: Some(expected_mismatch_reason.clone()),
            unconsumed: Some(SingleUseCustodyValue::RawWrapper(outer_marker_twin)),
        });
    let mem_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 16,
    };
    let mem_su_form = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: mem_secret_form,
    };
    let mem_val = build_single_use_custody_value(SingleUseCustodyValueOverrides {
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(mem_su_form)),
        value: None,
    });
    let expected_mem_twin = build_single_use_custody_value(SingleUseCustodyValueOverrides {
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(mem_su_form)),
        value: None,
    });
    let outer_mem_twin = build_single_use_custody_value(SingleUseCustodyValueOverrides {
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(mem_su_form)),
        value: None,
    });
    let expected_ineligible_reason = IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden {
        material_kind: SecretMaterialKind::DecryptedCredential,
    };
    let expected_ineligible_err =
        build_single_use_custody_slot_rejected_error(SingleUseCustodySlotRejectedErrorOverrides {
            reason: Some(expected_ineligible_reason.clone()),
            unconsumed: Some(outer_mem_twin),
        });

    // Act
    let marker_val = SingleUseCustodyValue::RawWrapper(marker_wrapper);
    let marker_form = marker_val.slot_form();
    let marker_debug = format!("{marker_val:?}");
    let marker_display = format!("{marker_val}");
    let mismatch_params = build_single_use_custody_slot_constructor_params(
        SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(3),
            slot_form: Some(wrong_expected_form),
            value: Some(marker_val),
        },
    );
    let mismatch_err = SingleUseCustodySlot::try_new(mismatch_params)
        .expect_err("mismatched custody slot form must fail closed");
    let ineligible_params = build_single_use_custody_slot_constructor_params(
        SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(4),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(mem_su_form)),
            value: Some(mem_val),
        },
    );
    let ineligible_err = SingleUseCustodySlot::try_new(ineligible_params)
        .expect_err("MemoryOnly secret custody must fail closed");

    // Assert
    assert_eq!(
        marker_form,
        SingleUseCustodySlotForm::RawWrapper(su_secret_form)
    );
    assert!(!marker_debug.contains("CUSTODY_TOP_SECRET"));
    assert!(!marker_display.contains("CUSTODY_TOP_SECRET"));

    for form in all_variant_forms {
        let built = build_single_use_custody_value(SingleUseCustodyValueOverrides {
            slot_form: Some(form),
            value: None,
        });

        // Act
        let projected = built.slot_form();
        let rendered_debug = format!("{built:?}");
        let rendered_display = format!("{built}");

        // Assert
        assert_eq!(projected, form);
        assert!(!rendered_debug.is_empty());
        assert!(!rendered_display.is_empty());
    }

    assert_eq!(mismatch_err, expected_mismatch_err);
    assert_eq!(mismatch_err.reason(), &expected_mismatch_reason);
    assert!(!format!("{mismatch_err:?}").contains("CUSTODY_TOP_SECRET"));
    assert!(!format!("{mismatch_err}").contains("CUSTODY_TOP_SECRET"));
    let downcast_mismatch = mismatch_err
        .source()
        .and_then(|src| src.downcast_ref::<IdempotencyStoreDeclarationError>());
    assert_eq!(downcast_mismatch, Some(&expected_mismatch_reason));
    let recovered_from_mismatch = mismatch_err.into_unconsumed();
    assert_eq!(
        recovered_from_mismatch,
        SingleUseCustodyValue::RawWrapper(expected_marker_twin)
    );

    assert_eq!(ineligible_err, expected_ineligible_err);
    assert_eq!(ineligible_err.reason(), &expected_ineligible_reason);
    assert_eq!(
        ineligible_err
            .source()
            .and_then(|src| src.downcast_ref::<IdempotencyStoreDeclarationError>()),
        Some(&expected_ineligible_reason)
    );
    assert_eq!(ineligible_err.into_unconsumed(), expected_mem_twin);

    // Act
    let admitted_slot =
        build_single_use_custody_slot(SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(7),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(su_secret_form)),
            value: Some(recovered_from_mismatch),
        });
    let admitted_index = admitted_slot.slot_index();
    let admitted_form = admitted_slot.slot_form();
    let borrowed_form = admitted_slot.borrow_value().slot_form();
    let admitted_debug = format!("{admitted_slot:?}");
    let admitted_display = format!("{admitted_slot}");
    let consumed = admitted_slot.into_value();

    // Assert
    assert_eq!(admitted_index, 7);
    assert_eq!(
        admitted_form,
        SingleUseCustodySlotForm::RawWrapper(su_secret_form)
    );
    assert_eq!(
        borrowed_form,
        SingleUseCustodySlotForm::RawWrapper(su_secret_form)
    );
    assert!(!admitted_debug.contains("CUSTODY_TOP_SECRET"));
    assert!(!admitted_display.contains("CUSTODY_TOP_SECRET"));
    assert_eq!(
        consumed.slot_form(),
        SingleUseCustodySlotForm::RawWrapper(su_secret_form)
    );
} // single_use_custody_value_and_slot_preserve_secret_safety_and_pre_custody_move_recovery

/// Covers: XA-03@v2, BRANCH-ENCRYPTED-CUSTODY-RECORD-ZERO-DIGEST, BRANCH-ENCRYPTED-CUSTODY-RECORD-SECRET-PLAINTEXT-REFUSED, BRANCH-ENCRYPTED-CUSTODY-RECORD-PUBLIC-CIPHERTEXT-REFUSED, BRANCH-ENCRYPTED-CUSTODY-RECORD-BYTE-LENGTH-OUT-OF-BOUNDS, BRANCH-ENCRYPTED-CUSTODY-RECORD-VALID
/// Contract: EncryptedCustodySlotRecord::try_new enforces custody eligibility, non-zero digest, mandatory ciphertext on secret slots, mandatory plain bytes on public slots, and declared byte-length ceilings.
/// Arrange: zero digest, secret slot with CanonicalPublicBytes, public slot with AtRestEncryptedCiphertext, 16-byte short ciphertext, empty public bytes, and valid secret/public custody records.
/// Act: invoke EncryptedCustodySlotRecord::try_new across every invalid and valid case.
/// Assert: each violation returns its exact typed error while valid encrypted and public custody records expose their exact fields.
#[test]
fn encrypted_custody_slot_record_enforces_at_rest_encryption_and_length_bounds() {
    // Arrange
    let secret_slot_form = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let public_slot_form =
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712);

    let invalid_cases = [
        (
            "BRANCH-ENCRYPTED-CUSTODY-RECORD-ZERO-DIGEST: all-zero payload digest",
            EncryptedCustodySlotRecordConstructorParamsOverrides {
                payload_digest: Some(build_keyed_digest(KeyedDigestOverrides {
                    bytes: Some([0_u8; KEYED_DIGEST_BYTE_LENGTH]),
                })),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::ZeroSlotKeyedDigest,
        ),
        (
            "BRANCH-ENCRYPTED-CUSTODY-RECORD-SECRET-PLAINTEXT-REFUSED: secret slot with plain bytes",
            EncryptedCustodySlotRecordConstructorParamsOverrides {
                slot_form: Some(secret_slot_form),
                storage_envelope: Some(CustodyStorageEnvelope::CanonicalPublicBytes {
                    encoded_bytes: vec![0x11_u8; 32],
                }),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SecretCustodyRequiresAtRestCiphertext,
        ),
        (
            "BRANCH-ENCRYPTED-CUSTODY-RECORD-PUBLIC-CIPHERTEXT-REFUSED: public slot with ciphertext",
            EncryptedCustodySlotRecordConstructorParamsOverrides {
                slot_form: Some(public_slot_form),
                storage_envelope: Some(CustodyStorageEnvelope::AtRestEncryptedCiphertext {
                    ciphertext_bytes: vec![0x22_u8; 32],
                }),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::PublicCustodyRejectsCiphertextEnvelope,
        ),
        (
            "BRANCH-ENCRYPTED-CUSTODY-RECORD-BYTE-LENGTH-OUT-OF-BOUNDS: short 16-byte ciphertext",
            EncryptedCustodySlotRecordConstructorParamsOverrides {
                slot_form: Some(secret_slot_form),
                storage_envelope: Some(CustodyStorageEnvelope::AtRestEncryptedCiphertext {
                    ciphertext_bytes: vec![0x33_u8; 16],
                }),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::EncryptedCiphertextLengthOutOfBounds {
                min_bytes: MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
                max_bytes: MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
                actual_bytes: 16,
            },
        ),
        (
            "BRANCH-ENCRYPTED-CUSTODY-RECORD-BYTE-LENGTH-OUT-OF-BOUNDS: empty public bytes",
            EncryptedCustodySlotRecordConstructorParamsOverrides {
                slot_form: Some(public_slot_form),
                storage_envelope: Some(CustodyStorageEnvelope::CanonicalPublicBytes {
                    encoded_bytes: Vec::new(),
                }),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                actual_bytes: 0,
            },
        ),
    ];

    let valid_secret_params = build_encrypted_custody_slot_record_constructor_params(
        EncryptedCustodySlotRecordConstructorParamsOverrides {
            slot_index: Some(2),
            slot_form: Some(secret_slot_form),
            ..Default::default()
        },
    );
    let expected_digest = valid_secret_params.payload_digest;
    let valid_public_params = build_encrypted_custody_slot_record_constructor_params(
        EncryptedCustodySlotRecordConstructorParamsOverrides {
            slot_index: Some(5),
            slot_form: Some(public_slot_form),
            ..Default::default()
        },
    );

    for (case_name, overrides, expected_err) in invalid_cases {
        let params = build_encrypted_custody_slot_record_constructor_params(overrides);

        // Act
        let outcome = EncryptedCustodySlotRecord::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }

    // Act
    let secret_record = EncryptedCustodySlotRecord::try_new(valid_secret_params)
        .expect("valid encrypted custody record admits");
    let public_record = EncryptedCustodySlotRecord::try_new(valid_public_params)
        .expect("valid public custody record admits");

    // Assert
    assert_eq!(secret_record.slot_index(), 2);
    assert_eq!(secret_record.slot_form(), secret_slot_form);
    assert_eq!(secret_record.payload_digest(), expected_digest);
    assert!(matches!(
        secret_record.storage_envelope(),
        CustodyStorageEnvelope::AtRestEncryptedCiphertext { .. }
    ));
    assert_eq!(public_record.slot_index(), 5);
    assert!(matches!(
        public_record.storage_envelope(),
        CustodyStorageEnvelope::CanonicalPublicBytes { .. }
    ));
} // encrypted_custody_slot_record_enforces_at_rest_encryption_and_length_bounds

/// Covers: XA-03@v2, BRANCH-CUSTODY-VALUE-FORM-DESCRIPTOR-AND-SAFE-FORMAT@v2, BRANCH-CUSTODY-SLOT-FROM-PROTOCOL-PRODUCT
/// Contract: CustodyEligibleProtocolProduct projects slot_form, renders descriptor-only Debug/Display, and SingleUseCustodySlot::from_protocol_product wraps all four protocol single-use kinds infallibly.
/// Arrange: all four CustodyEligibleProtocolProduct variants (DeploymentAllocation, IssuanceSecret, SignedIntent, ClaimVoucher).
/// Act: inspect slot_form, Debug, and Display on CustodyEligibleProtocolProduct and construct SingleUseCustodySlot via from_protocol_product.
/// Assert: every variant projects its exact SingleUseCustodySlotForm, formats descriptor metadata alone, and converts infallibly into SingleUseCustodySlot with matching into_value.
#[test]
fn single_use_custody_slot_from_protocol_product_wraps_all_four_protocol_kinds_infallibly() {
    // Arrange
    let protocol_forms = [
        (
            SingleUseCustodySlotForm::DeploymentAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
            "CustodyEligibleProtocolProduct::DeploymentAllocation(deployment_id_bytes64)",
        ),
        (
            SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            ),
            "CustodyEligibleProtocolProduct::IssuanceSecret(issuance_secret_boneh_boyen_bls12_381_asset)",
        ),
        (
            SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
            "CustodyEligibleProtocolProduct::SignedIntent(signed_intent_evm_eip712)",
        ),
        (
            SingleUseCustodySlotForm::ClaimVoucher(ClaimVoucherFormDescriptor::BaseDualSigned),
            "CustodyEligibleProtocolProduct::ClaimVoucher(claim_voucher_base_dual_signed)",
        ),
    ];

    for (pos, (expected_form, expected_display)) in protocol_forms.into_iter().enumerate() {
        let product: CustodyEligibleProtocolProduct =
            build_custody_eligible_protocol_product(CustodyEligibleProtocolProductOverrides {
                slot_form: Some(expected_form),
                product: None,
            });
        let expected_twin =
            build_custody_eligible_protocol_product(CustodyEligibleProtocolProductOverrides {
                slot_form: Some(expected_form),
                product: None,
            });
        let slot_index = u16::try_from(pos).expect("4 test cases fit in u16");

        // Act
        let projected_form = product.slot_form();
        let debug_text = format!("{product:?}");
        let display_text = format!("{product}");
        let equals_expected_twin = product == expected_twin;
        let params =
            build_protocol_product_custody_slot_params(ProtocolProductCustodySlotParamsOverrides {
                slot_index: Some(slot_index),
                product: Some(product),
            });
        let params_debug = format!("{params:?}");
        let slot = SingleUseCustodySlot::from_protocol_product(params);

        // Assert
        let expected_debug =
            format!("CustodyEligibleProtocolProduct {{ slot_form: {expected_form:?} }}");
        let expected_params_debug = format!(
            "ProtocolProductCustodySlotParams {{ slot_index: {slot_index}, product: {expected_debug} }}"
        );
        assert!(equals_expected_twin);
        assert_eq!(projected_form, expected_form);
        assert_eq!(debug_text, expected_debug);
        assert_eq!(display_text, expected_display);
        assert_eq!(params_debug, expected_params_debug);
        assert_eq!(slot.slot_index(), slot_index);
        assert_eq!(slot.slot_form(), expected_form);
        assert_eq!(slot.into_value(), expected_twin.into_custody_value());
    }
} // single_use_custody_slot_from_protocol_product_wraps_all_four_protocol_kinds_infallibly
