//! Unit tests covering computed `Seal`, `Open`, and `Erase` output forms and [`super::AtRestCipherCompositionRefusal`] `Display` and `Error::source` contracts.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCipherPlanParamsOverrides, AtRestCipherSuiteIdentifier,
    AtRestCiphertextFormDescriptor, AtRestComputedOutputForms, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestEraseInputSlotsOverrides, AtRestErasureReason,
    AtRestErasureReceiptFormDescriptor, AtRestInputSlotForms, AtRestOpenInputSlotsOverrides,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, AtRestSealInputSlotsOverrides,
    DeviceCustodyRole, build_at_rest_cipher_plan_params, build_at_rest_erase_input_slots,
    build_at_rest_open_input_slots, build_at_rest_seal_input_slots,
};

use super::{
    AtRestCipherAcceptanceFn, AtRestCipherAcceptanceParamsOverrides,
    AtRestCipherAcceptancePayloadOverrides, AtRestCipherCompositionRefusal,
    accept_at_rest_cipher_forms, build_at_rest_cipher_acceptance_deps,
    build_at_rest_cipher_acceptance_params, build_at_rest_cipher_acceptance_payload,
    mock_accept_at_rest_cipher_forms,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ACCEPT-SEAL-COMPUTED-FORM@v2
/// Contract: admitted Seal stages resolve purpose-aligned AtRestCiphertextFormDescriptor variants inheriting suite, context_form, and plaintext_form.
/// Arrange: valid Seal payloads across HolderKeyring (Reader), InFlightLease, SettledOutcomeSlot, and PairwiseReaderSync (Q17g session key).
/// Act: invoke accept_at_rest_cipher_forms via AtRestCipherAcceptanceFn on each purpose domain.
/// Assert: each call returns Ok(AtRestComputedOutputForms::SealedCiphertext { ciphertext_form }) matching the purpose's expected outer variant.
#[test]
fn accept_at_rest_cipher_forms_computes_sealed_ciphertext_forms_across_purposes() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let acceptance_fn: AtRestCipherAcceptanceFn = accept_at_rest_cipher_forms;
    let reader_envelope_key = AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
        key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
    };
    let pq_signed_intent = AtRestPlaintextFormDescriptor::SignedIntent {
        intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
    };
    let pq_claim_voucher = AtRestPlaintextFormDescriptor::ClaimVoucher {
        voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
    };
    let mlwe_envelope_key = AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
        key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
    };
    let cases = [
        (
            "reader holder keyring seal",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Reader),
            AtRestContextFormDescriptor::HolderKeyringReaderPq,
            reader_envelope_key,
            None,
            AtRestCiphertextFormDescriptor::HolderKeyringBlob {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::HolderKeyringReaderPq,
                plaintext_form: reader_envelope_key,
            },
        ),
        (
            "in-flight lease seal",
            AtRestCustodyPurpose::InFlightLease,
            None,
            AtRestContextFormDescriptor::InFlightLeasePq,
            pq_signed_intent,
            None,
            AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::InFlightLeasePq,
                plaintext_form: pq_signed_intent,
            },
        ),
        (
            "settled single-use outcome slot seal",
            AtRestCustodyPurpose::SettledOutcomeSlot,
            None,
            AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
            pq_claim_voucher,
            None,
            AtRestCiphertextFormDescriptor::SettledOutcomeRecordSlot {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
                plaintext_form: pq_claim_voucher,
            },
        ),
        (
            "pairwise Q17g reader sync seal",
            AtRestCustodyPurpose::PairwiseReaderSync,
            Some(DeviceCustodyRole::Reader),
            AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq,
            mlwe_envelope_key,
            Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            }),
            AtRestCiphertextFormDescriptor::PairwiseEnvelopeSyncPayload {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::PairwiseMlKem1024P384ReaderPq,
                plaintext_form: mlwe_envelope_key,
            },
        ),
    ];

    for (
        label,
        purpose,
        device_role,
        context_form,
        plaintext_form,
        session_key_form,
        expected_ciphertext_form,
    ) in cases
    {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(AtRestCipherOperation::Seal),
                        purpose: Some(purpose),
                        device_role: Some(device_role),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
        let payload =
            build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
                input_slot_forms: Some(AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
                    AtRestSealInputSlotsOverrides {
                        context_form: Some(context_form),
                        plaintext_form: Some(plaintext_form),
                        pairwise_session_key_form: Some(session_key_form),
                    },
                ))),
            });

        // Act
        let result = acceptance_fn(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Ok(AtRestComputedOutputForms::SealedCiphertext {
                ciphertext_form: expected_ciphertext_form,
            }),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_computes_sealed_ciphertext_forms_across_purposes

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ACCEPT-OPEN-COMPUTED-FORM
/// Contract: admitted Open stages project OpenedPlaintext directly from slots.ciphertext_form.plaintext_form() with zero runtime ciphertext inspection.
/// Arrange: valid Open payloads across HolderManagedSlot (InFlightLeaseRecord) and PairwiseSessionDerived (PairwiseEnvelopeSyncPayload with 32-byte WrappingKey).
/// Act: invoke accept_at_rest_cipher_forms on each Open payload and verify mock_accept_at_rest_cipher_forms conforms to AtRestCipherAcceptanceFn.
/// Assert: each real call returns Ok(AtRestComputedOutputForms::OpenedPlaintext { plaintext_form }) matching the inherited plaintext descriptor, and mock_accept_at_rest_cipher_forms returns Ok.
#[test]
fn accept_at_rest_cipher_forms_projects_opened_plaintext_forms_across_key_modes() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let mock_fn: AtRestCipherAcceptanceFn = mock_accept_at_rest_cipher_forms;
    let deployment_plaintext = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let envelope_plaintext = AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
        key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
    };
    let cases = [
        (
            "in-flight lease open under holder_managed_slot",
            AtRestCustodyPurpose::InFlightLease,
            None,
            AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
                plaintext_form: deployment_plaintext,
            },
            AtRestContextFormDescriptor::InFlightLeaseEvm,
            None,
            deployment_plaintext,
        ),
        (
            "pairwise reader sync open under pairwise_session_derived",
            AtRestCustodyPurpose::PairwiseReaderSync,
            Some(DeviceCustodyRole::Reader),
            AtRestCiphertextFormDescriptor::PairwiseEnvelopeSyncPayload {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderPq,
                plaintext_form: envelope_plaintext,
            },
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderPq,
            Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            }),
            envelope_plaintext,
        ),
    ];

    for (
        label,
        purpose,
        device_role,
        ciphertext_form,
        context_form,
        session_key_form,
        expected_plaintext,
    ) in cases
    {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(AtRestCipherOperation::Open),
                        purpose: Some(purpose),
                        device_role: Some(device_role),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
        let payload =
            build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
                input_slot_forms: Some(AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                    AtRestOpenInputSlotsOverrides {
                        ciphertext_form: Some(ciphertext_form),
                        context_form: Some(context_form),
                        pairwise_session_key_form: Some(session_key_form),
                    },
                ))),
            });

        // Act
        let result = accept_at_rest_cipher_forms(&deps, params.clone(), payload);
        let mock_result = mock_fn(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Ok(AtRestComputedOutputForms::OpenedPlaintext {
                plaintext_form: expected_plaintext,
            }),
            "{label}"
        );
        assert!(mock_result.is_ok(), "{label}");
    }
} // accept_at_rest_cipher_forms_projects_opened_plaintext_forms_across_key_modes

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ACCEPT-ERASE-COMPUTED-FORM
/// Contract: admitted Erase stages resolve and validate purpose-aligned AtRestErasureReceiptFormDescriptor variants inheriting suite and context_form.
/// Arrange: valid Erase payloads across HolderKeyring (UpgradeRetired), InFlightLease (LeaseExpired), SettledOutcomeSlot (Claimed), and PairwiseReaderSync (DeviceRevoked).
/// Act: invoke accept_at_rest_cipher_forms on each Erase payload.
/// Assert: each call returns Ok(AtRestComputedOutputForms::ErasureConfirmed { erasure_receipt_form }) matching the purpose's expected receipt form.
#[test]
fn accept_at_rest_cipher_forms_computes_erasure_receipt_forms_across_purposes() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let deployment_plaintext = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let secret_plaintext = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
    };
    let cases = [
        (
            "holder keyring upgrade_retired erasure",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            AtRestContextFormDescriptor::HolderKeyringRootPq,
            AtRestCiphertextFormDescriptor::HolderKeyringBlob {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::HolderKeyringRootPq,
                plaintext_form: secret_plaintext,
            },
            AtRestErasureReason::UpgradeRetired,
            AtRestErasureReceiptFormDescriptor::HolderKeyring {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::HolderKeyringRootPq,
            },
        ),
        (
            "in-flight lease lease_expired erasure",
            AtRestCustodyPurpose::InFlightLease,
            None,
            AtRestContextFormDescriptor::InFlightLeasePq,
            AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::InFlightLeasePq,
                plaintext_form: deployment_plaintext,
            },
            AtRestErasureReason::LeaseExpired,
            AtRestErasureReceiptFormDescriptor::InFlightLease {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::InFlightLeasePq,
            },
        ),
        (
            "settled single-use outcome slot claimed erasure",
            AtRestCustodyPurpose::SettledOutcomeSlot,
            None,
            AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
            AtRestCiphertextFormDescriptor::SettledOutcomeRecordSlot {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
                plaintext_form: deployment_plaintext,
            },
            AtRestErasureReason::Claimed,
            AtRestErasureReceiptFormDescriptor::SettledOutcomeSlot {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
            },
        ),
        (
            "pairwise reader sync device_revoked erasure",
            AtRestCustodyPurpose::PairwiseReaderSync,
            Some(DeviceCustodyRole::Reader),
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            AtRestCiphertextFormDescriptor::PairwiseEnvelopeSyncPayload {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
                plaintext_form: secret_plaintext,
            },
            AtRestErasureReason::DeviceRevoked,
            AtRestErasureReceiptFormDescriptor::PairwiseReaderSync {
                suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            },
        ),
    ];

    for (
        label,
        purpose,
        device_role,
        context_form,
        ciphertext_form,
        erasure_reason,
        expected_receipt_form,
    ) in cases
    {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(AtRestCipherOperation::Erase),
                        purpose: Some(purpose),
                        device_role: Some(device_role),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
        let payload =
            build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
                input_slot_forms: Some(AtRestInputSlotForms::Erase(
                    build_at_rest_erase_input_slots(AtRestEraseInputSlotsOverrides {
                        ciphertext_form: Some(ciphertext_form),
                        context_form: Some(context_form),
                        erasure_reason: Some(erasure_reason),
                    }),
                )),
            });

        // Act
        let result = accept_at_rest_cipher_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Ok(AtRestComputedOutputForms::ErasureConfirmed {
                erasure_receipt_form: expected_receipt_form,
            }),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_computes_erasure_receipt_forms_across_purposes

/// Covers: CR-07@v2, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: Display::fmt on every AtRestCipherCompositionRefusal variant delegates Declaration or formats canonical identifier spellings and byte bounds alone.
/// Arrange: all nine AtRestCipherCompositionRefusal variants including Both Some(role) and None plan_device_role states.
/// Act: format each variant via to_string().
/// Assert: each formatted string contains its expected canonical snake-case identifier spellings or byte bounds and delegates Declaration verbatim.
#[test]
fn composition_refusal_display_formats_secret_free_canonical_identifiers_and_bounds() {
    // Arrange
    let inner_decl_error = AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm;
    let plaintext_form = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 128,
        },
    };
    let cases = [
        (
            "declaration delegation",
            AtRestCipherCompositionRefusal::Declaration(inner_decl_error.clone()),
            inner_decl_error.to_string(),
        ),
        (
            "operation slot mismatch",
            AtRestCipherCompositionRefusal::OperationSlotMismatch {
                plan_operation: AtRestCipherOperation::Seal,
                slot_operation: AtRestCipherOperation::Erase,
            },
            "at-rest cipher operation slot mismatch (plan operation seal, input slot operation erase)"
                .to_owned(),
        ),
        (
            "context purpose mismatch",
            AtRestCipherCompositionRefusal::ContextPurposeMismatch {
                plan_purpose: AtRestCustodyPurpose::HolderKeyring,
                context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            },
            "at-rest context form in_flight_lease_evm purpose in_flight_lease disagrees with plan purpose holder_keyring"
                .to_owned(),
        ),
        (
            "context device role mismatch with some role",
            AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch {
                plan_device_role: Some(DeviceCustodyRole::Reader),
                context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
            },
            "at-rest context form holder_keyring_root_evm device role root disagrees with plan device role reader"
                .to_owned(),
        ),
        (
            "context device role mismatch with none role",
            AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch {
                plan_device_role: None,
                context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            },
            "at-rest context form in_flight_lease_evm device role none disagrees with plan device role none"
                .to_owned(),
        ),
        (
            "unaccepted context form",
            AtRestCipherCompositionRefusal::UnacceptedContextForm {
                member: AtRestCipherIdentifier::Aes256Gcm,
                context_form: AtRestContextFormDescriptor::HolderKeyringRootPq,
            },
            "at-rest cipher member aes_256_gcm does not accept context form holder_keyring_root_pq"
                .to_owned(),
        ),
        (
            "ciphertext context mismatch",
            AtRestCipherCompositionRefusal::CiphertextContextMismatch {
                ciphertext_context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
                context_slot_form: AtRestContextFormDescriptor::InFlightLeasePq,
            },
            "at-rest ciphertext context form in_flight_lease_evm disagrees with stage context slot form in_flight_lease_pq"
                .to_owned(),
        ),
        (
            "unaccepted plaintext target",
            AtRestCipherCompositionRefusal::UnacceptedPlaintextTarget {
                member: AtRestCipherIdentifier::Aes256Gcm,
                target_kind: AtRestPlaintextTargetKind::SignedIntent,
            },
            "at-rest cipher member aes_256_gcm does not accept plaintext target kind signed_intent"
                .to_owned(),
        ),
        (
            "plaintext exceeds declared ceiling",
            AtRestCipherCompositionRefusal::PlaintextExceedsDeclaredCeiling {
                declared_max_bytes: 64,
                form_max_bytes: 128,
                plaintext_form,
            },
            "at-rest plaintext target secret_buffer declared maximum 128B exceeds member ceiling 64B"
                .to_owned(),
        ),
        (
            "incompatible erasure reason",
            AtRestCipherCompositionRefusal::IncompatibleErasureReason {
                purpose: AtRestCustodyPurpose::HolderKeyring,
                erasure_reason: AtRestErasureReason::Claimed,
            },
            "at-rest erasure reason claimed is not admitted for custody purpose holder_keyring"
                .to_owned(),
        ),
    ];

    for (label, refusal, expected_message) in cases {
        // Act
        let rendered = refusal.to_string();

        // Assert
        assert_eq!(rendered, expected_message, "{label}");
    }
} // composition_refusal_display_formats_secret_free_canonical_identifiers_and_bounds

/// Covers: CR-07@v2, BRANCH-REFUSAL-ERROR-SOURCE-DELEGATION
/// Contract: Error::source returns Some(&AtRestCipherDeclarationError) on Declaration preserving upstream source chains and None on all eight local variants.
/// Arrange: Declaration carrying SecretWrapperError::EmptyDigestKey alongside instances of all eight local composition-refusal variants.
/// Act: query Error::source on Declaration and on every local composition-refusal variant.
/// Assert: Declaration downcasts to AtRestCipherDeclarationError and its nested SecretWrapperError, while all eight local variants return None.
#[test]
fn composition_refusal_error_source_delegates_solely_on_declaration_variant() {
    // Arrange
    let upstream = SecretWrapperError::EmptyDigestKey;
    let inner_decl = AtRestCipherDeclarationError::SecretWrapper(upstream);
    let declaration_refusal = AtRestCipherCompositionRefusal::Declaration(inner_decl.clone());
    let local_refusals = [
        AtRestCipherCompositionRefusal::OperationSlotMismatch {
            plan_operation: AtRestCipherOperation::Seal,
            slot_operation: AtRestCipherOperation::Open,
        },
        AtRestCipherCompositionRefusal::ContextPurposeMismatch {
            plan_purpose: AtRestCustodyPurpose::HolderKeyring,
            context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        },
        AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch {
            plan_device_role: Some(DeviceCustodyRole::Reader),
            context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        },
        AtRestCipherCompositionRefusal::UnacceptedContextForm {
            member: AtRestCipherIdentifier::Aes256Gcm,
            context_form: AtRestContextFormDescriptor::HolderKeyringRootPq,
        },
        AtRestCipherCompositionRefusal::CiphertextContextMismatch {
            ciphertext_context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
            context_slot_form: AtRestContextFormDescriptor::InFlightLeasePq,
        },
        AtRestCipherCompositionRefusal::UnacceptedPlaintextTarget {
            member: AtRestCipherIdentifier::Aes256Gcm,
            target_kind: AtRestPlaintextTargetKind::AllocatedDeploymentId,
        },
        AtRestCipherCompositionRefusal::PlaintextExceedsDeclaredCeiling {
            declared_max_bytes: 32,
            form_max_bytes: 64,
            plaintext_form: AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
                deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        },
        AtRestCipherCompositionRefusal::IncompatibleErasureReason {
            purpose: AtRestCustodyPurpose::InFlightLease,
            erasure_reason: AtRestErasureReason::UpgradeRetired,
        },
    ];

    // Act
    let recovered_decl = declaration_refusal
        .source()
        .and_then(|source| source.downcast_ref::<AtRestCipherDeclarationError>());
    let recovered_upstream = recovered_decl
        .and_then(Error::source)
        .and_then(|source| source.downcast_ref::<SecretWrapperError>());

    // Assert
    assert_eq!(recovered_decl, Some(&inner_decl));
    assert_eq!(recovered_upstream, Some(&upstream));
    for local_refusal in &local_refusals {
        assert!(local_refusal.source().is_none());
    }
} // composition_refusal_error_source_delegates_solely_on_declaration_variant
