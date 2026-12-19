//! Unit tests covering ciphertext-descriptor, cross-slot context, member-declaration capability and byte-ceiling, and erasure-reason refusals in [`super::accept_at_rest_cipher_forms`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationConstructorParamsOverrides,
    AtRestCipherDeclarationError, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherPlanParamsOverrides, AtRestCipherSuiteIdentifier, AtRestCiphertextFormDescriptor,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestEraseInputSlotsOverrides,
    AtRestErasureReason, AtRestInputSlotForms, AtRestOpenInputSlotsOverrides,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, AtRestSealInputSlotsOverrides,
    DeviceCustodyRole, build_at_rest_cipher_declaration, build_at_rest_cipher_plan_params,
    build_at_rest_erase_input_slots, build_at_rest_open_input_slots,
    build_at_rest_seal_input_slots,
};

use super::{
    AtRestCipherAcceptanceParamsOverrides, AtRestCipherAcceptancePayloadOverrides,
    AtRestCipherCompositionRefusal, accept_at_rest_cipher_forms,
    build_at_rest_cipher_acceptance_deps, build_at_rest_cipher_acceptance_params,
    build_at_rest_cipher_acceptance_payload,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-CIPHERTEXT-DESCRIPTOR-INVALID
/// Contract: Open and Erase stages reject internally inconsistent or policy-violating AtRestCiphertextFormDescriptor inputs via Declaration.
/// Arrange: Open and Erase payloads carrying outer-purpose disagreements, MemoryOnly WrapCoins, or Reader-forbidden IssuanceSecret inside ciphertext_form.
/// Act: invoke accept_at_rest_cipher_forms on each invalid ciphertext descriptor.
/// Assert: each call returns Err(AtRestCipherCompositionRefusal::Declaration(expected_error)).
#[test]
fn accept_at_rest_cipher_forms_refuses_invalid_ciphertext_descriptor() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let cases = [
        (
            "open stage with outer lease variant carrying keyring context",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                device_role: Some(Some(DeviceCustodyRole::Root)),
                ..Default::default()
            }),
            AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                AtRestOpenInputSlotsOverrides {
                    ciphertext_form: Some(AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
                        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                        plaintext_form: AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
                            deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        },
                    }),
                    context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
                    pairwise_session_key_form: Some(None),
                },
            )),
            AtRestCipherDeclarationError::InvalidContextPurposeForVariant {
                expected_purpose: AtRestCustodyPurpose::InFlightLease,
                actual_purpose: AtRestCustodyPurpose::HolderKeyring,
            },
        ),
        (
            "erase stage with ciphertext carrying memory-only wrap_coins",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Erase),
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                device_role: Some(Some(DeviceCustodyRole::Root)),
                ..Default::default()
            }),
            AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(
                AtRestEraseInputSlotsOverrides {
                    ciphertext_form: Some(AtRestCiphertextFormDescriptor::HolderKeyringBlob {
                        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                        plaintext_form: AtRestPlaintextFormDescriptor::WrapCoins {
                            wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                        },
                    }),
                    context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
                    erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
                },
            )),
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::WrapCoins,
                material_kind: Some(SecretMaterialKind::ProtocolWitness),
            },
        ),
        (
            "open stage on reader keyring carrying root-confined issuance_secret",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                device_role: Some(Some(DeviceCustodyRole::Reader)),
                ..Default::default()
            }),
            AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                AtRestOpenInputSlotsOverrides {
                    ciphertext_form: Some(AtRestCiphertextFormDescriptor::HolderKeyringBlob {
                        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                        context_form: AtRestContextFormDescriptor::HolderKeyringReaderEvm,
                        plaintext_form: AtRestPlaintextFormDescriptor::IssuanceSecret {
                            issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                        },
                    }),
                    context_form: Some(AtRestContextFormDescriptor::HolderKeyringReaderEvm),
                    pairwise_session_key_form: Some(None),
                },
            )),
            AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole {
                device_role: DeviceCustodyRole::Reader,
                material_kind: SecretMaterialKind::IssuanceSecret,
            },
        ),
    ];

    for (label, plan_params, input_slot_forms, expected_inner) in cases {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                ..Default::default()
            });
        let payload =
            build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
                input_slot_forms: Some(input_slot_forms),
            });

        // Act
        let result = accept_at_rest_cipher_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(AtRestCipherCompositionRefusal::Declaration(expected_inner)),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_invalid_ciphertext_descriptor

/// Covers: CR-07@v2, IW-05@v2, BRANCH-CIPHERTEXT-CONTEXT-MISMATCH
/// Contract: Open and Erase stages refuse valid ciphertext descriptors whose bound context_form disagrees with slots.context_form.
/// Arrange: Open stage pairing HolderKeyringRootEvm ciphertext with HolderKeyringRootPq slot, and Erase stage pairing InFlightLeaseEvm ciphertext with InFlightLeasePq slot.
/// Act: invoke accept_at_rest_cipher_forms on each cross-context Open and Erase payload.
/// Assert: each call returns Err(AtRestCipherCompositionRefusal::CiphertextContextMismatch { ciphertext_context_form, context_slot_form }).
#[test]
fn accept_at_rest_cipher_forms_refuses_ciphertext_context_mismatch() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let lease_ciphertext = AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        plaintext_form: AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
            deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    };
    let cases = [
        (
            "open stage cross-principal root keyring mismatch",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                device_role: Some(Some(DeviceCustodyRole::Root)),
                ..Default::default()
            }),
            AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                AtRestOpenInputSlotsOverrides {
                    context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootPq),
                    ..Default::default()
                },
            )),
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            AtRestContextFormDescriptor::HolderKeyringRootPq,
        ),
        (
            "erase stage cross-principal in-flight lease mismatch",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Erase),
                purpose: Some(AtRestCustodyPurpose::InFlightLease),
                ..Default::default()
            }),
            AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(
                AtRestEraseInputSlotsOverrides {
                    ciphertext_form: Some(lease_ciphertext),
                    context_form: Some(AtRestContextFormDescriptor::InFlightLeasePq),
                    erasure_reason: Some(AtRestErasureReason::LeaseExpired),
                },
            )),
            AtRestContextFormDescriptor::InFlightLeaseEvm,
            AtRestContextFormDescriptor::InFlightLeasePq,
        ),
    ];

    for (label, plan_params, input_slot_forms, ciphertext_context_form, context_slot_form) in cases
    {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                ..Default::default()
            });
        let payload =
            build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
                input_slot_forms: Some(input_slot_forms),
            });

        // Act
        let result = accept_at_rest_cipher_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(AtRestCipherCompositionRefusal::CiphertextContextMismatch {
                ciphertext_context_form,
                context_slot_form,
            }),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_ciphertext_context_mismatch

/// Covers: CR-07@v2, BRANCH-UNACCEPTED-PLAINTEXT-TARGET
/// Contract: Seal, Open, and Erase stages consistently refuse plaintext target kinds outside declaration.accepted_plaintext_target_kinds.
/// Arrange: narrow Aes256Gcm declaration admitting only SecretBuffer paired with valid InFlightLeaseEvm Seal, Open, and Erase slots carrying AllocatedDeploymentId.
/// Act: invoke accept_at_rest_cipher_forms across Seal, Open, and Erase.
/// Assert: every call returns Err(AtRestCipherCompositionRefusal::UnacceptedPlaintextTarget { member: Aes256Gcm, target_kind: AllocatedDeploymentId }).
#[test]
fn accept_at_rest_cipher_forms_refuses_unaccepted_plaintext_target_across_operations() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let narrow_declaration =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_plaintext_target_kinds: Some(BTreeSet::from([
                AtRestPlaintextTargetKind::SecretBuffer,
            ])),
            ..Default::default()
        });
    let deployment_plaintext = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let lease_ciphertext = AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        plaintext_form: deployment_plaintext,
    };
    let cases = [
        (
            "seal stage with unaccepted allocated_deployment_id target",
            AtRestCipherOperation::Seal,
            AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
                AtRestSealInputSlotsOverrides {
                    context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                    plaintext_form: Some(deployment_plaintext),
                    pairwise_session_key_form: Some(None),
                },
            )),
        ),
        (
            "open stage with unaccepted allocated_deployment_id target",
            AtRestCipherOperation::Open,
            AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                AtRestOpenInputSlotsOverrides {
                    ciphertext_form: Some(lease_ciphertext),
                    context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                    pairwise_session_key_form: Some(None),
                },
            )),
        ),
        (
            "erase stage with unaccepted allocated_deployment_id target",
            AtRestCipherOperation::Erase,
            AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(
                AtRestEraseInputSlotsOverrides {
                    ciphertext_form: Some(lease_ciphertext),
                    context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                    erasure_reason: Some(AtRestErasureReason::Claimed),
                },
            )),
        ),
    ];

    for (label, operation, input_slot_forms) in cases {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                declaration: Some(narrow_declaration.clone()),
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(operation),
                        purpose: Some(AtRestCustodyPurpose::InFlightLease),
                        ..Default::default()
                    },
                )),
            });
        let payload =
            build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
                input_slot_forms: Some(input_slot_forms),
            });

        // Act
        let result = accept_at_rest_cipher_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(AtRestCipherCompositionRefusal::UnacceptedPlaintextTarget {
                member: AtRestCipherIdentifier::Aes256Gcm,
                target_kind: AtRestPlaintextTargetKind::AllocatedDeploymentId,
            }),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_unaccepted_plaintext_target_across_operations

/// Covers: CR-07@v2, BRANCH-PLAINTEXT-EXCEEDS-DECLARED-CEILING
/// Contract: Seal, Open, and Erase stages refuse plaintext forms whose worst-case declared byte length exceeds declaration.max_plaintext_bytes().
/// Arrange: narrow HolderKeyringRootEvm declaration with max_plaintext_bytes == 64 paired with Seal, Open, and Erase slots over a 128-byte WrappingKey SecretBuffer.
/// Act: invoke accept_at_rest_cipher_forms across Seal, Open, and Erase.
/// Assert: every call returns Err(AtRestCipherCompositionRefusal::PlaintextExceedsDeclaredCeiling { declared_max_bytes: 64, form_max_bytes: 128, plaintext_form }).
#[test]
fn accept_at_rest_cipher_forms_refuses_plaintext_exceeding_declared_ceiling_across_operations() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let ceiling_declaration =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(BTreeSet::from([
                AtRestContextFormDescriptor::HolderKeyringRootEvm,
            ])),
            max_plaintext_bytes: Some(64),
            ..Default::default()
        });
    let oversized_plaintext = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 128,
        },
    };
    let oversized_ciphertext = AtRestCiphertextFormDescriptor::HolderKeyringBlob {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        plaintext_form: oversized_plaintext,
    };
    let cases = [
        (
            "seal stage exceeding 64-byte ceiling",
            AtRestCipherOperation::Seal,
            AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
                AtRestSealInputSlotsOverrides {
                    context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
                    plaintext_form: Some(oversized_plaintext),
                    pairwise_session_key_form: Some(None),
                },
            )),
        ),
        (
            "open stage exceeding 64-byte ceiling",
            AtRestCipherOperation::Open,
            AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                AtRestOpenInputSlotsOverrides {
                    ciphertext_form: Some(oversized_ciphertext),
                    context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
                    pairwise_session_key_form: Some(None),
                },
            )),
        ),
        (
            "erase stage exceeding 64-byte ceiling",
            AtRestCipherOperation::Erase,
            AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(
                AtRestEraseInputSlotsOverrides {
                    ciphertext_form: Some(oversized_ciphertext),
                    context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
                    erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
                },
            )),
        ),
    ];

    for (label, operation, input_slot_forms) in cases {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                declaration: Some(ceiling_declaration.clone()),
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(operation),
                        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                        device_role: Some(Some(DeviceCustodyRole::Root)),
                        ..Default::default()
                    },
                )),
            });
        let payload =
            build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
                input_slot_forms: Some(input_slot_forms),
            });

        // Act
        let result = accept_at_rest_cipher_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                AtRestCipherCompositionRefusal::PlaintextExceedsDeclaredCeiling {
                    declared_max_bytes: 64,
                    form_max_bytes: 128,
                    plaintext_form: oversized_plaintext,
                }
            ),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_plaintext_exceeding_declared_ceiling_across_operations

/// Covers: CR-07@v2, IW-05@v2, BRANCH-ERASURE-REASON-INCOMPATIBLE
/// Contract: Erase stages refuse lifecycle erasure reasons that are not admitted for plan_params.purpose.
/// Arrange: five Erase configurations pairing HolderKeyring, InFlightLease, SettledOutcomeSlot, and PairwiseReaderSync with disallowed AtRestErasureReason variants.
/// Act: invoke accept_at_rest_cipher_forms on each incompatible erasure transition.
/// Assert: each call returns Err(AtRestCipherCompositionRefusal::IncompatibleErasureReason { purpose, erasure_reason }).
#[test]
fn accept_at_rest_cipher_forms_refuses_incompatible_erasure_reason() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let keyring_ciphertext = AtRestCiphertextFormDescriptor::HolderKeyringBlob {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
        plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            },
        },
    };
    let lease_ciphertext = AtRestCiphertextFormDescriptor::InFlightLeaseRecord {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        plaintext_form: AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
            deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    };
    let outcome_ciphertext = AtRestCiphertextFormDescriptor::SettledOutcomeRecordSlot {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form: AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm,
        plaintext_form: AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
            deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    };
    let pairwise_ciphertext = AtRestCiphertextFormDescriptor::PairwiseEnvelopeSyncPayload {
        suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        context_form: AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
        plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
            secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            },
        },
    };
    let cases = [
        (
            "claimed on holder keyring",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            keyring_ciphertext,
            AtRestErasureReason::Claimed,
        ),
        (
            "lease_expired on holder keyring",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            keyring_ciphertext,
            AtRestErasureReason::LeaseExpired,
        ),
        (
            "upgrade_retired on in-flight lease",
            AtRestCustodyPurpose::InFlightLease,
            None,
            AtRestContextFormDescriptor::InFlightLeaseEvm,
            lease_ciphertext,
            AtRestErasureReason::UpgradeRetired,
        ),
        (
            "device_revoked on settled outcome slot",
            AtRestCustodyPurpose::SettledOutcomeSlot,
            None,
            AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm,
            outcome_ciphertext,
            AtRestErasureReason::DeviceRevoked,
        ),
        (
            "lease_expired on pairwise reader sync",
            AtRestCustodyPurpose::PairwiseReaderSync,
            Some(DeviceCustodyRole::Reader),
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            pairwise_ciphertext,
            AtRestErasureReason::LeaseExpired,
        ),
    ];

    for (label, purpose, device_role, context_form, ciphertext_form, erasure_reason) in cases {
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
            Err(AtRestCipherCompositionRefusal::IncompatibleErasureReason {
                purpose,
                erasure_reason,
            }),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_incompatible_erasure_reason

/// Covers: CR-07@v2, IW-05@v2, BRANCH-UNACCEPTED-CONTEXT-FORM
/// Contract: a context_form matching operation, purpose, and device_role outside declaration.accepted_context_forms returns UnacceptedContextForm.
/// Arrange: narrow Aes256Gcm declaration admitting only HolderKeyringRootEvm paired with valid Root HolderKeyring Seal slots over HolderKeyringRootPq.
/// Act: invoke accept_at_rest_cipher_forms.
/// Assert: returns Err(AtRestCipherCompositionRefusal::UnacceptedContextForm { member: Aes256Gcm, context_form: HolderKeyringRootPq }).
#[test]
fn accept_at_rest_cipher_forms_refuses_unaccepted_context_form() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let narrow_declaration =
        build_at_rest_cipher_declaration(AtRestCipherDeclarationConstructorParamsOverrides {
            accepted_context_forms: Some(BTreeSet::from([
                AtRestContextFormDescriptor::HolderKeyringRootEvm,
            ])),
            ..Default::default()
        });
    let params = build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
        declaration: Some(narrow_declaration),
        ..Default::default()
    });
    let payload = build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
        input_slot_forms: Some(AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
            AtRestSealInputSlotsOverrides {
                context_form: Some(AtRestContextFormDescriptor::HolderKeyringRootPq),
                ..Default::default()
            },
        ))),
    });

    // Act
    let result = accept_at_rest_cipher_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AtRestCipherCompositionRefusal::UnacceptedContextForm {
            member: AtRestCipherIdentifier::Aes256Gcm,
            context_form: AtRestContextFormDescriptor::HolderKeyringRootPq,
        })
    );
} // accept_at_rest_cipher_forms_refuses_unaccepted_context_form
