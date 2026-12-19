//! Unit tests covering stage plan-parameter, operation-slot, context purpose and device-role, session-key, and seal plaintext policy refusals in [`super::accept_at_rest_cipher_forms`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use protocol_products::credential_forms::CredentialProductFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclarationError, AtRestCipherOperation,
    AtRestCipherPlanParamsOverrides, AtRestCipherSuiteIdentifier, AtRestCiphertextFormDescriptor,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestInputSlotForms, AtRestKeyBindingMode,
    AtRestOpenInputSlotsOverrides, AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind,
    AtRestSealInputSlotsOverrides, DeviceCustodyRole, MAX_AT_REST_PLAINTEXT_BYTES,
    MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES, MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    build_at_rest_cipher_plan_params, build_at_rest_erase_input_slots,
    build_at_rest_open_input_slots, build_at_rest_seal_input_slots,
};

use super::{
    AtRestCipherAcceptanceParamsOverrides, AtRestCipherAcceptancePayloadOverrides,
    AtRestCipherCompositionRefusal, accept_at_rest_cipher_forms,
    build_at_rest_cipher_acceptance_deps, build_at_rest_cipher_acceptance_params,
    build_at_rest_cipher_acceptance_payload,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-INVALID-PLAN-PARAMS
/// Contract: inconsistent stage plan parameters fail closed with AtRestCipherCompositionRefusal::Declaration ahead of slot inspection.
/// Arrange: five inconsistent AtRestCipherPlanParams combinations across key-binding mode and device role paired with valid Seal slots.
/// Act: invoke accept_at_rest_cipher_forms on each misconfigured plan-parameter case.
/// Assert: each call returns Err(AtRestCipherCompositionRefusal::Declaration(expected_error)) and Error::source recovers expected_error intact.
#[test]
fn accept_at_rest_cipher_forms_refuses_inconsistent_plan_params() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let cases = [
        (
            "holder keyring with pairwise session key-binding mode",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                key_binding_mode: Some(AtRestKeyBindingMode::PairwiseSessionDerived),
                device_role: Some(Some(DeviceCustodyRole::Root)),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::InvalidPlanKeyBindingForPurpose {
                purpose: AtRestCustodyPurpose::HolderKeyring,
                key_binding_mode: AtRestKeyBindingMode::PairwiseSessionDerived,
            },
        ),
        (
            "holder keyring missing device role",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                device_role: Some(None),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::DeviceRoleMismatch {
                expected_role: Some(DeviceCustodyRole::Root),
                actual_role: None,
            },
        ),
        (
            "pairwise reader sync targeting root device role",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
                device_role: Some(Some(DeviceCustodyRole::Root)),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::DeviceRoleMismatch {
                expected_role: Some(DeviceCustodyRole::Reader),
                actual_role: Some(DeviceCustodyRole::Root),
            },
        ),
        (
            "in-flight lease carrying unexpected device role",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::InFlightLease),
                device_role: Some(Some(DeviceCustodyRole::Reader)),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::DeviceRoleMismatch {
                expected_role: None,
                actual_role: Some(DeviceCustodyRole::Reader),
            },
        ),
        (
            "settled outcome slot carrying unexpected device role",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                purpose: Some(AtRestCustodyPurpose::SettledOutcomeSlot),
                device_role: Some(Some(DeviceCustodyRole::Root)),
                ..Default::default()
            }),
            AtRestCipherDeclarationError::DeviceRoleMismatch {
                expected_role: None,
                actual_role: Some(DeviceCustodyRole::Root),
            },
        ),
    ];

    for (label, invalid_plan, expected_inner) in cases {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                plan_params: Some(invalid_plan),
                ..Default::default()
            });
        let payload = build_at_rest_cipher_acceptance_payload(Default::default());

        // Act
        let result = accept_at_rest_cipher_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(AtRestCipherCompositionRefusal::Declaration(
                expected_inner.clone()
            )),
            "{label}"
        );
        assert_eq!(
            result
                .as_ref()
                .err()
                .and_then(Error::source)
                .and_then(|source| source.downcast_ref::<AtRestCipherDeclarationError>()),
            Some(&expected_inner),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_inconsistent_plan_params

/// Covers: CR-07@v2, BRANCH-OPERATION-SLOT-MISMATCH
/// Contract: valid plan parameters whose operation disagrees with payload.input_slot_forms.operation() return OperationSlotMismatch.
/// Arrange: valid Seal, Open, and Erase plan parameters paired with disagreeing Open, Erase, and Seal input-slot envelopes.
/// Act: invoke accept_at_rest_cipher_forms for each operation-slot disagreement.
/// Assert: each call returns Err(AtRestCipherCompositionRefusal::OperationSlotMismatch { plan_operation, slot_operation }).
#[test]
fn accept_at_rest_cipher_forms_refuses_operation_slot_mismatch() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let cases = [
        (
            "seal plan with open input slots",
            AtRestCipherOperation::Seal,
            AtRestInputSlotForms::Open(build_at_rest_open_input_slots(Default::default())),
            AtRestCipherOperation::Open,
        ),
        (
            "open plan with erase input slots",
            AtRestCipherOperation::Open,
            AtRestInputSlotForms::Erase(build_at_rest_erase_input_slots(Default::default())),
            AtRestCipherOperation::Erase,
        ),
        (
            "erase plan with seal input slots",
            AtRestCipherOperation::Erase,
            AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(Default::default())),
            AtRestCipherOperation::Seal,
        ),
    ];

    for (label, plan_operation, input_slot_forms, slot_operation) in cases {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        operation: Some(plan_operation),
                        ..Default::default()
                    },
                )),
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
            Err(AtRestCipherCompositionRefusal::OperationSlotMismatch {
                plan_operation,
                slot_operation,
            }),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_operation_slot_mismatch

/// Covers: CR-07@v2, IW-05@v2, BRANCH-CONTEXT-PURPOSE-MISMATCH
/// Contract: when plan_params and operation align, a context_form whose purpose disagrees with plan_params.purpose returns ContextPurposeMismatch.
/// Arrange: valid Seal plan for HolderKeyring paired with Seal input slots carrying InFlightLeaseEvm.
/// Act: invoke accept_at_rest_cipher_forms.
/// Assert: returns Err(AtRestCipherCompositionRefusal::ContextPurposeMismatch { plan_purpose: HolderKeyring, context_form: InFlightLeaseEvm }).
#[test]
fn accept_at_rest_cipher_forms_refuses_context_purpose_mismatch() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let params = build_at_rest_cipher_acceptance_params(Default::default());
    let payload = build_at_rest_cipher_acceptance_payload(AtRestCipherAcceptancePayloadOverrides {
        input_slot_forms: Some(AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
            AtRestSealInputSlotsOverrides {
                context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                ..Default::default()
            },
        ))),
    });

    // Act
    let result = accept_at_rest_cipher_forms(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(AtRestCipherCompositionRefusal::ContextPurposeMismatch {
            plan_purpose: AtRestCustodyPurpose::HolderKeyring,
            context_form: AtRestContextFormDescriptor::InFlightLeaseEvm,
        })
    );
} // accept_at_rest_cipher_forms_refuses_context_purpose_mismatch

/// Covers: IW-05@v2, BRANCH-CONTEXT-DEVICE-ROLE-MISMATCH
/// Contract: when operation and purpose align, a context_form whose device_role disagrees with plan_params.device_role returns ContextDeviceRoleMismatch.
/// Arrange: HolderKeyring Seal stages pairing Reader plan_params with HolderKeyringRootEvm and Root plan_params with HolderKeyringReaderPq.
/// Act: invoke accept_at_rest_cipher_forms on each role disagreement.
/// Assert: each call returns Err(AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch { plan_device_role, context_form }).
#[test]
fn accept_at_rest_cipher_forms_refuses_context_device_role_mismatch() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let cases = [
        (
            "reader keyring stage receiving root context descriptor",
            DeviceCustodyRole::Reader,
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
        ),
        (
            "root keyring stage receiving reader context descriptor",
            DeviceCustodyRole::Root,
            AtRestContextFormDescriptor::HolderKeyringReaderPq,
        ),
    ];

    for (label, role, context_form) in cases {
        let params =
            build_at_rest_cipher_acceptance_params(AtRestCipherAcceptanceParamsOverrides {
                plan_params: Some(build_at_rest_cipher_plan_params(
                    AtRestCipherPlanParamsOverrides {
                        purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                        device_role: Some(Some(role)),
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
                        ..Default::default()
                    },
                ))),
            });

        // Act
        let result = accept_at_rest_cipher_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch {
                plan_device_role: Some(role),
                context_form,
            }),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_context_device_role_mismatch

/// Covers: CR-07@v2, IW-05@v2, BRANCH-INVALID-SESSION-KEY-FORM
/// Contract: Seal and Open stages reject unexpected, missing, wrong-width, or disallowed-material pairwise session-key descriptors via Declaration.
/// Arrange: four Seal and Open payloads violating HolderManagedSlot or PairwiseSessionDerived session-key form invariants.
/// Act: invoke accept_at_rest_cipher_forms on each session-key form violation.
/// Assert: each call returns Err(AtRestCipherCompositionRefusal::Declaration(expected_error)) and Error::source recovers expected_error intact.
#[test]
fn accept_at_rest_cipher_forms_refuses_invalid_session_key_form() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let wrong_width_key = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 16,
    };
    let wrong_kind_key = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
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
            "unexpected session key under holder_managed_slot",
            build_at_rest_cipher_plan_params(Default::default()),
            AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
                AtRestSealInputSlotsOverrides {
                    pairwise_session_key_form: Some(Some(
                        SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                        },
                    )),
                    ..Default::default()
                },
            )),
            AtRestCipherDeclarationError::UnexpectedPairwiseSessionKeyForm,
        ),
        (
            "missing session key under pairwise_session_derived",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Seal),
                purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
                ..Default::default()
            }),
            AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
                AtRestSealInputSlotsOverrides {
                    context_form: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
                    pairwise_session_key_form: Some(None),
                    ..Default::default()
                },
            )),
            AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm,
        ),
        (
            "16-byte session key on pairwise open stage",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
                ..Default::default()
            }),
            AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
                AtRestOpenInputSlotsOverrides {
                    ciphertext_form: Some(pairwise_ciphertext),
                    context_form: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm),
                    pairwise_session_key_form: Some(Some(wrong_width_key)),
                },
            )),
            AtRestCipherDeclarationError::InvalidPairwiseSessionKeyForm {
                secret_form: wrong_width_key,
            },
        ),
        (
            "disallowed entropy_draw material kind on pairwise seal stage",
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Seal),
                purpose: Some(AtRestCustodyPurpose::PairwiseReaderSync),
                ..Default::default()
            }),
            AtRestInputSlotForms::Seal(build_at_rest_seal_input_slots(
                AtRestSealInputSlotsOverrides {
                    context_form: Some(AtRestContextFormDescriptor::PairwiseMlKem1024ReaderPq),
                    pairwise_session_key_form: Some(Some(wrong_kind_key)),
                    ..Default::default()
                },
            )),
            AtRestCipherDeclarationError::InvalidPairwiseSessionKeyForm {
                secret_form: wrong_kind_key,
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
            Err(AtRestCipherCompositionRefusal::Declaration(
                expected_inner.clone()
            )),
            "{label}"
        );
        assert_eq!(
            result
                .as_ref()
                .err()
                .and_then(Error::source)
                .and_then(|source| source.downcast_ref::<AtRestCipherDeclarationError>()),
            Some(&expected_inner),
            "{label}"
        );
    }
} // accept_at_rest_cipher_forms_refuses_invalid_session_key_form

/// Covers: CR-07@v2, IW-05@v2, BRANCH-SEAL-PLAINTEXT-POLICY-OR-BOUNDS-REFUSAL
/// Contract: Seal stages enforce PlaintextAdmittedForContext across byte bounds, MemoryOnly exclusion, Reader role isolation, multiplicity, and pairwise bounds.
/// Arrange: nine Seal slot configurations violating zero/oversized length, MemoryOnly custody, Reader role confinement, purpose multiplicity, or Q17g pairwise rules.
/// Act: invoke accept_at_rest_cipher_forms on each policy-violating Seal configuration.
/// Assert: each call returns Err(AtRestCipherCompositionRefusal::Declaration(expected_error)).
#[test]
fn accept_at_rest_cipher_forms_refuses_seal_plaintext_policy_or_bounds_violations() {
    // Arrange
    let deps = build_at_rest_cipher_acceptance_deps(Default::default());
    let oversized_len = MAX_AT_REST_PLAINTEXT_BYTES.saturating_add(1);
    let cases = [
        (
            "zero-byte secret buffer",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 0,
                },
            },
            AtRestCipherDeclarationError::ZeroDeclaredPlaintextLength,
        ),
        (
            "oversized secret buffer above 8 MiB",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: oversized_len,
                },
            },
            AtRestCipherDeclarationError::PlaintextLengthExceedsMaximum {
                actual_bytes: oversized_len,
                max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
            },
        ),
        (
            "memory-only piece_group_key secret wrapper",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                },
            },
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::SecretBuffer,
                material_kind: Some(SecretMaterialKind::PieceGroupKey),
            },
        ),
        (
            "always-memory-only decrypted credential product",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Root),
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            AtRestPlaintextFormDescriptor::DecryptedCredential {
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                single_use: false,
            },
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::DecryptedCredential,
                material_kind: Some(SecretMaterialKind::DecryptedCredential),
            },
        ),
        (
            "memory-only Q17g pairwise dk_pair envelope secret key",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Reader),
            AtRestContextFormDescriptor::HolderKeyringReaderEvm,
            AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
                key_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
            AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                target_kind: AtRestPlaintextTargetKind::EnvelopeSecretKey,
                material_kind: Some(SecretMaterialKind::EphemeralPairingSecret),
            },
        ),
        (
            "root-confined holder_seed on reader keyring",
            AtRestCustodyPurpose::HolderKeyring,
            Some(DeviceCustodyRole::Reader),
            AtRestContextFormDescriptor::HolderKeyringReaderEvm,
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::HolderSeed {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                },
            },
            AtRestCipherDeclarationError::SecretMaterialForbiddenForDeviceRole {
                device_role: DeviceCustodyRole::Reader,
                material_kind: SecretMaterialKind::HolderSeed,
            },
        ),
        (
            "multi-use secret buffer on single-use in-flight lease",
            AtRestCustodyPurpose::InFlightLease,
            None,
            AtRestContextFormDescriptor::InFlightLeaseEvm,
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                },
            },
            AtRestCipherDeclarationError::MultiUsePlaintextRefusedForSingleUseCustody {
                target_kind: AtRestPlaintextTargetKind::SecretBuffer,
                purpose: AtRestCustodyPurpose::InFlightLease,
            },
        ),
        (
            "pairwise reader sync receiving non-envelope wrapping_key target",
            AtRestCustodyPurpose::PairwiseReaderSync,
            Some(DeviceCustodyRole::Reader),
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: AT_REST_AES_256_KEY_BYTES,
                },
            },
            AtRestCipherDeclarationError::PairwiseSyncRefusesNonEnvelopeSecret {
                target_kind: AtRestPlaintextTargetKind::SecretBuffer,
                material_kind: Some(SecretMaterialKind::WrappingKey),
            },
        ),
        (
            "pairwise reader sync plaintext shorter than 16 bytes",
            AtRestCustodyPurpose::PairwiseReaderSync,
            Some(DeviceCustodyRole::Reader),
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: 8,
                },
            },
            AtRestCipherDeclarationError::PairwiseSyncPlaintextLengthOutOfBounds {
                min_bytes: MIN_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                max_bytes: MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
                actual_min_bytes: 8,
                actual_max_bytes: 8,
            },
        ),
    ];

    for (label, purpose, device_role, context_form, plaintext_form, expected_inner) in cases {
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
                        ..Default::default()
                    },
                ))),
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
} // accept_at_rest_cipher_forms_refuses_seal_plaintext_policy_or_bounds_violations
