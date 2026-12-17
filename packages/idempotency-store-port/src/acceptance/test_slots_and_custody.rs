//! Unit tests proving input-fingerprint slot bounds, single-use custody slot ceilings, and memory-only durable custody refusals in [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretFormDescriptor,
    SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordFormOverrides,
    IdempotencyStoreDeclarationOverrides, InputFingerprintSlotForm,
    OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_idempotency_store_declaration,
    build_outcome_output_slot_declaration,
};

use super::accept_idempotency_store_forms;
use super::interface::{IdempotencyStoreCompositionRefusal, IdempotencyStoreOperationSlotForms};
use super::mock::{
    IdempotencyStoreAcceptanceParamsOverrides, IdempotencyStoreAcceptancePayloadOverrides,
    build_idempotency_store_acceptance_deps, build_idempotency_store_acceptance_params,
    build_idempotency_store_acceptance_payload,
};

/// Covers: XA-03, BRANCH-FINGERPRINT-SLOT-COUNT-OUT-OF-BOUNDS, BRANCH-PUBLIC-FINGERPRINT-CEILING-OUT-OF-BOUNDS, BRANCH-SECRET-SLOT-BYTE-LENGTH-OUT-OF-BOUNDS
/// Contract: accept_idempotency_store_forms refuses empty or excess fingerprint vectors, 0 or oversized public fingerprint ceilings, and 0 or oversized secret byte lengths while admitting in-bounds MemoryOnly SecretWrapperDigest slots.
/// Arrange: member declaration with max_fingerprint_slots = 2 tested against 0 slots, 3 slots, 0/oversized public ceilings, 0/oversized secret lengths, and an in-bounds MemoryOnly DecryptedCredential SecretWrapperDigest.
/// Act: invoke accept_idempotency_store_forms on each AcquireStageLease payload.
/// Assert: out-of-bounds payloads return their exact FingerprintSlotCountOutOfBounds, PublicFingerprintCeilingOutOfBounds, and SecretSlotByteLengthOutOfBounds refusals while in-bounds MemoryOnly fingerprinting succeeds.
#[test]
fn accept_forms_validates_fingerprint_slot_counts_public_ceilings_and_secret_lengths() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        max_fingerprint_slots: Some(2),
        ..Default::default()
    });
    let params =
        build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: None,
        });
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let valid_fp = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 64,
    };

    let oversized_public_bytes = MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH.saturating_add(1);
    let zero_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 0,
    };
    let oversized_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: MAX_SECRET_BYTE_LENGTH.saturating_add(1),
    };
    let refusal_cases = [
        (
            "BRANCH-FINGERPRINT-SLOT-COUNT-OUT-OF-BOUNDS: empty fingerprint slots",
            build_idempotency_store_acceptance_payload(
                IdempotencyStoreAcceptancePayloadOverrides {
                    input_form: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: Vec::new(),
                        custody_slots: Vec::new(),
                        deduplication_form: None,
                        expected_outcome_form: outcome_form.clone(),
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                },
            ),
            IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds {
                actual_count: 0,
                max_count: 2,
            },
        ),
        (
            "BRANCH-FINGERPRINT-SLOT-COUNT-OUT-OF-BOUNDS: excess fingerprint slots",
            build_idempotency_store_acceptance_payload(
                IdempotencyStoreAcceptancePayloadOverrides {
                    input_form: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: vec![valid_fp, valid_fp, valid_fp],
                        custody_slots: Vec::new(),
                        deduplication_form: None,
                        expected_outcome_form: outcome_form.clone(),
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                },
            ),
            IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds {
                actual_count: 3,
                max_count: 2,
            },
        ),
        (
            "BRANCH-PUBLIC-FINGERPRINT-CEILING-OUT-OF-BOUNDS: zero public ceiling",
            build_idempotency_store_acceptance_payload(
                IdempotencyStoreAcceptancePayloadOverrides {
                    input_form: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: vec![
                            valid_fp,
                            InputFingerprintSlotForm::PublicProductEncoding {
                                declared_max_encoded_bytes: 0,
                            },
                        ],
                        custody_slots: Vec::new(),
                        deduplication_form: None,
                        expected_outcome_form: outcome_form.clone(),
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                },
            ),
            IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds {
                slot_index: 1,
                actual_bytes: 0,
                max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-PUBLIC-FINGERPRINT-CEILING-OUT-OF-BOUNDS: oversized public ceiling",
            build_idempotency_store_acceptance_payload(
                IdempotencyStoreAcceptancePayloadOverrides {
                    input_form: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                            declared_max_encoded_bytes: oversized_public_bytes,
                        }],
                        custody_slots: Vec::new(),
                        deduplication_form: None,
                        expected_outcome_form: outcome_form.clone(),
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                },
            ),
            IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds {
                slot_index: 0,
                actual_bytes: oversized_public_bytes,
                max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-SECRET-SLOT-BYTE-LENGTH-OUT-OF-BOUNDS: zero secret byte length",
            build_idempotency_store_acceptance_payload(
                IdempotencyStoreAcceptancePayloadOverrides {
                    input_form: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: vec![
                            valid_fp,
                            InputFingerprintSlotForm::SecretWrapperDigest {
                                secret_form: zero_secret_form,
                            },
                        ],
                        custody_slots: Vec::new(),
                        deduplication_form: None,
                        expected_outcome_form: outcome_form.clone(),
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                },
            ),
            IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds {
                slot_index: 1,
                secret_form: zero_secret_form,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_SECRET_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-SECRET-SLOT-BYTE-LENGTH-OUT-OF-BOUNDS: oversized secret byte length",
            build_idempotency_store_acceptance_payload(
                IdempotencyStoreAcceptancePayloadOverrides {
                    input_form: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: vec![InputFingerprintSlotForm::SecretWrapperDigest {
                            secret_form: oversized_secret_form,
                        }],
                        custody_slots: Vec::new(),
                        deduplication_form: None,
                        expected_outcome_form: outcome_form.clone(),
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                },
            ),
            IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds {
                slot_index: 0,
                secret_form: oversized_secret_form,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_SECRET_BYTE_LENGTH,
            },
        ),
    ];
    let memory_only_admitted =
        build_idempotency_store_acceptance_payload(IdempotencyStoreAcceptancePayloadOverrides {
            input_form: None,
            operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: vec![InputFingerprintSlotForm::SecretWrapperDigest {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 32,
                    },
                }],
                custody_slots: Vec::new(),
                deduplication_form: None,
                expected_outcome_form: outcome_form,
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }),
        });

    // Act & Assert
    for (case_name, payload, expected_refusal) in refusal_cases {
        // Act
        let result = accept_idempotency_store_forms(&deps, params.clone(), payload);

        // Assert
        assert_eq!(result, Err(expected_refusal), "{case_name}");
    }

    // Act
    let admitted_res = accept_idempotency_store_forms(&deps, params, memory_only_admitted);

    // Assert
    assert!(admitted_res.is_ok());
} // accept_forms_validates_fingerprint_slot_counts_public_ceilings_and_secret_lengths

/// Covers: XA-03, BRANCH-SINGLE-USE-SLOT-BYTE-LENGTH-OUT-OF-BOUNDS
/// Contract: accept_idempotency_store_forms refuses zero-width or oversized SingleUseFormDescriptor byte lengths across AcquireStageLease fingerprint slots and non-MemoryOnly RawWrapper custody slots on AcquireStageLease, ResumeStageByKey, and ClaimSingleUseOutputs.
/// Arrange: zero-width PublicUnscoped single-use form and oversized CustodyProtected single-use form placed in fingerprint and custody vectors across AcquireStageLease, ResumeStageByKey, and ClaimSingleUseOutputs.
/// Act: invoke accept_idempotency_store_forms on all four out-of-bounds single-use payloads.
/// Assert: every call returns Err(SingleUseSlotByteLengthOutOfBounds) naming the 0-based vector slot_index, single_use_form, and [MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH].
#[test]
fn accept_forms_refuses_out_of_bounds_single_use_byte_lengths_across_fingerprint_and_custody_slots()
{
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let zero_public_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 0,
    };
    let oversized_secret_su = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1),
        },
    };
    let valid_custody =
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712);

    let cases = [
        (
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: vec![InputFingerprintSlotForm::SingleUseWrapperDigest {
                    single_use_form: zero_public_su,
                }],
                custody_slots: Vec::new(),
                deduplication_form: None,
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            0_usize,
            zero_public_su,
        ),
        (
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                    declared_max_encoded_bytes: 128,
                }],
                custody_slots: vec![
                    valid_custody,
                    SingleUseCustodySlotForm::RawWrapper(oversized_secret_su),
                ],
                deduplication_form: None,
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            1_usize,
            oversized_secret_su,
        ),
        (
            IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: vec![SingleUseCustodySlotForm::RawWrapper(zero_public_su)],
                expected_outcome_form: outcome_form,
            },
            0_usize,
            zero_public_su,
        ),
        (
            IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: vec![
                    valid_custody,
                    SingleUseCustodySlotForm::RawWrapper(oversized_secret_su),
                ],
            },
            1_usize,
            oversized_secret_su,
        ),
    ];

    // Act & Assert
    for (operation_slots, expected_index, expected_form) in cases {
        let payload = build_idempotency_store_acceptance_payload(
            IdempotencyStoreAcceptancePayloadOverrides {
                input_form: None,
                operation_slots: Some(operation_slots),
            },
        );

        // Act
        let result = accept_idempotency_store_forms(&deps, params.clone(), payload);

        // Assert
        assert_eq!(
            result,
            Err(
                IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds {
                    slot_index: expected_index,
                    single_use_form: expected_form,
                    min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                    max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                }
            )
        );
    }
} // accept_forms_refuses_out_of_bounds_single_use_byte_lengths_across_fingerprint_and_custody_slots

/// Covers: XA-03, BRANCH-CUSTODY-SLOT-COUNT-OUT-OF-BOUNDS
/// Contract: accept_idempotency_store_forms refuses input custody counts, claim-once output custody counts, and ClaimSingleUseOutputs vectors outside min_count..=max_count ahead of per-slot custody eligibility checks.
/// Arrange: member declaration with max_single_use_custody_slots = 1 tested against 2 input custody slots on AcquireStageLease/ResumeStageByKey, 2 claim-once output slots on AcquireStageLease/ResumeStageByKey/SettleStageOutcome, and 0 or 2 claimed slots on ClaimSingleUseOutputs.
/// Act: invoke accept_idempotency_store_forms across all seven custody-count boundary violations.
/// Assert: every call returns Err(CustodySlotCountOutOfBounds { min_count, max_count: 1, actual_count }).
#[test]
fn accept_forms_refuses_input_claim_once_output_and_claimed_custody_counts_outside_bounds() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        max_single_use_custody_slots: Some(1),
        ..Default::default()
    });
    let params =
        build_idempotency_store_acceptance_params(IdempotencyStoreAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: None,
        });
    let slot_form = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let base_outcome = build_idempotency_outcome_record_form(Default::default());
    let two_claim_once_outcome =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            minimum_record_version: None,
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(slot_form)),
                    }),
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(1),
                        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                        single_use_custody_form: Some(None),
                    }),
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(2),
                        custody_mode: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(
                            SingleUseCustodySlotForm::SignedIntent(
                                SignedIntentFormDescriptor::EvmEip712,
                            ),
                        )),
                    }),
                ],
            }),
        });
    let fp = vec![InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 128,
    }];

    let cases = [
        (
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.clone(),
                custody_slots: vec![slot_form, slot_form],
                deduplication_form: None,
                expected_outcome_form: base_outcome.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            0_usize,
            2_usize,
        ),
        (
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp,
                custody_slots: vec![slot_form],
                deduplication_form: None,
                expected_outcome_form: two_claim_once_outcome.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            0_usize,
            2_usize,
        ),
        (
            IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: vec![slot_form, slot_form],
                expected_outcome_form: base_outcome,
            },
            0_usize,
            2_usize,
        ),
        (
            IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: two_claim_once_outcome.clone(),
            },
            0_usize,
            2_usize,
        ),
        (
            IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: two_claim_once_outcome,
                observed_fact_kind: None,
            },
            0_usize,
            2_usize,
        ),
        (
            IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: Vec::new(),
            },
            1_usize,
            0_usize,
        ),
        (
            IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: vec![slot_form, slot_form],
            },
            1_usize,
            2_usize,
        ),
    ];

    // Act & Assert
    for (operation_slots, expected_min, expected_actual) in cases {
        let payload = build_idempotency_store_acceptance_payload(
            IdempotencyStoreAcceptancePayloadOverrides {
                input_form: None,
                operation_slots: Some(operation_slots),
            },
        );

        // Act
        let result = accept_idempotency_store_forms(&deps, params.clone(), payload);

        // Assert
        assert_eq!(
            result,
            Err(
                IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds {
                    min_count: expected_min,
                    max_count: 1,
                    actual_count: expected_actual,
                }
            )
        );
    }
} // accept_forms_refuses_input_claim_once_output_and_claimed_custody_counts_outside_bounds

/// Covers: XA-03, BRANCH-MEMORY-ONLY-SECRET-CUSTODY-FORBIDDEN
/// Contract: accept_idempotency_store_forms refuses SecretCustodyClass::MemoryOnly RawWrapper secrets (DecryptedCredential, PieceGroupKey, ProtocolWitness) from entering durable custody across AcquireStageLease, ResumeStageByKey, and ClaimSingleUseOutputs.
/// Arrange: DecryptedCredential on AcquireStageLease, PieceGroupKey on ResumeStageByKey, and ProtocolWitness on ClaimSingleUseOutputs.
/// Act: invoke accept_idempotency_store_forms on all three memory-only custody payloads.
/// Assert: each call returns Err(MemoryOnlySecretCustodyForbidden) naming the offending 0-based slot_index, material_kind, and SecretCustodyClass::MemoryOnly.
#[test]
fn accept_forms_refuses_memory_only_secrets_in_durable_custody_slots() {
    // Arrange
    let deps = build_idempotency_store_acceptance_deps(Default::default());
    let params = build_idempotency_store_acceptance_params(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let eligible_slot =
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712);

    let cases = [
        (
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                    declared_max_encoded_bytes: 256,
                }],
                custody_slots: vec![SingleUseCustodySlotForm::RawWrapper(
                    SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::DecryptedCredential {
                            declared_byte_length: 64,
                        },
                    },
                )],
                deduplication_form: None,
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            0_usize,
            SecretMaterialKind::DecryptedCredential,
        ),
        (
            IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: vec![
                    eligible_slot,
                    SingleUseCustodySlotForm::RawWrapper(
                        SingleUseFormDescriptor::EntitlementScoped {
                            secret_form: SecretFormDescriptor::PieceGroupKey {
                                declared_byte_length: 32,
                            },
                        },
                    ),
                ],
                expected_outcome_form: outcome_form,
            },
            1_usize,
            SecretMaterialKind::PieceGroupKey,
        ),
        (
            IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: vec![SingleUseCustodySlotForm::RawWrapper(
                    SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::ProtocolWitness {
                            declared_byte_length: 128,
                        },
                    },
                )],
            },
            0_usize,
            SecretMaterialKind::ProtocolWitness,
        ),
    ];

    // Act & Assert
    for (operation_slots, expected_index, expected_kind) in cases {
        let payload = build_idempotency_store_acceptance_payload(
            IdempotencyStoreAcceptancePayloadOverrides {
                input_form: None,
                operation_slots: Some(operation_slots),
            },
        );

        // Act
        let result = accept_idempotency_store_forms(&deps, params.clone(), payload);

        // Assert
        assert_eq!(
            result,
            Err(
                IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden {
                    slot_index: expected_index,
                    material_kind: expected_kind,
                    custody_class: SecretCustodyClass::MemoryOnly,
                }
            )
        );
    }
} // accept_forms_refuses_memory_only_secrets_in_durable_custody_slots
