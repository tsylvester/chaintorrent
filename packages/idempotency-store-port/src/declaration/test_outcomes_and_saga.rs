//! Unit tests proving settlement outcome slot declarations, outcome record forms, and data-only outcome records in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, MAX_SETTLED_OUTPUT_SLOTS,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomeKind,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_settled_output_slot, build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use super::interface::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
    OutcomeOutputSlotDeclaration, SingleUseCustodySlotForm,
};
use super::mock_records::{
    IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyOutcomeRecordFormConstructorParamsOverrides, OutcomeOutputSlotDeclarationOverrides,
    build_idempotency_outcome_record_constructor_params, build_idempotency_outcome_record_form,
    build_idempotency_outcome_record_form_constructor_params,
    build_outcome_output_slot_declaration,
    build_outcome_output_slot_declaration_constructor_params,
};

/// Covers: XA-03@v2, BRANCH-OUTCOME-SLOT-MISSING-SINGLE-USE-FORM, BRANCH-OUTCOME-SLOT-UNEXPECTED-SINGLE-USE-FORM, BRANCH-OUTCOME-SLOT-ENCRYPTION-MISMATCH, BRANCH-OUTCOME-SLOT-VALID, BRANCH-OUTCOME-FORM-EMPTY-OR-OVERSIZED-SLOTS, BRANCH-OUTCOME-FORM-NON-ASCENDING-SLOTS, BRANCH-OUTCOME-FORM-VALID
/// Contract: OutcomeOutputSlotDeclaration aligns single-use custody descriptors and encryption modes with OutputSlotCustodyMode, and IdempotencyOutcomeRecordForm enforces 1..=16 strictly ascending OutputProducts slots.
/// Arrange: missing/unexpected/ineligible/encryption-mismatched output slot candidates, empty/17-slot/non-ascending OutputProducts arm forms, and valid multi-use, single-use, and ObservedSettlement forms.
/// Act: invoke OutcomeOutputSlotDeclaration::try_new and IdempotencyOutcomeRecordForm::try_new across every case.
/// Assert: every invariant violation returns its exact typed error while valid slot declarations and outcome record forms succeed.
#[test]
fn outcome_output_slot_declarations_and_record_forms_enforce_custody_and_slot_ordering() {
    // Arrange
    let secret_custody_form = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let public_custody_form =
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712);
    let ineligible_form =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        });

    let invalid_slot_cases = [
        (
            "BRANCH-OUTCOME-SLOT-MISSING-SINGLE-USE-FORM: single-use lacking form",
            OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
            Some(None),
            IdempotencyStoreDeclarationError::SingleUseOutputRequiresCustodyForm,
        ),
        (
            "BRANCH-OUTCOME-SLOT-UNEXPECTED-SINGLE-USE-FORM: multi-use carrying single-use form",
            OutputSlotCustodyMode::PublicMultiUse,
            Some(Some(public_custody_form)),
            IdempotencyStoreDeclarationError::MultiUseOutputRejectsSingleUseCustodyForm,
        ),
        (
            "BRANCH-OUTCOME-SLOT-ENCRYPTION-MISMATCH: public mode with secret form",
            OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            Some(Some(secret_custody_form)),
            IdempotencyStoreDeclarationError::OutputEncryptionModeMismatch,
        ),
        (
            "BRANCH-OUTCOME-SLOT-ENCRYPTION-MISMATCH: encrypted mode with public form",
            OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
            Some(Some(public_custody_form)),
            IdempotencyStoreDeclarationError::OutputEncryptionModeMismatch,
        ),
        (
            "BRANCH-OUTCOME-SLOT-VALID: propagates MemoryOnly custody eligibility error",
            OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
            Some(Some(ineligible_form)),
            IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
        ),
    ];

    let valid_encrypted_slot =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(1),
            custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
            single_use_custody_form: Some(Some(secret_custody_form)),
        });
    let empty_form_params = build_idempotency_outcome_record_form_constructor_params(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: Vec::new(),
            }),
            ..Default::default()
        },
    );
    let too_many_decls: Vec<OutcomeOutputSlotDeclaration> = (0_u16..17_u16)
        .map(|idx| {
            build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                slot_index: Some(idx),
                ..Default::default()
            })
        })
        .collect();
    let oversized_form_params = build_idempotency_outcome_record_form_constructor_params(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: too_many_decls,
            }),
            ..Default::default()
        },
    );
    let slot_zero = build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
        slot_index: Some(0),
        ..Default::default()
    });
    let non_ascending_form_params = build_idempotency_outcome_record_form_constructor_params(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![valid_encrypted_slot, slot_zero],
            }),
            ..Default::default()
        },
    );

    for (case_name, custody_mode, single_use_custody_form, expected_err) in invalid_slot_cases {
        let params = build_outcome_output_slot_declaration_constructor_params(
            OutcomeOutputSlotDeclarationOverrides {
                slot_index: Some(0),
                custody_mode: Some(custody_mode),
                single_use_custody_form,
            },
        );

        // Act
        let outcome = OutcomeOutputSlotDeclaration::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }

    // Act
    let empty_form_outcome = IdempotencyOutcomeRecordForm::try_new(empty_form_params);
    let oversized_form_outcome = IdempotencyOutcomeRecordForm::try_new(oversized_form_params);
    let non_ascending_form_outcome =
        IdempotencyOutcomeRecordForm::try_new(non_ascending_form_params);
    let observed_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            }),
            ..Default::default()
        },
    );

    // Assert
    assert_eq!(valid_encrypted_slot.slot_index(), 1);
    assert_eq!(
        valid_encrypted_slot.custody_mode(),
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
    );
    assert_eq!(
        valid_encrypted_slot.single_use_custody_form(),
        Some(secret_custody_form)
    );
    assert_eq!(
        empty_form_outcome,
        Err(IdempotencyStoreDeclarationError::EmptyOutcomeOutputSlots)
    );
    assert_eq!(
        oversized_form_outcome,
        Err(
            IdempotencyStoreDeclarationError::OutcomeOutputSlotCountExceedsMaximum {
                actual_count: 17,
                max_count: MAX_SETTLED_OUTPUT_SLOTS,
            }
        )
    );
    assert_eq!(
        non_ascending_form_outcome,
        Err(IdempotencyStoreDeclarationError::NonAscendingSlotIndex {
            previous_slot_index: 1,
            offending_slot_index: 0,
        })
    );
    assert_eq!(
        observed_form.minimum_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        observed_form.arm_form(),
        &IdempotencyOutcomeArmForm::ObservedSettlement {
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        }
    );
} // outcome_output_slot_declarations_and_record_forms_enforce_custody_and_slot_ordering

/// Covers: XA-03@v2, BRANCH-OUTCOME-RECORD-INVALID-STAGE-SCOPE, BRANCH-OUTCOME-RECORD-SETTLEMENT-PRECEDES-ISSUE, BRANCH-OUTCOME-RECORD-SLOT-DECLARATION-MISMATCH, BRANCH-OUTCOME-RECORD-SHORT-CIPHERTEXT, BRANCH-OUTCOME-RECORD-VALID-AND-FORM-MATCH@v2
/// Contract: IdempotencyOutcomeRecord::try_new enforces stage scope admission, settled_at >= issued_at causality, exact slot declaration alignment, and >= 17B AEAD ciphertext floors, and matches_form evaluates version and arm compatibility.
/// Arrange: SagaRun key, pre-issue settlement timestamp, mismatched slot declarations on OutputProducts and ObservedSettlement, 16-byte short encrypted output slot, and valid OutputProducts and ObservedSettlement records.
/// Act: invoke IdempotencyOutcomeRecord::try_new and evaluate matches_form against matching and non-matching IdempotencyOutcomeRecordForm schemas.
/// Assert: every invalid record fails with its exact typed error while valid records expose all fields and match only compatible expected forms.
#[test]
fn idempotency_outcome_record_enforces_scope_causality_slot_alignment_and_form_matching() {
    // Arrange
    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        issued_at_unix_millis: Some(1_700_000_005_000),
        ..Default::default()
    });
    let pre_issue_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            settled_at_unix_millis: Some(1_700_000_004_999),
            ..Default::default()
        });
    let observed_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            settled_at_unix_millis: Some(1_700_000_006_000),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
                        observed_at_unix_millis: Some(1_700_000_005_500),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        });
    let short_encrypted_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            settled_at_unix_millis: Some(1_700_000_006_000),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
                        encoded_bytes: Some(vec![0xEF_u8; 16]),
                    },
                )],
            }),
            ..Default::default()
        });

    let bad_scope_params = build_idempotency_outcome_record_constructor_params(
        IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(saga_run_key),
            ..Default::default()
        },
    );
    let pre_issue_params = build_idempotency_outcome_record_constructor_params(
        IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            envelope: Some(pre_issue_envelope),
            ..Default::default()
        },
    );
    let observed_with_slots_params = build_idempotency_outcome_record_constructor_params(
        IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            envelope: Some(observed_envelope.clone()),
            output_slot_declarations: Some(vec![build_outcome_output_slot_declaration(
                Default::default(),
            )]),
            ..Default::default()
        },
    );
    let mismatched_mode_params = build_idempotency_outcome_record_constructor_params(
        IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            output_slot_declarations: Some(vec![build_outcome_output_slot_declaration(
                OutcomeOutputSlotDeclarationOverrides {
                    slot_index: Some(0),
                    custody_mode: Some(OutputSlotCustodyMode::EncryptedMultiUse),
                    single_use_custody_form: None,
                },
            )]),
            ..Default::default()
        },
    );
    let short_ct_params = build_idempotency_outcome_record_constructor_params(
        IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            envelope: Some(short_encrypted_envelope),
            ..Default::default()
        },
    );
    let valid_products_params = build_idempotency_outcome_record_constructor_params(
        IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            ..Default::default()
        },
    );
    let expected_decls = valid_products_params.output_slot_declarations.clone();
    let matching_products_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: expected_decls.clone(),
            }),
            ..Default::default()
        },
    );
    let mismatched_products_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![build_outcome_output_slot_declaration(
                    OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(1),
                        ..Default::default()
                    },
                )],
            }),
            ..Default::default()
        },
    );
    let matching_observed_any = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: None,
            }),
            ..Default::default()
        },
    );
    let matching_observed_exact = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
            }),
            ..Default::default()
        },
    );
    let wrong_observed_fact = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            }),
            ..Default::default()
        },
    );
    let valid_observed_params = build_idempotency_outcome_record_constructor_params(
        IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            envelope: Some(observed_envelope),
            ..Default::default()
        },
    );

    // Act
    let bad_scope_outcome = IdempotencyOutcomeRecord::try_new(bad_scope_params);
    let pre_issue_outcome = IdempotencyOutcomeRecord::try_new(pre_issue_params);
    let observed_with_slots_outcome = IdempotencyOutcomeRecord::try_new(observed_with_slots_params);
    let mismatched_mode_outcome = IdempotencyOutcomeRecord::try_new(mismatched_mode_params);
    let short_ct_outcome = IdempotencyOutcomeRecord::try_new(short_ct_params);
    let products_record = IdempotencyOutcomeRecord::try_new(valid_products_params)
        .expect("valid OutputProducts outcome record admits");
    let observed_record = IdempotencyOutcomeRecord::try_new(valid_observed_params)
        .expect("valid ObservedSettlement outcome record admits");

    // Assert
    assert_eq!(
        bad_scope_outcome,
        Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        pre_issue_outcome,
        Err(
            IdempotencyStoreDeclarationError::SettlementPrecedesKeyIssue {
                issued_at_unix_millis: 1_700_000_005_000,
                settled_at_unix_millis: 1_700_000_004_999,
            }
        )
    );
    assert_eq!(
        observed_with_slots_outcome,
        Err(IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch)
    );
    assert_eq!(
        mismatched_mode_outcome,
        Err(IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch)
    );
    assert_eq!(
        short_ct_outcome,
        Err(
            IdempotencyStoreDeclarationError::EncryptedCiphertextLengthOutOfBounds {
                min_bytes: MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
                max_bytes: MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
                actual_bytes: 16,
            }
        )
    );
    assert_eq!(products_record.stage_key(), stage_key);
    assert_eq!(
        products_record.namespaced_stage_key().stage_key(),
        stage_key
    );
    assert_eq!(
        products_record.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        products_record.outcome_kind(),
        SettlementOutcomeKind::OutputProducts
    );
    assert_eq!(products_record.output_slot_declarations(), expected_decls);
    assert!(products_record.matches_form(&matching_products_form));
    assert!(!products_record.matches_form(&mismatched_products_form));
    assert!(!products_record.matches_form(&matching_observed_any));
    assert_eq!(
        observed_record.outcome_kind(),
        SettlementOutcomeKind::ObservedServiceSettlement
    );
    assert!(observed_record.matches_form(&matching_observed_any));
    assert!(observed_record.matches_form(&matching_observed_exact));
    assert!(!observed_record.matches_form(&wrong_observed_fact));
    assert!(!observed_record.matches_form(&matching_products_form));
} // idempotency_outcome_record_enforces_scope_causality_slot_alignment_and_form_matching
