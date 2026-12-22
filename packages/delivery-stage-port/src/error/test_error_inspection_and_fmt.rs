//! Unit tests for opaque member-source downcasting, by-value single-use recovery, production outer equality, and secret-free `Debug`/`Display` formatting on [`DeliveryStageError`] in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    BonehBoyenIssuanceSecretMaterialViewOverrides, IssuanceSecretFormDescriptor,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretView,
    build_boneh_boyen_issuance_secret_material_view, build_issuance_secret_product,
};

use crate::declaration::{DeliveryStageInputSlot, DeliveryStageOperationKind};

use super::interface::{
    DeliveryStageCapabilityIdentifier, DeliveryStageError, DeliveryStageRecoveryAction,
    PreEffectDeliveryDisposition,
};
use super::mock::{
    AlreadyClaimedSingleUseOutputErrorParamsOverrides, AmbiguousInFlightMemberErrorParamsOverrides,
    DeliveryStageRecoveredInputsOverrides, EntitlementScopeGrantRefusalErrorParamsOverrides,
    KeyPayloadMismatchErrorParamsOverrides, LiveLeaseConflictErrorParamsOverrides,
    PreEffectMemberErrorParamsOverrides, ReceiptFormRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SettledPostEffectMemberErrorParamsOverrides,
    UnselectedIdentifierErrorParamsOverrides, build_already_claimed_single_use_output_error_params,
    build_ambiguous_in_flight_member_error_params, build_delivery_stage_error,
    build_delivery_stage_member_error, build_delivery_stage_recovered_inputs,
    build_entitlement_scope_grant_refusal_error_params, build_key_payload_mismatch_error_params,
    build_live_lease_conflict_error_params, build_replayed_failure_error_params,
    build_settled_post_effect_member_error_params, build_unselected_identifier_error_params,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PrimaryConcreteError {
    sequence: u32,
}

impl Display for PrimaryConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "primary_concrete_error(sequence={})", self.sequence)
    }
}

impl Error for PrimaryConcreteError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DifferentConcreteError {
    tag: u8,
}

impl Display for DifferentConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "different_concrete_error(tag={})", self.tag)
    }
}

impl Error for DifferentConcreteError {}

/// Covers: XA-04, BRANCH-ERROR-OPAQUE-SOURCE-RECOVERY-MATCH, BRANCH-ERROR-OPAQUE-SOURCE-RECOVERY-ABSENT-OR-MISMATCH
/// Contract: member_source(), Error::source(), and downcast_member_source::<E>() expose and downcast matching concrete errors unchanged, and return None on refusal-detail errors or type mismatches.
/// Arrange: one member-source error wrapping PrimaryConcreteError and one family-refusal error.
/// Act: inspect member_source(), Error::source(), downcast_member_source::<PrimaryConcreteError>(), and downcast_member_source::<DifferentConcreteError>() on both errors.
/// Assert: matching member-source error returns Some(&PrimaryConcreteError) and matching source Display; mismatched type and refusal-detail error return None.
#[test]
fn opaque_source_recovery_matches_exact_type_and_returns_none_on_absent_or_mismatch() {
    // Arrange
    let expected_concrete = PrimaryConcreteError { sequence: 42 };
    let member_error = build_delivery_stage_member_error(
        Box::new(expected_concrete),
        PreEffectMemberErrorParamsOverrides::default(),
    );
    let refusal_error =
        build_delivery_stage_error(ReceiptFormRefusalErrorParamsOverrides::default());

    // Act
    let matched_downcast = member_error.downcast_member_source::<PrimaryConcreteError>();
    let mismatched_downcast = member_error.downcast_member_source::<DifferentConcreteError>();
    let member_source_display = member_error.member_source().map(ToString::to_string);
    let std_source_display = member_error.source().map(ToString::to_string);
    let refusal_member_source = refusal_error.member_source();
    let refusal_std_source = refusal_error.source();
    let refusal_downcast = refusal_error.downcast_member_source::<PrimaryConcreteError>();

    // Assert
    assert_eq!(matched_downcast, Some(&expected_concrete));
    assert_eq!(mismatched_downcast, None);
    assert_eq!(
        member_source_display.as_deref(),
        Some("primary_concrete_error(sequence=42)")
    );
    assert_eq!(std_source_display, member_source_display);
    assert!(refusal_member_source.is_none());
    assert!(refusal_std_source.is_none());
    assert_eq!(refusal_downcast, None);
} // opaque_source_recovery_matches_exact_type_and_returns_none_on_absent_or_mismatch

/// Covers: CD-01, CD-02, CD-05, CD-06, CD-08, XA-04, BRANCH-ERROR-SINGLE-USE-BY-VALUE-RECOVERY
/// Contract: has_unconsumed_inputs, recovered_input_forms, and into_unconsumed_inputs return recovered single-use wrappers exclusively for non-empty pre-effect errors and None for empty, absent, replayed, already-claimed, settled, and ambiguous errors.
/// Arrange: one pre-effect error carrying populated single-use inputs alongside absent, empty, replayed-failure, already-claimed, settled-post-effect, and ambiguous-in-flight errors.
/// Act: inspect has_unconsumed_inputs(), recovered_input_forms(), and consuming into_unconsumed_inputs() across all seven errors.
/// Assert: only the populated pre-effect error returns true, Some(forms), and Some(expected_inputs); every other error returns false, None, and None.
#[test]
fn single_use_by_value_recovery_moves_wrappers_exclusively_on_populated_pre_effect_errors() {
    // Arrange
    let populated_inputs =
        build_delivery_stage_recovered_inputs(DeliveryStageRecoveredInputsOverrides::default());
    let expected_forms = populated_inputs.form_descriptors();
    let expected_inputs =
        build_delivery_stage_recovered_inputs(DeliveryStageRecoveredInputsOverrides::default());
    let populated_err = build_delivery_stage_error(ReceiptFormRefusalErrorParamsOverrides {
        unconsumed_inputs: Some(Some(populated_inputs)),
        ..Default::default()
    });
    let non_recoverable_errors = [
        build_delivery_stage_error(ReceiptFormRefusalErrorParamsOverrides {
            unconsumed_inputs: Some(None),
            ..Default::default()
        }),
        build_delivery_stage_error(ReceiptFormRefusalErrorParamsOverrides {
            unconsumed_inputs: Some(Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(None),
                    holder_credential: Some(None),
                    reissue_witness: Some(None),
                    wrap_coins: Some(None),
                    signed_intent: Some(None),
                    claim_voucher: Some(None),
                },
            ))),
            ..Default::default()
        }),
        DeliveryStageError::from_replayed_failure(build_replayed_failure_error_params(
            ReplayedFailureErrorParamsOverrides::default(),
        )),
        DeliveryStageError::from_already_claimed_single_use_output(
            build_already_claimed_single_use_output_error_params(
                AlreadyClaimedSingleUseOutputErrorParamsOverrides::default(),
            ),
        ),
        DeliveryStageError::from_settled_post_effect_member_source(
            build_settled_post_effect_member_error_params(
                Box::new(PrimaryConcreteError { sequence: 1 }),
                SettledPostEffectMemberErrorParamsOverrides::default(),
            ),
        ),
        DeliveryStageError::from_ambiguous_in_flight_member_source(
            build_ambiguous_in_flight_member_error_params(
                Box::new(PrimaryConcreteError { sequence: 2 }),
                AmbiguousInFlightMemberErrorParamsOverrides::default(),
            ),
        ),
    ];

    // Act
    let has_populated = populated_err.has_unconsumed_inputs();
    let observed_forms = populated_err.recovered_input_forms();
    let extracted = populated_err.into_unconsumed_inputs();

    // Assert
    assert!(has_populated);
    assert_eq!(observed_forms, Some(expected_forms));
    assert_eq!(extracted, Some(expected_inputs));
    for err in non_recoverable_errors {
        assert!(!err.has_unconsumed_inputs());
        assert_eq!(err.recovered_input_forms(), None);
        assert_eq!(err.into_unconsumed_inputs(), None);
    }
} // single_use_by_value_recovery_moves_wrappers_exclusively_on_populated_pre_effect_errors

/// Covers: CD-01, CD-02, CD-05, CD-06, CD-08, XA-04, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: DeliveryStageError PartialEq compares disposition, operation_kind, failed_capability, recovery_action, cause arm/refusal detail, and recovered_input_forms, treating opaque MemberSource payloads as equivalent at the outer boundary and distinguishing every single-field change.
/// Arrange: baseline refusal and member-source errors plus single-field variations on disposition, operation_kind, failed_capability, recovery_action, refusal_detail, cause arm, and recovered_input_forms.
/// Act: evaluate equality across matching pairs and every single-field difference.
/// Assert: matching outer errors (including two MemberSource errors with distinct concrete sources) compare equal, while every single-field difference compares unequal.
#[test]
fn outer_equality_compares_outer_fields_and_treats_opaque_member_sources_equivalently() {
    // Arrange
    let base_member = build_delivery_stage_member_error(
        Box::new(PrimaryConcreteError { sequence: 1 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::ValueRefusal),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::ReceiptAcceptance),
            recovery_action: Some(DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry),
            ..Default::default()
        },
    );
    let same_outer_other_source = build_delivery_stage_member_error(
        Box::new(DifferentConcreteError { tag: 9 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::ValueRefusal),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::ReceiptAcceptance),
            recovery_action: Some(DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry),
            ..Default::default()
        },
    );
    let same_outer_refusal =
        build_delivery_stage_error(ReceiptFormRefusalErrorParamsOverrides::default());
    let diff_disposition = build_delivery_stage_member_error(
        Box::new(PrimaryConcreteError { sequence: 1 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::PreEffectFailure),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::ReceiptAcceptance),
            recovery_action: Some(DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry),
            ..Default::default()
        },
    );
    let diff_operation = build_delivery_stage_member_error(
        Box::new(PrimaryConcreteError { sequence: 1 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::ValueRefusal),
            operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::ReceiptAcceptance),
            recovery_action: Some(DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry),
            ..Default::default()
        },
    );
    let diff_capability = build_delivery_stage_member_error(
        Box::new(PrimaryConcreteError { sequence: 1 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::ValueRefusal),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::CredentialKem),
            recovery_action: Some(DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry),
            ..Default::default()
        },
    );
    let diff_recovery = build_delivery_stage_member_error(
        Box::new(PrimaryConcreteError { sequence: 1 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::ValueRefusal),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::ReceiptAcceptance),
            recovery_action: Some(DeliveryStageRecoveryAction::VerifyRecipientKeysAndStatement),
            ..Default::default()
        },
    );
    let diff_forms = build_delivery_stage_member_error(
        Box::new(PrimaryConcreteError { sequence: 1 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::ValueRefusal),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::ReceiptAcceptance),
            recovery_action: Some(DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry),
            unconsumed_inputs: Some(None),
            ..Default::default()
        },
    );
    let diff_refusal_detail = build_delivery_stage_error(ReceiptFormRefusalErrorParamsOverrides {
        expected_slot: Some(DeliveryStageInputSlot::DeliveryStatement),
        ..Default::default()
    });

    // Act
    let same_member_eq = base_member == same_outer_other_source;
    let member_vs_refusal_eq = base_member == same_outer_refusal;
    let diff_checks = [
        base_member == diff_disposition,
        base_member == diff_operation,
        base_member == diff_capability,
        base_member == diff_recovery,
        base_member == diff_forms,
        same_outer_refusal == diff_refusal_detail,
    ];

    // Assert
    assert!(same_member_eq);
    assert!(!member_vs_refusal_eq);
    assert_eq!(diff_checks, [false; 6]);
} // outer_equality_compares_outer_fields_and_treats_opaque_member_sources_equivalently

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, XA-04, BRANCH-ERROR-SECRET-FREE-DISPLAY-AND-DEBUG
/// Contract: Display and Debug on DeliveryStageError emit closed identifier spellings, refusal kinds, form descriptors, and member sources across every refusal and member-source shape without leaking raw secret bytes or suggesting insecure bypasses.
/// Arrange: DeliveryStageError instances covering all seven refusal details and a member source, with one carrying canary secret bytes inside IssuanceSecretProduct.
/// Act: format every error via Display and Debug.
/// Assert: every formatted output contains disposition, operation_kind, failed_capability, and recovery_action spellings, never contains canary secret bytes, and never suggests bypassing verification or scope checks.
#[test]
fn display_and_debug_emit_closed_xa04_metadata_and_zero_secret_bytes() {
    // Arrange
    let canary_ascii = "ERROR_FMT_SECRET_CANARY_BYTES_99";
    let canary_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: canary_ascii.len(),
        }),
        secret_bytes: Some(canary_ascii.as_bytes().to_vec()),
    });
    let secret_inputs =
        build_delivery_stage_recovered_inputs(DeliveryStageRecoveredInputsOverrides {
            issuance_secret: Some(Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
                    view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                        build_boneh_boyen_issuance_secret_material_view(
                            BonehBoyenIssuanceSecretMaterialViewOverrides {
                                master_scalar_alpha: Some(canary_secret),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            ))),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        });
    let errors = [
        build_delivery_stage_error(ReceiptFormRefusalErrorParamsOverrides {
            unconsumed_inputs: Some(Some(secret_inputs)),
            ..Default::default()
        }),
        DeliveryStageError::from_entitlement_scope_grant_refusal(
            build_entitlement_scope_grant_refusal_error_params(
                EntitlementScopeGrantRefusalErrorParamsOverrides::default(),
            ),
        ),
        DeliveryStageError::from_unselected_identifier(build_unselected_identifier_error_params(
            UnselectedIdentifierErrorParamsOverrides::default(),
        )),
        DeliveryStageError::from_replayed_failure(build_replayed_failure_error_params(
            ReplayedFailureErrorParamsOverrides::default(),
        )),
        DeliveryStageError::from_live_lease_conflict(build_live_lease_conflict_error_params(
            LiveLeaseConflictErrorParamsOverrides::default(),
        )),
        DeliveryStageError::from_key_payload_mismatch(build_key_payload_mismatch_error_params(
            KeyPayloadMismatchErrorParamsOverrides::default(),
        )),
        DeliveryStageError::from_already_claimed_single_use_output(
            build_already_claimed_single_use_output_error_params(
                AlreadyClaimedSingleUseOutputErrorParamsOverrides::default(),
            ),
        ),
        build_delivery_stage_member_error(
            Box::new(PrimaryConcreteError { sequence: 77 }),
            PreEffectMemberErrorParamsOverrides::default(),
        ),
    ];

    // Act
    let formatted_pairs: Vec<(String, String)> = errors
        .iter()
        .map(|err| (format!("{err}"), format!("{err:?}")))
        .collect();

    // Assert
    for (err, (display_out, debug_out)) in errors.iter().zip(formatted_pairs.iter()) {
        for rendered in [display_out, debug_out] {
            assert!(!rendered.contains(canary_ascii));
            assert!(!rendered.contains("4552524f525f464d54"));
            assert!(!rendered.contains("4552524F525F464D54"));
            assert!(!rendered.contains("skip_verification"));
            assert!(!rendered.contains("bypass"));
            assert!(rendered.contains(err.disposition().name()));
            assert!(rendered.contains(err.operation_kind().name()));
            assert!(rendered.contains(err.failed_capability().name()));
            assert!(rendered.contains(err.recovery_action().name()));
            if let Some(kind) = err.refusal_kind() {
                assert!(rendered.contains(kind.name()));
            }
        }
        if err.refusal_kind().is_none() {
            assert!(display_out.contains("primary_concrete_error(sequence=77)"));
            assert!(debug_out.contains("PrimaryConcreteError { sequence: 77 }"));
        }
    }
} // display_and_debug_emit_closed_xa04_metadata_and_zero_secret_bytes
