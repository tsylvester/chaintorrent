//! Unit tests for [`super::SignatureError`] secret-free `Debug` and `Display` formatting and [`super::SignatureErrorValidationReason`] / [`super::SignatureErrorBuildError`] diagnostics, equality, and recovery (`CR-03@v2`).

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureIdentifier, SignatureInputSlot, SignatureOperationKind,
    SignatureSignInputSlot, SignatureVerifyInputSlot, SigningKeyConstructorParamsOverrides,
    SigningKeyFormDescriptor, SigningKeyViewOverrides, build_signing_key_view,
    build_single_use_signing_material,
};

use super::{
    SignatureDisposition, SignatureErrorBuildErrorOverrides, SignatureErrorCause,
    SignatureErrorClassification, SignatureErrorConstructorParamsOverrides, SignatureErrorDomain,
    SignatureErrorParamsOverrides, SignatureErrorValidationReason, SignaturePreEffectDisposition,
    SignatureRecoverableSignCause, SignatureRefusalDetail, SignatureRefusalKind,
    SignatureSignCause, SignatureVerifyCause, build_signature_error,
    build_signature_error_build_error, build_signature_error_params,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlphaConcreteError(u32);

impl Display for AlphaConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alpha concrete error {}", self.0)
    }
}

impl Error for AlphaConcreteError {}

/// Covers: CR-03@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE@v2
/// Contract: SignatureError Debug and Display (plus Debug on SignatureRecoverableSignCause, SignatureSignCause, SignatureVerifyCause, SignatureErrorClassification, and SignatureErrorParams) render canonical .name() spellings and form-descriptor-only signing material without emitting raw secret bytes.
/// Arrange: ReceiptFormRefusal SignatureError and typed SignatureErrorParams/cause sums carrying a 32-byte ASCII secret canary ("CANARY_RAW_SIGNING_SECRET_BYTES!"), plus SignatureError instances covering UnselectedIdentifier, ReplayedFailure (with ObservedSettlementOutcome), LiveLeaseConflict, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput, and MemberSource.
/// Act: format SignatureError with Debug and Display and format SignatureRecoverableSignCause, SignatureSignCause, SignatureVerifyCause, SignatureErrorClassification, and SignatureErrorParams with Debug.
/// Assert: formatted outputs carry canonical snake-case identifier and form-descriptor spellings plus recovery actions and never contain the raw secret canary or its decimal byte sequence.
#[test]
fn signature_error_debug_and_display_emit_identifier_spellings_and_zero_secret_bytes() {
    // Arrange
    let secret_canary = b"CANARY_RAW_SIGNING_SECRET_BYTES!";
    let canary_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
        }),
        secret_bytes: Some(secret_canary.to_vec()),
    });
    let canary_view = build_signing_key_view(SigningKeyViewOverrides {
        signing_key_material: Some(canary_wrapper),
        ..SigningKeyViewOverrides::default()
    });
    let receipt_with_secret = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::PreEffectFailure),
        member_identifier: Some(SignatureIdentifier::MlDsa87),
        operation: Some(SignatureOperationKind::Sign),
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::SigningKey,
            },
        )),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                view: Some(canary_view.clone()),
            },
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let typed_recoverable_cause = SignatureRecoverableSignCause::ReceiptFormRefusal {
        expected_slot: SignatureSignInputSlot::SigningKey,
    };
    let typed_sign_cause = SignatureSignCause::ReplayedFailure {
        outcome: observed_outcome.clone(),
    };
    let typed_verify_cause = SignatureVerifyCause::ReceiptFormRefusal {
        expected_slot: SignatureVerifyInputSlot::VerifyingKey,
    };
    let typed_classification = SignatureErrorClassification::SignPreEffect {
        disposition: SignaturePreEffectDisposition::PreEffectFailure,
        cause: SignatureRecoverableSignCause::KeyPayloadMismatch,
        unconsumed_signing_material: Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                view: Some(canary_view.clone()),
            },
        )),
    };
    let typed_params = build_signature_error_params(SignatureErrorParamsOverrides {
        classification: Some(SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::ValueRefusal,
            cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                expected_slot: SignatureSignInputSlot::SigningKey,
            },
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                    view: Some(canary_view),
                },
            )),
        }),
        ..SignatureErrorParamsOverrides::default()
    });
    let other_causes = [
        (
            "unselected_identifier",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                member_identifier: Some(SignatureIdentifier::Ed25519),
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::UnselectedIdentifier {
                        identifier: SignatureIdentifier::Ed25519,
                    },
                )),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
            "correct_wiring_or_plan_selection",
        ),
        (
            "replayed_failure",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::ReplayedFailure {
                        outcome: observed_outcome,
                    },
                )),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
            "inspect_settled_outcome_without_replay",
        ),
        (
            "live_lease_conflict",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                stage_idempotency_key: Some(None),
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::LiveLeaseConflict,
                )),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
            "await_or_reconcile_in_flight_lease",
        ),
        (
            "key_payload_mismatch",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                disposition: Some(SignatureDisposition::ValueRefusal),
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::KeyPayloadMismatch,
                )),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
            "reject_input_and_inspect_cause",
        ),
        (
            "already_claimed_single_use_output",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                disposition: Some(SignatureDisposition::PreEffectFailure),
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
                )),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
            "inspect_settled_outcome_without_replay",
        ),
        (
            "member_source",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                cause: Some(SignatureErrorCause::MemberSource(Box::new(
                    AlphaConcreteError(404),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
            "reject_input_and_inspect_cause",
        ),
    ];

    // Act
    let secret_debug = format!("{receipt_with_secret:?}");
    let secret_display = format!("{receipt_with_secret}");
    let typed_debugs = [
        format!("{typed_recoverable_cause:?}"),
        format!("{typed_sign_cause:?}"),
        format!("{typed_verify_cause:?}"),
        format!("{typed_classification:?}"),
        format!("{typed_params:?}"),
    ];
    let formatted_other_causes =
        other_causes
            .each_ref()
            .map(|(expected_cause_token, err, expected_recovery)| {
                (
                    *expected_cause_token,
                    *expected_recovery,
                    format!("{err:?}"),
                    format!("{err}"),
                )
            });

    // Assert
    for rendered in [&secret_debug, &secret_display] {
        assert!(rendered.contains("pre_effect_failure"), "{rendered}");
        assert!(rendered.contains("ml_dsa_87"), "{rendered}");
        assert!(rendered.contains("sign"), "{rendered}");
        assert!(rendered.contains("receipt_form_refusal"), "{rendered}");
        assert!(rendered.contains("signing_key"), "{rendered}");
        assert!(rendered.contains("ml_dsa_87_pq_anchor_seed"), "{rendered}");
        assert!(
            rendered.contains("retry_before_effect_with_recovered_input"),
            "{rendered}"
        );
        assert!(!rendered.contains("CANARY_RAW_SIGNING_SECRET_BYTES!"));
        assert!(!rendered.contains("67, 65, 78, 65, 82, 89"));
    }
    for typed_rendered in &typed_debugs {
        assert!(!typed_rendered.contains("CANARY_RAW_SIGNING_SECRET_BYTES!"));
        assert!(!typed_rendered.contains("67, 65, 78, 65, 82, 89"));
    }
    for (expected_cause_token, expected_recovery, dbg_out, disp_out) in formatted_other_causes {
        assert!(dbg_out.contains(expected_cause_token), "{dbg_out}");
        assert!(dbg_out.contains(expected_recovery), "{dbg_out}");
        assert!(disp_out.contains(expected_cause_token), "{disp_out}");
        assert!(disp_out.contains(expected_recovery), "{disp_out}");
        if expected_cause_token == "replayed_failure" {
            assert!(dbg_out.contains("no_effect_observed"), "{dbg_out}");
            assert!(disp_out.contains("no_effect_observed"), "{disp_out}");
        }
    }
} // signature_error_debug_and_display_emit_identifier_spellings_and_zero_secret_bytes

/// Covers: CR-03@v2, BRANCH-BUILD-ERROR-INSPECT-RECOVER-AND-FORMAT@v2
/// Contract: SignatureErrorValidationReason formats every one of its seven variants from closed .name() spellings, and SignatureErrorBuildError exposes reason(), has_unconsumed_signing_material(), unconsumed_signing_key_form(), Error::source(), secret-free Debug/Display, constant-time equality, and move recovery via into_unconsumed_signing_material().
/// Arrange: all seven SignatureErrorValidationReason variants and SignatureErrorBuildError instances carrying canary-secret Some(SingleUseSigningMaterial) as well as None.
/// Act: format all seven validation reasons, inspect/compare/format SignatureErrorBuildError values, and recover unconsumed signing material by move.
/// Assert: every validation reason Display contains its canonical .name() tokens, reason(), has_unconsumed_signing_material(), and unconsumed_signing_key_form() match present and absent states, Error::source() downcasts to &SignatureErrorValidationReason, equality matches identical reasons/material and rejects distinct reasons or material, Debug/Display render the signing-key form spelling and omit secret canary bytes, and into_unconsumed_signing_material recovers exact SingleUseSigningMaterial when present and None when absent.
#[test]
fn validation_reason_and_build_error_format_secret_free_and_recover_signing_material() {
    // Arrange
    let reasons = [
        (
            SignatureErrorValidationReason::UnknownIdentifierName {
                domain: SignatureErrorDomain::RefusalKind,
                unrecognized_name: "bogus_kind".to_owned(),
            },
            "refusal_kind",
        ),
        (
            SignatureErrorValidationReason::UnknownU8WireCode {
                domain: SignatureErrorDomain::FailureDisposition,
                wire_code: 99_u8,
            },
            "failure_disposition",
        ),
        (
            SignatureErrorValidationReason::UnselectedIdentifierMismatch {
                member_identifier: SignatureIdentifier::MlDsa87,
                refusal_identifier: SignatureIdentifier::P256,
            },
            "p256",
        ),
        (
            SignatureErrorValidationReason::SlotDisallowedForOperation {
                operation: SignatureOperationKind::Verify,
                expected_slot: SignatureInputSlot::SigningKey,
            },
            "signing_key",
        ),
        (
            SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial,
            "verify",
        ),
        (
            SignatureErrorValidationReason::DispositionForbidsSingleUseRecovery {
                disposition: SignatureDisposition::AmbiguousInFlightFailure,
            },
            "ambiguous_in_flight_failure",
        ),
        (
            SignatureErrorValidationReason::RefusalKindForbidsSingleUseRecovery {
                refusal_kind: SignatureRefusalKind::AlreadyClaimedSingleUseOutput,
            },
            "already_claimed_single_use_output",
        ),
    ];
    let canary_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
        }),
        secret_bytes: Some(b"BUILD_ERROR_SECRET_CANARY_BYTES!".to_vec()),
    });
    let canary_view = build_signing_key_view(SigningKeyViewOverrides {
        signing_key_material: Some(canary_secret),
        ..SigningKeyViewOverrides::default()
    });
    let build_err_with_material =
        build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
            reason: Some(SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
                    view: Some(canary_view.clone()),
                },
            ))),
        });
    let identical_build_err =
        build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
            reason: Some(SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
                    view: Some(canary_view.clone()),
                },
            ))),
        });
    let build_err_without_material =
        build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
            reason: Some(SignatureErrorValidationReason::SlotDisallowedForOperation {
                operation: SignatureOperationKind::Verify,
                expected_slot: SignatureInputSlot::SigningKey,
            }),
            unconsumed_signing_material: Some(None),
        });
    let distinct_reason_only_build_err =
        build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
            reason: Some(SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial),
            unconsumed_signing_material: Some(None),
        });
    let distinct_secret_bytes_build_err =
        build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
            reason: Some(SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            ))),
        });
    let expected_recovered =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(canary_view),
        });

    // Act
    let formatted_reasons = reasons
        .each_ref()
        .map(|(reason, expected_token)| (reason.to_string(), *expected_token));
    let dbg_text = format!("{build_err_with_material:?}");
    let disp_text = format!("{build_err_with_material}");
    let source_downcast = build_err_with_material
        .source()
        .and_then(<dyn Error + 'static>::downcast_ref::<SignatureErrorValidationReason>);

    // Assert
    for (text, expected_token) in formatted_reasons {
        assert!(text.contains(expected_token), "{text}");
    }
    assert_eq!(
        build_err_with_material.reason(),
        &SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial
    );
    assert!(build_err_with_material.has_unconsumed_signing_material());
    assert_eq!(
        build_err_with_material.unconsumed_signing_key_form(),
        Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed)
    );
    assert_eq!(
        source_downcast,
        Some(&SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial)
    );
    assert_eq!(build_err_with_material, identical_build_err);
    assert_ne!(distinct_reason_only_build_err, build_err_without_material);
    assert_ne!(build_err_with_material, distinct_reason_only_build_err);
    assert_ne!(build_err_with_material, distinct_secret_bytes_build_err);
    assert!(!build_err_without_material.has_unconsumed_signing_material());
    assert_eq!(
        build_err_without_material.unconsumed_signing_key_form(),
        None
    );
    assert!(dbg_text.contains("ml_dsa_87_identity_seed"));
    assert!(disp_text.contains("ml_dsa_87_identity_seed"));
    assert!(!dbg_text.contains("BUILD_ERROR_SECRET_CANARY_BYTES!"));
    assert!(!dbg_text.contains("66, 85, 73, 76, 68"));
    assert!(!disp_text.contains("BUILD_ERROR_SECRET_CANARY_BYTES!"));
    assert!(!disp_text.contains("66, 85, 73, 76, 68"));
    assert_eq!(
        build_err_with_material.into_unconsumed_signing_material(),
        Some(expected_recovered)
    );
    assert_eq!(
        build_err_without_material.into_unconsumed_signing_material(),
        None
    );
} // validation_reason_and_build_error_format_secret_free_and_recover_signing_material
