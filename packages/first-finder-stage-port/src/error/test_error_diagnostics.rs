//! Unit tests for opaque member-source recovery, single-use move extraction, outer equality, secret-free `Display`/`Debug`, and [`FirstFinderStageErrorValidationError`] formatting in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderDeclaredSlotKind, FirstFinderStageIdentifier,
};

use super::interface::{
    FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderRefusalDetailKind,
    FirstFinderStageDisposition, FirstFinderStageErrorCause, FirstFinderStageErrorDomain,
    FirstFinderStageErrorValidationError, FirstFinderStageRefusalDetail,
    MAX_RECOVERED_ENCAPSULATED_KEYS, MAX_RECOVERED_PIECE_GROUP_KEYS, MAX_RECOVERED_SIGNED_INTENTS,
};
use super::mock::{
    FirstFinderKeyPayloadMismatchOverrides, FirstFinderReceiptFormMismatchOverrides,
    FirstFinderStageErrorOverrides, FirstFinderStageUnconsumedInputsOverrides,
    build_first_finder_key_payload_mismatch, build_first_finder_receipt_form_mismatch,
    build_first_finder_stage_error, build_first_finder_stage_unconsumed_inputs,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DiagnosticMemberFailure {
    code: u32,
}

impl Display for DiagnosticMemberFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "diagnostic_member_failure(code={})", self.code)
    }
}

impl Error for DiagnosticMemberFailure {}

#[derive(Debug, PartialEq, Eq)]
struct UnrelatedMemberFailure;

impl Display for UnrelatedMemberFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "unrelated_member_failure")
    }
}

impl Error for UnrelatedMemberFailure {}

/// Covers: FF-04, FF-06, FF-07, CR-05, XA-04, BRANCH-ERROR-OPAQUE-MEMBER-SOURCE-RECOVERY, BRANCH-ERROR-SINGLE-USE-MOVE-EXTRACTION, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE
/// Contract: FirstFinderStageError supports typed reference downcasting and Error::source solely on MemberSource, transfers single-use bundles by move via into_unconsumed_inputs, compares outer fields (excluding opaque internals and secret bytes) in PartialEq, and renders secret-free XA-04 Display/Debug diagnostics across MemberSource and all six FirstFinderStageRefusalDetail variants.
/// Arrange: two MemberSource errors with distinct opaque payloads and secret bytes but matching outer fields + form summary, single-field derangements isolating disposition, phase, failed_capability, recovery_action, MemberSource vs RefusalDetail, differing RefusalDetail values, and differing unconsumed_inputs_summary (None and different slot summary), plus errors covering all six FirstFinderStageRefusalDetail variants.
/// Act: evaluate outer equality against matching and single-field-deranged errors, inspect member_source, Error::source, downcast_member_source_ref (matching and mismatched types), Display and Debug across MemberSource and all six RefusalDetail variants, unconsumed_inputs_summary, and into_unconsumed_inputs.
/// Assert: MemberSource errors compare equal on outer fields while downcasting to distinct concrete codes, every single-field outer-equality derangement compares unequal (disposition, phase, failed_capability, recovery_action, MemberSource vs RefusalDetail, differing RefusalDetail, and missing/different unconsumed_inputs_summary), RefusalDetail returns None from member_source/source/downcast, Display/Debug include canonical metadata and safe guidance while omitting the raw secret marker across MemberSource and all six FirstFinderStageRefusalDetail variants, and into_unconsumed_inputs transfers exact single-use ownership.
#[test]
fn error_opaque_source_recovery_move_extraction_equality_and_secret_free_diagnostics() {
    // Arrange
    let secret_marker = b"TOP_SECRET_CIPHER_IV_MARKER_7711";
    let secret_form = SecretFormDescriptor::CipherState {
        declared_byte_length: secret_marker.len(),
    };
    let iv_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let receipt_mismatch = build_first_finder_receipt_form_mismatch(
        FirstFinderReceiptFormMismatchOverrides::default(),
    );
    let key_mismatch =
        build_first_finder_key_payload_mismatch(FirstFinderKeyPayloadMismatchOverrides::default());

    let member_err_a = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
        failed_capability: Some(FirstFinderFailedCapability::UpstreamIngest),
        recovery_action: Some(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest),
        cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
            DiagnosticMemberFailure { code: 1 },
        ))),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secret_marker.to_vec()),
                            },
                        ))),
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
    });
    let member_err_b = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
        failed_capability: Some(FirstFinderFailedCapability::UpstreamIngest),
        recovery_action: Some(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest),
        cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
            DiagnosticMemberFailure { code: 2 },
        ))),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: None,
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
    });
    let expected_moved_bundle =
        build_first_finder_stage_unconsumed_inputs(FirstFinderStageUnconsumedInputsOverrides {
            deployment_id_allocation: Some(None),
            payload_cipher_iv: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(iv_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(secret_marker.to_vec()),
                        },
                    ))),
                },
            ))),
            ..FirstFinderStageUnconsumedInputsOverrides::default()
        });

    let diff_disposition = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::ValueRefusal),
        phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
        failed_capability: Some(FirstFinderFailedCapability::UpstreamIngest),
        recovery_action: Some(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest),
        cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
            DiagnosticMemberFailure { code: 1 },
        ))),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: None,
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
    });
    let diff_phase = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        phase: Some(FirstFinderBootstrapPhase::ForegroundCasServe),
        failed_capability: Some(FirstFinderFailedCapability::UpstreamIngest),
        recovery_action: Some(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest),
        cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
            DiagnosticMemberFailure { code: 1 },
        ))),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: None,
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
    });
    let diff_failed_capability = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
        failed_capability: Some(FirstFinderFailedCapability::StageAdmission),
        recovery_action: Some(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest),
        cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
            DiagnosticMemberFailure { code: 1 },
        ))),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: None,
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
    });
    let diff_recovery_action = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
        failed_capability: Some(FirstFinderFailedCapability::UpstreamIngest),
        recovery_action: Some(FirstFinderRecoveryAction::RetryWithFreshInputs),
        cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
            DiagnosticMemberFailure { code: 1 },
        ))),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: None,
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
    });
    let diff_cause_kind_refusal = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
        failed_capability: Some(FirstFinderFailedCapability::UpstreamIngest),
        recovery_action: Some(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest),
        cause: Some(FirstFinderStageErrorCause::RefusalDetail(
            FirstFinderStageRefusalDetail::LiveLeaseConflict {
                idempotency_key: key,
                active_fencing_token: FencingToken::initial(),
            },
        )),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: None,
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
    });
    let diff_unconsumed_none = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
        failed_capability: Some(FirstFinderFailedCapability::UpstreamIngest),
        recovery_action: Some(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest),
        cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
            DiagnosticMemberFailure { code: 1 },
        ))),
        unconsumed_inputs: Some(None),
    });
    let diff_unconsumed_summary = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
        failed_capability: Some(FirstFinderFailedCapability::UpstreamIngest),
        recovery_action: Some(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest),
        cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
            DiagnosticMemberFailure { code: 1 },
        ))),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides::default(),
        ))),
    });

    let refusal_unselected =
        build_first_finder_stage_error(FirstFinderStageErrorOverrides::default());
    let refusal_receipt = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        cause: Some(FirstFinderStageErrorCause::RefusalDetail(
            FirstFinderStageRefusalDetail::ReceiptFormRefusal(Box::new(receipt_mismatch)),
        )),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secret_marker.to_vec()),
                            },
                        ))),
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
        ..FirstFinderStageErrorOverrides::default()
    });
    let refusal_key_mismatch = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        cause: Some(FirstFinderStageErrorCause::RefusalDetail(
            FirstFinderStageRefusalDetail::KeyPayloadMismatch(Box::new(key_mismatch)),
        )),
        ..FirstFinderStageErrorOverrides::default()
    });
    let refusal_live_lease = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
        cause: Some(FirstFinderStageErrorCause::RefusalDetail(
            FirstFinderStageRefusalDetail::LiveLeaseConflict {
                idempotency_key: key,
                active_fencing_token: FencingToken::initial(),
            },
        )),
        unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides {
                deployment_id_allocation: Some(None),
                payload_cipher_iv: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(iv_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secret_marker.to_vec()),
                            },
                        ))),
                    },
                ))),
                ..FirstFinderStageUnconsumedInputsOverrides::default()
            },
        ))),
        ..FirstFinderStageErrorOverrides::default()
    });
    let refusal_replayed = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        disposition: Some(FirstFinderStageDisposition::SettledPostEffectFailure),
        cause: Some(FirstFinderStageErrorCause::RefusalDetail(
            FirstFinderStageRefusalDetail::ReplayedFailure { outcome },
        )),
        ..FirstFinderStageErrorOverrides::default()
    });
    let refusal_claimed = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        cause: Some(FirstFinderStageErrorCause::RefusalDetail(
            FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput {
                idempotency_key: key,
                output_slot_index: 3,
            },
        )),
        ..FirstFinderStageErrorOverrides::default()
    });
    let refusal_unselected_same = build_first_finder_stage_error(FirstFinderStageErrorOverrides {
        cause: Some(FirstFinderStageErrorCause::RefusalDetail(
            FirstFinderStageRefusalDetail::UnselectedIdentifier {
                identifier: FirstFinderStageIdentifier::Bootstrap,
            },
        )),
        ..FirstFinderStageErrorOverrides::default()
    });

    // Act
    let outer_eq_member = member_err_a == member_err_b;
    let outer_eq_refusal = refusal_unselected == refusal_unselected_same;
    let ne_disposition = member_err_a != diff_disposition;
    let ne_phase = member_err_a != diff_phase;
    let ne_failed_capability = member_err_a != diff_failed_capability;
    let ne_recovery_action = member_err_a != diff_recovery_action;
    let ne_cause_kind = member_err_a != diff_cause_kind_refusal;
    let ne_refusal_detail = refusal_unselected != refusal_key_mismatch;
    let ne_unconsumed_none = member_err_a != diff_unconsumed_none;
    let ne_unconsumed_summary = member_err_a != diff_unconsumed_summary;

    let display_member = format!("{member_err_a}");
    let debug_member = format!("{member_err_a:?}");
    let debug_refusal = format!("{refusal_unselected:?}");
    let refusal_displays = [
        (format!("{refusal_receipt}"), "receipt_form_refusal("),
        (
            format!("{refusal_unselected}"),
            "unselected_identifier(identifier=bootstrap)",
        ),
        (format!("{refusal_replayed}"), "replayed_failure("),
        (format!("{refusal_live_lease}"), "live_lease_conflict("),
        (format!("{refusal_key_mismatch}"), "key_payload_mismatch("),
        (
            format!("{refusal_claimed}"),
            "already_claimed_single_use_output(",
        ),
    ];
    let summary_before_move = member_err_a.unconsumed_inputs_summary();
    let downcast_a = member_err_a
        .downcast_member_source_ref::<DiagnosticMemberFailure>()
        .copied();
    let downcast_wrong_is_none = member_err_a
        .downcast_member_source_ref::<UnrelatedMemberFailure>()
        .is_none();
    let downcast_b = member_err_b
        .downcast_member_source_ref::<DiagnosticMemberFailure>()
        .copied();
    let has_source_member =
        member_err_a.member_source().is_some() && member_err_a.source().is_some();
    let has_source_refusal = refusal_unselected.member_source().is_none()
        && refusal_unselected.source().is_none()
        && refusal_unselected
            .downcast_member_source_ref::<DiagnosticMemberFailure>()
            .is_none();
    let extracted_member = member_err_a.into_unconsumed_inputs();
    let extracted_refusal = refusal_unselected.into_unconsumed_inputs();

    // Assert
    assert!(outer_eq_member);
    assert!(outer_eq_refusal);
    assert!(ne_disposition);
    assert!(ne_phase);
    assert!(ne_failed_capability);
    assert!(ne_recovery_action);
    assert!(ne_cause_kind);
    assert!(ne_refusal_detail);
    assert!(ne_unconsumed_none);
    assert!(ne_unconsumed_summary);
    assert!(has_source_member);
    assert!(has_source_refusal);
    assert_eq!(downcast_a, Some(DiagnosticMemberFailure { code: 1 }));
    assert_eq!(downcast_b, Some(DiagnosticMemberFailure { code: 2 }));
    assert!(downcast_wrong_is_none);
    assert!(display_member.contains("pre_effect_failure"));
    assert!(display_member.contains("kem_setup_and_encryption"));
    assert!(display_member.contains("upstream_ingest"));
    assert!(display_member.contains("verify_upstream_and_retry_ingest"));
    assert!(
        display_member
            .contains(FirstFinderRecoveryAction::VerifyUpstreamAndRetryIngest.guidance_message())
    );
    assert!(!display_member.contains("TOP_SECRET_CIPHER_IV_MARKER_7711"));
    assert!(!debug_member.contains("TOP_SECRET_CIPHER_IV_MARKER_7711"));
    assert!(debug_refusal.contains("UnselectedIdentifier"));
    for (rendered, expected_fragment) in refusal_displays {
        assert!(
            rendered.contains(expected_fragment),
            "missing '{expected_fragment}' in '{rendered}'"
        );
        assert!(!rendered.contains("TOP_SECRET_CIPHER_IV_MARKER_7711"));
    }
    assert_eq!(
        summary_before_move.as_ref().map(|s| s.total_count()),
        Some(1)
    );
    let moved_bundle = extracted_member.expect("member error carried unconsumed bundle");
    assert_eq!(moved_bundle, expected_moved_bundle);
    assert!(extracted_refusal.is_none());
} // error_opaque_source_recovery_move_extraction_equality_and_secret_free_diagnostics

/// Covers: XA-04, BRANCH-VALIDATION-ERROR-DISPLAY-SECRET-FREE
/// Contract: Every FirstFinderStageErrorValidationError variant renders deterministic non-empty secret-free Display text naming canonical spellings, slot kinds, and integer ceilings.
/// Arrange: one representative instance of all fourteen FirstFinderStageErrorValidationError variants.
/// Act: format every variant via std::fmt::Display and inspect std::error::Error::source.
/// Assert: every Display output is non-empty, contains its expected canonical domain/variant metadata, and Error::source returns None.
#[test]
fn validation_error_display_renders_all_fourteen_variants_secret_free() {
    // Arrange
    let receipt_mismatch = build_first_finder_receipt_form_mismatch(
        FirstFinderReceiptFormMismatchOverrides::default(),
    );
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let variants = [
        (
            FirstFinderStageErrorValidationError::UnknownIdentifierName {
                domain: FirstFinderStageErrorDomain::Disposition,
                unrecognized_name: "bad_spelling".to_owned(),
            },
            "disposition",
        ),
        (
            FirstFinderStageErrorValidationError::UnknownWireCode {
                domain: FirstFinderStageErrorDomain::RecoveryAction,
                wire_code: 0_u8,
            },
            "recovery_action",
        ),
        (
            FirstFinderStageErrorValidationError::EmptyUnconsumedInputsBundle,
            "unconsumed",
        ),
        (
            FirstFinderStageErrorValidationError::EmptyRecoveredPieceGroupKeys,
            "piece_group_keys",
        ),
        (
            FirstFinderStageErrorValidationError::EmptyRecoveredEncapsulatedKeys,
            "encapsulated_keys",
        ),
        (
            FirstFinderStageErrorValidationError::EmptyRecoveredSignedIntents,
            "signed_intents",
        ),
        (
            FirstFinderStageErrorValidationError::RecoveredPieceGroupKeyCountExceedsMaximum {
                actual_count: MAX_RECOVERED_PIECE_GROUP_KEYS.saturating_add(1),
                max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
            },
            "1025",
        ),
        (
            FirstFinderStageErrorValidationError::RecoveredEncapsulatedKeyCountExceedsMaximum {
                actual_count: MAX_RECOVERED_ENCAPSULATED_KEYS.saturating_add(1),
                max_count: MAX_RECOVERED_ENCAPSULATED_KEYS,
            },
            "1025",
        ),
        (
            FirstFinderStageErrorValidationError::RecoveredSignedIntentCountExceedsMaximum {
                actual_count: MAX_RECOVERED_SIGNED_INTENTS.saturating_add(1),
                max_count: MAX_RECOVERED_SIGNED_INTENTS,
            },
            "17",
        ),
        (
            FirstFinderStageErrorValidationError::IncompatibleRefusalDetailDisposition {
                disposition: FirstFinderStageDisposition::PreEffectFailure,
                detail_kind: FirstFinderRefusalDetailKind::ReceiptFormRefusal,
            },
            "receipt_form_refusal",
        ),
        (
            FirstFinderStageErrorValidationError::IdenticalReceiptFormExpectedAndActual {
                slot_kind: FirstFinderDeclaredSlotKind::ForegroundIngest,
                form: Box::new(receipt_mismatch.expected_form()),
            },
            "foreground_ingest",
        ),
        (
            FirstFinderStageErrorValidationError::IdenticalKeyPayloadMismatchFingerprints {
                idempotency_key: Box::new(key),
            },
            "stage_execution",
        ),
        (
            FirstFinderStageErrorValidationError::UnconsumedInputsDisallowedForDisposition {
                disposition: FirstFinderStageDisposition::SettledPostEffectFailure,
            },
            "settled_post_effect_failure",
        ),
        (
            FirstFinderStageErrorValidationError::UnconsumedInputsDisallowedForRefusalDetail {
                detail_kind: FirstFinderRefusalDetailKind::ReplayedFailure,
            },
            "replayed_failure",
        ),
    ];

    // Act
    let rendered_cases: Vec<(String, bool, &str)> = variants
        .into_iter()
        .map(|(err, expected_fragment)| {
            let rendered = format!("{err}");
            let source_is_none = err.source().is_none();
            (rendered, source_is_none, expected_fragment)
        })
        .collect();

    // Assert
    for (rendered, source_is_none, expected_fragment) in rendered_cases {
        assert!(!rendered.is_empty());
        assert!(
            rendered.contains(expected_fragment),
            "missing '{expected_fragment}' in '{rendered}'"
        );
        assert!(source_is_none);
    }
} // validation_error_display_renders_all_fourteen_variants_secret_free
