//! Unit tests for narrowed pre-effect and protocol-refusal subsets and infallible family-refusal `KdfError` constructors.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;

use crate::declaration::{KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfOperationMode};

use super::{
    KdfDisposition, KdfError, KdfErrorCause, KdfErrorConstructorParamsOverrides,
    KdfPreEffectDisposition, KdfPreEffectProtocolRefusalKind,
    KdfPreEffectProtocolRefusalParamsOverrides, KdfReceiptFormMismatch,
    KdfReceiptFormRefusalErrorParamsOverrides, KdfRefusalDetail, KdfRefusalKind,
    KdfReplayedFailureErrorParamsOverrides, KdfUnconsumedInputs, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, KdfUnselectedIdentifierErrorParamsOverrides, build_kdf_error,
    build_kdf_pre_effect_protocol_refusal_params, build_kdf_receipt_form_refusal_error_params,
    build_kdf_replayed_failure_error_params, build_kdf_unconsumed_inputs,
    build_kdf_unselected_identifier_error_params,
};

/// Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-INFALLIBLE-UNSELECTED-IDENTIFIER
/// Contract: KdfError::unselected_identifier maps KdfPreEffectDisposition::ALL (strictly ascending under Ord with canonical snake-case spellings), fixes member() to None, projects suite_kdf_identifier and sidecar_wrap_suite from identifier, formats KdfUnselectedIdentifierErrorParams Debug without secret bytes, and recovers single-use inputs by move.
/// Arrange: KdfPreEffectDisposition::ALL, KdfUnselectedIdentifierErrorParams across ValueRefusal (with sentinel single-use secret bytes) and PreEffectFailure (with empty unconsumed_inputs), and matching expected KdfError values.
/// Act: evaluate KdfPreEffectDisposition::ALL ordering, spellings, and to_disposition(), format params Debug, invoke KdfError::unselected_identifier, assert whole outer equality, and extract unconsumed_inputs via into_unconsumed_inputs and into_parts.
/// Assert: KdfPreEffectDisposition::ALL is strictly ascending with distinct spellings, Debug omits sentinel secret bytes, both KdfError values match whole expected errors with member() == None and projected suite identifiers, and single-use inputs are recovered intact by move.
#[test]
fn kdf_error_unselected_identifier_enforces_memberless_pre_effect_refusal_and_recovers_inputs() {
    // Arrange
    let sentinel = b"UNSELECTED_PARAM_SECRET_32_BYTES";
    let expected_sentinel_inputs = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(sentinel.to_vec()),
                        ..SecretWrapperConstructorParamsOverrides::default()
                    },
                ))),
                ..SingleUseWrapperConstructorParamsOverrides::default()
            }),
        ))),
        ..KdfUnconsumedInputsOverrides::default()
    });
    let value_refusal_params =
        build_kdf_unselected_identifier_error_params(KdfUnselectedIdentifierErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::ValueRefusal),
            identifier: Some(KdfIdentifier::Blake3Keyed),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(sentinel.to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        ))),
                        ..SingleUseWrapperConstructorParamsOverrides::default()
                    }),
                ))),
                ..KdfUnconsumedInputsOverrides::default()
            })),
            ..KdfUnselectedIdentifierErrorParamsOverrides::default()
        });
    let pre_effect_params =
        build_kdf_unselected_identifier_error_params(KdfUnselectedIdentifierErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::PreEffectFailure),
            identifier: Some(KdfIdentifier::Kmac256),
            domain_profile: Some(None),
            stage_key: Some(None),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        });
    let expected_value_refusal_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        member: Some(None),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::UnselectedIdentifier {
                identifier: KdfIdentifier::Blake3Keyed,
            },
        )),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(sentinel.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    ))),
                    ..SingleUseWrapperConstructorParamsOverrides::default()
                }),
            ))),
            ..KdfUnconsumedInputsOverrides::default()
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let expected_pre_effect_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        member: Some(None),
        domain_profile: Some(None),
        stage_key: Some(None),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::UnselectedIdentifier {
                identifier: KdfIdentifier::Kmac256,
            },
        )),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });

    // Act
    let ordered_pre_effect: Vec<KdfPreEffectDisposition> = KdfPreEffectDisposition::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let pre_effect_table = KdfPreEffectDisposition::ALL.map(|d| (d, d.name(), d.to_disposition()));
    let params_debug = format!("{value_refusal_params:?}");
    let value_refusal_err = KdfError::unselected_identifier(value_refusal_params);
    let pre_effect_err = KdfError::unselected_identifier(pre_effect_params);

    // Assert
    assert_eq!(ordered_pre_effect.as_slice(), &KdfPreEffectDisposition::ALL);
    assert!(KdfPreEffectDisposition::ALL[0] < KdfPreEffectDisposition::ALL[1]);
    assert_eq!(
        pre_effect_table,
        [
            (
                KdfPreEffectDisposition::ValueRefusal,
                "value_refusal",
                KdfDisposition::ValueRefusal,
            ),
            (
                KdfPreEffectDisposition::PreEffectFailure,
                "pre_effect_failure",
                KdfDisposition::PreEffectFailure,
            ),
        ]
    );
    assert!(!params_debug.contains("UNSELECTED_PARAM_SECRET"));
    assert_eq!(value_refusal_err, expected_value_refusal_err);
    assert_eq!(value_refusal_err.member(), None);
    assert_eq!(
        value_refusal_err.suite_kdf_identifier(),
        Some(SuiteKdfIdentifier::Blake3Keyed)
    );
    assert_eq!(
        value_refusal_err.sidecar_wrap_suite(),
        Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical)
    );
    assert_eq!(
        value_refusal_err.refusal_kind(),
        Some(KdfRefusalKind::UnselectedIdentifier)
    );
    assert_eq!(
        value_refusal_err.into_unconsumed_inputs(),
        expected_sentinel_inputs
    );

    assert_eq!(pre_effect_err, expected_pre_effect_err);
    assert_eq!(
        pre_effect_err.suite_kdf_identifier(),
        Some(SuiteKdfIdentifier::Kmac256)
    );
    let parts = pre_effect_err.into_parts();
    assert_eq!(parts.member, None);
    assert!(parts.unconsumed_inputs.is_empty());
} // kdf_error_unselected_identifier_enforces_memberless_pre_effect_refusal_and_recovers_inputs

/// Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-INFALLIBLE-PRE-EFFECT-FAMILY-REFUSAL
/// Contract: KdfError::receipt_form_refusal and KdfError::pre_effect_protocol_refusal map KdfPreEffectDisposition::ALL and KdfPreEffectProtocolRefusalKind::ALL (ordered strictly ascending under Ord with distinct name() spellings) onto pre-effect FamilyRefusal KdfError values with optional member attribution, form-descriptor-only Debug, and lossless move-only single-use recovery.
/// Arrange: KdfReceiptFormRefusalErrorParams (ValueRefusal, member: None, sentinel single-use secret bytes) and KdfPreEffectProtocolRefusalParams across all three KdfPreEffectProtocolRefusalKind::ALL variants (spanning ValueRefusal and PreEffectFailure, member Some and None, and non-empty vs empty unconsumed_inputs).
/// Act: evaluate KdfPreEffectProtocolRefusalKind::ALL ordering and projections, format parameter Debug strings, construct errors via receipt_form_refusal and pre_effect_protocol_refusal, assert whole outer equality, and recover single-use inputs by move.
/// Assert: KdfPreEffectProtocolRefusalKind::ALL is strictly ascending with distinct canonical spellings, parameter Debug strings omit sentinel secret bytes, all constructed KdfError values equal whole expected errors, and unconsumed inputs are recovered intact.
#[test]
fn kdf_error_infallible_pre_effect_family_refusals_preserve_context_and_single_use_inputs() {
    // Arrange
    let receipt_sentinel = b"RECEIPT_REFUSAL_SECRET_32_BYTES!";
    let protocol_sentinel = b"PROTOCOL_REFUSAL_SECRET_32BYTES!";
    let expected_receipt_inputs = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(receipt_sentinel.to_vec()),
                        ..SecretWrapperConstructorParamsOverrides::default()
                    },
                ))),
                ..SingleUseWrapperConstructorParamsOverrides::default()
            }),
        ))),
        ..KdfUnconsumedInputsOverrides::default()
    });
    let expected_protocol_inputs = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(protocol_sentinel.to_vec()),
                        ..SecretWrapperConstructorParamsOverrides::default()
                    },
                ))),
                ..SingleUseWrapperConstructorParamsOverrides::default()
            }),
        ))),
        ..KdfUnconsumedInputsOverrides::default()
    });

    let receipt_mismatch = KdfReceiptFormMismatch::MissingSecondaryKey {
        operation_mode: KdfOperationMode::DualPrfCombine,
    };
    let receipt_params =
        build_kdf_receipt_form_refusal_error_params(KdfReceiptFormRefusalErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::ValueRefusal),
            member: Some(None),
            domain_profile: Some(Some(KdfDomainProfile::AlternativeDDualKem)),
            expected_slot: Some(KdfInputSlot::SecondaryKey),
            mismatch: Some(receipt_mismatch),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(receipt_sentinel.to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        ))),
                        ..SingleUseWrapperConstructorParamsOverrides::default()
                    }),
                ))),
                ..KdfUnconsumedInputsOverrides::default()
            })),
            ..KdfReceiptFormRefusalErrorParamsOverrides::default()
        });
    let expected_receipt_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        member: Some(None),
        domain_profile: Some(Some(KdfDomainProfile::AlternativeDDualKem)),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::ReceiptFormRefusal {
                expected_slot: KdfInputSlot::SecondaryKey,
                mismatch: receipt_mismatch,
            },
        )),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(receipt_sentinel.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    ))),
                    ..SingleUseWrapperConstructorParamsOverrides::default()
                }),
            ))),
            ..KdfUnconsumedInputsOverrides::default()
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });

    let lease_params =
        build_kdf_pre_effect_protocol_refusal_params(KdfPreEffectProtocolRefusalParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::PreEffectFailure),
            member: Some(Some(KdfIdentifier::Kmac256)),
            refusal_kind: Some(KdfPreEffectProtocolRefusalKind::LiveLeaseConflict),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(protocol_sentinel.to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        ))),
                        ..SingleUseWrapperConstructorParamsOverrides::default()
                    }),
                ))),
                ..KdfUnconsumedInputsOverrides::default()
            })),
            ..KdfPreEffectProtocolRefusalParamsOverrides::default()
        });
    let expected_lease_err = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        member: Some(Some(KdfIdentifier::Kmac256)),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::LiveLeaseConflict,
        )),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(protocol_sentinel.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    ))),
                    ..SingleUseWrapperConstructorParamsOverrides::default()
                }),
            ))),
            ..KdfUnconsumedInputsOverrides::default()
        })),
        ..KdfErrorConstructorParamsOverrides::default()
    });

    let mismatch_and_claimed = [
        (
            KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
            KdfRefusalDetail::KeyPayloadMismatch,
            Some(KdfIdentifier::Blake3Keyed),
        ),
        (
            KdfPreEffectProtocolRefusalKind::AlreadyClaimedSingleUseOutput,
            KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
            None,
        ),
    ]
    .map(|(kind, detail, member)| {
        let params = build_kdf_pre_effect_protocol_refusal_params(
            KdfPreEffectProtocolRefusalParamsOverrides {
                disposition: Some(KdfPreEffectDisposition::ValueRefusal),
                member: Some(member),
                refusal_kind: Some(kind),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..KdfPreEffectProtocolRefusalParamsOverrides::default()
            },
        );
        let expected = build_kdf_error(KdfErrorConstructorParamsOverrides {
            disposition: Some(KdfDisposition::ValueRefusal),
            member: Some(member),
            cause: Some(KdfErrorCause::FamilyRefusal(detail)),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..KdfErrorConstructorParamsOverrides::default()
        });
        (params, expected)
    });

    // Act
    let ordered_protocol_kinds: Vec<KdfPreEffectProtocolRefusalKind> =
        KdfPreEffectProtocolRefusalKind::ALL
            .into_iter()
            .rev()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    let protocol_table = KdfPreEffectProtocolRefusalKind::ALL
        .map(|k| (k, k.name(), k.to_refusal_kind(), k.to_refusal_detail()));
    let receipt_debug = format!("{receipt_params:?}");
    let lease_debug = format!("{lease_params:?}");
    let receipt_err = KdfError::receipt_form_refusal(receipt_params);
    let lease_err = KdfError::pre_effect_protocol_refusal(lease_params);
    let rest_outcomes = mismatch_and_claimed
        .map(|(params, expected)| (KdfError::pre_effect_protocol_refusal(params), expected));

    // Assert
    assert_eq!(
        ordered_protocol_kinds.as_slice(),
        &KdfPreEffectProtocolRefusalKind::ALL
    );
    for pair in KdfPreEffectProtocolRefusalKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        protocol_table,
        [
            (
                KdfPreEffectProtocolRefusalKind::LiveLeaseConflict,
                "live_lease_conflict",
                KdfRefusalKind::LiveLeaseConflict,
                KdfRefusalDetail::LiveLeaseConflict,
            ),
            (
                KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
                "key_payload_mismatch",
                KdfRefusalKind::KeyPayloadMismatch,
                KdfRefusalDetail::KeyPayloadMismatch,
            ),
            (
                KdfPreEffectProtocolRefusalKind::AlreadyClaimedSingleUseOutput,
                "already_claimed_single_use_output",
                KdfRefusalKind::AlreadyClaimedSingleUseOutput,
                KdfRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
        ]
    );
    assert!(!receipt_debug.contains("RECEIPT_REFUSAL_SECRET"));
    assert!(!lease_debug.contains("PROTOCOL_REFUSAL_SECRET"));
    assert_eq!(receipt_err, expected_receipt_err);
    assert_eq!(
        receipt_err.into_unconsumed_inputs(),
        expected_receipt_inputs
    );
    assert_eq!(lease_err, expected_lease_err);
    assert_eq!(lease_err.into_unconsumed_inputs(), expected_protocol_inputs);
    for (observed, expected) in rest_outcomes {
        assert_eq!(observed, expected);
        assert!(observed.into_unconsumed_inputs().is_empty());
    }
} // kdf_error_infallible_pre_effect_family_refusals_preserve_context_and_single_use_inputs

/// Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-INFALLIBLE-REPLAYED-FAILURE
/// Contract: KdfError::replayed_failure wraps narrowed ObservedSettlementOutcome inside FamilyRefusal(ReplayedFailure { outcome }) across KdfDisposition::ALL and optional member attribution while fixing unconsumed_inputs to empty.
/// Arrange: KdfReplayedFailureErrorParams across all four KdfDisposition::ALL variants, toggling member between Some(Kmac256) and None over a CounterpartyStateOccupied ObservedSettlementOutcome, alongside matching expected KdfError values.
/// Act: format KdfReplayedFailureErrorParams Debug, construct all four errors via KdfError::replayed_failure, assert whole outer equality, and verify empty unconsumed_inputs.
/// Assert: every constructed KdfError matches its whole expected outer KdfError, refusal_kind() equals Some(KdfRefusalKind::ReplayedFailure), and has_unconsumed_inputs() is false.
#[test]
fn kdf_error_infallible_replayed_failure_wraps_observed_settlement_with_empty_unconsumed_inputs() {
    // Arrange
    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            ..ObservedServiceSettlementConstructorParamsOverrides::default()
        });
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(observation),
            ..ObservedSettlementOutcomeConstructorParamsOverrides::default()
        });
    let cases = [
        (KdfDisposition::ValueRefusal, Some(KdfIdentifier::Kmac256)),
        (KdfDisposition::PreEffectFailure, None),
        (
            KdfDisposition::SettledPostEffectFailure,
            Some(KdfIdentifier::Blake3Keyed),
        ),
        (KdfDisposition::AmbiguousInFlightFailure, None),
    ]
    .map(|(disposition, member)| {
        let params =
            build_kdf_replayed_failure_error_params(KdfReplayedFailureErrorParamsOverrides {
                disposition: Some(disposition),
                member: Some(member),
                outcome: Some(outcome.clone()),
                ..KdfReplayedFailureErrorParamsOverrides::default()
            });
        let expected = build_kdf_error(KdfErrorConstructorParamsOverrides {
            disposition: Some(disposition),
            member: Some(member),
            cause: Some(KdfErrorCause::FamilyRefusal(
                KdfRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            )),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..KdfErrorConstructorParamsOverrides::default()
        });
        (params, expected)
    });

    // Act
    let evaluated = cases.map(|(params, expected)| {
        let params_debug = format!("{params:?}");
        let err = KdfError::replayed_failure(params);
        (params_debug, err, expected)
    });

    // Assert
    for (params_debug, err, expected) in evaluated {
        assert!(params_debug.contains("KdfReplayedFailureErrorParams"));
        assert_eq!(err, expected);
        assert_eq!(err.refusal_kind(), Some(KdfRefusalKind::ReplayedFailure));
        assert!(!err.has_unconsumed_inputs());
        assert!(err.into_unconsumed_inputs().is_empty());
    }
} // kdf_error_infallible_replayed_failure_wraps_observed_settlement_with_empty_unconsumed_inputs
