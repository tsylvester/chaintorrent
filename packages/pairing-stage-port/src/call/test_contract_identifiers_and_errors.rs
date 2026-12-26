//! Unit tests for closed test-support contract identifiers (`ALL`, `Ord`, `name`, `try_from_name`, `TryFrom<&str>`) and secret-free contract error `Display` / `Error::source`.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    MlKem1024PairwiseWrapCoinsView, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_wrap_coins_product,
};

use crate::acceptance::PairingStageCompositionRefusal;
use crate::declaration::{
    HedgedCoinsRecoveryOverrides, PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingRecoverableSingleUseInputs, PairingStageDeclarationError, build_hedged_coins_recovery,
    build_synced_envelope_secret_slot_key,
};
use crate::error::{
    PairingPreEffectRefusalParamsOverrides, PairingRecoverableInputsKind, PairingStageDisposition,
    PairingStageError, build_pairing_stage_error,
};
use crate::port::PairingOutputKind;

use super::interface_contract::{
    MAX_PAIRING_CONTRACT_CASES, MAX_PAIRING_REGRESSION_CASES, MAX_PAIRING_SHRINK_STEPS,
    PairingConsumerContractCheck, PairingContractDomain, PairingContractValidationError,
    PairingMalformedProductSlot, PairingProducerContractCheck, PairingStageConsumerContractError,
    PairingStageProducerContractError,
};
use super::mock::{
    build_pairing_consumer_regression_case, build_pairing_producer_regression_case,
    build_pairing_stage_call_deps, build_pairing_stage_consumer_contract_params,
    build_pairing_stage_consumer_contract_payload,
    build_pairing_stage_consumer_contract_success_return,
    build_pairing_stage_producer_contract_params, build_pairing_stage_producer_contract_payload,
    build_pairing_stage_producer_contract_success_return, mock_run_pairing_stage_consumer_contract,
    mock_run_pairing_stage_producer_contract,
};
use super::test::poll_ready_once;

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING, BRANCH-CONTRACT-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CONTRACT-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: All four closed test-support identifier sets have strictly ascending ALL order matching BTreeSet, distinct lowercase snake-case spellings admitted by try_from_name and TryFrom<&str>, and fail-closed UnknownIdentifierName refusals for unknown spellings.
/// Arrange: ALL slices for PairingContractDomain, PairingProducerContractCheck, PairingConsumerContractCheck, and PairingMalformedProductSlot plus an unrecognized spelling "not_a_real_identifier".
/// Act: collect reversed BTreeSet orders, map name() spellings, evaluate try_from_name() and TryFrom<&str> across every variant, and evaluate try_from_name(bad) on every closed set.
/// Assert: ALL is strictly ascending, BTreeSet reproduces ALL, every canonical spelling round-trips via try_from_name and TryFrom<&str>, and unknown spellings fail with whole-error UnknownIdentifierName tagged with the owning PairingContractDomain.
#[test]
fn closed_contract_identifiers_order_spellings_and_admission_conform() {
    // Arrange
    let bad = "not_a_real_identifier";
    let domains = PairingContractDomain::ALL;
    let prod_checks = PairingProducerContractCheck::ALL;
    let cons_checks = PairingConsumerContractCheck::ALL;
    let slots = PairingMalformedProductSlot::ALL;

    // Act
    let domains_set: Vec<_> = BTreeSet::from_iter(domains.iter().copied().rev())
        .into_iter()
        .collect();
    let domain_names = domains.map(PairingContractDomain::name);
    let domain_roundtrips: Vec<_> = domains
        .into_iter()
        .map(|d| {
            (
                d,
                PairingContractDomain::try_from_name(d.name()),
                PairingContractDomain::try_from(d.name()),
            )
        })
        .collect();
    let domain_bad = PairingContractDomain::try_from_name(bad);

    let prod_set: Vec<_> = BTreeSet::from_iter(prod_checks.iter().copied().rev())
        .into_iter()
        .collect();
    let prod_names = prod_checks.map(PairingProducerContractCheck::name);
    let prod_roundtrips: Vec<_> = prod_checks
        .into_iter()
        .map(|c| {
            (
                c,
                PairingProducerContractCheck::try_from_name(c.name()),
                PairingProducerContractCheck::try_from(c.name()),
            )
        })
        .collect();
    let prod_bad = PairingProducerContractCheck::try_from_name(bad);

    let cons_set: Vec<_> = BTreeSet::from_iter(cons_checks.iter().copied().rev())
        .into_iter()
        .collect();
    let cons_names = cons_checks.map(PairingConsumerContractCheck::name);
    let cons_roundtrips: Vec<_> = cons_checks
        .into_iter()
        .map(|c| {
            (
                c,
                PairingConsumerContractCheck::try_from_name(c.name()),
                PairingConsumerContractCheck::try_from(c.name()),
            )
        })
        .collect();
    let cons_bad = PairingConsumerContractCheck::try_from_name(bad);

    let slots_set: Vec<_> = BTreeSet::from_iter(slots.iter().copied().rev())
        .into_iter()
        .collect();
    let slot_names = slots.map(PairingMalformedProductSlot::name);
    let slot_roundtrips: Vec<_> = slots
        .into_iter()
        .map(|s| {
            (
                s,
                PairingMalformedProductSlot::try_from_name(s.name()),
                PairingMalformedProductSlot::try_from(s.name()),
            )
        })
        .collect();
    let slot_bad = PairingMalformedProductSlot::try_from_name(bad);

    // Assert
    assert!(domains.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(domains_set, domains);
    assert_eq!(
        domain_names,
        [
            "domain",
            "producer_check",
            "consumer_check",
            "malformed_slot"
        ]
    );
    for (d, by_name, by_try_from) in domain_roundtrips {
        assert_eq!(by_name, Ok(d));
        assert_eq!(by_try_from, Ok(d));
    }
    assert_eq!(
        domain_bad,
        Err(PairingContractValidationError::UnknownIdentifierName {
            domain: PairingContractDomain::Domain,
            unrecognized_name: bad.to_owned(),
        })
    );

    assert!(prod_checks.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(prod_set, prod_checks);
    assert_eq!(
        prod_names,
        [
            "fold_computed_output_forms",
            "prepared_bootstrap_conformance",
            "issued_challenge_conformance",
            "wrapped_secrets_envelope_conformance",
            "synced_reader_secrets_round_trip",
        ]
    );
    for (c, by_name, by_try_from) in prod_roundtrips {
        assert_eq!(by_name, Ok(c));
        assert_eq!(by_try_from, Ok(c));
    }
    assert_eq!(
        prod_bad,
        Err(PairingContractValidationError::UnknownIdentifierName {
            domain: PairingContractDomain::ProducerCheck,
            unrecognized_name: bad.to_owned(),
        })
    );

    assert!(cons_checks.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(cons_set, cons_checks);
    assert_eq!(
        cons_names,
        [
            "accepted_related_session_forms",
            "unaccepted_descriptor_refusal",
            "at_declared_bounds_acceptance",
            "outside_declared_bounds_refusal",
            "malformed_encoding_value_refusal",
        ]
    );
    for (c, by_name, by_try_from) in cons_roundtrips {
        assert_eq!(by_name, Ok(c));
        assert_eq!(by_try_from, Ok(c));
    }
    assert_eq!(
        cons_bad,
        Err(PairingContractValidationError::UnknownIdentifierName {
            domain: PairingContractDomain::ConsumerCheck,
            unrecognized_name: bad.to_owned(),
        })
    );

    assert!(slots.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(slots_set, slots);
    assert_eq!(
        slot_names,
        [
            "principal",
            "identity_pq_anchor",
            "reader_commitment",
            "root_commitment",
            "ephemeral_public_key",
            "device_binding_pop",
            "hedged_wrap_coins",
            "pairwise_envelope",
            "recipient_bundle_entry",
        ]
    );
    for (s, by_name, by_try_from) in slot_roundtrips {
        assert_eq!(by_name, Ok(s));
        assert_eq!(by_try_from, Ok(s));
    }
    assert_eq!(
        slot_bad,
        Err(PairingContractValidationError::UnknownIdentifierName {
            domain: PairingContractDomain::MalformedSlot,
            unrecognized_name: bad.to_owned(),
        })
    );
} // closed_contract_identifiers_order_spellings_and_admission_conform

/// Covers: IW-05@v3, XA-02@v3, X33@v3, BRANCH-CONTRACT-ERRORS-DISPLAY-SECRET-FREE, BRANCH-CONTRACT-ERRORS-SOURCE-DELEGATE, BRANCH-CONTRACT-ERRORS-SOURCE-LOCAL
/// Contract: Every variant of PairingContractValidationError, PairingStageProducerContractError, and PairingStageConsumerContractError formats secret-free Display text naming canonical identifiers/bounds without leaking secret markers and delegates or withholds std::error::Error::source as declared, while mock contract runners return built Ok summaries.
/// Arrange: all 5 PairingContractValidationError variants, all 9 PairingStageProducerContractError variants (carrying sentinel secret coin bytes on CallFailedOnAcceptedInput), and all 7 PairingStageConsumerContractError variants (carrying sentinel secret coin bytes on AcceptedInputRejected), plus default builder arguments for both mock contract runners.
/// Act: format each variant via Display (and wrapped PairingStageError variants via Debug), inspect and downcast Error::source(), and poll mock_run_pairing_stage_producer_contract and mock_run_pairing_stage_consumer_contract.
/// Assert: every Display output contains its expected canonical diagnostic substring and omits "CONTRACT_ERR_SECRET_SENTINEL_32B", wrapped PairingStageError Debug outputs omit "CONTRACT_ERR_SECRET_SENTINEL_32B", delegating variants downcast Error::source() to the exact wrapped upstream error, local variants return None, and both mock contract runners equal their built Ok summaries.
#[test]
fn contract_errors_display_secret_free_and_delegate_error_source() {
    // Arrange
    let sentinel = "CONTRACT_ERR_SECRET_SENTINEL_32B";
    let sentinel_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
            MlKem1024PairwiseWrapCoinsView {
                transcript_digest: [0x44_u8; PAIRING_COMMITMENT_BYTES],
                hedged_mlkem_coin_m: build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
                        }),
                        secret_bytes: Some(sentinel.as_bytes().to_vec()),
                    },
                ),
            },
        )),
    });
    let expected_stage_error = build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
        recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
            build_hedged_coins_recovery(HedgedCoinsRecoveryOverrides {
                hedged_wrap_coins: Some(sentinel_coins),
            }),
        )),
        ..Default::default()
    });
    let prod_sentinel_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                MlKem1024PairwiseWrapCoinsView {
                    transcript_digest: [0x44_u8; PAIRING_COMMITMENT_BYTES],
                    hedged_mlkem_coin_m: build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
                            }),
                            secret_bytes: Some(sentinel.as_bytes().to_vec()),
                        },
                    ),
                },
            )),
        });
    let cons_sentinel_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                MlKem1024PairwiseWrapCoinsView {
                    transcript_digest: [0x44_u8; PAIRING_COMMITMENT_BYTES],
                    hedged_mlkem_coin_m: build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
                                declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
                            }),
                            secret_bytes: Some(sentinel.as_bytes().to_vec()),
                        },
                    ),
                },
            )),
        });
    let validation_errors = [
        (
            PairingContractValidationError::UnknownIdentifierName {
                domain: PairingContractDomain::ProducerCheck,
                unrecognized_name: "bogus".to_owned(),
            },
            "producer_check",
        ),
        (
            PairingContractValidationError::ZeroCasesPerCombination,
            "at least 1",
        ),
        (
            PairingContractValidationError::CasesPerCombinationExceedsMaximum {
                actual_cases: 99,
                max_cases: MAX_PAIRING_CONTRACT_CASES,
            },
            "exceeds maximum 64",
        ),
        (
            PairingContractValidationError::RegressionCaseCountExceedsMaximum {
                actual_count: 99,
                max_count: MAX_PAIRING_REGRESSION_CASES,
            },
            "persisted_regressions count 99",
        ),
        (
            PairingContractValidationError::ShrinkTraceExceedsMaximum {
                actual_steps: 200,
                max_steps: MAX_PAIRING_SHRINK_STEPS,
            },
            "shrink_trace step count 200",
        ),
    ];
    let prod_reg = Box::new(build_pairing_producer_regression_case(Default::default()));
    let cons_reg = Box::new(build_pairing_consumer_regression_case(Default::default()));
    let slot_key = build_synced_envelope_secret_slot_key(Default::default());

    let prod_cfg_err = PairingStageProducerContractError::InvalidContractConfig(
        PairingContractValidationError::ZeroCasesPerCombination,
    );
    let prod_accept_err = PairingStageProducerContractError::AcceptanceRejectedAdmittedPlan {
        check: PairingProducerContractCheck::FoldComputedOutputForms,
        minimized_regression: prod_reg.clone(),
        refusal: Box::new(PairingStageCompositionRefusal::UnverifiedIncludedAdmissionTierRefused),
    };
    let prod_call_err = PairingStageProducerContractError::CallFailedOnAcceptedInput {
        check: PairingProducerContractCheck::PreparedBootstrapConformance,
        minimized_regression: prod_reg.clone(),
        error: build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
                build_hedged_coins_recovery(HedgedCoinsRecoveryOverrides {
                    hedged_wrap_coins: Some(prod_sentinel_coins),
                }),
            )),
            ..Default::default()
        }),
    };
    let prod_dk_err = PairingStageProducerContractError::SingleUseDecapsulationKeyViolation {
        check: PairingProducerContractCheck::PreparedBootstrapConformance,
        minimized_regression: prod_reg.clone(),
        reason: PairingStageDeclarationError::ZeroExplicitSessionNonce,
    };
    let prod_local = [
        (
            PairingStageProducerContractError::NoAdmittedPlanCombinations {
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            },
            "release_compatibility_set_pq_only",
        ),
        (
            PairingStageProducerContractError::GeneratorFailure {
                detail: "synthetic generator error".to_owned(),
            },
            "synthetic generator error",
        ),
        (
            PairingStageProducerContractError::UnexpectedOutputSessionKind {
                check: PairingProducerContractCheck::IssuedChallengeConformance,
                minimized_regression: prod_reg.clone(),
                expected_kind: PairingOutputKind::IssuedChallenge,
                actual_kind: PairingOutputKind::PreparedBootstrap,
            },
            "issued_challenge_conformance",
        ),
        (
            PairingStageProducerContractError::OutputProductConformanceFailed {
                check: PairingProducerContractCheck::WrappedSecretsEnvelopeConformance,
                minimized_regression: prod_reg.clone(),
                detail: "envelope decode failed".to_owned(),
            },
            "wrapped_secrets_envelope_conformance",
        ),
        (
            PairingStageProducerContractError::SyncedBundleConfinementOrRoundTripMismatch {
                check: PairingProducerContractCheck::SyncedReaderSecretsRoundTrip,
                minimized_regression: prod_reg,
                expected_slots: BTreeSet::from([slot_key]),
                actual_slots: BTreeSet::new(),
            },
            "expected_count=1, actual_count=0",
        ),
    ];
    let cons_cfg_err = PairingStageConsumerContractError::InvalidContractConfig(
        PairingContractValidationError::ZeroCasesPerCombination,
    );
    let cons_accept_err = PairingStageConsumerContractError::AcceptedInputRejected {
        check: PairingConsumerContractCheck::AcceptedRelatedSessionForms,
        minimized_regression: cons_reg.clone(),
        error: build_pairing_stage_error(PairingPreEffectRefusalParamsOverrides {
            recoverable_inputs: Some(PairingRecoverableSingleUseInputs::HedgedCoins(
                build_hedged_coins_recovery(HedgedCoinsRecoveryOverrides {
                    hedged_wrap_coins: Some(cons_sentinel_coins),
                }),
            )),
            ..Default::default()
        }),
    };
    let cons_local = [
        (
            PairingStageConsumerContractError::NoAdmittedPlanCombinations {
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            },
            "release_compatibility_set_pq_only",
        ),
        (
            PairingStageConsumerContractError::GeneratorFailure {
                detail: "synthetic consumer generator failure".to_owned(),
            },
            "synthetic consumer generator failure",
        ),
        (
            PairingStageConsumerContractError::RejectedInputUnexpectedlyAccepted {
                check: PairingConsumerContractCheck::UnacceptedDescriptorRefusal,
                minimized_regression: cons_reg.clone(),
                actual_output_kind: PairingOutputKind::PreparedBootstrap,
            },
            "unaccepted_descriptor_refusal",
        ),
        (
            PairingStageConsumerContractError::UnexpectedRefusalDisposition {
                check: PairingConsumerContractCheck::OutsideDeclaredBoundsRefusal,
                minimized_regression: cons_reg.clone(),
                expected_disposition: PairingStageDisposition::ValueRefusal,
                actual_disposition: PairingStageDisposition::PreEffectFailure,
            },
            "outside_declared_bounds_refusal",
        ),
        (
            PairingStageConsumerContractError::SingleUseInputNotRecoveredIntact {
                check: PairingConsumerContractCheck::MalformedEncodingValueRefusal,
                minimized_regression: cons_reg,
                expected_kind: PairingRecoverableInputsKind::HedgedCoins,
                actual_kind: PairingRecoverableInputsKind::NoneSupplied,
            },
            "expected_kind=hedged_coins, actual_kind=none_supplied",
        ),
    ];

    let deps = build_pairing_stage_call_deps(Default::default());

    // Act
    let prod_call_debug = format!("{prod_call_err:?}");
    let cons_accept_debug = format!("{cons_accept_err:?}");
    let mock_prod = poll_ready_once(mock_run_pairing_stage_producer_contract(
        &deps,
        build_pairing_stage_producer_contract_params(Default::default()),
        build_pairing_stage_producer_contract_payload(Default::default()),
    ));
    let mock_cons = poll_ready_once(mock_run_pairing_stage_consumer_contract(
        &deps,
        build_pairing_stage_consumer_contract_params(Default::default()),
        build_pairing_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    for (err, expected_substr) in &validation_errors {
        let rendered = err.to_string();
        assert!(rendered.contains(expected_substr));
        assert!(!rendered.contains(sentinel));
        assert!(err.source().is_none());
    }
    for (rendered, expected_substr) in [
        (prod_cfg_err.to_string(), "at least 1"),
        (prod_accept_err.to_string(), "fold_computed_output_forms"),
        (prod_call_err.to_string(), "prepared_bootstrap_conformance"),
        (prod_dk_err.to_string(), "violated single-use dk_pair"),
        (cons_cfg_err.to_string(), "at least 1"),
        (
            cons_accept_err.to_string(),
            "accepted_related_session_forms",
        ),
    ] {
        assert!(rendered.contains(expected_substr));
        assert!(!rendered.contains(sentinel));
    }
    assert!(!prod_call_debug.contains(sentinel));
    assert!(!cons_accept_debug.contains(sentinel));
    assert_eq!(
        prod_cfg_err
            .source()
            .and_then(|src| src.downcast_ref::<PairingContractValidationError>()),
        Some(&PairingContractValidationError::ZeroCasesPerCombination)
    );
    assert_eq!(
        prod_accept_err
            .source()
            .and_then(|src| src.downcast_ref::<PairingStageCompositionRefusal>()),
        Some(&PairingStageCompositionRefusal::UnverifiedIncludedAdmissionTierRefused)
    );
    assert_eq!(
        prod_call_err
            .source()
            .and_then(|src| src.downcast_ref::<PairingStageError>()),
        Some(&expected_stage_error)
    );
    assert_eq!(
        prod_dk_err
            .source()
            .and_then(|src| src.downcast_ref::<PairingStageDeclarationError>()),
        Some(&PairingStageDeclarationError::ZeroExplicitSessionNonce)
    );
    assert_eq!(
        cons_cfg_err
            .source()
            .and_then(|src| src.downcast_ref::<PairingContractValidationError>()),
        Some(&PairingContractValidationError::ZeroCasesPerCombination)
    );
    assert_eq!(
        cons_accept_err
            .source()
            .and_then(|src| src.downcast_ref::<PairingStageError>()),
        Some(&expected_stage_error)
    );
    for (err, expected_substr) in &prod_local {
        let rendered = err.to_string();
        assert!(rendered.contains(expected_substr));
        assert!(!rendered.contains(sentinel));
        assert!(err.source().is_none());
    }
    for (err, expected_substr) in &cons_local {
        let rendered = err.to_string();
        assert!(rendered.contains(expected_substr));
        assert!(!rendered.contains(sentinel));
        assert!(err.source().is_none());
    }
    assert_eq!(
        mock_prod,
        Ok(build_pairing_stage_producer_contract_success_return(
            Default::default()
        ))
    );
    assert_eq!(
        mock_cons,
        Ok(build_pairing_stage_consumer_contract_success_return(
            Default::default()
        ))
    );
} // contract_errors_display_secret_free_and_delegate_error_source
