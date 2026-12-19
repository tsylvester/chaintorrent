//! Unit tests for `Base` and `Chain_PQ` fee/vector resource estimates, sponsorship allowance cap evaluations, and borrow-only single-use observation fingerprinting (`LC-04`, `LC-06`, `LC-07`, `LC-10`, `R13`).

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_single_use_commit_params, build_single_use_wrapper,
};

use super::{
    BaseFeeEstimate, BaseFeeEstimateConstructorParamsOverrides, BaseFeeEstimateOverrides,
    ChainIdentifier, ChainLedgerViewError, ChainMeteringEstimate,
    ChainPqSettlementReferenceOverrides, ChainPqSponsorshipAllowanceEvaluationOverrides,
    ChainPqVectorResourceEstimate, ChainPqVectorResourceEstimateConstructorParamsOverrides,
    ChainPqVectorResourceEstimateOverrides, ChainReadObservationContext,
    ChainReadObservationContextConstructorParamsOverrides, ChainResourceEstimate,
    ChainResourceEstimateConstructorParamsOverrides, PqStarkVerifierPosture,
    PqUtilityPrecompilePosture, SettlementReferenceOverrides,
    SingleUseObservationFingerprintParamsOverrides, SponsorshipAllowanceChainNarrowing,
    SponsorshipAllowanceEvaluation, SponsorshipAllowanceEvaluationConstructorParamsOverrides,
    SponsorshipAllowanceEvaluationOverrides, SponsorshipQuotaStatus,
    ValidatedChainReadObservationContextParamsOverrides,
    ValidatedChainResourceEstimateParamsOverrides, ValidatedChainResourceMeteringBundle,
    VerifiedReferenceObservationClock, VerifiedReferenceObservationClockConstructorParamsOverrides,
    VerifiedReferenceObservationClockOverrides, build_base_fee_estimate,
    build_base_fee_estimate_constructor_params, build_chain_pq_settlement_reference,
    build_chain_pq_sponsorship_allowance_evaluation, build_chain_pq_vector_resource_estimate,
    build_chain_pq_vector_resource_estimate_constructor_params,
    build_chain_read_observation_context_constructor_params,
    build_chain_resource_estimate_constructor_params, build_settlement_reference,
    build_single_use_observation_fingerprint_params, build_sponsorship_allowance_evaluation,
    build_sponsorship_allowance_evaluation_constructor_params,
    build_validated_chain_read_observation_context_params,
    build_validated_chain_resource_estimate_params, build_verified_reference_observation_clock,
    build_verified_reference_observation_clock_constructor_params,
};

/// Covers: LC-07, LC-10, R13, BRANCH-RESOURCE-ESTIMATE-REFUSE-ARITHMETIC-OR-CHAIN-POSTURE-MISMATCH, BRANCH-RESOURCE-ESTIMATE-VALID-AND-INFALLIBLE, BRANCH-SPONSORSHIP-ALLOWANCE-REFUSE-INCONSISTENT-CAP-STATUS-OR-OVERFLOW, BRANCH-SPONSORSHIP-ALLOWANCE-VALID
/// Contract: BaseFeeEstimate::try_new, ChainPqVectorResourceEstimate::try_new, SponsorshipAllowanceEvaluation::{try_new, into_chain_narrowing}, and ChainResourceEstimate::{try_new, from_validated} enforce checked u128 fee/cap arithmetic, exact Global-then-Liability-then-Identity cap status, and chain-aligned metering/posture arms.
/// Arrange: valid Base and Chain_PQ fee/vector estimates, narrowed Chain_PQ ValidatedChainResourceMeteringBundle, valid admitted/exhausted sponsorship evaluations, plus u128 overflow, mismatched total, wrong quota_status, cross-chain metering, and missing Chain_PQ precompile postures.
/// Act: invoke try_new, from_validated, and into_chain_narrowing across valid and invalid resource/sponsorship inputs.
/// Assert: valid estimates and narrowings succeed and round-trip while arithmetic overflows, mismatched totals, inconsistent quota statuses, and posture mismatches fail with exact ChainLedgerViewError variants.
#[test]
fn resource_estimates_and_sponsorship_allowances_enforce_checked_arithmetic_and_cap_status_order() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let zero_gas_base =
        build_base_fee_estimate_constructor_params(BaseFeeEstimateConstructorParamsOverrides {
            exec_gas_limit: Some(0),
            ..BaseFeeEstimateConstructorParamsOverrides::default()
        });
    let overflow_base =
        build_base_fee_estimate_constructor_params(BaseFeeEstimateConstructorParamsOverrides {
            exec_gas_limit: Some(u64::MAX),
            max_fee_per_gas_wei: Some(u128::MAX),
            max_priority_fee_per_gas_wei: Some(1),
            total_fee_ceiling_wei: Some(u128::MAX),
            ..BaseFeeEstimateConstructorParamsOverrides::default()
        });
    let wrong_total_pq = build_chain_pq_vector_resource_estimate_constructor_params(
        ChainPqVectorResourceEstimateConstructorParamsOverrides {
            total_vector_fee_ceiling_atomic: Some(1),
            ..ChainPqVectorResourceEstimateConstructorParamsOverrides::default()
        },
    );
    let mismatched_chain_res = build_chain_resource_estimate_constructor_params(
        ChainResourceEstimateConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            metering: Some(ChainMeteringEstimate::BaseEvm(build_base_fee_estimate(
                BaseFeeEstimateOverrides::default(),
            ))),
            ..ChainResourceEstimateConstructorParamsOverrides::default()
        },
    );
    let missing_pq_posture = build_chain_resource_estimate_constructor_params(
        ChainResourceEstimateConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            pq_utility_precompile_posture: Some(None),
            ..ChainResourceEstimateConstructorParamsOverrides::default()
        },
    );
    let valid_pq_from_val = build_validated_chain_resource_estimate_params(
        ValidatedChainResourceEstimateParamsOverrides {
            bundle: Some(ValidatedChainResourceMeteringBundle::ChainPqVector {
                settlement_reference: build_chain_pq_settlement_reference(
                    ChainPqSettlementReferenceOverrides::default(),
                ),
                vector_estimate: build_chain_pq_vector_resource_estimate(
                    ChainPqVectorResourceEstimateOverrides::default(),
                ),
                sponsorship_evaluation: Some(build_chain_pq_sponsorship_allowance_evaluation(
                    ChainPqSponsorshipAllowanceEvaluationOverrides::default(),
                )),
                pq_utility_precompile_posture: PqUtilityPrecompilePosture::RetainedQrvm512Adapted,
                pq_stark_verifier_posture: PqStarkVerifierPosture::ActiveHashBasedFriStark,
            }),
        },
    );
    let bad_sponsorship_status = build_sponsorship_allowance_evaluation_constructor_params(
        SponsorshipAllowanceEvaluationConstructorParamsOverrides {
            requested_cost_units: Some(10_000),
            window_global_spent_before: Some(95_000),
            window_global_budget_limit: Some(100_000),
            quota_status: Some(SponsorshipQuotaStatus::AdmittedWithinCap),
            ..SponsorshipAllowanceEvaluationConstructorParamsOverrides::default()
        },
    );
    let overflow_sponsorship = build_sponsorship_allowance_evaluation_constructor_params(
        SponsorshipAllowanceEvaluationConstructorParamsOverrides {
            requested_cost_units: Some(u128::MAX),
            window_global_spent_before: Some(10),
            window_global_budget_limit: Some(u128::MAX),
            quota_status: Some(SponsorshipQuotaStatus::GlobalWindowExhausted),
            ..SponsorshipAllowanceEvaluationConstructorParamsOverrides::default()
        },
    );
    let valid_liability_exhausted =
        build_sponsorship_allowance_evaluation(SponsorshipAllowanceEvaluationOverrides {
            requested_cost_units: Some(5_000),
            outstanding_liability_before: Some(48_000),
            max_outstanding_liability_limit: Some(50_000),
            ..SponsorshipAllowanceEvaluationOverrides::default()
        });

    // Act
    let from_val_est = ChainResourceEstimate::from_validated(valid_pq_from_val);
    let base_from_val_est =
        ChainResourceEstimate::from_validated(build_validated_chain_resource_estimate_params(
            ValidatedChainResourceEstimateParamsOverrides::default(),
        ));
    let narrowed_sponsorship = valid_liability_exhausted.clone().into_chain_narrowing();

    // Assert
    assert_eq!(
        from_val_est.pq_stark_verifier_posture(),
        Some(PqStarkVerifierPosture::ActiveHashBasedFriStark)
    );
    assert_eq!(base_from_val_est.pq_stark_verifier_posture(), None);
    assert_eq!(
        valid_liability_exhausted.quota_status(),
        SponsorshipQuotaStatus::LiabilityCeilingReached
    );
    let base_sponsorship_round_trip = match narrowed_sponsorship {
        SponsorshipAllowanceChainNarrowing::Base(n) => {
            Some(n.into_sponsorship_allowance_evaluation())
        }
        SponsorshipAllowanceChainNarrowing::ChainPq(_) => None,
    };
    assert_eq!(base_sponsorship_round_trip, Some(valid_liability_exhausted));
    assert_eq!(
        BaseFeeEstimate::try_new(zero_gas_base),
        Err(ChainLedgerViewError::FeeEstimateArithmeticMismatch)
    );
    assert_eq!(
        BaseFeeEstimate::try_new(overflow_base),
        Err(ChainLedgerViewError::ArithmeticOverflow)
    );
    assert_eq!(
        ChainPqVectorResourceEstimate::try_new(wrong_total_pq),
        Err(ChainLedgerViewError::FeeEstimateArithmeticMismatch)
    );
    assert_eq!(
        ChainResourceEstimate::try_new(mismatched_chain_res),
        Err(ChainLedgerViewError::ChainIdentifierMismatch {
            expected: ChainIdentifier::ChainPq,
            actual: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        ChainResourceEstimate::try_new(missing_pq_posture),
        Err(ChainLedgerViewError::ChainPqPosturePresenceMismatch {
            chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        SponsorshipAllowanceEvaluation::try_new(bad_sponsorship_status),
        Err(ChainLedgerViewError::InconsistentSponsorshipQuotaStatus {
            expected: SponsorshipQuotaStatus::GlobalWindowExhausted,
            actual: SponsorshipQuotaStatus::AdmittedWithinCap,
        })
    );
    assert_eq!(
        SponsorshipAllowanceEvaluation::try_new(overflow_sponsorship),
        Err(ChainLedgerViewError::ArithmeticOverflow)
    );
} // resource_estimates_and_sponsorship_allowances_enforce_checked_arithmetic_and_cap_status_order

/// Covers: LC-04, LC-06, LC-07, R13, BRANCH-OBSERVATION-CONTEXT-FINGERPRINT-BORROWS-SINGLE-USE-WITHOUT-CONSUMPTION, BRANCH-OBSERVATION-CONTEXT-REFUSE-TIMESTAMP-OR-DIGEST-VIOLATION, BRANCH-OBSERVATION-CONTEXT-VALID-AND-INFALLIBLE
/// Contract: VerifiedReferenceObservationClock::try_new and ChainReadObservationContext::{try_new, from_validated} enforce nonzero monotonic millisecond observation ordering via checked_mul(1_000), and fingerprint_single_use_target computes KMAC256 InputFingerprint by shared borrow without consuming SingleUseWrapper while propagating empty-key refusals intact.
/// Arrange: PublicUnscoped SingleUseWrapper, valid observation clock/context, zero-millis context, block_timestamp * 1_000 overflow reference, regressed-millis context, and empty digest_key fingerprint params.
/// Act: fingerprint borrowed SingleUseWrapper with valid and empty digest_key, commit the unconsumed wrapper afterwards, and invoke VerifiedReferenceObservationClock::try_new and ChainReadObservationContext::{try_new, from_validated}.
/// Assert: valid fingerprint succeeds without consuming SingleUseWrapper (which still commits cleanly), empty digest_key propagates SingleUseWrapper(SecretWrapper(EmptyDigestKey)), and zero/overflow/regressed timestamps return exact ChainLedgerViewError variants.
#[test]
fn observation_context_enforces_monotonic_millis_and_borrows_single_use_without_consumption() {
    // Arrange
    let wrapper: SingleUseWrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 8,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x5A_u8; 8])),
        });
    let valid_fp_params = build_single_use_observation_fingerprint_params(
        &wrapper,
        SingleUseObservationFingerprintParamsOverrides::default(),
    );
    let empty_key_fp_params = build_single_use_observation_fingerprint_params(
        &wrapper,
        SingleUseObservationFingerprintParamsOverrides {
            digest_key: Some(b""),
            context: None,
        },
    );
    let huge_ts_ref = build_settlement_reference(SettlementReferenceOverrides {
        block_timestamp_unix_seconds: Some(u64::MAX),
        ..SettlementReferenceOverrides::default()
    });
    let normal_ref = build_settlement_reference(SettlementReferenceOverrides {
        block_timestamp_unix_seconds: Some(1_700_000_000),
        ..SettlementReferenceOverrides::default()
    });
    let zero_millis = build_verified_reference_observation_clock_constructor_params(
        VerifiedReferenceObservationClockConstructorParamsOverrides {
            settlement_reference: Some(normal_ref),
            observed_at_unix_millis: Some(0),
        },
    );
    let overflow_millis = build_verified_reference_observation_clock_constructor_params(
        VerifiedReferenceObservationClockConstructorParamsOverrides {
            settlement_reference: Some(huge_ts_ref),
            observed_at_unix_millis: Some(u64::MAX),
        },
    );
    let regressed_millis = build_chain_read_observation_context_constructor_params(
        ChainReadObservationContextConstructorParamsOverrides {
            settlement_reference: Some(normal_ref),
            observed_at_unix_millis: Some(1_699_999_999_999),
            ..ChainReadObservationContextConstructorParamsOverrides::default()
        },
    );

    // Act
    let empty_key_res =
        ChainReadObservationContext::fingerprint_single_use_target(empty_key_fp_params);
    let fp_res = ChainReadObservationContext::fingerprint_single_use_target(valid_fp_params);
    let commit_after_borrow = wrapper.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::OutputEmission),
        },
    ));
    let clock =
        build_verified_reference_observation_clock(VerifiedReferenceObservationClockOverrides {
            settlement_reference: Some(normal_ref),
            observed_at_unix_millis: Some(1_700_000_000_250),
        });
    let from_val_ctx = ChainReadObservationContext::from_validated(
        build_validated_chain_read_observation_context_params(
            ValidatedChainReadObservationContextParamsOverrides {
                observation_clock: Some(clock),
                input_fingerprint: Some(fp_res.as_ref().ok().copied()),
                ..ValidatedChainReadObservationContextParamsOverrides::default()
            },
        ),
    );
    let try_new_ctx = ChainReadObservationContext::try_new(
        build_chain_read_observation_context_constructor_params(
            ChainReadObservationContextConstructorParamsOverrides {
                settlement_reference: Some(normal_ref),
                observed_at_unix_millis: Some(1_700_000_000_250),
                input_fingerprint: Some(from_val_ctx.input_fingerprint()),
                ..ChainReadObservationContextConstructorParamsOverrides::default()
            },
        ),
    );

    // Assert
    assert_eq!(from_val_ctx.input_fingerprint(), fp_res.ok());
    assert_eq!(
        commit_after_borrow.map(|r| r.commit_mode),
        Ok(SingleUseCommitMode::OutputEmission)
    );
    assert_eq!(try_new_ctx, Ok(from_val_ctx));
    assert_eq!(from_val_ctx.observation_clock(), clock);
    assert_eq!(
        empty_key_res,
        Err(ChainLedgerViewError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
        ))
    );
    assert_eq!(
        VerifiedReferenceObservationClock::try_new(zero_millis),
        Err(ChainLedgerViewError::ZeroTimestamp)
    );
    assert_eq!(
        VerifiedReferenceObservationClock::try_new(overflow_millis),
        Err(ChainLedgerViewError::ArithmeticOverflow)
    );
    assert_eq!(
        ChainReadObservationContext::try_new(regressed_millis),
        Err(ChainLedgerViewError::ObservationPrecedesReference {
            reference_unix_seconds: 1_700_000_000,
            observed_unix_seconds: 1_699_999_999,
        })
    );
} // observation_context_enforces_monotonic_millis_and_borrows_single_use_without_consumption
