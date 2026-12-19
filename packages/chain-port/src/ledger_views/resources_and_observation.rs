//! Boundary and infallible constructors, checked arithmetic, chain narrowings, and borrow-only single-use fingerprinting for `BaseFeeEstimate`, `ChainPqVectorResourceEstimate`, `SponsorshipAllowanceEvaluation`, `ChainResourceEstimate`, `VerifiedReferenceObservationClock`, and `ChainReadObservationContext` (`LC-04`, `LC-06`, `LC-07`, `LC-10`, `R13`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, InputFingerprintConstructorParams, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
};

use super::interface::{
    CHAIN_READ_OBSERVATION_DIGEST_CUSTOMIZATION, ChainIdentifier, PqStarkVerifierPosture,
    PqUtilityPrecompilePosture, SponsorshipQuotaStatus,
};
use super::interface_error::{ChainLedgerViewError, InternalQuotaStatusReturn, InternalU128Return};
use super::interface_references_and_auth::SettlementReference;
use super::interface_resources_and_observation::{
    BaseFeeEstimate, BaseFeeEstimateConstructorParams, BaseFeeEstimateTryNewReturn,
    BaseSponsorshipAllowanceEvaluation, ChainMeteringEstimate,
    ChainPqSponsorshipAllowanceEvaluation, ChainPqVectorResourceEstimate,
    ChainPqVectorResourceEstimateConstructorParams, ChainPqVectorResourceEstimateTryNewReturn,
    ChainReadObservationContext, ChainReadObservationContextConstructorParams,
    ChainReadObservationContextTryNewReturn, ChainResourceEstimate,
    ChainResourceEstimateConstructorParams, ChainResourceEstimateTryNewReturn,
    ObservationFingerprintReturn, SingleUseObservationFingerprintParams,
    SponsorshipAllowanceChainNarrowing, SponsorshipAllowanceEvaluation,
    SponsorshipAllowanceEvaluationConstructorParams, SponsorshipAllowanceEvaluationTryNewReturn,
    ValidatedChainReadObservationContextParams, ValidatedChainResourceEstimateParams,
    ValidatedChainResourceMeteringBundle, VerifiedReferenceObservationClock,
    VerifiedReferenceObservationClockConstructorParams,
    VerifiedReferenceObservationClockTryNewReturn,
};
use super::references_and_auth::validate_principal_for_chain;

fn checked_mul_u64_u128(lhs: u64, rhs: u128) -> InternalU128Return {
    u128::from(lhs)
        .checked_mul(rhs)
        .ok_or(ChainLedgerViewError::ArithmeticOverflow)
}

fn evaluate_expected_sponsorship_status(
    params: &SponsorshipAllowanceEvaluationConstructorParams,
) -> InternalQuotaStatusReturn {
    let global_after = params
        .window_global_spent_before
        .checked_add(params.requested_cost_units)
        .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
    let liability_after = params
        .outstanding_liability_before
        .checked_add(params.requested_cost_units)
        .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
    let identity_after = params
        .identity_window_spent_before
        .checked_add(params.requested_cost_units)
        .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
    if global_after > params.window_global_budget_limit {
        Ok(SponsorshipQuotaStatus::GlobalWindowExhausted)
    } else if liability_after > params.max_outstanding_liability_limit {
        Ok(SponsorshipQuotaStatus::LiabilityCeilingReached)
    } else if identity_after > params.identity_window_limit {
        Ok(SponsorshipQuotaStatus::IdentityWindowExhausted)
    } else {
        Ok(SponsorshipQuotaStatus::AdmittedWithinCap)
    }
}

impl BaseFeeEstimate {
    /// Validates `Base` EIP-1559 plus L1-data fee ceiling arithmetic via `u128::checked_mul` and `u128::checked_add` (`LC-10`).
    pub fn try_new(params: BaseFeeEstimateConstructorParams) -> BaseFeeEstimateTryNewReturn {
        if params.exec_gas_limit == 0
            || params.max_fee_per_gas_wei == 0
            || params.max_priority_fee_per_gas_wei > params.max_fee_per_gas_wei
        {
            return Err(ChainLedgerViewError::FeeEstimateArithmeticMismatch);
        }
        let exec_fee = checked_mul_u64_u128(params.exec_gas_limit, params.max_fee_per_gas_wei)?;
        let expected_total = exec_fee
            .checked_add(params.l1_data_fee_ceiling_wei)
            .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
        if params.total_fee_ceiling_wei != expected_total {
            return Err(ChainLedgerViewError::FeeEstimateArithmeticMismatch);
        }
        Ok(Self {
            exec_gas_limit: params.exec_gas_limit,
            max_fee_per_gas_wei: params.max_fee_per_gas_wei,
            max_priority_fee_per_gas_wei: params.max_priority_fee_per_gas_wei,
            l1_data_fee_ceiling_wei: params.l1_data_fee_ceiling_wei,
            total_fee_ceiling_wei: params.total_fee_ceiling_wei,
        })
    }

    /// Returns `exec_gas_limit`.
    #[must_use]
    pub const fn exec_gas_limit(&self) -> u64 {
        self.exec_gas_limit
    }
    /// Returns `max_fee_per_gas_wei`.
    #[must_use]
    pub const fn max_fee_per_gas_wei(&self) -> u128 {
        self.max_fee_per_gas_wei
    }
    /// Returns `max_priority_fee_per_gas_wei`.
    #[must_use]
    pub const fn max_priority_fee_per_gas_wei(&self) -> u128 {
        self.max_priority_fee_per_gas_wei
    }
    /// Returns `l1_data_fee_ceiling_wei`.
    #[must_use]
    pub const fn l1_data_fee_ceiling_wei(&self) -> u128 {
        self.l1_data_fee_ceiling_wei
    }
    /// Returns `total_fee_ceiling_wei`.
    #[must_use]
    pub const fn total_fee_ceiling_wei(&self) -> u128 {
        self.total_fee_ceiling_wei
    }
}

impl ChainPqVectorResourceEstimate {
    /// Validates `Chain_PQ` three-dimensional `[exec_gas, transient_witness_bytes, archive_bytes]` plus `StateSlotQuota` refundable deposit ceiling via `u128::checked_mul` and `u128::checked_add` (`LC-07`, `LC-10`, `R13`).
    pub fn try_new(
        params: ChainPqVectorResourceEstimateConstructorParams,
    ) -> ChainPqVectorResourceEstimateTryNewReturn {
        if params.exec_gas == 0 || params.exec_gas_price_atomic == 0 {
            return Err(ChainLedgerViewError::FeeEstimateArithmeticMismatch);
        }
        if params.state_slot_count == 0 && params.refundable_state_slot_deposit_atomic != 0 {
            return Err(ChainLedgerViewError::FeeEstimateArithmeticMismatch);
        }
        let exec_cost = checked_mul_u64_u128(params.exec_gas, params.exec_gas_price_atomic)?;
        let witness_cost = checked_mul_u64_u128(
            params.transient_witness_bytes,
            params.transient_witness_byte_price_atomic,
        )?;
        let archive_cost =
            checked_mul_u64_u128(params.archive_bytes, params.archive_byte_price_atomic)?;
        let expected_total = exec_cost
            .checked_add(witness_cost)
            .and_then(|sum| sum.checked_add(archive_cost))
            .and_then(|sum| sum.checked_add(params.refundable_state_slot_deposit_atomic))
            .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
        if params.total_vector_fee_ceiling_atomic != expected_total {
            return Err(ChainLedgerViewError::FeeEstimateArithmeticMismatch);
        }
        Ok(Self {
            exec_gas: params.exec_gas,
            exec_gas_price_atomic: params.exec_gas_price_atomic,
            transient_witness_bytes: params.transient_witness_bytes,
            transient_witness_byte_price_atomic: params.transient_witness_byte_price_atomic,
            archive_bytes: params.archive_bytes,
            archive_byte_price_atomic: params.archive_byte_price_atomic,
            state_slot_count: params.state_slot_count,
            refundable_state_slot_deposit_atomic: params.refundable_state_slot_deposit_atomic,
            total_vector_fee_ceiling_atomic: params.total_vector_fee_ceiling_atomic,
        })
    }

    /// Returns `exec_gas`.
    #[must_use]
    pub const fn exec_gas(&self) -> u64 {
        self.exec_gas
    }
    /// Returns `exec_gas_price_atomic`.
    #[must_use]
    pub const fn exec_gas_price_atomic(&self) -> u128 {
        self.exec_gas_price_atomic
    }
    /// Returns `transient_witness_bytes`.
    #[must_use]
    pub const fn transient_witness_bytes(&self) -> u64 {
        self.transient_witness_bytes
    }
    /// Returns `transient_witness_byte_price_atomic`.
    #[must_use]
    pub const fn transient_witness_byte_price_atomic(&self) -> u128 {
        self.transient_witness_byte_price_atomic
    }
    /// Returns `archive_bytes`.
    #[must_use]
    pub const fn archive_bytes(&self) -> u64 {
        self.archive_bytes
    }
    /// Returns `archive_byte_price_atomic`.
    #[must_use]
    pub const fn archive_byte_price_atomic(&self) -> u128 {
        self.archive_byte_price_atomic
    }
    /// Returns `state_slot_count`.
    #[must_use]
    pub const fn state_slot_count(&self) -> u32 {
        self.state_slot_count
    }
    /// Returns `refundable_state_slot_deposit_atomic`.
    #[must_use]
    pub const fn refundable_state_slot_deposit_atomic(&self) -> u128 {
        self.refundable_state_slot_deposit_atomic
    }
    /// Returns `total_vector_fee_ceiling_atomic`.
    #[must_use]
    pub const fn total_vector_fee_ceiling_atomic(&self) -> u128 {
        self.total_vector_fee_ceiling_atomic
    }
}

impl SponsorshipAllowanceEvaluation {
    /// Validates non-zero limits and verifies `quota_status` against checked global-then-liability-then-identity cap addition (`LC-07`, `LC-10`).
    pub fn try_new(
        params: SponsorshipAllowanceEvaluationConstructorParams,
    ) -> SponsorshipAllowanceEvaluationTryNewReturn {
        let _ = params
            .acting_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: params.acting_principal.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        if params.requested_cost_units == 0
            || params.window_global_budget_limit == 0
            || params.max_outstanding_liability_limit == 0
            || params.identity_window_limit == 0
            || params.window_global_spent_before > params.window_global_budget_limit
            || params.outstanding_liability_before > params.max_outstanding_liability_limit
            || params.identity_window_spent_before > params.identity_window_limit
        {
            return Err(ChainLedgerViewError::FeeEstimateArithmeticMismatch);
        }
        let expected = evaluate_expected_sponsorship_status(&params)?;
        if params.quota_status != expected {
            return Err(ChainLedgerViewError::InconsistentSponsorshipQuotaStatus {
                expected,
                actual: params.quota_status,
            });
        }
        Ok(Self {
            acting_principal: params.acting_principal,
            requested_cost_units: params.requested_cost_units,
            window_global_spent_before: params.window_global_spent_before,
            window_global_budget_limit: params.window_global_budget_limit,
            outstanding_liability_before: params.outstanding_liability_before,
            max_outstanding_liability_limit: params.max_outstanding_liability_limit,
            identity_window_spent_before: params.identity_window_spent_before,
            identity_window_limit: params.identity_window_limit,
            quota_status: params.quota_status,
        })
    }

    /// Narrows `self` by `acting_principal.form_descriptor()` with zero runtime checks.
    #[must_use]
    pub fn into_chain_narrowing(self) -> SponsorshipAllowanceChainNarrowing {
        match self.acting_principal.form_descriptor() {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                SponsorshipAllowanceChainNarrowing::Base(BaseSponsorshipAllowanceEvaluation {
                    inner: self,
                })
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                SponsorshipAllowanceChainNarrowing::ChainPq(ChainPqSponsorshipAllowanceEvaluation {
                    inner: self,
                })
            }
        }
    }

    /// Borrows `acting_principal`.
    #[must_use]
    pub const fn acting_principal(&self) -> &PrincipalId {
        &self.acting_principal
    }
    /// Returns `requested_cost_units`.
    #[must_use]
    pub const fn requested_cost_units(&self) -> u128 {
        self.requested_cost_units
    }
    /// Returns `window_global_spent_before`.
    #[must_use]
    pub const fn window_global_spent_before(&self) -> u128 {
        self.window_global_spent_before
    }
    /// Returns `window_global_budget_limit`.
    #[must_use]
    pub const fn window_global_budget_limit(&self) -> u128 {
        self.window_global_budget_limit
    }
    /// Returns `outstanding_liability_before`.
    #[must_use]
    pub const fn outstanding_liability_before(&self) -> u128 {
        self.outstanding_liability_before
    }
    /// Returns `max_outstanding_liability_limit`.
    #[must_use]
    pub const fn max_outstanding_liability_limit(&self) -> u128 {
        self.max_outstanding_liability_limit
    }
    /// Returns `identity_window_spent_before`.
    #[must_use]
    pub const fn identity_window_spent_before(&self) -> u128 {
        self.identity_window_spent_before
    }
    /// Returns `identity_window_limit`.
    #[must_use]
    pub const fn identity_window_limit(&self) -> u128 {
        self.identity_window_limit
    }
    /// Returns `quota_status`.
    #[must_use]
    pub const fn quota_status(&self) -> SponsorshipQuotaStatus {
        self.quota_status
    }
}

impl BaseSponsorshipAllowanceEvaluation {
    /// Borrows the inner [`SponsorshipAllowanceEvaluation`].
    #[must_use]
    pub const fn as_sponsorship_allowance_evaluation(&self) -> &SponsorshipAllowanceEvaluation {
        &self.inner
    }

    /// Unwraps back into [`SponsorshipAllowanceEvaluation`].
    #[must_use]
    pub fn into_sponsorship_allowance_evaluation(self) -> SponsorshipAllowanceEvaluation {
        self.inner
    }
}

impl ChainPqSponsorshipAllowanceEvaluation {
    /// Borrows the inner [`SponsorshipAllowanceEvaluation`].
    #[must_use]
    pub const fn as_sponsorship_allowance_evaluation(&self) -> &SponsorshipAllowanceEvaluation {
        &self.inner
    }

    /// Unwraps back into [`SponsorshipAllowanceEvaluation`].
    #[must_use]
    pub fn into_sponsorship_allowance_evaluation(self) -> SponsorshipAllowanceEvaluation {
        self.inner
    }
}

impl ChainMeteringEstimate {
    /// Projects the owning [`ChainIdentifier`] (`Base` vs `ChainPq`).
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        match self {
            Self::BaseEvm(_) => ChainIdentifier::Base,
            Self::ChainPqVector(_) => ChainIdentifier::ChainPq,
        }
    }
}

impl ChainResourceEstimate {
    /// Validates chain parity across `settlement_reference`, `metering`, optional `sponsorship_evaluation`, and `Chain_PQ` precompile posture presence (`LC-07`, `LC-10`, `R13`).
    pub fn try_new(
        params: ChainResourceEstimateConstructorParams,
    ) -> ChainResourceEstimateTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        let metering_chain = params.metering.chain_identifier();
        if chain != metering_chain {
            return Err(ChainLedgerViewError::ChainIdentifierMismatch {
                expected: chain,
                actual: metering_chain,
            });
        }
        if let Some(ref eval) = params.sponsorship_evaluation {
            validate_principal_for_chain(chain, eval.acting_principal())?;
        }
        match chain {
            ChainIdentifier::Base => {
                if params.pq_utility_precompile_posture.is_some()
                    || params.pq_stark_verifier_posture.is_some()
                {
                    return Err(ChainLedgerViewError::ChainPqPosturePresenceMismatch { chain });
                }
            }
            ChainIdentifier::ChainPq => {
                if params.pq_utility_precompile_posture.is_none()
                    || params.pq_stark_verifier_posture.is_none()
                {
                    return Err(ChainLedgerViewError::ChainPqPosturePresenceMismatch { chain });
                }
            }
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            metering: params.metering,
            sponsorship_evaluation: params.sponsorship_evaluation,
            pq_utility_precompile_posture: params.pq_utility_precompile_posture,
            pq_stark_verifier_posture: params.pq_stark_verifier_posture,
        })
    }

    /// Constructs [`ChainResourceEstimate`] infallibly from narrowed typed state with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedChainResourceEstimateParams) -> Self {
        match params.bundle {
            ValidatedChainResourceMeteringBundle::BaseEvm {
                settlement_reference,
                fee_estimate,
                sponsorship_evaluation,
            } => Self {
                settlement_reference: settlement_reference.into_settlement_reference(),
                metering: ChainMeteringEstimate::BaseEvm(fee_estimate),
                sponsorship_evaluation: sponsorship_evaluation
                    .map(BaseSponsorshipAllowanceEvaluation::into_sponsorship_allowance_evaluation),
                pq_utility_precompile_posture: None,
                pq_stark_verifier_posture: None,
            },
            ValidatedChainResourceMeteringBundle::ChainPqVector {
                settlement_reference,
                vector_estimate,
                sponsorship_evaluation,
                pq_utility_precompile_posture,
                pq_stark_verifier_posture,
            } => Self {
                settlement_reference: settlement_reference.into_settlement_reference(),
                metering: ChainMeteringEstimate::ChainPqVector(vector_estimate),
                sponsorship_evaluation: sponsorship_evaluation.map(
                    ChainPqSponsorshipAllowanceEvaluation::into_sponsorship_allowance_evaluation,
                ),
                pq_utility_precompile_posture: Some(pq_utility_precompile_posture),
                pq_stark_verifier_posture: Some(pq_stark_verifier_posture),
            },
        }
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Returns `metering`.
    #[must_use]
    pub const fn metering(&self) -> ChainMeteringEstimate {
        self.metering
    }
    /// Borrows optional `sponsorship_evaluation`.
    #[must_use]
    pub const fn sponsorship_evaluation(&self) -> Option<&SponsorshipAllowanceEvaluation> {
        self.sponsorship_evaluation.as_ref()
    }
    /// Returns `pq_utility_precompile_posture`.
    #[must_use]
    pub const fn pq_utility_precompile_posture(&self) -> Option<PqUtilityPrecompilePosture> {
        self.pq_utility_precompile_posture
    }
    /// Returns `pq_stark_verifier_posture`.
    #[must_use]
    pub const fn pq_stark_verifier_posture(&self) -> Option<PqStarkVerifierPosture> {
        self.pq_stark_verifier_posture
    }
}

impl VerifiedReferenceObservationClock {
    /// Validates `observed_at_unix_millis >= 1` and monotonic millisecond ordering `>= block_timestamp_unix_seconds.checked_mul(1_000)`.
    pub fn try_new(
        params: VerifiedReferenceObservationClockConstructorParams,
    ) -> VerifiedReferenceObservationClockTryNewReturn {
        if params.observed_at_unix_millis == 0 {
            return Err(ChainLedgerViewError::ZeroTimestamp);
        }
        let reference_unix_seconds = params.settlement_reference.block_timestamp_unix_seconds();
        let min_millis = reference_unix_seconds
            .checked_mul(1_000)
            .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
        if params.observed_at_unix_millis < min_millis {
            let observed_unix_seconds = params
                .observed_at_unix_millis
                .checked_div(1_000)
                .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
            return Err(ChainLedgerViewError::ObservationPrecedesReference {
                reference_unix_seconds,
                observed_unix_seconds,
            });
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            observed_at_unix_millis: params.observed_at_unix_millis,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Returns `observed_at_unix_millis`.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }
}

impl ChainReadObservationContext {
    /// Validates monotonic millisecond observation ordering and constructs [`ChainReadObservationContext`] (`LC-04`, `LC-06`, `LC-07`, `R13`).
    pub fn try_new(
        params: ChainReadObservationContextConstructorParams,
    ) -> ChainReadObservationContextTryNewReturn {
        let observation_clock = VerifiedReferenceObservationClock::try_new(
            VerifiedReferenceObservationClockConstructorParams {
                settlement_reference: params.settlement_reference,
                observed_at_unix_millis: params.observed_at_unix_millis,
            },
        )?;
        Ok(Self::from_validated(
            ValidatedChainReadObservationContextParams {
                observation_clock,
                stage_idempotency_key: params.stage_idempotency_key,
                fencing_token: params.fencing_token,
                input_fingerprint: params.input_fingerprint,
            },
        ))
    }

    /// Constructs [`ChainReadObservationContext`] infallibly from a validated [`VerifiedReferenceObservationClock`] with zero runtime checks.
    #[must_use]
    pub const fn from_validated(params: ValidatedChainReadObservationContextParams) -> Self {
        Self {
            observation_clock: params.observation_clock,
            stage_idempotency_key: params.stage_idempotency_key,
            fencing_token: params.fencing_token,
            input_fingerprint: params.input_fingerprint,
        }
    }

    /// Computes a secret-safe `KMAC256` [`InputFingerprint`] by shared borrow under [`CHAIN_READ_OBSERVATION_DIGEST_CUSTOMIZATION`] without consuming `params.target`.
    pub fn fingerprint_single_use_target(
        params: SingleUseObservationFingerprintParams<'_>,
    ) -> ObservationFingerprintReturn {
        let digest = params
            .target
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: CHAIN_READ_OBSERVATION_DIGEST_CUSTOMIZATION,
                context: params.context,
            })
            .map_err(ChainLedgerViewError::SingleUseWrapper)?;
        InputFingerprint::try_new(InputFingerprintConstructorParams { digest })
            .map_err(ChainLedgerViewError::IdempotencyPrimitive)
    }

    /// Returns the validated [`VerifiedReferenceObservationClock`].
    #[must_use]
    pub const fn observation_clock(&self) -> VerifiedReferenceObservationClock {
        self.observation_clock
    }
    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        self.observation_clock.settlement_reference()
    }
    /// Returns `observed_at_unix_millis`.
    #[must_use]
    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observation_clock.observed_at_unix_millis()
    }
    /// Returns `stage_idempotency_key`.
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<StageIdempotencyKey> {
        self.stage_idempotency_key
    }
    /// Returns `fencing_token`.
    #[must_use]
    pub const fn fencing_token(&self) -> Option<FencingToken> {
        self.fencing_token
    }
    /// Returns `input_fingerprint`.
    #[must_use]
    pub const fn input_fingerprint(&self) -> Option<InputFingerprint> {
        self.input_fingerprint
    }
}
