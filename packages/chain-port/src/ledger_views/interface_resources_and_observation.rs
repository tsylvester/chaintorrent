//! `Base` EIP-1559/L1-data fee estimates, `Chain_PQ` three-dimensional vector and `StateSlotQuota` resource estimates, fee-sponsorship cap evaluations, and keyed-digest read-path observation views for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::PrincipalId;

use super::interface::{
    PqStarkVerifierPosture, PqUtilityPrecompilePosture, SponsorshipQuotaStatus,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_references_and_auth::{
    BaseSettlementReference, ChainPqSettlementReference, SettlementReference,
};

/// Constructor parameters for [`BaseFeeEstimate::try_new`] (`LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BaseFeeEstimateConstructorParams {
    /// Non-zero EVM execution gas limit (`>= 1`).
    pub exec_gas_limit: u64,
    /// Non-zero EIP-1559 max fee per gas in wei (`>= 1`).
    pub max_fee_per_gas_wei: u128,
    /// EIP-1559 priority fee per gas in wei (`<= max_fee_per_gas_wei`).
    pub max_priority_fee_per_gas_wei: u128,
    /// Base L1 data posting fee ceiling in wei.
    pub l1_data_fee_ceiling_wei: u128,
    /// Exact checked total fee ceiling (`exec_gas_limit * max_fee_per_gas_wei + l1_data_fee_ceiling_wei`).
    pub total_fee_ceiling_wei: u128,
}

/// Two-arm boundary constructor return type for [`BaseFeeEstimate::try_new`].
pub type BaseFeeEstimateTryNewReturn = Result<BaseFeeEstimate, ChainLedgerViewError>;

/// Validated `Base` EIP-1559 execution plus L1-data fee ceiling estimate (`LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BaseFeeEstimate {
    pub(super) exec_gas_limit: u64,
    pub(super) max_fee_per_gas_wei: u128,
    pub(super) max_priority_fee_per_gas_wei: u128,
    pub(super) l1_data_fee_ceiling_wei: u128,
    pub(super) total_fee_ceiling_wei: u128,
}

/// Constructor parameters for [`ChainPqVectorResourceEstimate::try_new`] (`LC-07`, `LC-10`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainPqVectorResourceEstimateConstructorParams {
    /// Non-zero `QRVM` execution gas units (`>= 1`).
    pub exec_gas: u64,
    /// Non-zero atomic unit price per execution gas (`>= 1`).
    pub exec_gas_price_atomic: u128,
    /// Transient post-quantum signature/proof witness byte count.
    pub transient_witness_bytes: u64,
    /// Atomic unit price per transient witness byte.
    pub transient_witness_byte_price_atomic: u128,
    /// Segregated archive `E_n` envelope byte count.
    pub archive_bytes: u64,
    /// Atomic unit price per archive byte.
    pub archive_byte_price_atomic: u128,
    /// Newly allocated `StateSlotQuota` slot count.
    pub state_slot_count: u32,
    /// Refundable `StateSlotQuota` atomic deposit (`0` required when `state_slot_count == 0`).
    pub refundable_state_slot_deposit_atomic: u128,
    /// Exact checked three-dimensional vector plus refundable deposit fee ceiling.
    pub total_vector_fee_ceiling_atomic: u128,
}

/// Two-arm boundary constructor return type for [`ChainPqVectorResourceEstimate::try_new`].
pub type ChainPqVectorResourceEstimateTryNewReturn =
    Result<ChainPqVectorResourceEstimate, ChainLedgerViewError>;

/// Validated `Chain_PQ` three-dimensional `[exec_gas, transient_witness_bytes, archive_bytes]` plus `StateSlotQuota` resource estimate (`LC-07`, `LC-10`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainPqVectorResourceEstimate {
    pub(super) exec_gas: u64,
    pub(super) exec_gas_price_atomic: u128,
    pub(super) transient_witness_bytes: u64,
    pub(super) transient_witness_byte_price_atomic: u128,
    pub(super) archive_bytes: u64,
    pub(super) archive_byte_price_atomic: u128,
    pub(super) state_slot_count: u32,
    pub(super) refundable_state_slot_deposit_atomic: u128,
    pub(super) total_vector_fee_ceiling_atomic: u128,
}

/// Constructor parameters for [`SponsorshipAllowanceEvaluation::try_new`] (`LC-07`, `LC-10`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SponsorshipAllowanceEvaluationConstructorParams {
    /// Principal requesting sponsored fee execution.
    pub acting_principal: PrincipalId,
    /// Non-zero requested sponsorship cost units (`>= 1`).
    pub requested_cost_units: u128,
    /// Global rolling window spend prior to this request (`<= window_global_budget_limit`).
    pub window_global_spent_before: u128,
    /// Non-zero global rolling window sponsorship budget limit (`>= 1`).
    pub window_global_budget_limit: u128,
    /// Outstanding unsettled sponsorship liability prior to this request (`<= max_outstanding_liability_limit`).
    pub outstanding_liability_before: u128,
    /// Non-zero maximum outstanding liability ceiling (`>= 1`).
    pub max_outstanding_liability_limit: u128,
    /// Per-identity rolling window spend prior to this request (`<= identity_window_limit`).
    pub identity_window_spent_before: u128,
    /// Non-zero per-identity rolling window cap (`>= 1`).
    pub identity_window_limit: u128,
    /// Reported quota status matching checked global-then-liability-then-identity comparison.
    pub quota_status: SponsorshipQuotaStatus,
}

/// Two-arm boundary constructor return type for [`SponsorshipAllowanceEvaluation::try_new`].
pub type SponsorshipAllowanceEvaluationTryNewReturn =
    Result<SponsorshipAllowanceEvaluation, ChainLedgerViewError>;

/// Validated fee-sponsorship cap evaluation reporting exact admission or cap-exhaustion failure status (`LC-07`, `LC-10`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SponsorshipAllowanceEvaluation {
    pub(super) acting_principal: PrincipalId,
    pub(super) requested_cost_units: u128,
    pub(super) window_global_spent_before: u128,
    pub(super) window_global_budget_limit: u128,
    pub(super) outstanding_liability_before: u128,
    pub(super) max_outstanding_liability_limit: u128,
    pub(super) identity_window_spent_before: u128,
    pub(super) identity_window_limit: u128,
    pub(super) quota_status: SponsorshipQuotaStatus,
}

/// Validated [`SponsorshipAllowanceEvaluation`] narrowed to `Base` (`EvmBytes20` principal).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BaseSponsorshipAllowanceEvaluation {
    pub(super) inner: SponsorshipAllowanceEvaluation,
}

/// Validated [`SponsorshipAllowanceEvaluation`] narrowed to `Chain_PQ` (`ProtocolBytes64` principal).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainPqSponsorshipAllowanceEvaluation {
    pub(super) inner: SponsorshipAllowanceEvaluation,
}

/// Closed consuming chain-narrowing sum returned by [`SponsorshipAllowanceEvaluation::into_chain_narrowing`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SponsorshipAllowanceChainNarrowing {
    /// Narrowed `Base` sponsorship evaluation.
    Base(BaseSponsorshipAllowanceEvaluation),
    /// Narrowed `Chain_PQ` sponsorship evaluation.
    ChainPq(ChainPqSponsorshipAllowanceEvaluation),
}

/// Closed chain-aligned fee or vector metering sum carried on [`ChainResourceEstimate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainMeteringEstimate {
    /// `Base` EIP-1559 plus L1-data fee ceiling estimate.
    BaseEvm(BaseFeeEstimate),
    /// `Chain_PQ` three-dimensional vector plus `StateSlotQuota` resource estimate.
    ChainPqVector(ChainPqVectorResourceEstimate),
}

/// Boundary constructor parameters for [`ChainResourceEstimate::try_new`] (`LC-07`, `LC-10`, `R13`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainResourceEstimateConstructorParams {
    /// Consensus snapshot reference at which metering was estimated.
    pub settlement_reference: SettlementReference,
    /// Chain-matching fee or three-dimensional vector metering estimate.
    pub metering: ChainMeteringEstimate,
    /// Optional chain-matching sponsorship cap evaluation.
    pub sponsorship_evaluation: Option<SponsorshipAllowanceEvaluation>,
    /// `Chain_PQ` utility precompile posture (`None` on `Base`, `Some` on `ChainPq`).
    pub pq_utility_precompile_posture: Option<PqUtilityPrecompilePosture>,
    /// `Chain_PQ` `0x0C` `pqStarkVerify` posture (`None` on `Base`, `Some` on `ChainPq`).
    pub pq_stark_verifier_posture: Option<PqStarkVerifierPosture>,
}

/// Closed chain-narrowed metering bundle consumed by infallible [`ChainResourceEstimate::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ValidatedChainResourceMeteringBundle {
    /// Validated `Base` reference, fee estimate, and optional `Base` sponsorship evaluation.
    BaseEvm {
        /// Narrowed `Base` settlement reference.
        settlement_reference: BaseSettlementReference,
        /// Validated `Base` fee ceiling estimate.
        fee_estimate: BaseFeeEstimate,
        /// Optional narrowed `Base` sponsorship cap evaluation.
        sponsorship_evaluation: Option<BaseSponsorshipAllowanceEvaluation>,
    },
    /// Validated `Chain_PQ` reference, vector estimate, optional `Chain_PQ` sponsorship evaluation, and `Chain_PQ` postures.
    ChainPqVector {
        /// Narrowed `Chain_PQ` settlement reference.
        settlement_reference: ChainPqSettlementReference,
        /// Validated `Chain_PQ` three-dimensional vector resource estimate.
        vector_estimate: ChainPqVectorResourceEstimate,
        /// Optional narrowed `Chain_PQ` sponsorship cap evaluation.
        sponsorship_evaluation: Option<ChainPqSponsorshipAllowanceEvaluation>,
        /// Mandatory `Chain_PQ` utility precompile posture.
        pq_utility_precompile_posture: PqUtilityPrecompilePosture,
        /// Mandatory `Chain_PQ` `0x0C` FRI-STARK verifier posture.
        pq_stark_verifier_posture: PqStarkVerifierPosture,
    },
}

/// Validated parameters consumed by infallible [`ChainResourceEstimate::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedChainResourceEstimateParams {
    /// Chain-narrowed validated metering, sponsorship, and posture bundle.
    pub bundle: ValidatedChainResourceMeteringBundle,
}

/// Two-arm boundary constructor return type for [`ChainResourceEstimate::try_new`].
pub type ChainResourceEstimateTryNewReturn = Result<ChainResourceEstimate, ChainLedgerViewError>;

/// Validated chain-aligned fee/vector resource estimate with optional sponsorship cap evaluation and `Chain_PQ` precompile postures (`LC-07`, `LC-10`, `R13`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainResourceEstimate {
    pub(super) settlement_reference: SettlementReference,
    pub(super) metering: ChainMeteringEstimate,
    pub(super) sponsorship_evaluation: Option<SponsorshipAllowanceEvaluation>,
    pub(super) pq_utility_precompile_posture: Option<PqUtilityPrecompilePosture>,
    pub(super) pq_stark_verifier_posture: Option<PqStarkVerifierPosture>,
}

/// Constructor parameters for [`VerifiedReferenceObservationClock::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedReferenceObservationClockConstructorParams {
    /// Consensus snapshot reference observed by the read path.
    pub settlement_reference: SettlementReference,
    /// Non-zero observation Unix timestamp in milliseconds (`>= block_timestamp_unix_seconds * 1_000`).
    pub observed_at_unix_millis: u64,
}

/// Two-arm boundary constructor return type for [`VerifiedReferenceObservationClock::try_new`].
pub type VerifiedReferenceObservationClockTryNewReturn =
    Result<VerifiedReferenceObservationClock, ChainLedgerViewError>;

/// Validated monotonic observation clock pairing a [`SettlementReference`] with `observed_at_unix_millis >= block_timestamp * 1_000`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedReferenceObservationClock {
    pub(super) settlement_reference: SettlementReference,
    pub(super) observed_at_unix_millis: u64,
}

/// Boundary constructor parameters for [`ChainReadObservationContext::try_new`] (`LC-04`, `LC-06`, `LC-07`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainReadObservationContextConstructorParams {
    /// Observed consensus snapshot reference.
    pub settlement_reference: SettlementReference,
    /// Monotonic observation Unix timestamp in milliseconds (`>= 1` and `>= block_timestamp_unix_seconds * 1_000`).
    pub observed_at_unix_millis: u64,
    /// Optional stage idempotency key correlating read observations across saga retries.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional lease fencing token governing concurrent observer validity.
    pub fencing_token: Option<FencingToken>,
    /// Optional secret-safe `KMAC256` input fingerprint.
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Validated parameters consumed by infallible [`ChainReadObservationContext::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedChainReadObservationContextParams {
    /// Validated monotonic observation clock.
    pub observation_clock: VerifiedReferenceObservationClock,
    /// Optional stage idempotency key.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional lease fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional secret-safe `KMAC256` input fingerprint.
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Borrow-only single-use target fingerprinting parameters for [`ChainReadObservationContext::fingerprint_single_use_target`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleUseObservationFingerprintParams<'a> {
    /// Borrowed move-only [`SingleUseWrapper`] fingerprinted in place without consumption.
    pub target: &'a SingleUseWrapper,
    /// Non-empty `KMAC256` PRF key slice.
    pub digest_key: &'a [u8],
    /// Public caller transcript context slice.
    pub context: &'a [u8],
}

/// Two-arm boundary constructor return type for [`ChainReadObservationContext::try_new`].
pub type ChainReadObservationContextTryNewReturn =
    Result<ChainReadObservationContext, ChainLedgerViewError>;

/// Two-arm borrow-only `KMAC256` fingerprinting return type for [`ChainReadObservationContext::fingerprint_single_use_target`].
pub type ObservationFingerprintReturn = Result<InputFingerprint, ChainLedgerViewError>;

/// Validated read-path observation context pairing monotonic millisecond clock, optional idempotency/fencing primitives, and borrow-only single-use fingerprinting (`LC-04`, `LC-06`, `LC-07`, `R13`).
///
/// # Examples
///
/// ```
/// // Covers: LC-04, LC-06, LC-07, R13, BRANCH-OBSERVATION-CONTEXT-FINGERPRINT-BORROWS-SINGLE-USE-WITHOUT-CONSUMPTION, BRANCH-OBSERVATION-CONTEXT-VALID-AND-INFALLIBLE
/// // Contract: ChainReadObservationContext::fingerprint_single_use_target computes an InputFingerprint by shared borrow without consuming the SingleUseWrapper, and from_validated constructs the context infallibly.
/// // Arrange: PublicUnscoped SingleUseWrapper, Base SettlementReference at timestamp 1_700_000_000, and VerifiedReferenceObservationClock at 1_700_000_500_000 ms.
/// // Act: fingerprint the borrowed wrapper, commit the unconsumed wrapper afterwards, and construct ChainReadObservationContext::from_validated.
/// // Assert: fingerprint is carried on the context and the SingleUseWrapper still commits cleanly after fingerprinting.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use chain_port::ledger_views::{
///     ChainIdentifier, ChainLedgerViewError, ChainReadObservationContext,
///     SettlementHeaderRoots, SettlementHeaderRootsConstructorParams, SettlementReference,
///     SettlementReferenceConstructorParams, SingleUseObservationFingerprintParams,
///     ValidatedChainReadObservationContextParams, VerifiedReferenceObservationClock,
///     VerifiedReferenceObservationClockConstructorParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
///
/// // Arrange
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 4,
///     },
///     material: SingleUseMaterial::Public(vec![0x10, 0x20, 0x30, 0x40]),
/// }).map_err(ChainLedgerViewError::SingleUseWrapper)?;
/// let roots = SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
///     block_hash: [0x21_u8; 32],
///     state_root: [0x22_u8; 32],
/// })?;
/// let reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
///     chain_identifier: ChainIdentifier::Base,
///     chain_id_number: 8_453,
///     block_height: 10,
///     settlement_tier: SettlementTierIdentifier::Soft,
///     block_timestamp_unix_seconds: 1_700_000_000,
///     header_roots: roots,
/// })?;
/// let clock = VerifiedReferenceObservationClock::try_new(
///     VerifiedReferenceObservationClockConstructorParams {
///         settlement_reference: reference,
///         observed_at_unix_millis: 1_700_000_500_000,
///     },
/// )?;
///
/// // Act
/// let fingerprint = ChainReadObservationContext::fingerprint_single_use_target(
///     SingleUseObservationFingerprintParams {
///         target: &wrapper,
///         digest_key: b"chaintorrent-observation-digest-key",
///         context: b"read-observation-v1",
///     },
/// )?;
/// let commit_receipt = wrapper
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::OutputEmission,
///     })
///     .map_err(|e| ChainLedgerViewError::SingleUseWrapper(e.reason))?;
/// let ctx = ChainReadObservationContext::from_validated(
///     ValidatedChainReadObservationContextParams {
///         observation_clock: clock,
///         stage_idempotency_key: None,
///         fencing_token: None,
///         input_fingerprint: Some(fingerprint),
///     },
/// );
///
/// // Assert
/// assert_eq!(ctx.input_fingerprint(), Some(fingerprint));
/// assert_eq!(commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainReadObservationContext {
    pub(super) observation_clock: VerifiedReferenceObservationClock,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) input_fingerprint: Option<InputFingerprint>,
}
