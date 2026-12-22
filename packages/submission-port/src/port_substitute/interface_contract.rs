//! Cohesive `dyn`-compatible port-contract driver and subject-factory traits, [`SubmissionSubstituteSubjectFactory`], four-slot runner types, and named future/function-pointer aliases for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace};

use crate::call::{SubmissionConsumerRegressionCase, SubmissionProducerRegressionCase};
use crate::declaration::{
    SubmissionDeduplicationKey, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclaration,
};
use crate::error::SubmissionError;
use crate::reconcile::SharedSubmissionPort;

use super::interface_identifiers_and_errors::{
    SubmissionConfirmationMode, SubmissionPortContractRunnerReturn,
};

/// Direct two-arm return alias for [`ISubmissionPortContractDriver::advance_confirmation`].
pub type PortContractConfirmationReturn = Result<SettlementTierIdentifier, SubmissionError>;

/// Heap-allocated `Send` future returned by [`ISubmissionPortContractDriver::advance_confirmation`].
pub type PortContractConfirmationFuture<'a> =
    Pin<Box<dyn Future<Output = PortContractConfirmationReturn> + Send + 'a>>;

/// Direct two-arm return alias for [`ISubmissionPortContractDriver::advance_subject_clock`].
pub type PortContractClockReturn = Result<u64, SubmissionError>;

/// Heap-allocated `Send` future returned by [`ISubmissionPortContractDriver::advance_subject_clock`].
pub type PortContractClockFuture<'a> =
    Pin<Box<dyn Future<Output = PortContractClockReturn> + Send + 'a>>;

/// Control parameters for [`ISubmissionPortContractDriver::advance_confirmation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePortContractConfirmationParams {
    /// Target non-regressing [`SettlementTierIdentifier`] to observe on the submission.
    pub target_tier: SettlementTierIdentifier,
}

/// Invocation payload for [`ISubmissionPortContractDriver::advance_confirmation`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePortContractConfirmationPayload {
    /// Signature-byte-independent `X33` explicit-`IntentNonce` deduplication key identifying the submission.
    pub deduplication_key: SubmissionDeduplicationKey,
}

/// Control parameters for [`ISubmissionPortContractDriver::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePortContractClockParams {
    /// Deterministic virtual-clock advance delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`ISubmissionPortContractDriver::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePortContractClockPayload;

/// Cohesive, strictly `dyn`-compatible port-contract driver advancing confirmation tiers and virtual subject clocks without wall-clock sleeps (`LC-13`, `XA-03`).
pub trait ISubmissionPortContractDriver: Send + Sync {
    /// Advances confirmation for `payload.deduplication_key` to `params.target_tier` and returns the observed tier.
    fn advance_confirmation<'a>(
        &'a self,
        params: AdvancePortContractConfirmationParams,
        payload: AdvancePortContractConfirmationPayload,
    ) -> PortContractConfirmationFuture<'a>;

    /// Advances the prepared subject's clock by `params.delta_millis` and returns the updated Unix timestamp in milliseconds.
    fn advance_subject_clock<'a>(
        &'a self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> PortContractClockFuture<'a>;
}

/// Shared dynamically dispatchable [`ISubmissionPortContractDriver`] handle.
pub type SharedSubmissionPortContractDriver = Arc<dyn ISubmissionPortContractDriver>;

/// Control parameters for [`ISubmissionPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareSubmissionContractSubjectParams {
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Initial confirmation progression mode for the prepared subject.
    pub confirmation_mode: SubmissionConfirmationMode,
    /// Optional sponsor pool budget override (`None` uses the factory's default budget).
    pub initial_sponsor_budget_units: Option<u64>,
}

/// Fieldless invocation payload for [`ISubmissionPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareSubmissionContractSubjectPayload;

/// Isolated port-contract subject pairing its validated declaration, shared `ISubmissionPort`, starting timestamp, and shared `ISubmissionPortContractDriver` (`LC-13`, `XA-03`).
#[derive(Clone)]
pub struct PreparedSubmissionPortContractSubject {
    /// Validated submission member capability declaration under test.
    pub declaration: SubmissionMemberDeclaration,
    /// Shared dynamically dispatchable [`crate::port::ISubmissionPort`] handle.
    pub port: SharedSubmissionPort,
    /// Starting virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Shared dynamically dispatchable [`ISubmissionPortContractDriver`] controlling confirmation progression and subject clock.
    pub driver: SharedSubmissionPortContractDriver,
}

/// Direct two-arm return alias for [`ISubmissionPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareSubmissionContractSubjectReturn =
    Result<PreparedSubmissionPortContractSubject, SubmissionError>;

/// Cohesive, strictly `dyn`-compatible subject factory spawning isolated submission port subjects for [`super::run_submission_port_contract`].
pub trait ISubmissionPortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedSubmissionPortContractSubject`] configured by `params`.
    fn prepare_port_contract_subject(
        &self,
        params: PrepareSubmissionContractSubjectParams,
        payload: PrepareSubmissionContractSubjectPayload,
    ) -> PrepareSubmissionContractSubjectReturn;
}

/// Shared dynamically dispatchable [`ISubmissionPortContractSubjectFactory`] handle.
pub type SharedSubmissionPortContractSubjectFactory =
    Arc<dyn ISubmissionPortContractSubjectFactory>;

/// Constructor parameters for [`SubmissionSubstituteSubjectFactory::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionSubstituteSubjectFactoryConstructorParams {
    /// Validated submission member capability declaration shared across spawned subjects.
    pub declaration: SubmissionMemberDeclaration,
    /// Default initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub default_initial_unix_millis: u64,
    /// Default initial sponsor pool budget (`0` on `SelfFunded`; `<= MAX_SPONSOR_UNITS` on `Sponsored`).
    pub default_sponsor_budget_units: u64,
    /// Per-submission sponsorship cost (`0` on `SelfFunded`; `MIN_SPONSOR_UNITS..=declaration.max_sponsor_units()` on `Sponsored`).
    pub units_per_sponsored_submission: u64,
    /// Whether spawned subjects reject stale nonces at or below the account's consumed nonce floor.
    pub enforce_monotonic_nonce_floor: bool,
}

/// Validated subject factory spawning isolated `Healthy` [`super::SubmissionPortSubstitute`] instances paired with their [`ISubmissionPortContractDriver`] handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionSubstituteSubjectFactory {
    pub(super) declaration: SubmissionMemberDeclaration,
    pub(super) default_initial_unix_millis: NonZeroU64,
    pub(super) default_sponsor_budget_units: u64,
    pub(super) units_per_sponsored_submission: u64,
    pub(super) enforce_monotonic_nonce_floor: bool,
}

/// Collaborator dependency bundle for [`super::run_submission_port_contract`].
#[derive(Clone)]
pub struct SubmissionPortContractRunnerDeps {
    /// Subject factory constructing isolated submission subjects per port-contract check.
    pub subject_factory: SharedSubmissionPortContractSubjectFactory,
}

/// Deterministic sample-count, seed, and starting-clock parameters for [`super::run_submission_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionPortContractRunnerParams {
    /// Number of deterministic seeded `proptest` samples per baseline combination (`1..=64`).
    pub proptest_cases: u32,
    /// Deterministic base seed driving multi-sample generation.
    pub seed: u64,
    /// Starting virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Target chain IDs and persisted producer/consumer regression fixtures supplied to [`super::run_submission_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionPortContractRunnerPayload {
    /// Concrete `CAIP-2` chain IDs keyed by `Caip2ChainNamespace` covering every namespace accepted by the subject's declaration.
    pub target_chain_ids: BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    /// Persisted producer-contract regression cases replayed ahead of seeded baseline runs.
    pub producer_regressions: Vec<SubmissionProducerRegressionCase>,
    /// Persisted consumer-contract regression cases replayed ahead of seeded baseline runs.
    pub consumer_regressions: Vec<SubmissionConsumerRegressionCase>,
}

/// Summary report returned when all eight [`super::SubmissionPortContractCheck`] checks pass without violation (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`, `XA-11`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionPortContractReport {
    /// Submission adapter member identifier reported by the subject's declaration.
    pub member_identifier: SubmissionIdentifier,
    /// Orthogonal funding mode reported by the subject's declaration.
    pub funding_mode: SubmissionFundingMode,
    /// Number of closed [`super::SubmissionPortContractCheck`] checks verified (`8`).
    pub verified_check_count: u16,
    /// Total deterministic and seeded cases verified across all eight checks.
    pub verified_case_count: u32,
}

/// Heap-allocated `Send` future returned by [`super::run_submission_port_contract`].
pub type SubmissionPortContractRunnerFuture<'a> =
    Pin<Box<dyn Future<Output = SubmissionPortContractRunnerReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer alias matching [`super::run_submission_port_contract`].
pub type RunSubmissionPortContractFn = for<'a> fn(
    &'a SubmissionPortContractRunnerDeps,
    SubmissionPortContractRunnerParams,
    SubmissionPortContractRunnerPayload,
) -> SubmissionPortContractRunnerFuture<'a>;
