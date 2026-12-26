//! `test-support` contract-runner constants, closed identifiers, reconstructable regression fixtures, four-slot runner types, and named future/function aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    FirewallActivePresenceForm, FirewallIdentifier, FirewallInterfaceTarget, FirewallPresenceNonce,
    FirewallPresenceSlotFormDescriptor, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleSpec, FirewallStageEffectMode, FirewallStagePlanParams,
};
use crate::error::FirewallDisposition;

use super::interface::FirewallCallDeps;

/// Minimum admitted per-form seeded `proptest` sample count for firewall contract runners (`1`).
pub const MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM: usize = 1_usize;

/// Maximum admitted per-form seeded `proptest` sample count for firewall contract runners (`64`).
pub const MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM: usize = 64_usize;

/// Deterministic `32`-byte ChaCha PRNG seed used by default in firewall contract runners.
pub const FIREWALL_CONTRACT_DEFAULT_SEED: [u8; 32] = [0x46_u8; 32];

/// Non-empty `32`-byte `KMAC256` verification key used by default in producer output digest checks.
pub const FIREWALL_CONTRACT_DIGEST_KEY: [u8; 32] = [0x5A_u8; 32];

/// Closed identifier naming every unit contract-identifier domain in [`super`] for typed unknown-name refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallContractDomain {
    Domain,
    ProducerCheck,
    ConsumerCheck,
    BoundaryProbeKind,
}

/// Two-arm boundary text admission return type for [`FirewallContractDomain`].
pub type FirewallContractDomainAdmissionReturn =
    Result<FirewallContractDomain, FirewallContractIdentifierError>;

/// Closed identifier classifying each verification check enforced by [`super::run_firewall_producer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: SI-19@v2, ST-06@v2, BRANCH-CONTRACT-IDENTIFIER-SPELLING, BRANCH-CONTRACT-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CONTRACT-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: FirewallProducerContractCheck round-trips canonical spellings via try_from_name and refuses unknown names with FirewallContractDomain::ProducerCheck.
/// // Arrange: FirewallProducerContractCheck::AcceptedFreshConformity and unknown name "unknown_check".
/// // Act: read name(), admit via try_from_name, and attempt admission of "unknown_check".
/// // Assert: "accepted_fresh_conformity" round-trips to AcceptedFreshConformity and "unknown_check" returns UnknownIdentifierName for ProducerCheck.
/// use firewall_port::call::{
///     FirewallContractDomain, FirewallContractIdentifierError, FirewallProducerContractCheck,
/// };
///
/// // Arrange
/// let check = FirewallProducerContractCheck::AcceptedFreshConformity;
///
/// // Act
/// let spelling = check.name();
/// let admitted = FirewallProducerContractCheck::try_from_name(spelling)?;
/// let rejected = FirewallProducerContractCheck::try_from_name("unknown_check");
///
/// // Assert
/// assert_eq!(spelling, "accepted_fresh_conformity");
/// assert_eq!(admitted, FirewallProducerContractCheck::AcceptedFreshConformity);
/// assert_eq!(
///     rejected,
///     Err(FirewallContractIdentifierError::UnknownIdentifierName {
///         domain: FirewallContractDomain::ProducerCheck,
///         unrecognized_name: "unknown_check".to_owned(),
///     })
/// );
/// # Ok::<(), FirewallContractIdentifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallProducerContractCheck {
    AcceptedFreshConformity,
    OutputPrincipalReceiptDecode,
    OutputKeyedDigestDeterminism,
    SettledResumeByKeyReplay,
}

/// Two-arm boundary text admission return type for [`FirewallProducerContractCheck`].
pub type FirewallProducerContractCheckAdmissionReturn =
    Result<FirewallProducerContractCheck, FirewallContractIdentifierError>;

/// Closed identifier classifying each verification check enforced by [`super::run_firewall_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallConsumerContractCheck {
    AcceptedCombinationSucceeds,
    UnselectedIdentifierRefused,
    UnacceptedRuleFormRefused,
    UnacceptedPresenceFormRefused,
    CrossSlotViolationRefused,
    AtDeclaredBoundSucceeds,
    OutsideDeclaredBoundRefused,
    MalformedPrincipalValueRefused,
    InvalidKeyOrEnvelopeRefused,
}

/// Two-arm boundary text admission return type for [`FirewallConsumerContractCheck`].
pub type FirewallConsumerContractCheckAdmissionReturn =
    Result<FirewallConsumerContractCheck, FirewallContractIdentifierError>;

/// Closed identifier classifying every boundary probe evaluated by [`super::run_firewall_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallBoundaryProbeKind {
    AdmittedEnvelopeStartPort,
    AdmittedEnvelopeEndPort,
    BelowAdmittedEnvelopeStartPort,
    AboveAdmittedEnvelopeEndPort,
    MinUnprivilegedPortAtBound,
    BelowMinUnprivilegedPort,
    ExplicitRangeMinTwoPorts,
    ExplicitRangeMemberMaxPorts,
    AboveExplicitRangeMemberMaxPorts,
    RuleLabelMinLength,
    RuleLabelMaxLength,
}

/// Two-arm boundary text admission return type for [`FirewallBoundaryProbeKind`].
pub type FirewallBoundaryProbeKindAdmissionReturn =
    Result<FirewallBoundaryProbeKind, FirewallContractIdentifierError>;

/// Uniquely owned thread-safe boundary admission error for `test-support` contract identifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallContractIdentifierError {
    /// Boundary string matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed contract identifier domain queried.
        domain: FirewallContractDomain,
        /// Unrecognized boundary string refused by `try_from_name`.
        unrecognized_name: String,
    },
}

/// Reconstructable canonical presence-nonce fixture rebuilding fresh move-only [`crate::declaration::FirewallPresenceNonce`] wrappers per replay pass.
#[derive(Clone, PartialEq, Eq)]
pub struct FirewallPresenceNonceSample {
    /// Active single-use presence-confirmation nonce form (`32` or `64` bytes).
    pub active_form: FirewallActivePresenceForm,
    /// Raw non-zero nonce bytes replayed into fresh [`crate::declaration::FirewallPresenceNonce`] instances.
    pub nonce_bytes: Vec<u8>,
}

/// Reconstructable producer-contract regression case replayed ahead of seeded cases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallProducerRegressionCase {
    /// Validated stage plan parameters for the invocation.
    pub plan_params: FirewallStagePlanParams,
    /// Validated host firewall rule specification for the invocation.
    pub rule_spec: FirewallRuleSpec,
    /// Optional reconstructable presence-nonce fixture (`Some` for mutations, `None` for read-only queries).
    pub presence_sample: Option<FirewallPresenceNonceSample>,
    /// Stage idempotency key governing fresh execution and optional settled `ResumeByKey` replay.
    pub idempotency_key: StageIdempotencyKey,
}

/// Closed replay subject distinguishing accepted, malformed-principal, and expected-refusal consumer contract cases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallConsumerRegressionSubject {
    /// Fresh accepted invocation expected to return `Ok(FirewallOutput)`.
    AcceptedFresh {
        plan_params: FirewallStagePlanParams,
        rule_spec: FirewallRuleSpec,
        presence_sample: Option<FirewallPresenceNonceSample>,
        idempotency_key: StageIdempotencyKey,
    },
    /// Fresh invocation carrying a corrupt `PrincipalId` under accepted form descriptors expected to fail with `ValueRefusal`.
    MalformedPrincipalFresh {
        plan_params: FirewallStagePlanParams,
        rule_spec: FirewallRuleSpec,
        presence_sample: Option<FirewallPresenceNonceSample>,
        idempotency_key: StageIdempotencyKey,
    },
    /// Fresh invocation targeting `target_identifier` expected to fail with `expected_disposition` and recover any presence nonce.
    ExpectedRefusalFresh {
        target_identifier: FirewallIdentifier,
        plan_params: FirewallStagePlanParams,
        rule_spec: FirewallRuleSpec,
        presence_sample: Option<FirewallPresenceNonceSample>,
        idempotency_key: StageIdempotencyKey,
        expected_disposition: FirewallDisposition,
    },
}

/// Reconstructable consumer-contract regression case replayed ahead of seeded probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallConsumerRegressionCase {
    /// Consumer contract check class attributed to `subject`.
    pub check: FirewallConsumerContractCheck,
    /// Reconstructable consumer invocation subject.
    pub subject: FirewallConsumerRegressionSubject,
}

/// Collaborator dependency slot for [`super::run_firewall_producer_contract`].
#[derive(Clone, Debug)]
pub struct FirewallProducerContractDeps {
    /// Validated family-call dependency registry holding the member under verification.
    pub call_deps: FirewallCallDeps,
}

/// Deterministic sweep parameters for [`super::run_firewall_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallProducerContractParams {
    /// Registered member identifier under producer-contract verification.
    pub identifier: FirewallIdentifier,
    /// Bounded seeded `proptest` sample count per accepted combination (`1..=64`).
    pub samples_per_form: usize,
    /// Deterministic `32`-byte PRNG seed driving reproducible sample generation.
    pub rng_seed: [u8; 32],
    /// Whether to verify settled `ResumeByKey` replay after every irreversible fresh invocation.
    pub verify_settled_resume_by_key: bool,
}

/// Per-run payload for [`super::run_firewall_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallProducerContractPayload {
    /// Persisted regression cases replayed deterministically ahead of seeded samples.
    pub regression_cases: Vec<FirewallProducerRegressionCase>,
}

/// Verified outcome summary returned by [`super::run_firewall_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallProducerContractSuccessReturn {
    /// Verified host firewall adapter member identifier.
    pub identifier: FirewallIdentifier,
    /// Count of persisted regression cases replayed successfully.
    pub replayed_regression_cases: usize,
    /// Count of accepted `(rule_form, presence_form, effect_mode)` combinations verified.
    pub verified_accepted_combinations: usize,
    /// Count of fresh invocations verified for output conformity, receipt decode, and keyed digest determinism.
    pub verified_fresh_invocations: usize,
    /// Count of settled `ResumeByKey` replays verified when `verify_settled_resume_by_key` is enabled.
    pub verified_resume_replays: usize,
}

/// Boxed failure detail carried inside [`FirewallProducerContractError::CheckFailed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallProducerContractFailureDetail {
    /// Failing producer contract check identifier.
    pub check: FirewallProducerContractCheck,
    /// Minimized reconstructable regression case reproducing the failure.
    pub regression_case: FirewallProducerRegressionCase,
    /// Secret-free diagnostic explanation of the contract failure.
    pub diagnostic: String,
}

/// Thread-safe, `< 128`-byte error returned by [`super::run_firewall_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallProducerContractError {
    /// Supplied `samples_per_form` lay outside `[MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM, MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM]`.
    SampleCountOutOfBounds {
        actual: usize,
        min: usize,
        max: usize,
    },
    /// Requested `identifier` was not registered in `deps.call_deps`.
    UnregisteredTargetIdentifier { identifier: FirewallIdentifier },
    /// Reconstructing a regression fixture or generating seeded `proptest` samples failed.
    SampleGenerationFailed { detail: String },
    /// A producer contract check failed on a replayed or seeded case.
    CheckFailed(Box<FirewallProducerContractFailureDetail>),
}

/// Two-arm return type for [`super::run_firewall_producer_contract`].
pub type FirewallProducerContractReturn =
    Result<FirewallProducerContractSuccessReturn, FirewallProducerContractError>;

/// Heap-allocated sendable future returned by [`super::run_firewall_producer_contract`].
pub type FirewallProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = FirewallProducerContractReturn> + Send + 'a>>;

/// Function-pointer signature implemented by [`super::run_firewall_producer_contract`].
pub type RunFirewallProducerContractFn = for<'a> fn(
    &'a FirewallProducerContractDeps,
    FirewallProducerContractParams,
    FirewallProducerContractPayload,
) -> FirewallProducerContractFuture<'a>;

/// Collaborator dependency slot for [`super::run_firewall_consumer_contract`].
#[derive(Clone, Debug)]
pub struct FirewallConsumerContractDeps {
    /// Validated family-call dependency registry holding the member under verification.
    pub call_deps: FirewallCallDeps,
}

/// Deterministic sweep parameters for [`super::run_firewall_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallConsumerContractParams {
    /// Registered member identifier under consumer-contract verification.
    pub identifier: FirewallIdentifier,
    /// Bounded seeded `proptest` sample count per accepted form (`1..=64`).
    pub samples_per_form: usize,
    /// Deterministic `32`-byte PRNG seed driving reproducible sample generation.
    pub rng_seed: [u8; 32],
}

/// Per-run payload for [`super::run_firewall_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallConsumerContractPayload {
    /// Persisted regression cases replayed deterministically ahead of seeded probes.
    pub regression_cases: Vec<FirewallConsumerRegressionCase>,
}

/// Verified outcome summary returned by [`super::run_firewall_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallConsumerContractSuccessReturn {
    /// Verified host firewall adapter member identifier.
    pub identifier: FirewallIdentifier,
    /// Count of persisted regression cases replayed successfully.
    pub replayed_regression_cases: usize,
    /// Count of accepted combinations verified across seeded samples.
    pub verified_accepted_cases: usize,
    /// Count of unselected-identifier, unaccepted-descriptor, cross-slot, and invalid key/envelope refusals verified.
    pub verified_unaccepted_descriptor_refusals: usize,
    /// Count of at-bound and outside-bound probes verified across [`FirewallBoundaryProbeKind`].
    pub verified_boundary_probes: usize,
    /// Count of malformed `PrincipalId` `ValueRefusal` checks verified with intact single-use recovery.
    pub verified_malformed_value_refusals: usize,
}

/// Boxed failure detail carried inside [`FirewallConsumerContractError::CheckFailed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallConsumerContractFailureDetail {
    /// Failing consumer contract check identifier.
    pub check: FirewallConsumerContractCheck,
    /// Specific boundary probe identifier when the failure occurred on a boundary probe.
    pub boundary_probe: Option<FirewallBoundaryProbeKind>,
    /// Minimized reconstructable regression case reproducing the failure.
    pub regression_case: FirewallConsumerRegressionCase,
    /// Secret-free diagnostic explanation of the contract failure.
    pub diagnostic: String,
}

/// Thread-safe, `< 128`-byte error returned by [`super::run_firewall_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallConsumerContractError {
    /// Supplied `samples_per_form` lay outside `[MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM, MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM]`.
    SampleCountOutOfBounds {
        actual: usize,
        min: usize,
        max: usize,
    },
    /// Requested `identifier` was not registered in `deps.call_deps`.
    UnregisteredTargetIdentifier { identifier: FirewallIdentifier },
    /// Reconstructing a regression fixture or generating seeded `proptest` samples failed.
    SampleGenerationFailed { detail: String },
    /// A consumer contract check failed on a replayed or seeded probe.
    CheckFailed(Box<FirewallConsumerContractFailureDetail>),
}

/// Two-arm return type for [`super::run_firewall_consumer_contract`].
pub type FirewallConsumerContractReturn =
    Result<FirewallConsumerContractSuccessReturn, FirewallConsumerContractError>;

/// Heap-allocated sendable future returned by [`super::run_firewall_consumer_contract`].
pub type FirewallConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = FirewallConsumerContractReturn> + Send + 'a>>;

/// Function-pointer signature implemented by [`super::run_firewall_consumer_contract`].
pub type RunFirewallConsumerContractFn = for<'a> fn(
    &'a FirewallConsumerContractDeps,
    FirewallConsumerContractParams,
    FirewallConsumerContractPayload,
) -> FirewallConsumerContractFuture<'a>;

/// One member-admitted `(rule_form, presence_form, effect_mode)` combination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AcceptedCombination {
    pub(super) rule_form: FirewallRuleFormDescriptor,
    pub(super) presence_form: FirewallPresenceSlotFormDescriptor,
    pub(super) effect_mode: FirewallStageEffectMode,
}

/// Inclusive port-number bounds admitted for a member declaration and privilege scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InternalAdmissiblePortBounds {
    pub(super) lower_port: u16,
    pub(super) upper_port: u16,
}

/// Deterministic seeded producer-contract sample batch for one [`AcceptedCombination`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InternalProducerSampleBatch {
    pub(super) combination: AcceptedCombination,
    pub(super) cases: Vec<FirewallProducerRegressionCase>,
}

/// Malformed-`PrincipalId` consumer probe paired with its pre-shrunk candidate chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InternalMalformedPrincipalProbe {
    pub(super) primary_case: FirewallConsumerRegressionCase,
    pub(super) shrinks: Vec<FirewallConsumerRegressionCase>,
}

/// Consumer boundary probe kind paired with its reconstructable regression case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InternalBoundaryProbeEntry {
    pub(super) probe_kind: FirewallBoundaryProbeKind,
    pub(super) regression_case: FirewallConsumerRegressionCase,
}

pub(super) type InternalContractIdentifierReturn<T> = Result<T, FirewallContractIdentifierError>;
pub(super) type InternalStageKeyGenReturn = Result<StageIdempotencyKey, String>;
pub(super) type InternalOptionalPortBounds = Option<InternalAdmissiblePortBounds>;
pub(super) type InternalInterfaceTargetGenReturn = Result<FirewallInterfaceTarget, String>;
pub(super) type InternalPlanParamsGenReturn = Result<FirewallStagePlanParams, String>;
pub(super) type InternalRuleLabelGenReturn = Result<FirewallRuleLabel, String>;
pub(super) type InternalPresenceSampleGenReturn =
    Result<Option<FirewallPresenceNonceSample>, String>;
pub(super) type InternalPrincipalIdGenReturn = Result<PrincipalId, String>;
pub(super) type InternalRuleSpecGenReturn = Result<FirewallRuleSpec, String>;
pub(super) type InternalProducerSampleBatchesReturn =
    Result<Vec<InternalProducerSampleBatch>, String>;
pub(super) type InternalMalformedPrincipalProbesReturn =
    Result<Vec<InternalMalformedPrincipalProbe>, String>;
pub(super) type InternalConsumerCasesGenReturn =
    Result<Vec<FirewallConsumerRegressionCase>, String>;
pub(super) type InternalBoundaryProbePushReturn = Result<(), String>;
pub(super) type InternalBoundaryProbesGenReturn = Result<Vec<InternalBoundaryProbeEntry>, String>;
pub(super) type InternalProducerNonceRebuildReturn =
    Result<Option<FirewallPresenceNonce>, FirewallProducerContractError>;
pub(super) type InternalProducerDigestSecretReturn =
    Result<SecretWrapper, FirewallProducerContractError>;
pub(super) type InternalProducerCaseOutcome =
    Result<usize, Box<FirewallProducerContractFailureDetail>>;
pub(super) type InternalProducerCaseVerifyReturn =
    Result<InternalProducerCaseOutcome, FirewallProducerContractError>;
pub(super) type InternalConsumerNonceRebuildReturn =
    Result<Option<FirewallPresenceNonce>, FirewallConsumerContractError>;
pub(super) type InternalConsumerPrevalidateReturn = Result<(), FirewallConsumerContractError>;
pub(super) type InternalConsumerCheckOutcome =
    Result<(), Box<FirewallConsumerContractFailureDetail>>;
pub(super) type InternalConsumerCaseExecuteReturn =
    Result<InternalConsumerCheckOutcome, FirewallConsumerContractError>;
pub(super) type InternalConsumerCountOutcome =
    Result<usize, Box<FirewallConsumerContractFailureDetail>>;
pub(super) type InternalConsumerReadOnlyResumeReturn =
    Result<InternalConsumerCountOutcome, FirewallConsumerContractError>;
