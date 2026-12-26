//! Public `test-support` reusable producer/consumer contract runner types, seed corpus, reports, violation error, and function-pointer aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::acceptance::PackageHostCompositionRefusal;
use crate::declaration::{
    AliasEvidencePolicy, AliasLookupQueryView, LoopbackInboundRequestView, PackageAliasKey,
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostOperationKind,
    PackageHostOutputSlot, PackageHostStagePlanParams, PackumentSynthesisInputView,
    UpstreamRegistryAvailability,
};
use crate::error::{PackageHostDisposition, PackageHostError};
use crate::port::PackageHostInput;

use super::interface::{PackageHostCallDeps, PackageHostSingleUseFormMap};

/// Inclusive minimum sample count per accepted or malformed form executed by the contract runners (`1`).
pub const MIN_CONTRACT_CASES_PER_FORM: u16 = 1;

/// Default sample count per accepted or malformed form executed by the contract runners (`4`).
pub const DEFAULT_CONTRACT_CASES_PER_FORM: u16 = 4;

/// Inclusive maximum sample count per accepted or malformed form executed by the contract runners (`64`).
pub const MAX_CONTRACT_CASES_PER_FORM: u16 = 64;

/// Deterministic alias-lookup corpus map keyed by [`AliasEvidencePolicy`].
pub type PackageHostAliasCorpusMap = BTreeMap<AliasEvidencePolicy, Vec<AliasLookupQueryView>>;

/// Deterministic packument-synthesis corpus map keyed by [`UpstreamRegistryAvailability`].
pub type PackageHostPackumentCorpusMap =
    BTreeMap<UpstreamRegistryAvailability, Vec<PackumentSynthesisInputView>>;

/// Closed producer-contract check identifier in strictly ascending `Ord` and [`Self::ALL`] order (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-CONTRACT-CHECK-SPELLING-AND-DEBUG
/// // Contract: PackageHostProducerContractCheck::ALL ascends strictly by Ord, matches BTreeSet iteration order, and maps every variant to its canonical snake-case name.
/// // Arrange: PackageHostProducerContractCheck::ALL.
/// // Act: collect into a BTreeSet and project name() across all four variants.
/// // Assert: BTreeSet order matches ALL and names equal the four declared spellings.
/// use std::collections::BTreeSet;
///
/// use package_host_port::call::PackageHostProducerContractCheck;
///
/// // Arrange
/// let all = PackageHostProducerContractCheck::ALL;
///
/// // Act
/// let ordered: Vec<PackageHostProducerContractCheck> =
///     all.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let names = all.map(PackageHostProducerContractCheck::name);
///
/// // Assert
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     names,
///     [
///         "pre_run_composition_admission",
///         "accepted_call_dispatch",
///         "output_receipt_conformance",
///         "fingerprint_and_portability_semantics",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostProducerContractCheck {
    /// Pre-run `accept_package_host` admission across declared bounds, policies, and execution scopes.
    PreRunCompositionAdmission,
    /// Dispatch of accepted boundary inputs across all three operations and declared ceiling boundaries.
    AcceptedCallDispatch,
    /// Post-dispatch output slot alignment and `decode_verified_output` receipt conformance.
    OutputReceiptConformance,
    /// Secret-safe input/output fingerprinting, loopback route alignment, order-independent `PR-02` evidence, and `PR-09` canonical tarball portability.
    FingerprintAndPortabilitySemantics,
}

/// Closed consumer-contract check identifier in strictly ascending `Ord` and [`Self::ALL`] order (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-CONTRACT-CHECK-SPELLING-AND-DEBUG
/// // Contract: PackageHostConsumerContractCheck::ALL ascends strictly by Ord, matches BTreeSet iteration order, and maps every variant to its canonical snake-case name.
/// // Arrange: PackageHostConsumerContractCheck::ALL.
/// // Act: collect into a BTreeSet and project name() across all six variants.
/// // Assert: BTreeSet order matches ALL and names equal the six declared spellings.
/// use std::collections::BTreeSet;
///
/// use package_host_port::call::PackageHostConsumerContractCheck;
///
/// // Arrange
/// let all = PackageHostConsumerContractCheck::ALL;
///
/// // Act
/// let ordered: Vec<PackageHostConsumerContractCheck> =
///     all.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let names = all.map(PackageHostConsumerContractCheck::name);
///
/// // Assert
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     names,
///     [
///         "persisted_regression_replay",
///         "accepted_forms_and_bounds",
///         "unaccepted_descriptor_refusal",
///         "outside_declared_bound",
///         "malformed_or_competing_value_disposition",
///         "single_use_pre_effect_recovery",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostConsumerContractCheck {
    /// Deterministic replay of caller-supplied persisted regression cases ahead of new seeded generation.
    PersistedRegressionReplay,
    /// Acceptance of valid boundary forms at and within declared ceiling bounds.
    AcceptedFormsAndBounds,
    /// Fail-closed refusal of unaccepted form descriptors, cross-wired inputs, and disallowed idempotency scopes.
    UnacceptedDescriptorRefusal,
    /// Fail-closed refusal of ceilings outside declared `[min_pre_parse_ceiling, max_pre_parse_ceiling]` or mismatched inbound descriptor ceilings.
    OutsideDeclaredBound,
    /// Fail-closed `ValueRefusal` on shrinking malformed samples, competing/unverified `PR-02` alias queries, and dangling online `PR-09` packument inputs.
    MalformedOrCompetingValueDisposition,
    /// Intact move recovery of misrouted secret-backed and public `SingleUseWrapper` inputs on pre-effect refusals.
    SingleUsePreEffectRecovery,
}

/// Pure data seed corpus aligned with a target substitute's or adapter's fixtures for reusable producer and consumer contract runners (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, PartialEq, Eq)]
pub struct PackageHostContractSeedCorpus {
    /// Valid loopback inbound HTTP request views replayed in deterministic order (`PR-01`).
    pub loopback_requests: Vec<LoopbackInboundRequestView>,
    /// Valid client-evidence alias lookup views keyed by [`AliasEvidencePolicy`] (`PR-02`).
    pub alias_queries: PackageHostAliasCorpusMap,
    /// Competing or unverified client-evidence alias lookup views keyed by [`AliasEvidencePolicy`] (`PR-02`).
    pub competing_alias_queries: PackageHostAliasCorpusMap,
    /// Valid zero-metadata-store packument synthesis input views keyed by [`UpstreamRegistryAvailability`] (`PR-09`).
    pub packument_inputs: PackageHostPackumentCorpusMap,
    /// Online (`Available`) packument synthesis input views carrying dangling `dist-tags` that must be refused (`PR-09`).
    pub dangling_online_packument_inputs: Vec<PackumentSynthesisInputView>,
    /// Base execution-scoped idempotency key from which `StageExecution` and `InnerFamilyCall` test keys are derived.
    pub base_execution_key: ExecutionStageIdempotencyKey,
    /// Non-zero observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
    /// Optional secret wrapper bound into input/output fingerprint verification (formatted form-descriptor-only on `Debug`).
    pub fingerprint_secret: Option<SecretWrapper>,
    /// Non-empty digest key material used for input/output fingerprint verification.
    pub fingerprint_digest_key: Vec<u8>,
}

/// Persisted malformed consumer regression fixture replayed ahead of new seeded `proptest` samples (`XA-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostConsumerRegressionCase {
    /// Stage plan parameters under which `malformed_input` must fail closed with `ValueRefusal`.
    pub plan_params: PackageHostStagePlanParams,
    /// Malformed or invalid boundary input product sum.
    pub malformed_input: PackageHostInput,
    /// Stage idempotency key accompanying the regression call.
    pub idempotency_key: StageIdempotencyKey,
    /// Observation timestamp in Unix milliseconds accompanying the regression call.
    pub observed_at_unix_millis: u64,
}

/// Dependency bundle for [`super::run_package_host_producer_contract`] and [`super::run_package_host_consumer_contract`].
#[derive(Clone)]
pub struct PackageHostContractRunnerDeps {
    /// Registered package-host call dependency table hosting the target member under test.
    pub call_deps: PackageHostCallDeps,
}

/// Static parameters controlling target member selection, bounded sample count, and deterministic `proptest` seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostContractRunnerParams {
    /// Target [`PackageHostIdentifier`] registered inside [`PackageHostContractRunnerDeps::call_deps`].
    pub identifier: PackageHostIdentifier,
    /// Sample count per form bounded to `MIN_CONTRACT_CASES_PER_FORM..=MAX_CONTRACT_CASES_PER_FORM`.
    pub cases_per_form: u16,
    /// Deterministic `32`-byte ChaCha seed governing `proptest` sampling.
    pub proptest_seed: [u8; 32],
}

/// Payload for [`super::run_package_host_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostProducerContractPayload {
    /// Seed corpus supplying valid operation views aligned with the registered target member.
    pub corpus: PackageHostContractSeedCorpus,
}

/// Payload for [`super::run_package_host_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostConsumerContractPayload {
    /// Seed corpus supplying valid, competing-alias, and dangling-packument views aligned with the registered target member.
    pub corpus: PackageHostContractSeedCorpus,
    /// Persisted malformed consumer regression cases replayed ahead of new seeded `proptest` malformed samples.
    pub persisted_regressions: Vec<PackageHostConsumerRegressionCase>,
}

/// Success report emitted by [`super::run_package_host_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostProducerContractReport {
    /// Verified package-host family member identifier.
    pub identifier: PackageHostIdentifier,
    /// Total verified producer cases counted via `saturating_add`.
    pub cases_verified: usize,
    /// Complete set of verified [`PackageHostProducerContractCheck`] categories.
    pub verified_checks: BTreeSet<PackageHostProducerContractCheck>,
}

/// Success report emitted by [`super::run_package_host_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostConsumerContractReport {
    /// Verified package-host family member identifier.
    pub identifier: PackageHostIdentifier,
    /// Total verified accepted cases counted via `saturating_add`.
    pub accepted_cases_verified: usize,
    /// Total verified refusal cases counted via `saturating_add`.
    pub refusal_cases_verified: usize,
    /// Total verified single-use pre-effect recovery cases counted via `saturating_add`.
    pub recovered_single_use_cases: usize,
    /// Complete set of verified [`PackageHostConsumerContractCheck`] categories.
    pub verified_checks: BTreeSet<PackageHostConsumerContractCheck>,
}

/// Move-only uniquely owned thread-safe violation error returned by [`super::run_package_host_producer_contract`] and [`super::run_package_host_consumer_contract`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes; `XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v3, BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE
/// // Contract: PackageHostContractViolation formats secret-free canonical diagnostics on Display and returns None from Error::source on local assertion variants.
/// // Arrange: PackageHostContractViolation::CasesPerFormOutOfBounds at cases_per_form = 0.
/// // Act: format Display and inspect Error::source.
/// // Assert: Display mentions cases_per_form and Error::source is None.
/// use std::error::Error;
///
/// use package_host_port::call::{
///     MAX_CONTRACT_CASES_PER_FORM, MIN_CONTRACT_CASES_PER_FORM, PackageHostContractViolation,
/// };
///
/// // Arrange
/// let violation = PackageHostContractViolation::CasesPerFormOutOfBounds {
///     cases_per_form: 0,
///     min_allowed: MIN_CONTRACT_CASES_PER_FORM,
///     max_allowed: MAX_CONTRACT_CASES_PER_FORM,
/// };
///
/// // Act
/// let rendered = format!("{violation}");
///
/// // Assert
/// assert!(rendered.contains("cases_per_form"));
/// assert!(violation.source().is_none());
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum PackageHostContractViolation {
    /// Caller supplied `cases_per_form` outside `MIN_CONTRACT_CASES_PER_FORM..=MAX_CONTRACT_CASES_PER_FORM`.
    CasesPerFormOutOfBounds {
        /// Rejected sample count.
        cases_per_form: u16,
        /// Inclusive minimum allowed sample count.
        min_allowed: u16,
        /// Inclusive maximum allowed sample count.
        max_allowed: u16,
    },
    /// Corpus supplied `observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroObservedTimestamp,
    /// Corpus supplied an empty `fingerprint_digest_key`.
    EmptyFingerprintDigestKey,
    /// Corpus omitted required seed views for `operation_kind`.
    EmptyCorpusCoverage {
        /// Operation kind missing seed coverage.
        operation_kind: PackageHostOperationKind,
    },
    /// Target [`PackageHostIdentifier`] was absent from `deps.call_deps`.
    UnregisteredTargetMember {
        /// Unregistered package-host member identifier.
        identifier: PackageHostIdentifier,
    },
    /// Encoding a corpus view into a boundary product failed.
    SampleEncoding {
        /// Operation kind whose corpus view failed encoding.
        operation_kind: PackageHostOperationKind,
        /// Underlying declaration error surfaced via `Error::source`.
        source: PackageHostDeclarationError,
    },
    /// Target member declaration was rejected by `accept_package_host`.
    DeclarationRejectedByAcceptance {
        /// Underlying composition refusal surfaced via `Error::source`.
        refusal: PackageHostCompositionRefusal,
    },
    /// Target member refused a valid accepted case.
    AcceptedCaseRefused {
        /// Operation kind of the refused accepted case.
        operation_kind: PackageHostOperationKind,
        /// Underlying family error surfaced via `Error::source`.
        source: PackageHostError,
    },
    /// Target member returned a [`crate::port::PackageHostOutput`] targeting the wrong output slot.
    OutputFormMismatch {
        /// Expected active output slot.
        expected_slot: PackageHostOutputSlot,
        /// Actual output slot returned by the member.
        actual_slot: PackageHostOutputSlot,
    },
    /// Target member output failed `decode_verified_output` receipt conformance.
    OutputConformance {
        /// Operation kind whose output failed receipt verification.
        operation_kind: PackageHostOperationKind,
        /// Underlying family error surfaced via `Error::source`.
        source: PackageHostError,
    },
    /// Secret-safe input or output fingerprinting failed.
    FingerprintCheck {
        /// Operation kind whose product fingerprinting failed.
        operation_kind: PackageHostOperationKind,
        /// Underlying family error surfaced via `Error::source`.
        source: PackageHostError,
    },
    /// Target member violated loopback route alignment, order-independent `PR-02` alias evidence, or `PR-09` canonical tarball portability / `Outage` `dist-tags` pruning.
    PortabilityOrEvidenceSemantics {
        /// Violated producer contract check category.
        check: PackageHostProducerContractCheck,
        /// Operation kind exhibiting the semantic violation.
        operation_kind: PackageHostOperationKind,
    },
    /// Target member unexpectedly admitted an invalid, malformed, competing, or out-of-bounds input.
    InvalidInputUnexpectedlyAdmitted {
        /// Violated consumer contract check category.
        check: PackageHostConsumerContractCheck,
        /// Operation kind that unexpectedly succeeded.
        operation_kind: PackageHostOperationKind,
    },
    /// Target member refused an invalid input with a disposition other than the expected [`PackageHostDisposition`].
    WrongRefusalDisposition {
        /// Violated consumer contract check category.
        check: PackageHostConsumerContractCheck,
        /// Expected failure disposition.
        expected: PackageHostDisposition,
        /// Actual failure disposition returned by the member.
        actual: PackageHostDisposition,
        /// Underlying family error surfaced via `Error::source`.
        source: PackageHostError,
    },
    /// Competing or unverified `PR-02` alias refusal omitted `CompetingAssetRoots` detail.
    MissingCompetingRootsDetail {
        /// Target alias key whose competing-roots refusal lacked `competing_roots()`.
        alias_key: PackageAliasKey,
        /// Underlying family error surfaced via `Error::source`.
        source: PackageHostError,
    },
    /// Pre-effect refusal failed to return misrouted `SingleUseWrapper` inputs intact by move.
    SingleUseRecoveryMismatch {
        /// Expected recovered single-use form descriptor map.
        expected_forms: PackageHostSingleUseFormMap,
        /// Actual recovered single-use form descriptor map.
        actual_forms: PackageHostSingleUseFormMap,
    },
}

/// Direct two-arm return alias for [`super::run_package_host_producer_contract`].
pub type PackageHostProducerContractReturn =
    Result<PackageHostProducerContractReport, PackageHostContractViolation>;

/// Heap-allocated `Send` boxed future returned by [`super::run_package_host_producer_contract`].
pub type PackageHostProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PackageHostProducerContractReturn> + Send + 'a>>;

/// Four-slot function pointer signature implemented by [`super::run_package_host_producer_contract`].
pub type RunPackageHostProducerContractFn = for<'a> fn(
    &'a PackageHostContractRunnerDeps,
    PackageHostContractRunnerParams,
    PackageHostProducerContractPayload,
) -> PackageHostProducerContractFuture<'a>;

/// Direct two-arm return alias for [`super::run_package_host_consumer_contract`].
pub type PackageHostConsumerContractReturn =
    Result<PackageHostConsumerContractReport, PackageHostContractViolation>;

/// Heap-allocated `Send` boxed future returned by [`super::run_package_host_consumer_contract`].
pub type PackageHostConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PackageHostConsumerContractReturn> + Send + 'a>>;

/// Four-slot function pointer signature implemented by [`super::run_package_host_consumer_contract`].
pub type RunPackageHostConsumerContractFn = for<'a> fn(
    &'a PackageHostContractRunnerDeps,
    PackageHostContractRunnerParams,
    PackageHostConsumerContractPayload,
) -> PackageHostConsumerContractFuture<'a>;

/// Named counts returned by internal single-use pre-effect move recovery checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SingleUseRecoveryCheckCounts {
    /// Number of single-use pre-effect refusals verified.
    pub(super) refusals: usize,
    /// Number of recovered single-use input cases verified.
    pub(super) recovered_cases: usize,
}
