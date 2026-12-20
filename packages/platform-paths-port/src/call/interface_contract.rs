//! `test-support` contract-runner constants, closed stage identifier, four-slot inputs, reports, violation error, and named future/function aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::acceptance::PlatformPathsCompositionRefusal;
use crate::declaration::{PlatformPathsIdentifier, PlatformPathsOutputForms, PlatformPathsSlot};
use crate::error::PlatformPathsDisposition;
use crate::port::PlatformPathsPortProductError;

use super::interface::PlatformPathsRegisteredMember;

/// Minimum admitted `proptest` sample count per accepted input combination (`1`).
pub const MIN_CONTRACT_CASES_PER_COMBINATION: u16 = 1;

/// Default `proptest` sample count per accepted input combination (`4`).
pub const DEFAULT_CONTRACT_CASES_PER_COMBINATION: u16 = 4;

/// Maximum admitted `proptest` sample count per accepted input combination (`64`) bounding deterministic multi-dimensional sweeps.
pub const MAX_CONTRACT_CASES_PER_COMBINATION: u16 = 64;

/// Closed-set contract check stage identifier attributing producer and consumer contract violations (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsContractCheckStage {
    /// Runner parameter and digest-key bounds verification (`runner_parameter_bounds`).
    RunnerParameterBounds,
    /// In-package persisted regression fixture replay (`persisted_regression_replay`).
    PersistedRegressionReplay,
    /// Accepted input-combination dispatch through port and family call (`accepted_input_combination`).
    AcceptedInputCombination,
    /// Emitted six-root output conformance, receipt decode, and keyed digest checks (`output_conformance_and_digest`).
    OutputConformanceAndDigest,
    /// Unaccepted closed descriptor and cross-slot mismatch refusal checks (`unaccepted_descriptor_refusal`).
    UnacceptedDescriptorRefusal,
    /// Unselected member identifier and out-of-bounds path-byte ceiling refusal checks (`unselected_member_and_bounds_refusal`).
    UnselectedMemberAndBoundsRefusal,
    /// Malformed product encoding `ValueRefusal` and empty single-use recovery checks (`malformed_encoding_value_refusal`).
    MalformedEncodingValueRefusal,
}

/// Two-arm boundary text admission return alias for [`PlatformPathsContractCheckStage::try_from_name`].
pub type PlatformPathsContractStageAdmissionReturn =
    Result<PlatformPathsContractCheckStage, PlatformPathsContractViolation>;

/// Collaborator `deps` slot for [`super::run_platform_paths_producer_contract`] and [`super::run_platform_paths_consumer_contract`].
#[derive(Clone)]
pub struct PlatformPathsContractRunnerDeps {
    /// Registered member under contract verification.
    pub registered_member: PlatformPathsRegisteredMember,
}

/// Deterministic sweep `params` slot for [`super::run_platform_paths_producer_contract`] and [`super::run_platform_paths_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsContractRunnerParams {
    /// Bounded seeded `proptest` sample count per combination within `[MIN_CONTRACT_CASES_PER_COMBINATION, MAX_CONTRACT_CASES_PER_COMBINATION]`.
    pub cases_per_combination: u16,
    /// Deterministic `32`-byte ChaCha PRNG seed driving reproducible multi-sample generation.
    pub deterministic_seed: [u8; 32],
}

/// Per-run `payload` slot for [`super::run_platform_paths_producer_contract`] and [`super::run_platform_paths_consumer_contract`].
#[derive(Clone, PartialEq, Eq)]
pub struct PlatformPathsContractRunnerPayload {
    /// Base non-`SagaRun` execution key providing correlation identity, stage digest, and issue timestamp.
    pub base_execution_key: ExecutionStageIdempotencyKey,
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` keyed digest and fingerprint verification.
    pub digest_secret: SecretWrapper,
    /// Non-empty `KMAC256` PRF key slice delegated to product digest and composite fingerprint checks.
    pub digest_key: Vec<u8>,
}

/// Verified outcome summary returned by [`super::run_platform_paths_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsProducerContractReport {
    /// Verified OS platform-paths family member identifier.
    pub member: PlatformPathsIdentifier,
    /// Total accepted `(execution_scope, holder_principal, architecture, permission_scope, path_byte_limit)` combinations verified.
    pub verified_combinations: usize,
    /// Total seeded discovery input samples verified end-to-end.
    pub verified_samples: usize,
}

/// Verified outcome summary returned by [`super::run_platform_paths_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsConsumerContractReport {
    /// Verified OS platform-paths family member identifier.
    pub member: PlatformPathsIdentifier,
    /// Total accepted boundary and interior discovery samples verified.
    pub accepted_samples: usize,
    /// Total unaccepted closed-descriptor, cross-slot mismatch, and unselected-member refusals verified.
    pub refused_unaccepted_descriptors: usize,
    /// Total out-of-bounds path-byte ceiling refusals verified.
    pub refused_out_of_bounds_cases: usize,
    /// Total malformed `PrincipalId` and `HostTargetProduct` value refusals verified.
    pub refused_malformed_encodings: usize,
}

/// Secret-free, uniquely owned contract violation error returned by [`super::run_platform_paths_producer_contract`] and [`super::run_platform_paths_consumer_contract`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlatformPathsContractViolation {
    /// Boundary text did not match any canonical [`PlatformPathsContractCheckStage`] spelling.
    UnrecognizedContractStageName,
    /// Requested `cases_per_combination` fell outside `[MIN_CONTRACT_CASES_PER_COMBINATION, MAX_CONTRACT_CASES_PER_COMBINATION]`.
    CasesPerCombinationOutOfBounds {
        /// Rejected sample count per combination.
        cases_per_combination: u16,
        /// Minimum admitted sample count (`MIN_CONTRACT_CASES_PER_COMBINATION`).
        min_allowed: u16,
        /// Maximum admitted sample count (`MAX_CONTRACT_CASES_PER_COMBINATION`).
        max_allowed: u16,
    },
    /// Runner payload supplied an empty `digest_key`.
    EmptyDigestKey,
    /// An in-package persisted regression fixture failed verification.
    PersistedRegressionFailed {
        /// Contract stage at which regression replay failed.
        stage: PlatformPathsContractCheckStage,
        /// Underlying product conformance error from [`crate::port`].
        product_error: PlatformPathsPortProductError,
    },
    /// [`crate::acceptance::accept_platform_paths`] unexpectedly refused a combination derived from the member's own declaration.
    UnexpectedAcceptanceFailure {
        /// Underlying composition refusal from [`crate::acceptance`].
        refusal: PlatformPathsCompositionRefusal,
    },
    /// Seeded `proptest` sample generation or key/plan synthesis failed at `stage`.
    SampleGenerationFailed {
        /// Contract stage at which sample generation failed.
        stage: PlatformPathsContractCheckStage,
    },
    /// An accepted discovery call was refused by the port or family entrypoint.
    AcceptedCallRefused {
        /// Contract stage at which the accepted call was refused.
        stage: PlatformPathsContractCheckStage,
        /// Member identifier whose accepted call failed.
        member: PlatformPathsIdentifier,
        /// Failure disposition returned by the refusing call.
        disposition: PlatformPathsDisposition,
    },
    /// The producer emitted [`crate::port::DiscoveredPlatformPaths`] whose `output_forms()` disagreed with `expected_forms`.
    EmittedOutputFormsMismatch {
        /// Member identifier that emitted mismatched output forms.
        member: PlatformPathsIdentifier,
        /// Expected six-root output forms computed by [`crate::acceptance::accept_platform_paths`].
        expected_forms: PlatformPathsOutputForms,
        /// Actual six-root output forms emitted by the producer.
        actual_forms: PlatformPathsOutputForms,
    },
    /// The producer's emitted [`crate::port::DiscoveredPlatformPaths`] failed [`crate::port::DiscoveredPlatformPaths::decode_receipt`].
    OutputReceiptConformanceFailed {
        /// Member identifier whose emitted product failed receipt conformance.
        member: PlatformPathsIdentifier,
        /// Underlying product receipt decode error from [`crate::port`].
        product_error: PlatformPathsPortProductError,
    },
    /// Keyed digest or composite input-fingerprint verification failed.
    DigestOrFingerprintFailed {
        /// Contract stage at which digest or fingerprint verification failed.
        stage: PlatformPathsContractCheckStage,
        /// Underlying digest or fingerprint error from [`crate::port`].
        product_error: PlatformPathsPortProductError,
    },
    /// A case required to fail closed unexpectedly returned `Ok`.
    ExpectedRefusalSucceeded {
        /// Contract stage at which a refusal was required.
        stage: PlatformPathsContractCheckStage,
        /// Member identifier that failed to refuse.
        member: PlatformPathsIdentifier,
    },
    /// A failing consumer check returned an unexpected [`PlatformPathsDisposition`].
    WrongFailureDisposition {
        /// Contract stage at which the wrong disposition was observed.
        stage: PlatformPathsContractCheckStage,
        /// Expected failure disposition (`ValueRefusal`).
        expected_disposition: PlatformPathsDisposition,
        /// Actual failure disposition returned.
        actual_disposition: PlatformPathsDisposition,
    },
    /// An outer input-slot descriptor mismatch omitted [`crate::error::PlatformPathsRefusalDetail::ReceiptFormRefusal`] for `expected_slot`.
    MissingExpectedReceiptFormRefusal {
        /// Input slot expected in `ReceiptFormRefusal`.
        expected_slot: PlatformPathsSlot,
    },
    /// An unselected-member call omitted [`crate::error::PlatformPathsRefusalDetail::UnselectedIdentifier`] for `expected_identifier`.
    MissingExpectedUnselectedIdentifier {
        /// Unselected member identifier expected in `UnselectedIdentifier`.
        expected_identifier: PlatformPathsIdentifier,
    },
    /// A non-irreversible read-only refusal unexpectedly carried unconsumed single-use recovery wrappers.
    UnexpectedSingleUseRecoveryItems {
        /// Contract stage at which unexpected single-use recovery wrappers were observed.
        stage: PlatformPathsContractCheckStage,
        /// Non-zero count of unexpected single-use or secret recovery entries.
        count: usize,
    },
}

/// Direct two-arm return alias for [`super::run_platform_paths_producer_contract`].
pub type PlatformPathsProducerContractReturn =
    Result<PlatformPathsProducerContractReport, PlatformPathsContractViolation>;

/// Heap-allocated `Send` future returned by [`super::run_platform_paths_producer_contract`].
pub type PlatformPathsProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PlatformPathsProducerContractReturn> + Send + 'a>>;

/// Four-slot function-pointer alias matching [`super::run_platform_paths_producer_contract`].
pub type PlatformPathsProducerContractFn = for<'a> fn(
    &'a PlatformPathsContractRunnerDeps,
    PlatformPathsContractRunnerParams,
    PlatformPathsContractRunnerPayload,
) -> PlatformPathsProducerContractFuture<'a>;

/// Direct two-arm return alias for [`super::run_platform_paths_consumer_contract`].
pub type PlatformPathsConsumerContractReturn =
    Result<PlatformPathsConsumerContractReport, PlatformPathsContractViolation>;

/// Heap-allocated `Send` future returned by [`super::run_platform_paths_consumer_contract`].
pub type PlatformPathsConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PlatformPathsConsumerContractReturn> + Send + 'a>>;

/// Four-slot function-pointer alias matching [`super::run_platform_paths_consumer_contract`].
pub type PlatformPathsConsumerContractFn = for<'a> fn(
    &'a PlatformPathsContractRunnerDeps,
    PlatformPathsContractRunnerParams,
    PlatformPathsContractRunnerPayload,
) -> PlatformPathsConsumerContractFuture<'a>;
