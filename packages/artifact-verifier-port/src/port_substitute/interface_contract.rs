//! Public port-contract runner dependencies, parameters, move-only case records, payload, return, error, and function-pointer definitions for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::call::{
    ArtifactVerifierAcceptedContractCase, ArtifactVerifierCallDeps,
    ArtifactVerifierConsumerContractError, ArtifactVerifierConsumerContractPayload,
    ArtifactVerifierConsumerContractSuccessReturn, ArtifactVerifierInputDecodeFailure,
    ArtifactVerifierProducerContractError, ArtifactVerifierValueRefusalContractCase,
};
use crate::declaration::{
    ArtifactVerifierExecutionContext, ArtifactVerifierIdentifier, ArtifactVerifierInput,
    ArtifactVerifierOutput, ArtifactVerifierPlanParams,
};
use crate::error::ArtifactVerifierError;

use super::interface::{ArtifactVerifierPortContractCaseGroup, KeyFingerprintTrackingExpectation};

/// Dependency container injecting operational and outer-edge `PreEffectFailure` [`ArtifactVerifierCallDeps`] into [`super::run_artifact_verifier_port_contract`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Debug)]
pub struct ArtifactVerifierPortContractDeps {
    /// Operational verifier registration table exercised across consumer, historical-key, revocation, forgery, and replay obligations.
    pub call_deps: ArtifactVerifierCallDeps,
    /// Verifier registration table configured in an outer-edge `PreEffectFailure` state (unavailable runtime or elapsed deadline).
    pub pre_effect_failure_call_deps: ArtifactVerifierCallDeps,
}

/// Target verifier and execution-key tracking parameters for [`super::run_artifact_verifier_port_contract`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierPortContractParams {
    /// Registered verifier identifier under port-contract test.
    pub verifier: ArtifactVerifierIdentifier,
    /// Declares whether the port under test enforces cross-call execution-key `InputFingerprint` tracking.
    pub fingerprint_tracking: KeyFingerprintTrackingExpectation,
}

/// Move-only execution-key replay and optional conflicting-fingerprint port-contract test case (`SI-04`).
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactVerifierKeyReplayContractCase {
    /// First accepted verification call recording the execution key and input fingerprint.
    pub initial_accepted_case: ArtifactVerifierAcceptedContractCase,
    /// Second accepted verification call replaying the identical execution key and input fingerprint.
    pub matching_replay_case: ArtifactVerifierAcceptedContractCase,
    /// Optional conflicting-fingerprint call sharing the same execution key (`Some` for `TracksSeenExecutionKeys`, `None` for `StatelessAcrossCalls`).
    pub conflicting_fingerprint_case: Option<ArtifactVerifierValueRefusalContractCase>,
}

/// Move-only outer-edge `PreEffectFailure` port-contract test case dispatched against `deps.pre_effect_failure_call_deps` (`SI-04`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactVerifierPreEffectFailureContractCase {
    /// Fold-admitted stage verification policy parameters.
    pub plan_params: ArtifactVerifierPlanParams,
    /// Narrowed execution context for the pre-effect failure call.
    pub execution_context: ArtifactVerifierExecutionContext,
    /// Move-only verification input envelope carrying optional single-use ticket recovered on `PreEffectFailure`.
    pub input: ArtifactVerifierInput,
}

/// Move-only complete port-contract obligation payload for [`super::run_artifact_verifier_port_contract`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactVerifierPortContractPayload {
    /// Delegated four-group consumer-contract obligation payload.
    pub consumer_contract: ArtifactVerifierConsumerContractPayload,
    /// Non-empty rotated historical signer cases expected to emit `RetiredHistorical` attestations (`XA-08`).
    pub historical_rotated_key_cases: Vec<ArtifactVerifierAcceptedContractCase>,
    /// Non-empty revoked or expired signer cases expected to fail with `ValueRefusal` (`XA-08`).
    pub revoked_or_expired_signer_cases: Vec<ArtifactVerifierValueRefusalContractCase>,
    /// Non-empty forged or tampered artifact cases expected to fail with `ValueRefusal` and non-empty opaque member source (`SI-04`, `S30`).
    pub forged_or_tampered_artifact_cases: Vec<ArtifactVerifierValueRefusalContractCase>,
    /// Non-empty idempotent execution-key replay (and optional conflict) cases (`SI-04`).
    pub idempotent_key_replay_cases: Vec<ArtifactVerifierKeyReplayContractCase>,
    /// Non-empty outer-edge `PreEffectFailure` cases expected to preserve verifier attribution, error source, and unconsumed single-use ticket (`SI-04`, `S30`).
    pub pre_effect_failure_cases: Vec<ArtifactVerifierPreEffectFailureContractCase>,
}

/// Ordered summary returned when every port-contract obligation passes (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierPortContractSuccessReturn {
    /// Summary returned by the delegated consumer-contract runner.
    pub consumer_summary: ArtifactVerifierConsumerContractSuccessReturn,
    /// Count of verified rotated historical-key cases.
    pub historical_rotated_key_case_count: usize,
    /// Count of verified revoked or expired signer refusal cases.
    pub revoked_or_expired_signer_case_count: usize,
    /// Count of verified forged or tampered artifact refusal cases.
    pub forged_or_tampered_artifact_case_count: usize,
    /// Count of verified idempotent execution-key replay cases.
    pub idempotent_key_replay_case_count: usize,
    /// Count of verified outer-edge `PreEffectFailure` cases.
    pub pre_effect_failure_case_count: usize,
    /// Count of unconsumed `SingleUseWrapper` tickets verified intact across port-specific refusal groups.
    pub recovered_port_single_use_ticket_count: usize,
}

/// Move-only port-contract violation carrying secret-free diagnostics and intact underlying error causes (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub enum ArtifactVerifierPortContractError {
    /// Operational `deps.call_deps` lacked `verifier`.
    UnregisteredOperationalVerifier {
        /// Missing operational verifier identifier.
        verifier: ArtifactVerifierIdentifier,
    },
    /// Outer-edge `deps.pre_effect_failure_call_deps` lacked `verifier`.
    UnregisteredPreEffectVerifier {
        /// Missing outer-edge pre-effect verifier identifier.
        verifier: ArtifactVerifierIdentifier,
    },
    /// One of the five mandatory port-contract case groups was empty.
    EmptyCaseGroup {
        /// Empty mandatory port-contract obligation group.
        group: ArtifactVerifierPortContractCaseGroup,
    },
    /// Pre-call receipt decoding of `signed_bundle` or `provenance_bundle` failed on a historical-rotated-key fixture.
    HistoricalFixtureDecode {
        /// Zero-based index inside `historical_rotated_key_cases`.
        case_index: usize,
        /// Slot-specific receipt decode failure.
        detail: ArtifactVerifierInputDecodeFailure,
    },
    /// Historical-rotated-key fixture signer did not evaluate to `HistoricalWindowAdmitted`.
    HistoricalFixtureNotRetiredHistorical {
        /// Zero-based index inside `historical_rotated_key_cases`.
        case_index: usize,
    },
    /// `TracksSeenExecutionKeys` replay fixture omitted `conflicting_fingerprint_case`.
    MissingConflictingFingerprintCase {
        /// Zero-based index inside `idempotent_key_replay_cases`.
        case_index: usize,
    },
    /// `StatelessAcrossCalls` replay fixture unexpectedly supplied `conflicting_fingerprint_case`.
    UnexpectedConflictingFingerprintCase {
        /// Zero-based index inside `idempotent_key_replay_cases`.
        case_index: usize,
    },
    /// Replay fixture mismatched execution contexts across initial/replay calls or failed key/fingerprint arrangement on `conflicting_fingerprint_case`.
    ReplayKeyMismatchInFixture {
        /// Zero-based index inside `idempotent_key_replay_cases`.
        case_index: usize,
    },
    /// Delegated consumer-contract runner failed.
    ConsumerObligation(ArtifactVerifierConsumerContractError),
    /// Delegated historical-rotated-key producer-contract runner failed.
    HistoricalKeyProducerObligation(ArtifactVerifierProducerContractError),
    /// A refusal or outer-edge `PreEffectFailure` case unexpectedly succeeded.
    RefusalCaseUnexpectedlySucceeded {
        /// Obligation group whose refusal case unexpectedly succeeded.
        group: ArtifactVerifierPortContractCaseGroup,
        /// Zero-based index inside `group`.
        case_index: usize,
        /// Unexpectedly emitted verified output.
        output: ArtifactVerifierOutput,
    },
    /// A refusal or outer-edge `PreEffectFailure` case returned a wrong disposition, recovery action, refusal detail, verifier attribution, or missing error source.
    RefusalCaseWrongError {
        /// Obligation group whose refusal case returned a misclassified error.
        group: ArtifactVerifierPortContractCaseGroup,
        /// Zero-based index inside `group`.
        case_index: usize,
        /// Intact misclassified family error.
        error: ArtifactVerifierError,
    },
    /// Initial or matching replay accepted call failed unexpectedly during `call_artifact_verifier`.
    ReplayAcceptedCaseFailed {
        /// Zero-based index inside `idempotent_key_replay_cases`.
        case_index: usize,
        /// `false` for `initial_accepted_case`, `true` for `matching_replay_case`.
        is_replay_call: bool,
        /// Intact family error returned by `call_artifact_verifier`.
        error: ArtifactVerifierError,
    },
    /// Initial or matching replay accepted call violated producer-contract output conformance.
    ReplayOutputConformanceViolation {
        /// Zero-based index inside `idempotent_key_replay_cases`.
        case_index: usize,
        /// `false` for `initial_accepted_case`, `true` for `matching_replay_case`.
        is_replay_call: bool,
        /// Intact producer-contract conformance violation.
        violation: ArtifactVerifierProducerContractError,
    },
    /// Refused case lost, altered, or fabricated an unconsumed `SingleUseWrapper` ticket.
    SingleUseRecoveryViolation {
        /// Obligation group where single-use recovery failed.
        group: ArtifactVerifierPortContractCaseGroup,
        /// Zero-based index inside `group`.
        case_index: usize,
        /// Expected optional single-use form descriptor from the case input.
        expected_ticket_form: Option<SingleUseFormDescriptor>,
        /// Actual optional single-use form descriptor recovered from `ArtifactVerifierError`.
        recovered_ticket_form: Option<SingleUseFormDescriptor>,
    },
    /// Explicit `usize::checked_add` counter overflow while tallying port-contract counts.
    CounterOverflow,
}

/// Direct two-arm return alias for [`super::run_artifact_verifier_port_contract`].
pub type ArtifactVerifierPortContractReturn =
    Result<ArtifactVerifierPortContractSuccessReturn, ArtifactVerifierPortContractError>;

/// Sendable heap-allocated future returned by [`super::run_artifact_verifier_port_contract`].
pub type ArtifactVerifierPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = ArtifactVerifierPortContractReturn> + Send + 'a>>;

/// Function-pointer signature for [`super::run_artifact_verifier_port_contract`].
pub type RunArtifactVerifierPortContractFn = for<'a> fn(
    &'a ArtifactVerifierPortContractDeps,
    ArtifactVerifierPortContractParams,
    ArtifactVerifierPortContractPayload,
) -> ArtifactVerifierPortContractFuture<'a>;
