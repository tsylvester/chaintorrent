//! `test-support` producer-contract and consumer-contract identifiers, case records, error enums, and async runner signatures for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseWrapperError,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::key_commitment::KeyCommitmentError;

use crate::acceptance::ArtifactVerifierCompositionRefusal;
use crate::declaration::{
    ArtifactVerifierDeclarationError, ArtifactVerifierExecutionContext, ArtifactVerifierIdentifier,
    ArtifactVerifierInput, ArtifactVerifierInputSlot, ArtifactVerifierOutput,
    ArtifactVerifierOutputForms, ArtifactVerifierPlanParams,
};
use crate::error::ArtifactVerifierError;

use super::interface::ArtifactVerifierCallDeps;

/// Closed attestation-view violation identifier typing producer-contract conformance mismatches without holding closed-set names as text (`SI-04`, `IC-02`, `XA-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierAttestationViolation {
    /// Emitted attestation `verifier` disagrees with the target verifier identifier (`"verifier_identity"`).
    VerifierIdentity,
    /// Emitted attestation OS, CPU architecture, artifact role, or update channel disagrees with the signed bundle (`"target_matrix"`).
    TargetMatrix,
    /// Emitted attestation `release_version` disagrees with the signed bundle (`"release_version"`).
    ReleaseVersion,
    /// Emitted attestation byte length or `SHA-512` digest disagrees with the signed bundle (`"artifact_digest_or_length"`).
    ArtifactDigestOrLength,
    /// Emitted attestation signer scheme or key commitment disagrees with the signed bundle or signer commitment (`"signer_binding"`).
    SignerBinding,
    /// Emitted attestation `signer_lifecycle_state` disagrees with the non-revoked `XA-08` `SignerKeyTrustRule` evaluation (`"signer_lifecycle"`).
    SignerLifecycle,
    /// Emitted attestation `compatibility_suite_digest` disagrees with the compatibility-suite input (`"compatibility_suite"`).
    CompatibilitySuite,
}

/// Closed identifier typing the four mandatory consumer-contract obligation groups (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierConsumerCaseGroup {
    /// Valid multi-sample accepted cases covering inclusive bounds and interior values (`"accepted"`).
    Accepted,
    /// Unaccepted closed form-descriptor variants and stage-policy mismatches refused ahead of receipt decoding (`"unaccepted_form"`).
    UnacceptedForm,
    /// Just-outside-declared-bound cases refused with `ValueRefusal` (`"boundary_refusal"`).
    BoundaryRefusal,
    /// Malformed canonical encodings and invalid domain values refused with `ValueRefusal` (`"malformed_or_invalid_value"`).
    MalformedOrInvalidValue,
}

/// Move-only valid producer/consumer contract test case carrying accepted forms and coherent cross-slot inputs (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactVerifierAcceptedContractCase {
    /// Concrete-independent stage plan parameters for this accepted case.
    pub plan_params: ArtifactVerifierPlanParams,
    /// Narrowed execution context for this accepted case.
    pub execution_context: ArtifactVerifierExecutionContext,
    /// Move-only fresh input envelope with accepted forms and coherent slot payloads.
    pub input: ArtifactVerifierInput,
}

/// Move-only unaccepted-form or stage-policy contract test case expecting pre-decode refusal (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactVerifierUnacceptedFormContractCase {
    /// Stage plan parameters for this unaccepted-form case.
    pub plan_params: ArtifactVerifierPlanParams,
    /// Narrowed execution context for this unaccepted-form case.
    pub execution_context: ArtifactVerifierExecutionContext,
    /// Move-only input envelope carrying an unaccepted form or violating stage policy.
    pub input: ArtifactVerifierInput,
    /// Expected offending input slot for slot-level refusals, or `None` for stage-level composition refusals.
    pub expected_offending_slot: Option<ArtifactVerifierInputSlot>,
}

/// Move-only boundary-refusal or malformed/invalid-value contract test case expecting `ValueRefusal` and exact single-use recovery (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactVerifierValueRefusalContractCase {
    /// Stage plan parameters for this refusal case.
    pub plan_params: ArtifactVerifierPlanParams,
    /// Narrowed execution context for this refusal case.
    pub execution_context: ArtifactVerifierExecutionContext,
    /// Move-only input envelope carrying an out-of-bounds, malformed, or invalid runtime value.
    pub input: ArtifactVerifierInput,
}

/// Dependency container injecting [`ArtifactVerifierCallDeps`] into [`super::run_artifact_verifier_producer_contract`].
#[derive(Clone, Debug)]
pub struct ArtifactVerifierProducerContractDeps {
    /// Deterministic verifier registration table exercised by the producer contract runner.
    pub call_deps: ArtifactVerifierCallDeps,
}

/// Target verifier selection parameters for [`super::run_artifact_verifier_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierProducerContractParams {
    /// Registered verifier identifier under producer-contract test.
    pub verifier: ArtifactVerifierIdentifier,
}

/// Move-only accepted-case batch for [`super::run_artifact_verifier_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactVerifierProducerContractPayload {
    /// Non-empty sequence of accepted contract cases exercised against `params.verifier`.
    pub cases: Vec<ArtifactVerifierAcceptedContractCase>,
}

/// Ordered summary returned when every producer-contract obligation passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierProducerContractSuccessReturn {
    /// Total number of accepted cases verified cleanly.
    pub verified_case_count: usize,
    /// Total number of single-use authorization tickets committed under `OutputEmission`.
    pub committed_single_use_ticket_count: usize,
}

/// Typed pre-call input receipt-inspection failure proving an accepted producer-contract arrangement was itself malformed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactVerifierInputDecodeFailure {
    /// Pre-call `SignedArtifactBundle::decode_receipt` failed.
    SignedBundle(ArtifactVerifierDeclarationError),
    /// Pre-call `ArtifactProvenanceBundle::decode_receipt` failed.
    ProvenanceBundle(ArtifactVerifierDeclarationError),
    /// Pre-call `CompatibilitySuiteId::decode_receipt` failed.
    CompatibilitySuite(DeploymentIdentityError),
    /// Pre-call `HandshakeKeyCommitment::decode_receipt` failed.
    SignerKeyCommitment(KeyCommitmentError),
    /// Pre-call `PqKeyCommitment::decode_receipt` failed on a present `rotation_anchor`.
    RotationAnchor(KeyCommitmentError),
    /// Pre-call `SingleUseWrapper::inspect_for_receipt` failed on a present `single_use_ticket`.
    SingleUseTicket(SingleUseWrapperError),
}

/// Move-only producer-contract violation carrying secret-free diagnostics and intact underlying error causes (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub enum ArtifactVerifierProducerContractError {
    /// Caller supplied zero accepted cases.
    EmptyCaseList,
    /// Target `verifier` was not present in `deps.call_deps`.
    UnregisteredVerifier {
        /// Missing verifier identifier.
        verifier: ArtifactVerifierIdentifier,
    },
    /// Accepted case at `case_index` failed pre-call `admit_artifact_verifier_composition`.
    CaseRejectedByAcceptance {
        /// Zero-based index of the invalid accepted case.
        case_index: usize,
        /// Intact pre-decode composition refusal.
        refusal: ArtifactVerifierCompositionRefusal,
    },
    /// Accepted case at `case_index` failed pre-call input receipt inspection.
    InvalidAcceptedInput {
        /// Zero-based index of the malformed accepted case.
        case_index: usize,
        /// Slot-specific receipt decode failure.
        detail: ArtifactVerifierInputDecodeFailure,
    },
    /// `call_artifact_verifier` unexpectedly failed for an accepted case.
    UnexpectedCallFailure {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Intact family error returned by `call_artifact_verifier`.
        error: ArtifactVerifierError,
    },
    /// Emitted [`ArtifactVerifierOutputForms`] disagreed with the pre-computed acceptance expectation.
    OutputFormMismatch {
        /// Zero-based index of the non-conforming case.
        case_index: usize,
        /// Expected output forms computed by `admit_artifact_verifier_composition`.
        expected_forms: ArtifactVerifierOutputForms,
        /// Actual output forms projected from `ArtifactVerifierOutput::output_forms`.
        actual_forms: ArtifactVerifierOutputForms,
    },
    /// Emitted [`crate::declaration::VerifiedArtifactAttestation`] failed `decode_receipt`.
    OutputAttestationDecode {
        /// Zero-based index of the non-conforming case.
        case_index: usize,
        /// Intact receipt-decoder conformance error.
        source: ArtifactVerifierDeclarationError,
    },
    /// Decoded `VerifiedArtifactAttestationView` violated canonical slot inheritance or non-revoked `XA-08` lifecycle coherence.
    AttestationViewViolation {
        /// Zero-based index of the non-conforming case.
        case_index: usize,
        /// Closed violation identifier naming the mismatched attestation property.
        violation: ArtifactVerifierAttestationViolation,
    },
    /// Emitted `single_use_commit_receipt` disagreed with the supplied ticket form or `OutputEmission` mode.
    SingleUseCommitMismatch {
        /// Zero-based index of the non-conforming case.
        case_index: usize,
        /// Expected optional single-use form descriptor supplied by the case input.
        expected_ticket_form: Option<SingleUseFormDescriptor>,
        /// Actual optional commit receipt emitted by the verifier.
        actual_receipt: Option<SingleUseCommitReceipt>,
    },
    /// Explicit `usize::checked_add` counter overflow while tallying verified cases or committed tickets.
    CaseCounterOverflow,
}

/// Direct two-arm return alias for [`super::run_artifact_verifier_producer_contract`].
pub type ArtifactVerifierProducerContractReturn =
    Result<ArtifactVerifierProducerContractSuccessReturn, ArtifactVerifierProducerContractError>;

/// Sendable heap-allocated future returned by [`super::run_artifact_verifier_producer_contract`].
pub type ArtifactVerifierProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ArtifactVerifierProducerContractReturn> + Send + 'a>>;

/// Function-pointer signature for [`super::run_artifact_verifier_producer_contract`].
pub type RunArtifactVerifierProducerContractFn =
    for<'a> fn(
        &'a ArtifactVerifierProducerContractDeps,
        ArtifactVerifierProducerContractParams,
        ArtifactVerifierProducerContractPayload,
    ) -> ArtifactVerifierProducerContractFuture<'a>;

/// Dependency container injecting [`ArtifactVerifierCallDeps`] into [`super::run_artifact_verifier_consumer_contract`].
#[derive(Clone, Debug)]
pub struct ArtifactVerifierConsumerContractDeps {
    /// Deterministic verifier registration table exercised by the consumer contract runner.
    pub call_deps: ArtifactVerifierCallDeps,
}

/// Target verifier selection parameters for [`super::run_artifact_verifier_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierConsumerContractParams {
    /// Registered verifier identifier under consumer-contract test.
    pub verifier: ArtifactVerifierIdentifier,
}

/// Move-only four-group obligation payload for [`super::run_artifact_verifier_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactVerifierConsumerContractPayload {
    /// Non-empty accepted cases covering inclusive bounds and interior samples.
    pub accepted_cases: Vec<ArtifactVerifierAcceptedContractCase>,
    /// Non-empty unaccepted closed form-descriptor and stage-policy refusal cases.
    pub unaccepted_form_cases: Vec<ArtifactVerifierUnacceptedFormContractCase>,
    /// Non-empty just-outside-bound refusal cases.
    pub boundary_refusal_cases: Vec<ArtifactVerifierValueRefusalContractCase>,
    /// Non-empty malformed canonical encoding and invalid runtime value refusal cases.
    pub malformed_or_invalid_value_cases: Vec<ArtifactVerifierValueRefusalContractCase>,
}

/// Ordered summary returned when all four consumer-contract obligation groups pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierConsumerContractSuccessReturn {
    /// Count of verified accepted cases.
    pub accepted_case_count: usize,
    /// Count of verified unaccepted-form refusal cases.
    pub unaccepted_form_case_count: usize,
    /// Count of verified just-outside-bound refusal cases.
    pub boundary_refusal_case_count: usize,
    /// Count of verified malformed-encoding and invalid-value refusal cases.
    pub malformed_or_invalid_case_count: usize,
    /// Count of unconsumed single-use authorization tickets verified as intact across refusal groups.
    pub recovered_single_use_ticket_count: usize,
}

/// Move-only consumer-contract violation carrying secret-free diagnostics and intact underlying error causes (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub enum ArtifactVerifierConsumerContractError {
    /// One of the four mandatory consumer-contract case groups was empty.
    EmptyCaseGroup {
        /// Empty mandatory consumer-contract obligation group.
        group: ArtifactVerifierConsumerCaseGroup,
    },
    /// Delegated producer-contract verification of `accepted_cases` failed.
    ProducerObligation(ArtifactVerifierProducerContractError),
    /// An unaccepted-form or stage-policy case unexpectedly succeeded.
    UnacceptedFormUnexpectedlySucceeded {
        /// Zero-based index inside `unaccepted_form_cases`.
        case_index: usize,
        /// Unexpectedly emitted output.
        output: ArtifactVerifierOutput,
    },
    /// An unaccepted-form case returned a wrong disposition, wrong slot refusal, or wrong composition refusal cause.
    UnacceptedFormWrongError {
        /// Zero-based index inside `unaccepted_form_cases`.
        case_index: usize,
        /// Expected offending slot (`Some(slot)` for receipt-form refusal, `None` for stage-level refusal).
        expected_slot: Option<ArtifactVerifierInputSlot>,
        /// Intact misclassified family error.
        error: ArtifactVerifierError,
    },
    /// A boundary-refusal or malformed/invalid-value case unexpectedly succeeded.
    RefusalCaseUnexpectedlySucceeded {
        /// Refusal case group (`BoundaryRefusal` or `MalformedOrInvalidValue`).
        group: ArtifactVerifierConsumerCaseGroup,
        /// Zero-based index inside `group`.
        case_index: usize,
        /// Unexpectedly emitted output.
        output: ArtifactVerifierOutput,
    },
    /// A boundary-refusal or malformed/invalid-value case failed with a disposition other than `ValueRefusal`.
    RefusalCaseWrongDisposition {
        /// Refusal case group (`BoundaryRefusal` or `MalformedOrInvalidValue`).
        group: ArtifactVerifierConsumerCaseGroup,
        /// Zero-based index inside `group`.
        case_index: usize,
        /// Intact misclassified family error.
        error: ArtifactVerifierError,
    },
    /// A refused case lost, altered, or spuriously fabricated an unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] ticket.
    SingleUseRecoveryViolation {
        /// Case group where single-use ticket recovery failed.
        group: ArtifactVerifierConsumerCaseGroup,
        /// Zero-based index inside `group`.
        case_index: usize,
        /// Expected optional single-use form descriptor supplied by the case input.
        expected_ticket_form: Option<SingleUseFormDescriptor>,
        /// Actual optional single-use form descriptor recovered from `ArtifactVerifierError`.
        recovered_ticket_form: Option<SingleUseFormDescriptor>,
    },
    /// Explicit `usize::checked_add` counter overflow while tallying consumer-contract counts.
    CounterOverflow,
}

/// Direct two-arm return alias for [`super::run_artifact_verifier_consumer_contract`].
pub type ArtifactVerifierConsumerContractReturn =
    Result<ArtifactVerifierConsumerContractSuccessReturn, ArtifactVerifierConsumerContractError>;

/// Sendable heap-allocated future returned by [`super::run_artifact_verifier_consumer_contract`].
pub type ArtifactVerifierConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ArtifactVerifierConsumerContractReturn> + Send + 'a>>;

/// Function-pointer signature for [`super::run_artifact_verifier_consumer_contract`].
pub type RunArtifactVerifierConsumerContractFn =
    for<'a> fn(
        &'a ArtifactVerifierConsumerContractDeps,
        ArtifactVerifierConsumerContractParams,
        ArtifactVerifierConsumerContractPayload,
    ) -> ArtifactVerifierConsumerContractFuture<'a>;
