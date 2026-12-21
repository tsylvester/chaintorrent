//! Reusable `test-support` producer and consumer contract-runner constants, closed-set identifiers, parameters, payloads, returns, errors, and function-pointer types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::key_commitment::KeyCommitmentError;

use crate::acceptance::CustodyCompositionRefusal;
use crate::declaration::{
    CustodyDeclarationError, CustodyIdentifier, CustodyOperationKind, CustodyOutputFormDescriptor,
    DeviceRole,
};
use crate::error::{CustodyDisposition, CustodyError, CustodyUnconsumedInputs};

use super::interface::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload};

/// Default seeded sample count executed by producer and consumer contract runners (`8`).
pub const DEFAULT_CUSTODY_CONTRACT_SAMPLE_COUNT: u32 = 8_u32;

/// Inclusive minimum sample count accepted by producer and consumer contract runners (`1`).
pub const MIN_CUSTODY_CONTRACT_SAMPLE_COUNT: u32 = 1_u32;

/// Inclusive maximum sample count accepted by producer and consumer contract runners (`64`).
pub const MAX_CUSTODY_CONTRACT_SAMPLE_COUNT: u32 = 64_u32;

/// Closed identifier naming every conformance check enforced by [`super::run_custody_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyProducerContractCheck {
    /// Emitted output form matches the descriptor computed by [`crate::acceptance::accept_custody`].
    EmittedFormMatchesAcceptance,
    /// Every emitted [`crate::declaration::CustodyBlobHeader`] survives canonical wire round-trip and matches version, identifier, and role.
    BlobHeaderWireRoundTrip,
    /// Every emitted protocol-product wrapper decodes cleanly through its owning package's `decode_receipt`.
    ProductWrapperReceiptDecode,
    /// Every emitted secret wrapper passes `expose_for_custody` (`SecretCustodyClass::CustodyProtected`).
    CustodyProtectedMaterialClass,
}

/// Closed identifier naming every conformance check enforced by [`super::run_custody_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyConsumerContractCheck {
    /// Accepted valid input forms and related multi-input combinations succeed through [`super::call_custody`].
    AcceptedInputSucceeds,
    /// Unaccepted closed form descriptors, roles, algebras, key scopes, and `MemoryOnly` secrets are refused fail-closed.
    UnacceptedDescriptorRefused,
    /// At-bound inputs succeed and just-outside-bound collections are refused fail-closed.
    BoundaryThresholdEnforced,
    /// Malformed product encodings and cross-slot payload mismatches return `CustodyDisposition::ValueRefusal`.
    MalformedEncodingValueRefusal,
    /// Every pre-custody `ValueRefusal` returns all unconsumed secret and single-use wrappers intact by move.
    UnconsumedWrapperRecovery,
}

/// Closed expectation classifying each case executed by [`super::run_custody_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyConsumerCaseExpectation {
    /// Expect [`super::call_custody`] to return `Ok(CustodyFamilyOutput)`.
    AcceptValid,
    /// Expect [`super::call_custody`] to return `Err(CustodyError)` with `CustodyDisposition::ValueRefusal` and matching unconsumed wrappers.
    RefuseWithValueDisposition,
}

/// Move-only (`!Clone`, `!Copy`) persisted regression or caller-supplied valid sample case executed by [`super::run_custody_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct CustodyProducerSampleCase {
    /// Deterministic caller-assigned case index reported in failure summaries.
    pub case_index: u32,
    /// Call parameters selecting member identifier and stage plan.
    pub params: CustodyCallParams,
    /// Move-only invocation payload carrying idempotency key and fresh or resume envelope.
    pub payload: CustodyCallPayload,
}

/// Collaborator dependencies slot for [`super::run_custody_producer_contract`].
#[derive(Clone, Debug)]
pub struct CustodyProducerContractDeps {
    /// Family call dependencies holding the custody member under test.
    pub call_deps: CustodyCallDeps,
}

/// Fixed contract parameters governing member selection, deterministic RNG seeding, and sample budget for [`super::run_custody_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyProducerContractParams {
    /// Target custody member identifier registered in [`CustodyProducerContractDeps::call_deps`].
    pub identifier: CustodyIdentifier,
    /// Deterministic `u64` seed driving seeded `proptest` sample generation.
    pub seed: u64,
    /// Number of seeded samples to generate (bounded to `MIN_CUSTODY_CONTRACT_SAMPLE_COUNT..=MAX_CUSTODY_CONTRACT_SAMPLE_COUNT`).
    pub sample_count: u32,
}

/// Move-only (`!Clone`, `!Copy`) payload carrying regression and supplemental valid cases for [`super::run_custody_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct CustodyProducerContractPayload {
    /// Persisted regression cases replayed strictly ahead of supplemental and seeded samples.
    pub regression_cases: Vec<CustodyProducerSampleCase>,
    /// Caller-supplied supplemental valid fixtures (e.g. cryptographically wrapped upgrade or rotation cases).
    pub supplemental_valid_cases: Vec<CustodyProducerSampleCase>,
}

/// Checked execution summary returned on success by [`super::run_custody_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyProducerContractSuccessReturn {
    /// Number of replayed regression cases verified.
    pub replayed_regression_count: u32,
    /// Number of caller-supplied supplemental valid cases verified.
    pub supplemental_case_count: u32,
    /// Number of seeded valid samples generated and executed.
    pub generated_sample_count: u32,
    /// Total number of emitted outputs verified across all four producer contract checks.
    pub verified_output_count: u32,
}

/// Secret-free diagnostic summary identifying the check, member, operation, role, and case index of a producer contract failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyProducerFailureSummary {
    /// Producer contract check that detected the failure.
    pub check: CustodyProducerContractCheck,
    /// Target custody member identifier.
    pub identifier: CustodyIdentifier,
    /// Custody operation executed by the failing case.
    pub operation_kind: CustodyOperationKind,
    /// Device custody role executed by the failing case.
    pub device_role: DeviceRole,
    /// Case index of the failing case.
    pub case_index: u32,
}

/// Uniquely owned secret-free thread-safe error returned by [`super::run_custody_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum CustodyProducerContractError {
    /// Requested `sample_count` fell outside `[min_count, max_count]`.
    SampleCountOutOfBounds {
        /// Caller-supplied sample count.
        actual_count: u32,
        /// Inclusive minimum allowed sample count.
        min_count: u32,
        /// Inclusive maximum allowed sample count.
        max_count: u32,
    },
    /// Requested member identifier was absent or miskeyed in `deps.call_deps.members`.
    UnregisteredMember {
        /// Missing or miskeyed custody member identifier.
        identifier: CustodyIdentifier,
    },
    /// Pre-call [`crate::acceptance::accept_custody`] refused a case.
    Acceptance(Box<CustodyCompositionRefusal>),
    /// [`super::call_custody`] returned an unexpected [`CustodyError`].
    Call {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyProducerFailureSummary,
        /// Intact family call error.
        source: CustodyError,
    },
    /// Emitted output form descriptor disagreed with [`crate::acceptance::accept_custody`]'s expected output form.
    OutputFormMismatch {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyProducerFailureSummary,
        /// Expected output form computed by [`crate::acceptance::accept_custody`].
        expected_form: Box<CustodyOutputFormDescriptor>,
        /// Actual output form projected from the emitted output.
        actual_form: Box<CustodyOutputFormDescriptor>,
    },
    /// Emitted [`crate::declaration::CustodyBlobHeader`] failed canonical wire round-trip or version/identifier/role parity.
    BlobHeaderCodec {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyProducerFailureSummary,
        /// Underlying declaration wire-codec or validation error.
        source: Box<CustodyDeclarationError>,
    },
    /// Emitted deployment-identity wrapper failed `decode_receipt`.
    DeploymentIdentityDecode {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyProducerFailureSummary,
        /// Underlying deployment-identity receipt-decoder error.
        source: Box<DeploymentIdentityError>,
    },
    /// Emitted key-commitment wrapper failed `decode_receipt`.
    KeyCommitmentDecode {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyProducerFailureSummary,
        /// Underlying key-commitment receipt-decoder error.
        source: Box<KeyCommitmentError>,
    },
    /// Emitted credential-forms wrapper failed `decode_receipt` or `expose_for_custody`.
    CredentialFormsDecode {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyProducerFailureSummary,
        /// Underlying credential-forms receipt-decoder error.
        source: Box<CredentialFormsError>,
    },
    /// Emitted envelope-and-PoP wrapper failed `decode_receipt` or `expose_for_custody`.
    EnvelopeFormsDecode {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyProducerFailureSummary,
        /// Underlying envelope-forms receipt-decoder error.
        source: Box<EnvelopeFormsError>,
    },
    /// Emitted [`boundary_wrappers::secret_wrapper::SecretWrapper`] violated `SecretCustodyClass::CustodyProtected`.
    SecretCustodyViolation {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyProducerFailureSummary,
        /// Underlying secret-wrapper custody-exposure error.
        source: SecretWrapperError,
    },
}

/// Direct two-arm return type for [`super::run_custody_producer_contract`].
pub type CustodyProducerContractReturn =
    Result<CustodyProducerContractSuccessReturn, CustodyProducerContractError>;

/// Heap-allocated sendable future returned by [`super::run_custody_producer_contract`].
pub type CustodyProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = CustodyProducerContractReturn> + Send + 'a>>;

/// Four-slot standalone function-pointer type implemented by [`super::run_custody_producer_contract`].
pub type CustodyProducerContractFn = for<'a> fn(
    &'a CustodyProducerContractDeps,
    CustodyProducerContractParams,
    CustodyProducerContractPayload,
) -> CustodyProducerContractFuture<'a>;

/// Move-only (`!Clone`, `!Copy`) persisted regression or caller-supplied case executed by [`super::run_custody_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct CustodyConsumerSampleCase {
    /// Deterministic caller-assigned case index reported in failure summaries.
    pub case_index: u32,
    /// Consumer contract check category exercised by this case.
    pub check: CustodyConsumerContractCheck,
    /// Expected outcome (`AcceptValid` vs `RefuseWithValueDisposition`).
    pub expectation: CustodyConsumerCaseExpectation,
    /// Call parameters selecting member identifier and stage plan.
    pub params: CustodyCallParams,
    /// Move-only invocation payload under test.
    pub payload: CustodyCallPayload,
    /// Twin unconsumed-inputs container expected on `RefuseWithValueDisposition` (empty on `AcceptValid`).
    pub expected_unconsumed_inputs: CustodyUnconsumedInputs,
}

/// Collaborator dependencies slot for [`super::run_custody_consumer_contract`].
#[derive(Clone, Debug)]
pub struct CustodyConsumerContractDeps {
    /// Family call dependencies holding the custody member under test.
    pub call_deps: CustodyCallDeps,
}

/// Fixed contract parameters governing member selection, deterministic RNG seeding, and sample budget for [`super::run_custody_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyConsumerContractParams {
    /// Target custody member identifier registered in [`CustodyConsumerContractDeps::call_deps`].
    pub identifier: CustodyIdentifier,
    /// Deterministic `u64` seed driving seeded `proptest` sample generation.
    pub seed: u64,
    /// Number of seeded samples per generated category (bounded to `MIN_CUSTODY_CONTRACT_SAMPLE_COUNT..=MAX_CUSTODY_CONTRACT_SAMPLE_COUNT`).
    pub sample_count: u32,
}

/// Move-only (`!Clone`, `!Copy`) payload carrying regression and supplemental cases for [`super::run_custody_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct CustodyConsumerContractPayload {
    /// Persisted regression cases replayed strictly ahead of supplemental and seeded samples.
    pub regression_cases: Vec<CustodyConsumerSampleCase>,
    /// Caller-supplied supplemental cases executed ahead of seeded generation.
    pub supplemental_cases: Vec<CustodyConsumerSampleCase>,
}

/// Checked execution summary returned on success by [`super::run_custody_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyConsumerContractSuccessReturn {
    /// Number of replayed regression cases verified.
    pub replayed_regression_count: u32,
    /// Number of caller-supplied supplemental cases verified.
    pub supplemental_case_count: u32,
    /// Number of accepted valid cases verified.
    pub accepted_case_count: u32,
    /// Number of unaccepted closed descriptor refusals verified.
    pub refused_descriptor_count: u32,
    /// Number of boundary-threshold cases verified.
    pub boundary_check_count: u32,
    /// Number of malformed-encoding and cross-slot mismatch `ValueRefusal` cases verified.
    pub malformed_refusal_count: u32,
}

/// Secret-free diagnostic summary identifying the check, member, operation, role, and case index of a consumer contract failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyConsumerFailureSummary {
    /// Consumer contract check that detected the failure.
    pub check: CustodyConsumerContractCheck,
    /// Target custody member identifier.
    pub identifier: CustodyIdentifier,
    /// Custody operation executed by the failing case.
    pub operation_kind: CustodyOperationKind,
    /// Device custody role executed by the failing case.
    pub device_role: DeviceRole,
    /// Case index of the failing case.
    pub case_index: u32,
}

/// Uniquely owned secret-free thread-safe error returned by [`super::run_custody_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum CustodyConsumerContractError {
    /// Requested `sample_count` fell outside `[min_count, max_count]`.
    SampleCountOutOfBounds {
        /// Caller-supplied sample count.
        actual_count: u32,
        /// Inclusive minimum allowed sample count.
        min_count: u32,
        /// Inclusive maximum allowed sample count.
        max_count: u32,
    },
    /// Requested member identifier was absent or miskeyed in `deps.call_deps.members`.
    UnregisteredMember {
        /// Missing or miskeyed custody member identifier.
        identifier: CustodyIdentifier,
    },
    /// An `AcceptValid` case returned an unexpected [`CustodyError`].
    AcceptedCaseFailed {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyConsumerFailureSummary,
        /// Intact family call error.
        source: CustodyError,
    },
    /// A `RefuseWithValueDisposition` case unexpectedly succeeded.
    RefusalCaseSucceeded {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyConsumerFailureSummary,
        /// Operation kind of the unexpected `Ok(CustodyFamilyOutput)`.
        unexpected_operation: CustodyOperationKind,
    },
    /// A `RefuseWithValueDisposition` case failed with a disposition other than `CustodyDisposition::ValueRefusal`.
    UnexpectedFailureDisposition {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyConsumerFailureSummary,
        /// Actual non-`ValueRefusal` disposition observed on the error.
        actual_disposition: CustodyDisposition,
        /// Intact family call error.
        source: CustodyError,
    },
    /// A `RefuseWithValueDisposition` case returned `CustodyDisposition::ValueRefusal`, but its moved `CustodyUnconsumedInputs` disagreed with the expected twin wrappers.
    UnconsumedInputsMismatch {
        /// Secret-free summary locating the failing check and case.
        summary: CustodyConsumerFailureSummary,
        /// Expected unconsumed secret and single-use wrappers.
        expected_inputs: Box<CustodyUnconsumedInputs>,
        /// Actual unconsumed secret and single-use wrappers recovered from the error.
        actual_inputs: Box<CustodyUnconsumedInputs>,
    },
}

/// Direct two-arm return type for [`super::run_custody_consumer_contract`].
pub type CustodyConsumerContractReturn =
    Result<CustodyConsumerContractSuccessReturn, CustodyConsumerContractError>;

/// Heap-allocated sendable future returned by [`super::run_custody_consumer_contract`].
pub type CustodyConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = CustodyConsumerContractReturn> + Send + 'a>>;

/// Four-slot standalone function-pointer type implemented by [`super::run_custody_consumer_contract`].
pub type CustodyConsumerContractFn = for<'a> fn(
    &'a CustodyConsumerContractDeps,
    CustodyConsumerContractParams,
    CustodyConsumerContractPayload,
) -> CustodyConsumerContractFuture<'a>;
