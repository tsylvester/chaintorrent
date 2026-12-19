//! Reusable `test-support` contract-runner closed identifiers, four-slot producer and consumer contract runner types, and move-only [`TransportContractViolation`] error surface for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::swarm_locators::CandidatePeerEndpoint;

use crate::acceptance::{TransportAcceptedComposition, TransportCompositionRefusal};
use crate::declaration::{
    TransportDeclaration, TransportDeclarationError, TransportExecutionContext,
    TransportFormSampleParams, TransportHolderScope, TransportIdentifier, TransportStagePlanParams,
    TransportVerifiedOutputForm,
};
use crate::error::{TransportDisposition, TransportError};
use crate::port::SharedTransportPort;

use super::interface::TransportCallDeps;

/// Closed identifier naming every identifier domain in [`super`] contract runners for typed unknown-spelling and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportContractDomain {
    /// Closed [`TransportContractDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`TransportContractPhase`] domain (`"contract_phase"`, wire code `2_u8`).
    ContractPhase,
}

/// Two-arm boundary admission return type for [`TransportContractDomain`].
pub type TransportContractDomainAdmissionReturn =
    Result<TransportContractDomain, TransportContractViolation>;

/// Closed execution phase identifier classifying where a producer or consumer contract runner detected a violation (`SW-01`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, BRANCH-CONTRACT-IDENTIFIER-METADATA-AND-ORDER, BRANCH-CONTRACT-IDENTIFIER-BOUNDARY-ADMISSION
/// // Contract: TransportContractDomain and TransportContractPhase map each closed variant to distinct canonical spellings and nonzero wire codes in strictly ascending ALL order and refuse unknown boundary inputs fail-closed.
/// // Arrange: TransportContractDomain::ALL and TransportContractPhase::ALL, plus unrecognized spelling "unknown_phase" and reserved wire code 0_u8.
/// // Act: project name and wire_code, admit valid spellings/codes via try_from_name and try_from_wire_code, and evaluate boundary refusals.
/// // Assert: spellings and wire codes round-trip, ALL slices ascend strictly, and invalid boundary inputs return UnknownIdentifierName and UnknownWireCode.
/// use transport_port::call::{
///     TransportContractDomain, TransportContractPhase, TransportContractViolation,
/// };
///
/// // Arrange
/// let first_phase = TransportContractPhase::PreRunAcceptance;
/// let last_phase = TransportContractPhase::ConsumerMalformedPayloadRefusal;
///
/// // Act
/// let admitted_domain = TransportContractDomain::try_from_name("contract_phase")?;
/// let admitted_phase = TransportContractPhase::try_from_wire_code(last_phase.wire_code())?;
/// let refused_name = TransportContractPhase::try_from_name("unknown_phase");
/// let refused_code = TransportContractPhase::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(admitted_domain, TransportContractDomain::ContractPhase);
/// assert_eq!(first_phase.name(), "pre_run_acceptance");
/// assert_eq!(first_phase.wire_code(), 1_u8);
/// assert_eq!(admitted_phase, TransportContractPhase::ConsumerMalformedPayloadRefusal);
/// assert_eq!(last_phase.wire_code(), 9_u8);
/// assert!(TransportContractDomain::ALL.windows(2).all(|pair| pair[0] < pair[1]));
/// assert!(TransportContractPhase::ALL.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     refused_name,
///     Err(TransportContractViolation::UnknownIdentifierName {
///         domain: TransportContractDomain::ContractPhase,
///         unrecognized_name: String::from("unknown_phase"),
///     })
/// );
/// assert_eq!(
///     refused_code,
///     Err(TransportContractViolation::UnknownWireCode {
///         domain: TransportContractDomain::ContractPhase,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), TransportContractViolation>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportContractPhase {
    /// Pre-run or pre-decode [`crate::acceptance::accept_transport_composition`] validation (`"pre_run_acceptance"`, wire code `1_u8`).
    PreRunAcceptance,
    /// Companion or in-place `TranslateRootToLocator` and `StageVerifiedObjectForSeeding` fixture staging (`"fixture_preparation"`, wire code `2_u8`).
    FixturePreparation,
    /// Producer [`super::call_transport`] dispatch over an admitted sample (`"producer_dispatch"`, wire code `3_u8`).
    ProducerDispatch,
    /// Producer emitted output form, receipt, and request-binding conformance check (`"producer_output_conformance"`, wire code `4_u8`).
    ProducerOutputConformance,
    /// Consumer [`super::call_transport`] dispatch over an accepted or exact-bound sample (`"consumer_accepted_dispatch"`, wire code `5_u8`).
    ConsumerAcceptedDispatch,
    /// Consumer secret-safe [`crate::declaration::TransportTransferEnvelope::compute_envelope_fingerprint`] determinism and collision check (`"consumer_fingerprint_determinism"`, wire code `6_u8`).
    ConsumerFingerprintDeterminism,
    /// Consumer refusal check over unaccepted closed descriptors, disallowed holder/execution scopes, unselected identifiers, or mismatched envelope forms (`"consumer_unaccepted_form_refusal"`, wire code `7_u8`).
    ConsumerUnacceptedFormRefusal,
    /// Consumer `ValueRefusal` check over counts or byte extents just outside declared bounds (`"consumer_out_of_bounds_refusal"`, wire code `8_u8`).
    ConsumerOutOfBoundsRefusal,
    /// Consumer `ValueRefusal` check over persisted regression fixtures and seeded malformed or invalid envelopes (`"consumer_malformed_payload_refusal"`, wire code `9_u8`).
    ConsumerMalformedPayloadRefusal,
}

/// Two-arm boundary admission return type for [`TransportContractPhase`].
pub type TransportContractPhaseAdmissionReturn =
    Result<TransportContractPhase, TransportContractViolation>;

/// Collaborator dependencies for [`super::run_transport_producer_contract`] (`SW-01`).
#[derive(Clone)]
pub struct RunTransportProducerContractDeps {
    /// Family-call dependency table dispatching through [`super::call_transport`].
    pub call_deps: TransportCallDeps,
    /// Optional companion [`SharedTransportPort`] seeder handle staging authenticated peer objects ahead of `AcquireVerifiedPieces`.
    pub peer_seed_port: Option<SharedTransportPort>,
}

/// Fixed member declaration, optional holder scope, and seeded sample configuration for [`super::run_transport_producer_contract`] (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportProducerContractParams {
    /// Selected [`TransportIdentifier`] under test in [`RunTransportProducerContractDeps::call_deps`].
    pub identifier: TransportIdentifier,
    /// Member [`TransportDeclaration`] governing admitted stage configurations.
    pub declaration: TransportDeclaration,
    /// Optional least-authority [`TransportHolderScope`] narrowing admitted stage configurations.
    pub holder_scope: Option<TransportHolderScope>,
    /// Deterministic ChaCha seed and per-form interior sample count.
    pub sample_params: TransportFormSampleParams,
}

/// Per-run execution context and dialable seeder endpoints for [`super::run_transport_producer_contract`] (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunTransportProducerContractPayload {
    /// Per-call execution context carrying [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`].
    pub execution_context: TransportExecutionContext,
    /// Arrival-ordered dialable [`CandidatePeerEndpoint`] entries encoded into deduplicated [`protocol_products::swarm_locators::CandidatePeerProduct`] values for network operations.
    pub seed_peer_endpoints: Vec<CandidatePeerEndpoint>,
}

/// Verified admitted-form and output-sample summary returned by [`super::run_transport_producer_contract`] (`SW-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportProducerContractSuccessReturn {
    /// Verified [`TransportIdentifier`] member key.
    pub identifier: TransportIdentifier,
    /// Count of admitted stage configurations verified across the matrix.
    pub verified_admitted_form_count: usize,
    /// Total count of emitted output samples passing receipt and request-binding conformance.
    pub verified_output_sample_count: usize,
}

/// Two-arm outcome returned by [`super::run_transport_producer_contract`] (`SW-01`).
pub type RunTransportProducerContractReturn =
    Result<RunTransportProducerContractSuccessReturn, TransportContractViolation>;

/// Heap-allocated sendable future returned by [`super::run_transport_producer_contract`] (`SW-01`).
pub type RunTransportProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = RunTransportProducerContractReturn> + Send + 'a>>;

/// Function-pointer signature of [`super::run_transport_producer_contract`] (`SW-01`).
pub type RunTransportProducerContractFn = for<'a> fn(
    &'a RunTransportProducerContractDeps,
    RunTransportProducerContractParams,
    RunTransportProducerContractPayload,
) -> RunTransportProducerContractFuture<'a>;

/// Collaborator dependencies for [`super::run_transport_consumer_contract`] (`SW-01`).
#[derive(Clone)]
pub struct RunTransportConsumerContractDeps {
    /// Family-call dependency table dispatching through [`super::call_transport`].
    pub call_deps: TransportCallDeps,
    /// Optional companion [`SharedTransportPort`] seeder handle staging authenticated peer objects ahead of `AcquireVerifiedPieces`.
    pub peer_seed_port: Option<SharedTransportPort>,
}

/// Fixed member declaration, optional holder scope, and seeded sample configuration for [`super::run_transport_consumer_contract`] (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportConsumerContractParams {
    /// Selected [`TransportIdentifier`] under test in [`RunTransportConsumerContractDeps::call_deps`].
    pub identifier: TransportIdentifier,
    /// Member [`TransportDeclaration`] governing admitted and refused stage configurations.
    pub declaration: TransportDeclaration,
    /// Optional least-authority [`TransportHolderScope`] narrowing admitted stage configurations.
    pub holder_scope: Option<TransportHolderScope>,
    /// Deterministic ChaCha seed and per-form interior sample count.
    pub sample_params: TransportFormSampleParams,
}

/// Per-run execution context, dialable seeder endpoints, and secret-safe fingerprinting inputs for [`super::run_transport_consumer_contract`] (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunTransportConsumerContractPayload {
    /// Per-call execution context carrying [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`].
    pub execution_context: TransportExecutionContext,
    /// Arrival-ordered dialable [`CandidatePeerEndpoint`] entries encoded into deduplicated [`protocol_products::swarm_locators::CandidatePeerProduct`] values for network operations.
    pub seed_peer_endpoints: Vec<CandidatePeerEndpoint>,
    /// `KMAC256` PRF key bytes supplied to [`crate::declaration::TransportTransferEnvelope::compute_envelope_fingerprint`].
    pub fingerprint_digest_key: Vec<u8>,
    /// Optional secret context bound into [`crate::declaration::TransportTransferEnvelope::compute_envelope_fingerprint`] without exposing raw secret bytes.
    pub fingerprint_secret_context: Option<SecretWrapper>,
}

/// Verified accepted, exact-bound, unaccepted, out-of-bounds, malformed, and fingerprint check summary returned by [`super::run_transport_consumer_contract`] (`SW-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunTransportConsumerContractSuccessReturn {
    /// Verified [`TransportIdentifier`] member key.
    pub identifier: TransportIdentifier,
    /// Total count of accepted multi-input and interior samples verified.
    pub verified_accepted_sample_count: usize,
    /// Count of exact-bound samples verified across `0`-byte, single-piece, and maximum declared bounds.
    pub verified_exact_bound_sample_count: usize,
    /// Count of unaccepted form-descriptor, holder-scope, execution-scope, unselected-identifier, and envelope-form refusals verified.
    pub verified_unaccepted_refusal_count: usize,
    /// Count of just-outside-bound `ValueRefusal` cases verified.
    pub verified_out_of_bounds_refusal_count: usize,
    /// Count of persisted regression-fixture and seeded malformed-encoding `ValueRefusal` cases verified.
    pub verified_malformed_refusal_count: usize,
    /// Count of deterministic secret-safe [`InputFingerprint`] evaluations and separation checks verified.
    pub verified_fingerprint_check_count: usize,
}

/// Two-arm outcome returned by [`super::run_transport_consumer_contract`] (`SW-01`).
pub type RunTransportConsumerContractReturn =
    Result<RunTransportConsumerContractSuccessReturn, TransportContractViolation>;

/// Heap-allocated sendable future returned by [`super::run_transport_consumer_contract`] (`SW-01`).
pub type RunTransportConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = RunTransportConsumerContractReturn> + Send + 'a>>;

/// Function-pointer signature of [`super::run_transport_consumer_contract`] (`SW-01`).
pub type RunTransportConsumerContractFn = for<'a> fn(
    &'a RunTransportConsumerContractDeps,
    RunTransportConsumerContractParams,
    RunTransportConsumerContractPayload,
) -> RunTransportConsumerContractFuture<'a>;

/// Uniquely owned, thread-safe, move-only, secret-free contract violation error carrying intact cause objects (`SW-01`).
#[derive(Debug, PartialEq, Eq)]
pub enum TransportContractViolation {
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed contract identifier domain refusing `unrecognized_name`.
        domain: TransportContractDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed contract identifier domain refusing `wire_code`.
        domain: TransportContractDomain,
        /// Unrecognized `u8` wire code (`0_u8` or out of range).
        wire_code: u8,
    },
    /// Member declaration's identifier disagreed with `params.identifier`.
    DeclarationIdentifierMismatch {
        /// Expected [`TransportIdentifier`] supplied on contract runner parameters.
        expected_identifier: TransportIdentifier,
        /// Declared [`TransportIdentifier`] reported by `params.declaration.identifier()`.
        declared_identifier: TransportIdentifier,
    },
    /// `params.sample_params.samples_per_form` was configured as `0`.
    ZeroSamplesPerFormConfigured {
        /// Member [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
    },
    /// Zero stage configurations across the closed transport matrix were admitted by `(params.declaration, params.holder_scope)`.
    NoAdmittedStageForms {
        /// Member [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
    },
    /// An admitted stage configuration or sample was rejected by [`crate::acceptance::accept_transport_composition`].
    AdmittedFormRejectedByAcceptance {
        /// Contract phase where pre-run or pre-decode acceptance failed.
        phase: TransportContractPhase,
        /// Stage plan parameters whose composition was refused.
        stage_plan_params: Box<TransportStagePlanParams>,
        /// Intact [`TransportCompositionRefusal`] cause.
        refusal: Box<TransportCompositionRefusal>,
    },
    /// An unaccepted closed descriptor, holder scope, or execution scope unexpectedly passed [`crate::acceptance::accept_transport_composition`].
    UnacceptedCompositionPermitted {
        /// Contract phase where unaccepted composition leaked through acceptance.
        phase: TransportContractPhase,
        /// Member [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// Unexpectedly admitted [`TransportAcceptedComposition`].
        accepted: Box<TransportAcceptedComposition>,
    },
    /// Fixture preparation or [`super::call_transport`] dispatch failed on an admitted sample.
    AcceptedDispatchFailed {
        /// Contract phase (`FixturePreparation`, `ProducerDispatch`, or `ConsumerAcceptedDispatch`).
        phase: TransportContractPhase,
        /// Stage plan parameters of the failed dispatch.
        stage_plan_params: Box<TransportStagePlanParams>,
        /// Intact move-only [`TransportError`] preserving opaque member source downcasting.
        error: Box<TransportError>,
    },
    /// Emitted [`crate::declaration::TransportFamilyOutput`] form descriptor disagreed with `computed_output_form`.
    EmittedOutputFormDisagreement {
        /// Contract phase (`ProducerOutputConformance`).
        phase: TransportContractPhase,
        /// Expected [`TransportVerifiedOutputForm`] computed from `stage_plan_params`.
        expected_form: TransportVerifiedOutputForm,
        /// Actual [`TransportVerifiedOutputForm`] observed on the emitted output.
        actual_form: TransportVerifiedOutputForm,
    },
    /// Emitted [`crate::declaration::TransportFamilyOutput`] failed receipt validation or request-to-output relational binding.
    OutputConformanceRejected {
        /// Contract phase (`ProducerOutputConformance`).
        phase: TransportContractPhase,
        /// Expected [`TransportVerifiedOutputForm`] under which conformance failed.
        output_form: TransportVerifiedOutputForm,
        /// Intact [`TransportDeclarationError`] cause.
        error: Box<TransportDeclarationError>,
    },
    /// An unaccepted, out-of-bounds, or malformed input unexpectedly succeeded through [`super::call_transport`].
    InvalidPayloadAcceptedByPort {
        /// Contract phase (`ConsumerUnacceptedFormRefusal`, `ConsumerOutOfBoundsRefusal`, or `ConsumerMalformedPayloadRefusal`).
        phase: TransportContractPhase,
        /// Stage plan parameters under which the invalid input was dispatched.
        stage_plan_params: Box<TransportStagePlanParams>,
        /// Emitted [`TransportVerifiedOutputForm`] returned by the port.
        output_form: TransportVerifiedOutputForm,
    },
    /// An unaccepted, out-of-bounds, or malformed input failed outside [`TransportDisposition::ValueRefusal`].
    WrongRefusalDisposition {
        /// Contract phase (`ConsumerUnacceptedFormRefusal`, `ConsumerOutOfBoundsRefusal`, or `ConsumerMalformedPayloadRefusal`).
        phase: TransportContractPhase,
        /// Expected [`TransportDisposition`] (`TransportDisposition::ValueRefusal`).
        expected_disposition: TransportDisposition,
        /// Actual [`TransportDisposition`] reported by `error`.
        actual_disposition: TransportDisposition,
        /// Intact move-only [`TransportError`] cause.
        error: Box<TransportError>,
    },
    /// [`crate::declaration::TransportTransferEnvelope::compute_envelope_fingerprint`] failed on an accepted sample.
    FingerprintComputationFailed {
        /// Member [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// Intact [`TransportDeclarationError`] cause.
        error: Box<TransportDeclarationError>,
    },
    /// Repeat evaluations of [`crate::declaration::TransportTransferEnvelope::compute_envelope_fingerprint`] diverged on the same input.
    NonDeterministicEnvelopeFingerprint {
        /// Member [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// First computed [`InputFingerprint`].
        first_fingerprint: Box<InputFingerprint>,
        /// Divergent second [`InputFingerprint`].
        second_fingerprint: Box<InputFingerprint>,
    },
    /// Distinct [`crate::declaration::TransportTransferEnvelope`] payloads produced an identical [`InputFingerprint`].
    CollidingFingerprintsAcrossPayloads {
        /// Member [`TransportIdentifier`] under test.
        identifier: TransportIdentifier,
        /// Colliding [`InputFingerprint`] shared across distinct envelopes.
        colliding_fingerprint: Box<InputFingerprint>,
    },
    /// Checked `usize` counter addition overflowed while tallying verified contract cases.
    CheckedCounterOverflow {
        /// Contract phase whose checked counter overflowed.
        phase: TransportContractPhase,
    },
}

pub(super) type InternalContractUnitReturn = Result<(), TransportContractViolation>;
pub(super) type InternalContractCountReturn = Result<usize, TransportContractViolation>;
pub(super) type InternalPreparedEnvelopeReturn =
    Result<crate::declaration::TransportTransferEnvelope, TransportContractViolation>;
pub(super) type InternalAdmittedStagePlansReturn =
    Result<Vec<TransportStagePlanParams>, TransportContractViolation>;
pub(super) type InternalAcceptancePayloadReturn =
    Result<crate::acceptance::AcceptTransportCompositionPayload, TransportContractViolation>;
pub(super) type InternalOutboardOptionReturn = Result<
    Option<protocol_products::merkle_commitment::MerkleOutboardProduct>,
    TransportContractViolation,
>;
pub(super) type InternalVerifiedPayloadReturn =
    Result<crate::declaration::VerifiedPieceBatchPayload, TransportContractViolation>;
pub(super) type InternalTranslatedLocatorOptionReturn = Result<
    Option<protocol_products::swarm_locators::SwarmLocatorProduct>,
    TransportContractViolation,
>;

pub(super) struct OutOfBoundsAndMalformedCounts {
    pub(super) out_of_bounds_count: usize,
    pub(super) malformed_count: usize,
}

pub(super) type InternalRefusalCountsReturn =
    Result<OutOfBoundsAndMalformedCounts, TransportContractViolation>;
