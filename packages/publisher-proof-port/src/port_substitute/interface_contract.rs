//! Reusable four-slot port-contract runner signature aliases, boundary structs, and [`PublisherProofPortContractError`] for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::call::{PublisherProofCallDeps, PublisherProofPortHandle};
use crate::declaration::{
    PublisherProofDeclarationError, PublisherProofEvidenceFormDescriptor,
    PublisherProofEvidenceProduct, PublisherProofIdentifier, PublisherProofPlanParams,
    PublisherProofVerdictFormDescriptor,
};
use crate::error::PublisherProofDisposition;

use super::interface::{
    PublisherProofOuterEdgeScenario, PublisherProofPortContractCheck,
    PublisherProofPortRefusalScenario,
};

/// Ordered map wiring each [`PublisherProofOuterEdgeScenario`] to its dynamically dispatchable [`PublisherProofPortHandle`].
pub type PublisherProofOuterEdgePortRegistry =
    BTreeMap<PublisherProofOuterEdgeScenario, PublisherProofPortHandle>;

/// Direct two-arm return alias for [`super::run_publisher_proof_port_contract`].
pub type PublisherProofPortContractReturn =
    Result<PublisherProofPortContractSuccessReturn, PublisherProofPortContractError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`super::run_publisher_proof_port_contract`].
pub type PublisherProofPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = PublisherProofPortContractReturn> + Send + 'a>>;

/// Function-pointer alias for the sole port-contract runner entrypoint [`super::run_publisher_proof_port_contract`].
pub type RunPublisherProofPortContractFn = for<'a> fn(
    &'a PublisherProofPortContractDeps,
    PublisherProofPortContractParams,
    PublisherProofPortContractPayload,
) -> PublisherProofPortContractFuture<'a>;

/// Collaborator bundle wiring the target member under test alongside dedicated outer-edge refusal ports strictly through `dyn IPublisherProofPort` handles (`PC-01`, `PC-02`, `PC-03`).
#[derive(Clone)]
pub struct PublisherProofPortContractDeps {
    /// Family call collaborator registry containing the member under test.
    pub call_deps: PublisherProofCallDeps,
    /// Ordered registry mapping every [`PublisherProofOuterEdgeScenario`] to an outer-edge refusal port handle.
    pub outer_edge_refusal_ports: PublisherProofOuterEdgePortRegistry,
}

/// Parameter bundle selecting the target [`PublisherProofIdentifier`] verified by [`super::run_publisher_proof_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPortContractParams {
    /// Target `publisher-proof-port` member identifier under verification.
    pub identifier: PublisherProofIdentifier,
}

/// One valid evidence fixture verified for acceptance, receipt decoding, inherited-field invariants, coverage floor, and idempotent repeatability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofPortContractValidCase {
    /// Pre-validated stage plan parameters paired with `evidence`.
    pub plan_params: PublisherProofPlanParams,
    /// Secret-wrapped valid evidence boundary product.
    pub evidence: PublisherProofEvidenceProduct,
    /// Minimum expected `covered_version_count` on the emitted verdict (`>= 1`).
    pub expected_min_covered_versions: u32,
}

/// One revoked, forged, or malformed refusal fixture verified to fail closed with `PublisherProofDisposition::ValueRefusal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofPortContractRefusalCase {
    /// Refusal category exercised by this fixture.
    pub scenario: PublisherProofPortRefusalScenario,
    /// Pre-validated stage plan parameters paired with `evidence`.
    pub plan_params: PublisherProofPlanParams,
    /// Secret-wrapped revoked, forged, or malformed evidence boundary product.
    pub evidence: PublisherProofEvidenceProduct,
}

/// Per-run payload supplying execution-key correlation metadata alongside non-empty valid and refusal fixture lists for [`super::run_publisher_proof_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofPortContractPayload {
    /// Execution-scoped idempotency key forwarded into every port-contract call.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Non-empty set of valid authority proof fixtures.
    pub valid_cases: Vec<PublisherProofPortContractValidCase>,
    /// Non-empty set of revoked, forged, or malformed refusal fixtures.
    pub revoked_or_invalid_cases: Vec<PublisherProofPortContractRefusalCase>,
}

/// Summary returned on the `Ok` arm of [`super::run_publisher_proof_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPortContractSuccessReturn {
    /// Verified target `publisher-proof-port` member identifier.
    pub identifier: PublisherProofIdentifier,
    /// Count of valid cases verified (accumulated via `usize::saturating_add`).
    pub valid_cases_verified: usize,
    /// Count of revoked or invalid refusal cases verified (accumulated via `usize::saturating_add`).
    pub refusal_cases_verified: usize,
    /// Count of outer-edge refusal scenarios verified (accumulated via `usize::saturating_add`).
    pub outer_edge_scenarios_verified: usize,
}

/// Secret-free uniquely owned failure error returned by [`super::run_publisher_proof_port_contract`] (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03, BRANCH-SUBSTITUTE-ERRORS-DISPLAY-AND-SOURCE
/// // Contract: PublisherProofPortContractError formats canonical secret-free Display text and exposes Error::source solely on VerdictDecodeFailed.
/// // Arrange: construct VerdictDecodeFailed wrapping EmptyProductEncoding alongside EmptyValidCases.
/// // Act: render Display and inspect std::error::Error::source on both errors.
/// // Assert: Display cites canonical spellings, VerdictDecodeFailed.source() is Some, and EmptyValidCases.source() is None.
/// use std::error::Error;
///
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use publisher_proof_port::declaration::{
///     PublisherProofDeclarationError, PublisherProofPurpose,
///     PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
/// };
/// use publisher_proof_port::port_substitute::{
///     PublisherProofPortContractCheck, PublisherProofPortContractError,
/// };
///
/// // Arrange
/// let decode_err = PublisherProofPortContractError::VerdictDecodeFailed {
///     check: PublisherProofPortContractCheck::ValidVerification,
///     expected_form: PublisherProofVerdictFormDescriptor::Provenance {
///         purpose: PublisherProofPurpose::ExplicitPublishing,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///     },
///     error: PublisherProofDeclarationError::EmptyProductEncoding,
/// };
/// let empty_err = PublisherProofPortContractError::EmptyValidCases;
///
/// // Act
/// let decode_text = decode_err.to_string();
/// let empty_text = empty_err.to_string();
///
/// // Assert
/// assert!(decode_text.contains("valid_verification"));
/// assert!(decode_text.contains("verified_provenance"));
/// assert!(decode_err.source().is_some());
/// assert!(empty_text.contains("valid_cases"));
/// assert!(empty_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherProofPortContractError {
    /// Target member identifier was absent from `deps.call_deps.members` or miskeyed relative to its declaration.
    MemberNotRegistered {
        /// Missing or miskeyed member identifier.
        identifier: PublisherProofIdentifier,
    },
    /// `payload.valid_cases` was empty, preventing non-vacuous verification.
    EmptyValidCases,
    /// `payload.revoked_or_invalid_cases` was empty, preventing non-vacuous refusal verification.
    EmptyRefusalCases,
    /// Required outer-edge refusal scenario port was missing from `deps.outer_edge_refusal_ports`.
    MissingOuterEdgeScenarioPort {
        /// Missing outer-edge scenario identifier.
        scenario: PublisherProofOuterEdgeScenario,
    },
    /// A valid verification case, idempotent repeat call, or post-cancel-drop call was rejected.
    ValidCaseRejected {
        /// Port-contract check observing the rejection.
        check: PublisherProofPortContractCheck,
        /// Evidence form descriptor of the rejected valid case.
        evidence_form: PublisherProofEvidenceFormDescriptor,
        /// Failure disposition returned by the rejected call.
        disposition: PublisherProofDisposition,
    },
    /// An emitted verdict product failed `decode_receipt` under its expected verdict form descriptor.
    VerdictDecodeFailed {
        /// Port-contract check observing the decode failure.
        check: PublisherProofPortContractCheck,
        /// Expected verdict form descriptor passed to `decode_receipt`.
        expected_form: PublisherProofVerdictFormDescriptor,
        /// Underlying declaration receipt-decode error.
        error: PublisherProofDeclarationError,
    },
    /// Decoded verdict violated inherited-field parity, coverage minimum, or validity-window bounds.
    VerdictInvariantViolation {
        /// Port-contract check observing the invariant violation.
        check: PublisherProofPortContractCheck,
        /// Expected verdict form descriptor under verification.
        expected_form: PublisherProofVerdictFormDescriptor,
    },
    /// Repeat idempotent call emitted a verdict differing from the first verification call.
    NonDeterministicRepeatVerdict {
        /// Evidence form descriptor whose repeat verdict diverged.
        evidence_form: PublisherProofEvidenceFormDescriptor,
    },
    /// Raw UTF-8 or lowercase-hex OAuth token bytes appeared in `Debug` or `Display` diagnostics.
    SecretMaterialLeakedInDiagnostics {
        /// Port-contract check that detected the diagnostic leak.
        check: PublisherProofPortContractCheck,
    },
    /// A strength, posture, revoked/invalid, outer-edge, or unselected-identifier refusal case unexpectedly returned `Ok`.
    InvalidCaseAdmitted {
        /// Port-contract check observing fail-open admission.
        check: PublisherProofPortContractCheck,
        /// Evidence form descriptor involved in the fail-open call.
        evidence_form: PublisherProofEvidenceFormDescriptor,
    },
    /// A refusal or outer-edge failure returned a disposition other than the expected disposition.
    UnexpectedFailureDisposition {
        /// Port-contract check observing the wrong disposition.
        check: PublisherProofPortContractCheck,
        /// Expected failure disposition.
        expected_disposition: PublisherProofDisposition,
        /// Actual failure disposition returned.
        actual_disposition: PublisherProofDisposition,
    },
    /// An outer-edge refusal port failed without preserving a uniquely owned opaque member source.
    MissingOpaqueMemberSource {
        /// Outer-edge scenario whose error omitted `member_source()`.
        scenario: PublisherProofOuterEdgeScenario,
    },
    /// Unselected-identifier check returned a refusal detail other than `UnselectedIdentifier`.
    UnexpectedRefusalDetail {
        /// Port-contract check observing the wrong refusal detail.
        check: PublisherProofPortContractCheck,
    },
}
