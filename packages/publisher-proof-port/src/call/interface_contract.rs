//! Reusable `test-support` producer and consumer contract-runner signature aliases, closed [`PublisherProofContractCheck`], four-slot bundles, and [`PublisherProofContractError`] for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::declaration::{
    PublisherProofDeclarationError, PublisherProofEvidenceFormDescriptor,
    PublisherProofEvidenceProduct, PublisherProofIdentifier, PublisherProofVerdictFormDescriptor,
};
use crate::error::PublisherProofDisposition;

use super::interface::PublisherProofCallDeps;

/// Direct two-arm return alias for [`super::run_publisher_proof_producer_contract`] and [`super::run_publisher_proof_consumer_contract`].
pub type PublisherProofContractReturn =
    Result<PublisherProofContractSuccessReturn, PublisherProofContractError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by the producer and consumer contract runners.
pub type PublisherProofContractFuture<'a> =
    Pin<Box<dyn Future<Output = PublisherProofContractReturn> + Send + 'a>>;

/// Function-pointer alias for [`super::run_publisher_proof_producer_contract`].
pub type RunPublisherProofProducerContractFn = for<'a> fn(
    &'a PublisherProofContractDeps,
    PublisherProofProducerContractParams,
    PublisherProofContractPayload,
) -> PublisherProofContractFuture<'a>;

/// Function-pointer alias for [`super::run_publisher_proof_consumer_contract`].
pub type RunPublisherProofConsumerContractFn = for<'a> fn(
    &'a PublisherProofContractDeps,
    PublisherProofConsumerContractParams,
    PublisherProofContractPayload,
) -> PublisherProofContractFuture<'a>;

/// Closed contract-check identifier naming each verification obligation enforced by [`super::run_publisher_proof_producer_contract`] and [`super::run_publisher_proof_consumer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONTRACT-CHECK-ORDER-SPELLING-AND-CODE
/// // Contract: PublisherProofContractCheck exposes all seven variants in strictly ascending Ord and nonzero wire_code order with canonical snake-case spellings.
/// // Arrange: take PublisherProofContractCheck::ALL and insert its elements in reversed order into a BTreeSet.
/// // Act: collect the BTreeSet back into a Vec and inspect adjacent Ord/wire_code pairs and boundary spellings.
/// // Assert: BTreeSet order matches ALL identically, all 7 wire codes are strictly ascending 1..=7, and ProducerAcceptedFormVerdict and ConsumerMalformedEncodingRefusal spellings match.
/// use std::collections::BTreeSet;
///
/// use publisher_proof_port::call::PublisherProofContractCheck;
///
/// // Arrange
/// let all = PublisherProofContractCheck::ALL;
///
/// // Act
/// let ordered: Vec<PublisherProofContractCheck> = all
///     .iter()
///     .copied()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(all.len(), 7);
/// assert_eq!(ordered.as_slice(), &all);
/// assert_eq!(all[0].wire_code(), 1_u8);
/// assert_eq!(all[6].wire_code(), 7_u8);
/// for pair in all.windows(2) {
///     assert!(pair[0] < pair[1]);
///     assert!(pair[0].wire_code() < pair[1].wire_code());
/// }
/// assert_eq!(
///     PublisherProofContractCheck::ProducerAcceptedFormVerdict.name(),
///     "producer_accepted_form_verdict"
/// );
/// assert_eq!(
///     PublisherProofContractCheck::ConsumerMalformedEncodingRefusal.name(),
///     "consumer_malformed_encoding_refusal"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherProofContractCheck {
    /// Accepted evidence forms emit receipt-decodable verdicts preserving inherited fields and validity window bounds (`"producer_accepted_form_verdict"`, `1`).
    ProducerAcceptedFormVerdict,
    /// Decoded emitted verdicts deterministically re-encode byte-for-byte via `PublisherProofVerdictProduct::try_new` (`"producer_verdict_reencode_determinism"`, `2`).
    ProducerVerdictReencodeDeterminism,
    /// Consumer accepts every declared evidence form and emits receipt-decodable verdicts (`"consumer_accepted_form_success"`, `3`).
    ConsumerAcceptedFormSuccess,
    /// Consumer refuses every unaccepted evidence form, cross-purpose/posture, cross-principal, strength, and provenance-precedence violation with `ValueRefusal` (`"consumer_unaccepted_form_refusal"`, `4`).
    ConsumerUnacceptedFormRefusal,
    /// Consumer admits declared validity-window boundary extremes (`MIN_PROOF_VALIDITY_WINDOW_SECONDS` and `max_supported_validity_window_seconds`) (`"consumer_declared_bound_admitted"`, `5`).
    ConsumerDeclaredBoundAdmitted,
    /// Consumer refuses just-outside-declared-bound validity windows with `ValueRefusal` (`"consumer_out_of_bound_refused"`, `6`).
    ConsumerOutOfBoundRefused,
    /// Consumer refuses persisted and shrinking malformed evidence encodings with `ValueRefusal` (`"consumer_malformed_encoding_refusal"`, `7`).
    ConsumerMalformedEncodingRefusal,
}

/// Collaborator bundle supplying registered `publisher-proof-port` members to the producer and consumer contract runners.
#[derive(Clone, Debug)]
pub struct PublisherProofContractDeps {
    /// Family call collaborator registry containing the member under test.
    pub call_deps: PublisherProofCallDeps,
}

/// Parameter bundle selecting the target member, non-zero per-form valid sample count, and deterministic seed for [`super::run_publisher_proof_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofProducerContractParams {
    /// Target `publisher-proof-port` member identifier under verification.
    pub identifier: PublisherProofIdentifier,
    /// Non-zero number of seeded valid evidence samples verified per declared accepted form.
    pub samples_per_form: u32,
    /// Deterministic `32`-byte `ChaCha` PRNG seed for reproducible sample generation.
    pub seed: [u8; 32],
}

/// Parameter bundle selecting the target member, non-zero valid and malformed sample counts, and deterministic seed for [`super::run_publisher_proof_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofConsumerContractParams {
    /// Target `publisher-proof-port` member identifier under verification.
    pub identifier: PublisherProofIdentifier,
    /// Non-zero number of seeded valid evidence samples verified per declared accepted form.
    pub samples_per_form: u32,
    /// Non-zero number of shrinking malformed evidence samples verified per declared accepted form.
    pub malformed_samples_per_form: u32,
    /// Deterministic `32`-byte `ChaCha` PRNG seed for reproducible sample generation.
    pub seed: [u8; 32],
}

/// Per-run payload supplying execution-key correlation context and persisted valid and malformed regression fixtures replayed ahead of generated samples.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherProofContractPayload {
    /// Execution-scoped idempotency key forwarded into every contract call.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Persisted valid evidence regression fixtures replayed ahead of seeded valid samples.
    pub persisted_valid_regressions: Vec<PublisherProofEvidenceProduct>,
    /// Persisted malformed evidence regression fixtures replayed ahead of shrinking malformed samples.
    pub persisted_malformed_regressions: Vec<PublisherProofEvidenceProduct>,
}

/// Summary returned on the `Ok` arm of [`super::run_publisher_proof_producer_contract`] and [`super::run_publisher_proof_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofContractSuccessReturn {
    /// Target `publisher-proof-port` member identifier that passed verification.
    pub identifier: PublisherProofIdentifier,
    /// Total count of verified contract cases accumulated via saturating addition.
    pub cases_verified: usize,
    /// Total count of declared accepted evidence forms verified.
    pub forms_verified: usize,
}

/// Secret-free failure error returned by [`super::run_publisher_proof_producer_contract`] and [`super::run_publisher_proof_consumer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// // Contract: PublisherProofContractError renders canonical secret-free Display text and exposes Error::source solely on VerdictDecodeFailed.
/// // Arrange: construct VerdictDecodeFailed wrapping EmptyProductEncoding alongside MemberNotRegistered for Provenance.
/// // Act: format both via Display and inspect std::error::Error::source.
/// // Assert: Display cites canonical snake-case names, VerdictDecodeFailed.source() is Some, and MemberNotRegistered.source() is None.
/// use std::error::Error;
///
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use publisher_proof_port::call::{PublisherProofContractCheck, PublisherProofContractError};
/// use publisher_proof_port::declaration::{
///     PublisherProofDeclarationError, PublisherProofIdentifier, PublisherProofPurpose,
///     PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
/// };
///
/// // Arrange
/// let decode_err = PublisherProofContractError::VerdictDecodeFailed {
///     check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
///     expected_form: PublisherProofVerdictFormDescriptor::Provenance {
///         purpose: PublisherProofPurpose::ExplicitPublishing,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///     },
///     error: PublisherProofDeclarationError::EmptyProductEncoding,
/// };
/// let missing_err = PublisherProofContractError::MemberNotRegistered {
///     identifier: PublisherProofIdentifier::Provenance,
/// };
///
/// // Act
/// let decode_text = decode_err.to_string();
/// let missing_text = missing_err.to_string();
///
/// // Assert
/// assert!(decode_text.contains("producer_accepted_form_verdict"));
/// assert!(decode_text.contains("verified_provenance"));
/// assert!(decode_err.source().is_some());
/// assert!(missing_text.contains("provenance"));
/// assert!(missing_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherProofContractError {
    /// Contract runner received a zero valid or malformed sample count.
    InvalidSampleCount {
        /// Contract check whose sample count was zero.
        check: PublisherProofContractCheck,
        /// Requested sample count (`0`).
        requested_samples: u32,
    },
    /// Target member identifier was absent from `deps.call_deps.members` or miskeyed relative to its declaration.
    MemberNotRegistered {
        /// Missing or miskeyed member identifier.
        identifier: PublisherProofIdentifier,
    },
    /// An accepted evidence form or declared-bound sample was rejected by `call_publisher_proof`.
    AcceptedFormRejected {
        /// Contract check that observed the unexpected rejection.
        check: PublisherProofContractCheck,
        /// Accepted evidence form descriptor that was rejected.
        evidence_form: PublisherProofEvidenceFormDescriptor,
        /// Failure disposition returned by the rejected call.
        disposition: PublisherProofDisposition,
    },
    /// An emitted verdict product failed `PublisherProofVerdictProduct::decode_receipt`.
    VerdictDecodeFailed {
        /// Contract check that observed the decode failure.
        check: PublisherProofContractCheck,
        /// Expected verdict form descriptor passed to `decode_receipt`.
        expected_form: PublisherProofVerdictFormDescriptor,
        /// Underlying declaration receipt-decode error.
        error: PublisherProofDeclarationError,
    },
    /// A decoded verdict violated inherited-field parity or exceeded `effective_max_proof_validity_window_seconds`.
    VerdictInvariantViolation {
        /// Contract check that detected the invariant violation.
        check: PublisherProofContractCheck,
        /// Expected verdict form descriptor under verification.
        expected_form: PublisherProofVerdictFormDescriptor,
    },
    /// Re-encoding a decoded verdict view failed or differed byte-for-byte from the emitted verdict product.
    NonDeterministicVerdictReencode {
        /// Contract check that detected non-deterministic re-encoding.
        check: PublisherProofContractCheck,
        /// Verdict form descriptor whose re-encoding disagreed.
        verdict_form: PublisherProofVerdictFormDescriptor,
    },
    /// An unaccepted form, cross-purpose/posture, cross-principal, strength, provenance-precedence, or out-of-bound call was unexpectedly admitted.
    UnacceptedFormAdmitted {
        /// Contract check that observed fail-open admission.
        check: PublisherProofContractCheck,
        /// Evidence form descriptor involved in the fail-open call.
        evidence_form: PublisherProofEvidenceFormDescriptor,
    },
    /// A refusal returned a disposition other than the required `PublisherProofDisposition::ValueRefusal`.
    UnexpectedRefusalDisposition {
        /// Contract check that observed the wrong disposition.
        check: PublisherProofContractCheck,
        /// Evidence form descriptor involved in the call.
        evidence_form: PublisherProofEvidenceFormDescriptor,
        /// Expected failure disposition (`ValueRefusal`).
        expected_disposition: PublisherProofDisposition,
        /// Actual failure disposition returned by the call.
        actual_disposition: PublisherProofDisposition,
    },
    /// A persisted or shrinking malformed evidence product was unexpectedly admitted by `call_publisher_proof`.
    MalformedEvidenceAdmitted {
        /// Contract check that observed fail-open malformed evidence admission.
        check: PublisherProofContractCheck,
        /// Accepted evidence form descriptor carried by the malformed product.
        evidence_form: PublisherProofEvidenceFormDescriptor,
    },
}
