//! Closed contract-check identifiers, callee conformance-error carrier, uniquely owned secret-free [`KdfContractRunnerError`], and reusable four-slot producer and consumer contract-runner records for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitError, SingleUseWrapperError};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, SingleUseEncapsulatedKeyCommitError, SingleUsePieceGroupKeyCommitError,
};

use crate::acceptance::KdfCompositionRefusal;
use crate::declaration::{
    KdfIdentifier, KdfInheritedSlotProperty, KdfMemberDeclaration, KdfOutputFormDescriptor,
};
use crate::error::KdfError;

use super::interface::{KdfCallDeps, KdfContractRegressionCase};

/// Closed identifier classifying each producer-contract verification check executed by `run_kdf_producer_contract`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfProducerContractCheck {
    /// Verifies that every accepted input-slot combination emits `Ok(KdfOutput)` matching `KdfAcceptedForms` form and width.
    AcceptedFormsEmitTargetDescriptor,
    /// Verifies that every emitted output passes its owning wrapper or product receipt decoder and bound provenance inheritance.
    EmittedOutputPassesReceiptConformance,
    /// Verifies `MemoryOnly` vs `CustodyProtected` persistence gating (`expose_for_custody`) and single-use `OutputEmission` commit discipline.
    CustodyAndSingleUseCommitDiscipline,
    /// Verifies constant-time deterministic replay repeatability and distinct output separation across distinct domain customizations.
    DeterministicRepeatabilityAndDomainSeparation,
}

/// Closed identifier classifying each consumer-contract verification check executed by `run_kdf_consumer_contract`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfConsumerContractCheck {
    /// Verifies that every accepted input form and related multi-input tuple succeeds.
    AcceptedFormsAndRelatedTuplesSucceed,
    /// Verifies that every unaccepted closed descriptor, mode, profile, relation, secondary-key presence, `DecryptedCredential`, `PublicSingleUse`, and `ResumeByKey` variant fails with `ValueRefusal`.
    UnacceptedDescriptorAndEnvelopeVariantsRefused,
    /// Verifies acceptance at each declared byte bound (`min_*` and `max_*`) and `ValueRefusal` just outside each declared bound (`min_* - 1` and `max_* + 1`).
    ExactBoundaryAcceptanceAndOutsideBoundRefusal,
    /// Verifies that malformed product encodings wrapped under accepted form descriptors fail with `ValueRefusal` and recover all unconsumed single-use inputs unchanged by move.
    MalformedEncodingValueRefusalAndSingleUseRecovery,
}

/// Closed combined contract-check identifier spanning producer and consumer checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfContractCheck {
    /// Producer-contract check variant.
    Producer(KdfProducerContractCheck),
    /// Consumer-contract check variant.
    Consumer(KdfConsumerContractCheck),
}

/// Uniquely owned secret-free callee conformance-error carrier surfacing wrapper and product receipt/custody/commit refusals intact.
#[derive(Debug, PartialEq, Eq)]
pub enum KdfOutputConformanceSource {
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] custody or digest error.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] receipt-inspection or custody error.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying move-only [`boundary_wrappers::single_use_wrapper::SingleUseCommitError`] consumption refusal.
    SingleUseCommit(Box<SingleUseCommitError>),
    /// Underlying [`protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError`] receipt-decoder or custody refusal.
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying move-only [`protocol_products::capsule_and_key_forms::SingleUsePieceGroupKeyCommitError`] consumption refusal.
    PieceGroupKeyCommit(Box<SingleUsePieceGroupKeyCommitError>),
    /// Underlying move-only [`protocol_products::capsule_and_key_forms::SingleUseEncapsulatedKeyCommitError`] consumption refusal.
    EncapsulatedKeyCommit(Box<SingleUseEncapsulatedKeyCommitError>),
}

/// Uniquely owned, thread-safe, secret-free failure diagnostic returned by `run_kdf_producer_contract` and `run_kdf_consumer_contract`.
#[derive(Debug, PartialEq, Eq)]
pub enum KdfContractRunnerError {
    /// `deps.call_deps.members` lacked the target [`KdfIdentifier`] member under verification.
    MissingTargetMemberInDeps {
        /// Expected KDF member identifier missing from `deps.call_deps.members`.
        expected_member: KdfIdentifier,
    },
    /// `params.declaration.member()` disagreed with `params.member`.
    DeclarationMemberMismatch {
        /// Target member identifier requested in `params.member`.
        expected_member: KdfIdentifier,
        /// Conflicting member identifier declared on `params.declaration`.
        declared_member: KdfIdentifier,
    },
    /// A persisted regression case could not construct a valid `KdfPayload` (or carried a non-`Fresh` or malformed-key sample in producer checks).
    InvalidRegressionSample {
        /// Unconstructible or misrouted secret-safe regression fixture.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// An expected-accepted `Fresh` sample failed pre-run [`crate::acceptance::accept_kdf`] admission.
    AcceptanceFoldMismatch {
        /// Intact [`KdfCompositionRefusal`] surfaced via `std::error::Error::source`.
        refusal: KdfCompositionRefusal,
    },
    /// Checked `usize::checked_add` sample or profile counter overflowed `usize::MAX`.
    SampleCounterOverflow,
    /// `call_kdf` returned `Err(KdfError)` on an accepted valid sample.
    UnexpectedCallRefusal {
        /// Contract check under which the unexpected refusal occurred.
        check: KdfContractCheck,
        /// Intact [`KdfError`] surfaced via `std::error::Error::source`.
        call_error: Box<KdfError>,
        /// Minimized secret-safe regression case reproducing the refusal.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// Emitted [`crate::port::KdfOutput`] form descriptor or byte width disagreed with [`crate::acceptance::KdfAcceptedForms`].
    OutputFormOrWidthMismatch {
        /// Producer contract check classifying the mismatch.
        check: KdfProducerContractCheck,
        /// Expected output form descriptor computed by `accept_kdf`.
        expected_form: KdfOutputFormDescriptor,
        /// Actual output form descriptor emitted by `call_kdf`.
        actual_form: KdfOutputFormDescriptor,
        /// Expected output byte length computed by `accept_kdf`.
        expected_bytes: usize,
        /// Actual declared output byte length emitted by `call_kdf`.
        actual_bytes: usize,
        /// Minimized secret-safe regression case reproducing the mismatch.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// Emitted [`crate::port::KdfOutput`] failed its owning wrapper or product receipt decoder, custody exposure, or single-use commit.
    OutputConformanceFailure {
        /// Producer contract check classifying the conformance failure.
        check: KdfProducerContractCheck,
        /// Intact callee wrapper or product error surfaced via `std::error::Error::source`.
        source: KdfOutputConformanceSource,
        /// Minimized secret-safe regression case reproducing the failure.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// Emitted `MemoryOnly` [`crate::port::KdfOutput`] erroneously succeeded on persistent `expose_for_custody`.
    MemoryOnlyOutputAdmittedToCustody {
        /// Producer contract check classifying the custody-gating violation.
        check: KdfProducerContractCheck,
        /// `MemoryOnly` output form descriptor that permitted persistent custody exposure.
        output_form: KdfOutputFormDescriptor,
        /// Minimized secret-safe regression case reproducing the violation.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// Emitted [`crate::port::KdfOutput`] violated an inherited input-slot geometric, digest, or identity-scope provenance binding.
    BoundProvenanceInheritanceMismatch {
        /// Producer contract check classifying the provenance violation.
        check: KdfProducerContractCheck,
        /// Closed inherited slot property violated by the emitted output.
        inherited_property: KdfInheritedSlotProperty,
        /// Minimized secret-safe regression case reproducing the violation.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// Identical fresh replays of an accepted sample emitted distinct outputs under constant-time comparison.
    NonDeterministicReplayOutput {
        /// Producer contract check classifying the determinism failure.
        check: KdfProducerContractCheck,
        /// Target output form descriptor under which replay output drifted.
        output_form: KdfOutputFormDescriptor,
        /// Minimized secret-safe regression case reproducing the drift.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// Distinct admitted domain-customization labels over identical key and context inputs emitted identical derived key bytes.
    UnseparatedCustomizationOutput {
        /// Producer contract check classifying the domain-separation failure.
        check: KdfProducerContractCheck,
        /// Target output form descriptor under which customization labels collided.
        output_form: KdfOutputFormDescriptor,
        /// Minimized secret-safe regression case reproducing the collision.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// `call_kdf` returned `Ok(KdfOutput)` on an unaccepted, out-of-bound, or malformed input sample.
    UnacceptedOrMalformedInputSucceeded {
        /// Consumer contract check classifying the unrefused invalid sample.
        check: KdfConsumerContractCheck,
        /// Unexpected output form descriptor emitted for the invalid input.
        unexpected_output_form: KdfOutputFormDescriptor,
        /// Minimized secret-safe regression case reproducing the false acceptance.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// `call_kdf` refused an invalid sample with a disposition other than [`crate::error::KdfDisposition::ValueRefusal`].
    WrongRefusalDisposition {
        /// Consumer contract check classifying the disposition violation.
        check: KdfConsumerContractCheck,
        /// Intact [`KdfError`] surfaced via `std::error::Error::source`.
        call_error: Box<KdfError>,
        /// Minimized secret-safe regression case reproducing the wrong disposition.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
    /// `call_kdf` dropped or altered one or more unconsumed single-use key inputs on pre-effect refusal.
    SingleUseInputRecoveryMismatch {
        /// Consumer contract check classifying the single-use recovery violation.
        check: KdfConsumerContractCheck,
        /// Expected count of unconsumed single-use key inputs in the sample.
        expected_count: usize,
        /// Actual count of unconsumed single-use key inputs returned in `KdfError`.
        recovered_count: usize,
        /// Minimized secret-safe regression case reproducing the recovery mismatch.
        minimized_regression: Box<KdfContractRegressionCase>,
    },
}

/// Collaborator `deps` slot record for `run_kdf_producer_contract` holding the constructed [`KdfCallDeps`] member map.
#[derive(Clone, Debug)]
pub struct KdfProducerContractDeps {
    /// Family-call collaborator map containing the target [`crate::port::IKdfPort`] implementation under verification.
    pub call_deps: KdfCallDeps,
}

/// Fixed verification `params` slot record for `run_kdf_producer_contract`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfProducerContractParams {
    /// Target [`KdfIdentifier`] member in `deps.call_deps.members` under verification.
    pub member: KdfIdentifier,
    /// Validated static capability declaration claimed by `member`.
    pub declaration: KdfMemberDeclaration,
    /// Number of seeded `proptest` cases executed per accepted [`crate::declaration::KdfDomainProfile`].
    pub proptest_cases_per_profile: u32,
    /// Deterministic `32`-byte `ChaCha` RNG seed governing `proptest` generation.
    pub deterministic_seed: [u8; 32],
}

/// Input `payload` slot record for `run_kdf_producer_contract` carrying persisted regression cases replayed ahead of seeded generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfProducerContractPayload {
    /// Ordered sequence of persisted [`KdfContractRegressionCase`] fixtures replayed before seeded `proptest` instances.
    pub persisted_regressions: Vec<KdfContractRegressionCase>,
}

/// Data-only verification summary returned on `Ok` by `run_kdf_producer_contract`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfProducerContractSuccessReturn {
    /// Verified [`KdfIdentifier`] member.
    pub member: KdfIdentifier,
    /// Total accepted domain profiles verified across `params.declaration.accepted_domain_profiles()`.
    pub profiles_verified: usize,
    /// Total persisted-regression, boundary-extreme, and seeded `proptest` samples verified.
    pub samples_verified: usize,
}

/// Two-arm return alias for `run_kdf_producer_contract`.
pub type KdfProducerContractReturn =
    Result<KdfProducerContractSuccessReturn, KdfContractRunnerError>;

/// Four-slot pure function pointer signature for `run_kdf_producer_contract`.
pub type KdfProducerContractFn = fn(
    &KdfProducerContractDeps,
    KdfProducerContractParams,
    KdfProducerContractPayload,
) -> KdfProducerContractReturn;

/// Collaborator `deps` slot record for `run_kdf_consumer_contract` holding the constructed [`KdfCallDeps`] member map.
#[derive(Clone, Debug)]
pub struct KdfConsumerContractDeps {
    /// Family-call collaborator map containing the target [`crate::port::IKdfPort`] implementation under verification.
    pub call_deps: KdfCallDeps,
}

/// Fixed verification `params` slot record for `run_kdf_consumer_contract`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfConsumerContractParams {
    /// Target [`KdfIdentifier`] member in `deps.call_deps.members` under verification.
    pub member: KdfIdentifier,
    /// Validated static capability declaration claimed by `member`.
    pub declaration: KdfMemberDeclaration,
    /// Number of seeded `proptest` cases executed per consumer contract check.
    pub proptest_cases_per_check: u32,
    /// Deterministic `32`-byte `ChaCha` RNG seed governing `proptest` generation.
    pub deterministic_seed: [u8; 32],
}

/// Input `payload` slot record for `run_kdf_consumer_contract` carrying persisted regression cases replayed ahead of seeded generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfConsumerContractPayload {
    /// Ordered sequence of persisted [`KdfContractRegressionCase`] fixtures replayed before seeded `proptest` instances.
    pub persisted_regressions: Vec<KdfContractRegressionCase>,
}

/// Data-only verification summary returned on `Ok` by `run_kdf_consumer_contract`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfConsumerContractSuccessReturn {
    /// Verified [`KdfIdentifier`] member.
    pub member: KdfIdentifier,
    /// Total accepted form and related multi-input tuple samples verified.
    pub accepted_combinations_verified: usize,
    /// Total unaccepted closed descriptor, mode, profile, relation, and `ResumeByKey` variants refused with `ValueRefusal`.
    pub unaccepted_variants_refused: usize,
    /// Total exact-bound (`min_*` / `max_*`) acceptances and outside-bound (`min_* - 1` / `max_* + 1`) refusals verified.
    pub boundary_cases_verified: usize,
    /// Total malformed product-encoding samples refused with `ValueRefusal` and intact single-use recovery.
    pub malformed_cases_refused: usize,
}

/// Two-arm return alias for `run_kdf_consumer_contract`.
pub type KdfConsumerContractReturn =
    Result<KdfConsumerContractSuccessReturn, KdfContractRunnerError>;

/// Four-slot pure function pointer signature for `run_kdf_consumer_contract`.
pub type KdfConsumerContractFn = fn(
    &KdfConsumerContractDeps,
    KdfConsumerContractParams,
    KdfConsumerContractPayload,
) -> KdfConsumerContractReturn;
