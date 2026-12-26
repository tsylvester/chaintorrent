//! `test-support` contract-runner fixture, ticket-sample, check-identifier, regression, dependency, parameter, payload, success, error, and function-pointer types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleCodecKind, MerkleOutboardProduct, MerkleRootProduct,
    MerkleVerifiedSliceProduct,
};

use crate::declaration::{CasIdentifier, CasOperationKind, CasStagePlanParams};
use crate::port::{CasOperationInput, CasOutput};

use super::interface::CasCallDeps;

/// Internal named return alias for single-step producer verification producing [`CasOutput`].
pub(super) type InternalProducerOutputReturn = Result<CasOutput, CasProducerContractError>;

/// Internal named unit return alias for producer contract verification checks.
pub(super) type InternalProducerUnitReturn = Result<(), CasProducerContractError>;

/// Internal named return alias for producer contract verification phases returning verified case counts.
pub(super) type InternalProducerStepReturn = Result<u64, CasProducerContractError>;

/// Internal named unit return alias for consumer contract verification checks.
pub(super) type InternalConsumerUnitReturn = Result<(), CasConsumerContractError>;

/// Internal named return alias for consumer contract verification phases returning verified case counts.
pub(super) type InternalConsumerStepReturn = Result<u64, CasConsumerContractError>;

/// Decoded plaintext root descriptor and verified `64`-byte commitment returned by unit-test port double root decoding.
#[cfg(test)]
pub(super) struct DecodedTestRoot {
    /// Validated `PlaintextPublic` [`crate::declaration::CasRootFormDescriptor`].
    pub(super) root_form: crate::declaration::CasRootFormDescriptor,
    /// Verified non-zero `64`-byte [`CtMerkle512Root`].
    pub(super) verified_root: CtMerkle512Root,
}

/// Internal named return alias for unit-test port double root decoding.
#[cfg(test)]
pub(super) type InternalTestDecodeRootReturn =
    Result<DecodedTestRoot, Box<crate::error::CasTicketEligibleRefusalDetail>>;

/// Internal named return alias for unit-test port double execution helpers.
#[cfg(test)]
pub(super) type InternalTestPortExecuteReturn = Result<CasOutput, Box<crate::error::CasError>>;

/// Pure-data verified plaintext tarball commitment fixture consumed by producer and consumer contract runners (`PR-04`, `PR-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasVerifiedTarballFixture {
    /// Canonical Merkle commitment codec (`FieldFrame` or `EvmAbi`).
    pub codec_kind: MerkleCodecKind,
    /// Total verified plaintext tarball length in bytes.
    pub tarball_byte_length: u64,
    /// Verified non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub verified_root: CtMerkle512Root,
    /// Encoded `PlaintextPublic` [`MerkleRootProduct`] aligned with `codec_kind` and `verified_root`.
    pub target_root: MerkleRootProduct,
    /// Encoded `PlaintextPublic` [`MerkleOutboardProduct`] aligned with `codec_kind`, `verified_root`, and `tarball_byte_length`.
    pub tarball_outboard: MerkleOutboardProduct,
    /// Contiguous `PlaintextPublic` [`MerkleVerifiedSliceProduct`] stream spanning `[0, tarball_byte_length)`.
    pub tarball_slices: Vec<MerkleVerifiedSliceProduct>,
}

/// Replayable single-use ticket sample minting fresh move-only `Option<SingleUseWrapper>` instances without cloning (`PR-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasContractTicketSample {
    /// No single-use ticket attached (`None`).
    Absent,
    /// Non-secret `PublicUnscoped` single-use ticket sample.
    PublicUnscoped {
        /// Public single-use material classification.
        material_kind: PublicSingleUseMaterialKind,
        /// Payload bytes bounded to `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH`.
        payload_bytes: Vec<u8>,
    },
    /// Forbidden secret-backed `Unscoped` single-use ticket sample.
    SecretUnscoped {
        /// Secret material classification.
        material_kind: SecretMaterialKind,
        /// Secret payload bytes.
        payload_bytes: Vec<u8>,
    },
    /// Forbidden secret-backed `AssetScoped` single-use ticket sample.
    SecretAssetScoped {
        /// Secret material classification.
        material_kind: SecretMaterialKind,
        /// Secret payload bytes.
        payload_bytes: Vec<u8>,
    },
    /// Forbidden secret-backed `EntitlementScoped` single-use ticket sample.
    SecretEntitlementScoped {
        /// Secret material classification.
        material_kind: SecretMaterialKind,
        /// Secret payload bytes.
        payload_bytes: Vec<u8>,
    },
}

/// Closed producer-contract check identifier ordered canonically with distinct snake-case spellings and zero shared prefix or suffix.
///
/// # Examples
///
/// ```
/// // Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: CasProducerContractCheck::ALL is strictly ascending under Ord and maps each variant to its distinct snake-case spelling.
/// // Arrange: CasProducerContractCheck::ALL.
/// // Act: collect reversed ALL into a BTreeSet and inspect name() on every variant.
/// // Assert: BTreeSet iteration reproduces ALL identically and all 7 spellings are distinct.
/// use std::collections::BTreeSet;
///
/// use cas_port::call::CasProducerContractCheck;
///
/// // Arrange
/// let all = CasProducerContractCheck::ALL;
///
/// // Act
/// let sorted: Vec<CasProducerContractCheck> = all.iter().copied().rev().collect::<BTreeSet<_>>().into_iter().collect();
/// let names: BTreeSet<&str> = all.iter().map(|check| check.name()).collect();
///
/// // Assert
/// assert_eq!(sorted.as_slice(), &all);
/// assert_eq!(names.len(), all.len());
/// assert_eq!(CasProducerContractCheck::AcceptedInvocation.name(), "accepted_invocation");
/// assert_eq!(CasProducerContractCheck::PinSetMembership.name(), "pin_set_membership");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasProducerContractCheck {
    /// Admitted producer invocation must succeed through `call_cas`.
    AcceptedInvocation,
    /// Returned `CasOutput::operation_kind()` must match `plan_params.operation`.
    OperationAlignment,
    /// Returned `CasOutput::output_slot_forms()` must match `accept_cas_forms`.
    SlotFormsMatch,
    /// Returned `CasOutput::settled_fencing_token().is_some()` must match `performs_irreversible_effect()`.
    FencingTokenPresence,
    /// Returned `CasOutput::validate_receipt()` must pass.
    ReceiptConformance,
    /// `ServeHit` tarball must match committed root, form, and byte length (`PR-04`, `PR-06`).
    ServedHitIntegrity,
    /// `PinProject` and `UnpinProject` transitions must reflect accurately in `resolving_projects` (`PR-05`).
    PinSetMembership,
}

/// Persisted producer-contract regression case replayed ahead of seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasProducerRegressionCase {
    /// Stage plan parameters under test.
    pub plan_params: CasStagePlanParams,
    /// Operation input payload under test.
    pub operation_input: CasOperationInput,
    /// Replayable single-use ticket sample minted fresh on each replay pass.
    pub ticket_sample: CasContractTicketSample,
    /// Stage idempotency key for the replayed invocation.
    pub idempotency_key: StageIdempotencyKey,
}

/// Dependencies bundle for [`super::run_cas_producer_contract`].
#[derive(Debug)]
pub struct CasProducerContractDeps<'a> {
    /// Family-call dependency registry holding the member under test.
    pub call_deps: &'a CasCallDeps,
}

/// Parameters bundle for [`super::run_cas_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasProducerContractParams {
    /// Target registered [`CasIdentifier`] under producer-contract test.
    pub identifier: CasIdentifier,
    /// Number of seeded `proptest` cases (`>= 1`).
    pub seeded_cases: u32,
    /// Deterministic `32`-byte `ChaCha` RNG seed.
    pub seed: [u8; 32],
}

/// Payload bundle for [`super::run_cas_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasProducerContractPayload {
    /// Pure-data verified tarball fixtures covering every accepted codec in the target declaration.
    pub verified_tarball_fixtures: Vec<CasVerifiedTarballFixture>,
    /// Persisted regression cases replayed ahead of boundary workflows and seeded `proptest` generation.
    pub regression_cases: Vec<CasProducerRegressionCase>,
}

/// Success return record for [`super::run_cas_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasProducerContractSuccessReturn {
    /// Total verified producer-contract regression, boundary, and seeded cases.
    pub cases_verified: u64,
}

/// Secret-free typed error returned by [`super::run_cas_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasProducerContractError {
    /// Target `identifier` is not registered in `deps.call_deps.members`.
    UnregisteredTargetMember {
        /// Missing CAS member identifier.
        identifier: CasIdentifier,
    },
    /// `payload.verified_tarball_fixtures` was empty.
    EmptyVerifiedTarballFixtures,
    /// `params.seeded_cases` was `0`.
    ZeroSeededCaseCount,
    /// An accepted root-form `codec_kind` lacked a matching entry in `payload.verified_tarball_fixtures`.
    MissingAcceptedCodecFixture {
        /// Accepted Merkle codec missing fixture coverage.
        codec_kind: MerkleCodecKind,
    },
    /// `proptest` runner aborted or failed outside a typed check violation.
    ProptestRunner {
        /// Secret-free runner diagnostic reason.
        reason: String,
    },
    /// Member violated a producer-contract check.
    CheckViolation {
        /// Violated producer-contract check identifier.
        check: CasProducerContractCheck,
        /// CAS operation on which the violation occurred.
        operation: CasOperationKind,
        /// Secret-free diagnostic detail.
        detail: String,
    },
}

/// Direct two-arm return alias for [`super::run_cas_producer_contract`].
pub type CasProducerContractReturn =
    Result<CasProducerContractSuccessReturn, CasProducerContractError>;

/// Four-slot function-pointer signature implemented by [`super::run_cas_producer_contract`].
pub type CasProducerContractFn = for<'a> fn(
    &CasProducerContractDeps<'a>,
    CasProducerContractParams,
    CasProducerContractPayload,
) -> CasProducerContractReturn;

/// Closed consumer-contract check identifier ordered canonically with distinct snake-case spellings and zero shared prefix or suffix.
///
/// # Examples
///
/// ```
/// // Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: CasConsumerContractCheck::ALL and CasConsumerRegressionExpectation::ALL are strictly ascending under Ord with distinct canonical spellings.
/// // Arrange: CasConsumerContractCheck::ALL and CasConsumerRegressionExpectation::ALL.
/// // Act: sort reversed slices via BTreeSet and inspect name() on every variant.
/// // Assert: BTreeSet iteration reproduces ALL identically and every spelling is distinct.
/// use std::collections::BTreeSet;
///
/// use cas_port::call::{CasConsumerContractCheck, CasConsumerRegressionExpectation};
///
/// // Arrange
/// let checks = CasConsumerContractCheck::ALL;
/// let expectations = CasConsumerRegressionExpectation::ALL;
///
/// // Act
/// let sorted_checks: Vec<CasConsumerContractCheck> = checks.iter().copied().rev().collect::<BTreeSet<_>>().into_iter().collect();
/// let sorted_exp: Vec<CasConsumerRegressionExpectation> = expectations.iter().copied().rev().collect::<BTreeSet<_>>().into_iter().collect();
/// let check_names: BTreeSet<&str> = checks.iter().map(|check| check.name()).collect();
/// let exp_names: BTreeSet<&str> = expectations.iter().map(|exp| exp.name()).collect();
///
/// // Assert
/// assert_eq!(sorted_checks.as_slice(), &checks);
/// assert_eq!(sorted_exp.as_slice(), &expectations);
/// assert_eq!(check_names.len(), checks.len());
/// assert_eq!(exp_names.len(), expectations.len());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasConsumerContractCheck {
    /// Every accepted form combination must succeed through `call_cas`.
    AcceptedFormSucceeds,
    /// Every unaccepted closed descriptor or non-compliant request must be refused as `ValueRefusal`.
    UnacceptedDescriptorRefused,
    /// Requests at exact declared ceiling, quota, and slice-count bounds must succeed.
    AtDeclaredBoundHolds,
    /// Requests just outside declared ceiling, quota, or slice-count bounds must fail as `ValueRefusal`.
    OutsideDeclaredBoundFails,
    /// Shrinking malformed product encodings under accepted descriptors must fail as `ValueRefusal`.
    MalformedEncodingValueRefusal,
    /// Mismatched-root or truncated/non-contiguous `CommitArtifact` streams must never become serveable (`PR-04`).
    MismatchedStreamNotServed,
    /// Every pre-effect refusal carrying a `SingleUseWrapper` must recover that exact wrapper by move (`PR-04`).
    SingleUseTicketRecoveredOnPreEffectError,
}

/// Closed expected outcome classification for [`CasConsumerRegressionCase`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasConsumerRegressionExpectation {
    /// Replayed consumer regression case must succeed as `Ok(CasOutput)`.
    AcceptedSuccess,
    /// Replayed consumer regression case must fail as `CasDisposition::ValueRefusal` with exact ticket recovery.
    PreEffectValueRefusal,
}

/// Persisted consumer-contract regression case replayed ahead of descriptor, bound, and shrinking malformed suites.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasConsumerRegressionCase {
    /// Expected acceptance or pre-effect refusal outcome.
    pub expectation: CasConsumerRegressionExpectation,
    /// Stage plan parameters under test.
    pub plan_params: CasStagePlanParams,
    /// Operation input payload under test.
    pub operation_input: CasOperationInput,
    /// Replayable single-use ticket sample minted fresh on each replay pass.
    pub ticket_sample: CasContractTicketSample,
    /// Stage idempotency key for the replayed invocation.
    pub idempotency_key: StageIdempotencyKey,
}

/// Dependencies bundle for [`super::run_cas_consumer_contract`].
#[derive(Debug)]
pub struct CasConsumerContractDeps<'a> {
    /// Family-call dependency registry holding the member under test.
    pub call_deps: &'a CasCallDeps,
}

/// Parameters bundle for [`super::run_cas_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasConsumerContractParams {
    /// Target registered [`CasIdentifier`] under consumer-contract test.
    pub identifier: CasIdentifier,
    /// Number of seeded `proptest` cases (`>= 1`).
    pub seeded_cases: u32,
    /// Deterministic `32`-byte `ChaCha` RNG seed.
    pub seed: [u8; 32],
}

/// Payload bundle for [`super::run_cas_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasConsumerContractPayload {
    /// Pure-data verified tarball fixtures covering every accepted codec in the target declaration.
    pub verified_tarball_fixtures: Vec<CasVerifiedTarballFixture>,
    /// Persisted regression cases replayed ahead of closed-descriptor, boundary, and shrinking malformed suites.
    pub regression_cases: Vec<CasConsumerRegressionCase>,
}

/// Success return record for [`super::run_cas_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasConsumerContractSuccessReturn {
    /// Total verified consumer-contract regression, descriptor, boundary, and shrinking malformed cases.
    pub cases_verified: u64,
}

/// Secret-free typed error returned by [`super::run_cas_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasConsumerContractError {
    /// Target `identifier` is not registered in `deps.call_deps.members`.
    UnregisteredTargetMember {
        /// Missing CAS member identifier.
        identifier: CasIdentifier,
    },
    /// `payload.verified_tarball_fixtures` was empty.
    EmptyVerifiedTarballFixtures,
    /// `params.seeded_cases` was `0`.
    ZeroSeededCaseCount,
    /// An accepted root-form `codec_kind` lacked a matching entry in `payload.verified_tarball_fixtures`.
    MissingAcceptedCodecFixture {
        /// Accepted Merkle codec missing fixture coverage.
        codec_kind: MerkleCodecKind,
    },
    /// `proptest` runner aborted or failed outside a typed check violation.
    ProptestRunner {
        /// Secret-free runner diagnostic reason.
        reason: String,
    },
    /// Member violated a consumer-contract check.
    CheckViolation {
        /// Violated consumer-contract check identifier.
        check: CasConsumerContractCheck,
        /// CAS operation on which the violation occurred.
        operation: CasOperationKind,
        /// Secret-free diagnostic detail.
        detail: String,
    },
}

/// Direct two-arm return alias for [`super::run_cas_consumer_contract`].
pub type CasConsumerContractReturn =
    Result<CasConsumerContractSuccessReturn, CasConsumerContractError>;

/// Four-slot function-pointer signature implemented by [`super::run_cas_consumer_contract`].
pub type CasConsumerContractFn = for<'a> fn(
    &CasConsumerContractDeps<'a>,
    CasConsumerContractParams,
    CasConsumerContractPayload,
) -> CasConsumerContractReturn;
