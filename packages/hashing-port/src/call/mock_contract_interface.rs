//! Closed producer and consumer contract-check identifiers, regression-case envelopes, four-slot runner collaborators
//! and parameter structs, and named return and function-pointer aliases behind `test-support` for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::merkle_commitment::MerkleCustodyChallengeProduct;

use crate::declaration::{HashingMemberDeclaration, HashingOperationKind, HashingStagePlanParams};
use crate::port::{HashingPortPayload, SharedHashingPort};

/// Closed check identifier naming the violated assertion in [`super::run_hashing_producer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v4, BRANCH-CLOSED-SET-ORDER, BRANCH-CONTRACT-CHECK-SPELLING-AND-WIRE-CODE
/// // Contract: HashingProducerContractCheck::ALL ascends in Ord and nonzero wire_code order 1..=4 and maps every variant to a distinct canonical snake-case spelling.
/// // Arrange: HashingProducerContractCheck::ALL.
/// // Act: project (name, wire_code) across ALL and verify adjacent strict ordering.
/// // Assert: wire codes equal 1..=4 with zero 0_u8 discriminant and adjacent variants satisfy left < right.
/// use hashing_port::call::HashingProducerContractCheck;
///
/// // Arrange
/// let all = HashingProducerContractCheck::ALL;
///
/// // Act
/// let projected = all.map(|check| (check.name(), check.wire_code()));
///
/// // Assert
/// assert_eq!(
///     projected,
///     [
///         ("output_descriptor_matches_computed", 1_u8),
///         ("merkle_output_receipt_conformance", 2_u8),
///         ("single_family_output_receipt_conformance", 3_u8),
///         ("no_accepted_operation_covered", 4_u8),
///     ]
/// );
/// for pair in all.windows(2) {
///     assert!(pair[0] < pair[1]);
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingProducerContractCheck {
    /// Emitted [`crate::declaration::HashingOutput::form`] disagreed with `accept_hashing_forms` or `call_hashing`
    /// failed on an accepted input combination (`"output_descriptor_matches_computed"`, wire code `1`).
    OutputDescriptorMatchesComputed,
    /// Emitted [`protocol_products::merkle_commitment`] product failed its owning `decode_receipt` conformance check
    /// (`"merkle_output_receipt_conformance"`, wire code `2`).
    MerkleOutputReceiptConformance,
    /// Emitted [`crate::declaration`] single-family output product failed its owning `decode_receipt` conformance check
    /// (`"single_family_output_receipt_conformance"`, wire code `3`).
    SingleFamilyOutputReceiptConformance,
    /// Zero accepted operations or zero generated cases were covered (`"no_accepted_operation_covered"`, wire code `4`).
    NoAcceptedOperationCovered,
}

/// Collaborator slot pairing a concrete member's [`HashingMemberDeclaration`] with its [`SharedHashingPort`] handle for
/// [`super::run_hashing_producer_contract`].
#[derive(Clone)]
pub struct HashingProducerContractDeps {
    /// Static capability declaration of the `hashing-port` concrete member under verification.
    pub declaration: HashingMemberDeclaration,
    /// Thread-safe dynamically dispatched member port handle under verification.
    pub port: SharedHashingPort,
}

/// Deterministic ChaCha seed and per-operation `proptest` case budget for [`super::run_hashing_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingProducerContractParams {
    /// Deterministic `32`-byte ChaCha seed driving `proptest` input generation.
    pub seed: [u8; 32],
    /// Non-zero generated `proptest` case budget per accepted operation profile.
    pub generated_cases_per_operation: u32,
}

/// Move-only persisted producer-contract regression case replayed ahead of seeded `proptest` generation.
#[derive(Debug, PartialEq, Eq)]
pub struct HashingProducerContractRegressionCase {
    /// Stage plan parameters for the replayed operation.
    pub plan_params: HashingStagePlanParams,
    /// Move-only invocation payload replayed through [`super::call_hashing`].
    pub payload: HashingPortPayload,
    /// Optional challenge `Request` product against which an `AnswerCustodyChallenge` `AuditPacket` is relationally
    /// verified.
    pub challenge_request_context: Option<MerkleCustodyChallengeProduct>,
}

/// Move-only regression-suite payload slot for [`super::run_hashing_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct HashingProducerContractPayload {
    /// Persisted move-only regression cases replayed prior to seeded `proptest` cases.
    pub regression_cases: Vec<HashingProducerContractRegressionCase>,
}

/// Success return reporting the total number of verified producer-contract cases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashingProducerContractSuccessReturn {
    /// Total regression and generated producer cases verified across accepted operations.
    pub cases_verified: usize,
}

/// Secret-free failure reported by [`super::run_hashing_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingProducerContractError {
    /// Closed producer-contract check that failed.
    pub failed_check: HashingProducerContractCheck,
    /// Operation kind under verification when `failed_check` fired.
    pub operation: HashingOperationKind,
    /// Secret-free diagnostic detail naming the discrepancy.
    pub detail: String,
}

/// Two-arm return alias for [`super::run_hashing_producer_contract`].
pub type HashingProducerContractReturn =
    Result<HashingProducerContractSuccessReturn, HashingProducerContractError>;

/// Named four-slot function-pointer signature for [`super::run_hashing_producer_contract`].
pub type HashingProducerContractFn = fn(
    &HashingProducerContractDeps,
    HashingProducerContractParams,
    HashingProducerContractPayload,
) -> HashingProducerContractReturn;

/// Closed check identifier naming the violated assertion in [`super::run_hashing_consumer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v4, CR-11@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-CONTRACT-CHECK-SPELLING-AND-WIRE-CODE
/// // Contract: HashingConsumerContractCheck::ALL and HashingConsumerRegressionExpectation::ALL ascend in Ord and nonzero wire_code order.
/// // Arrange: HashingConsumerContractCheck::ALL and HashingConsumerRegressionExpectation::ALL.
/// // Act: project (name, wire_code) across both closed sets.
/// // Assert: consumer checks yield wire codes 1..=6 and regression expectations yield wire codes 1..=2 in strictly ascending Ord order.
/// use hashing_port::call::{
///     HashingConsumerContractCheck, HashingConsumerRegressionExpectation,
/// };
///
/// // Arrange
/// let checks = HashingConsumerContractCheck::ALL;
/// let expectations = HashingConsumerRegressionExpectation::ALL;
///
/// // Act
/// let check_codes = checks.map(HashingConsumerContractCheck::wire_code);
/// let exp_projected = expectations.map(|exp| (exp.name(), exp.wire_code()));
///
/// // Assert
/// assert_eq!(check_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]);
/// assert_eq!(
///     exp_projected,
///     [("succeeds", 1_u8), ("fails_with_value_refusal", 2_u8)]
/// );
/// for pair in checks.windows(2) {
///     assert!(pair[0] < pair[1]);
/// }
/// assert!(expectations[0] < expectations[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingConsumerContractCheck {
    /// An accepted form or cross-slot relational tuple unexpectedly failed (`"accepted_form_combination_succeeds"`,
    /// wire code `1`).
    AcceptedFormCombinationSucceeds,
    /// An unaccepted closed descriptor variant or cross-slot mismatch was not refused with `ValueRefusal`
    /// (`"unaccepted_descriptor_variant_refused"`, wire code `2`).
    UnacceptedDescriptorVariantRefused,
    /// Acceptance at a declared byte ceiling or refusal just outside a declared byte ceiling failed
    /// (`"declared_boundary_acceptance_and_refusal"`, wire code `3`).
    DeclaredBoundaryAcceptanceAndRefusal,
    /// A malformed encoding, corrupted domain proof/root/secret/range, or `ResumeByKey` failed to raise `ValueRefusal`
    /// (`"malformed_or_invalid_value_refused"`, wire code `4`).
    MalformedOrInvalidValueRefused,
    /// Unconsumed [`SingleUseWrapper`] inputs failed to recover unchanged by move on pre-effect refusal
    /// (`"single_use_inputs_recovered_on_refusal"`, wire code `5`).
    SingleUseInputsRecoveredOnRefusal,
    /// Zero consumer checks or zero generated cases were executed (`"zero_consumer_cases_executed"`, wire code `6`).
    ZeroConsumerCasesExecuted,
}

/// Closed expected outcome classification for a persisted [`HashingConsumerContractRegressionCase`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingConsumerRegressionExpectation {
    /// Replayed case is expected to succeed (`"succeeds"`, wire code `1`).
    Succeeds,
    /// Replayed case is expected to fail with [`crate::error::HashingDisposition::ValueRefusal`] and recover expected
    /// single-use inputs (`"fails_with_value_refusal"`, wire code `2`).
    FailsWithValueRefusal,
}

/// Collaborator slot pairing a concrete member's [`HashingMemberDeclaration`] with its [`SharedHashingPort`] handle for
/// [`super::run_hashing_consumer_contract`].
#[derive(Clone)]
pub struct HashingConsumerContractDeps {
    /// Static capability declaration of the `hashing-port` concrete member under verification.
    pub declaration: HashingMemberDeclaration,
    /// Thread-safe dynamically dispatched member port handle under verification.
    pub port: SharedHashingPort,
}

/// Deterministic ChaCha seed and per-check `proptest` case budget for [`super::run_hashing_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingConsumerContractParams {
    /// Deterministic `32`-byte ChaCha seed driving `proptest` input and malformed-encoding generation.
    pub seed: [u8; 32],
    /// Non-zero generated `proptest` case budget per consumer check category.
    pub generated_cases_per_check: u32,
}

/// Move-only persisted consumer-contract regression case replayed ahead of seeded `proptest` checks.
#[derive(Debug, PartialEq, Eq)]
pub struct HashingConsumerContractRegressionCase {
    /// Closed expected success or `ValueRefusal` classification.
    pub expectation: HashingConsumerRegressionExpectation,
    /// Stage plan parameters for the replayed operation.
    pub plan_params: HashingStagePlanParams,
    /// Move-only invocation payload replayed against the member under test.
    pub payload: HashingPortPayload,
    /// Unconsumed [`SingleUseWrapper`] inputs expected to recover unchanged by move when `expectation` is
    /// [`HashingConsumerRegressionExpectation::FailsWithValueRefusal`].
    pub expected_recovered_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Move-only regression-suite payload slot for [`super::run_hashing_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct HashingConsumerContractPayload {
    /// Persisted move-only regression cases replayed prior to seeded `proptest` checks.
    pub regression_cases: Vec<HashingConsumerContractRegressionCase>,
}

/// Success return reporting the total number of verified consumer-contract checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashingConsumerContractSuccessReturn {
    /// Total regression, boundary, descriptor-refusal, malformed-value, and single-use recovery cases verified.
    pub cases_verified: usize,
}

/// Secret-free failure reported by [`super::run_hashing_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingConsumerContractError {
    /// Closed consumer-contract check that failed.
    pub failed_check: HashingConsumerContractCheck,
    /// Operation kind under verification when `failed_check` fired.
    pub operation: HashingOperationKind,
    /// Secret-free diagnostic detail naming the discrepancy.
    pub detail: String,
}

/// Two-arm return alias for [`super::run_hashing_consumer_contract`].
pub type HashingConsumerContractReturn =
    Result<HashingConsumerContractSuccessReturn, HashingConsumerContractError>;

/// Named four-slot function-pointer signature for [`super::run_hashing_consumer_contract`].
pub type HashingConsumerContractFn = fn(
    &HashingConsumerContractDeps,
    HashingConsumerContractParams,
    HashingConsumerContractPayload,
) -> HashingConsumerContractReturn;
