//! Reusable `test-support` producer- and consumer-contract check identifiers, errors, parameter/payload/return types, and function-pointer aliases for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind,
};

use crate::acceptance::SubmissionCompositionRefusal;
use crate::declaration::{
    SubmissionDeclarationError, SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionOperationKind, SubmissionPlanParameters, SubmissionReceiptFormDescriptor,
};
use crate::error::{SubmissionDisposition, SubmissionRecoveryAction};

use super::interface::SubmissionCallDeps;

/// Inclusive minimum seeded `proptest` case count per contract-runner combination (`1`).
pub const MIN_CONTRACT_RUNNER_CASES: u32 = 1;

/// Inclusive maximum seeded `proptest` case count per contract-runner combination (`64`).
pub const MAX_CONTRACT_RUNNER_CASES: u32 = 64;

/// Closed contract-check identifier classifying producer- and consumer-contract verification cases (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v3, RO-02@v2, X33@v3, BRANCH-CONTRACT-CHECK-KIND-ORDER-AND-SPELLING
/// // Contract: SubmissionContractCheckKind::ALL is strictly ascending under Ord, every variant maps to a distinct snake-case spelling via name and Display, and try_from_name admits exact spellings while refusing unknown text fail-closed.
/// // Arrange: all 14 variants in SubmissionContractCheckKind::ALL plus an unrecognized string "unknown_check".
/// // Act: verify adjacent Ord order, round-trip every variant through name, Display, and try_from_name, and reject "unknown_check".
/// // Assert: ALL has 14 strictly ascending variants, every spelling round-trips via try_from_name and TryFrom<&str>, and "unknown_check" returns UnknownCheckKindName.
/// use submission_port::call::{SubmissionContractCheckKind, SubmissionContractError};
///
/// // Arrange
/// let all = SubmissionContractCheckKind::ALL;
///
/// // Act
/// let ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let round_trips: Vec<bool> = all
///     .iter()
///     .map(|&kind| {
///         kind.to_string() == kind.name()
///             && SubmissionContractCheckKind::try_from_name(kind.name()) == Ok(kind)
///             && SubmissionContractCheckKind::try_from(kind.name()) == Ok(kind)
///     })
///     .collect();
/// let refused = SubmissionContractCheckKind::try_from_name("unknown_check");
///
/// // Assert
/// assert_eq!(all.len(), 14);
/// assert!(ascending);
/// assert!(round_trips.into_iter().all(|ok| ok));
/// assert_eq!(
///     refused,
///     Err(SubmissionContractError::UnknownCheckKindName {
///         unrecognized_name: "unknown_check".to_owned(),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionContractCheckKind {
    /// Valid fresh `SubmitIntent` invocation (`"valid_submit_fresh"`).
    ValidSubmitFresh,
    /// Valid key-resumed `SubmitIntent` custody resume (`"valid_submit_resume"`).
    ValidSubmitResume,
    /// Valid read-only `QueryReceipt` invocation (`"valid_query_receipt"`).
    ValidQueryReceipt,
    /// Valid `CompensateProvisional` or `FinalizeProvisional` hook invocation (`"valid_provisional_hook"`).
    ValidProvisionalHook,
    /// Valid accepted related multi-input combination (`"accepted_combination"`).
    AcceptedCombination,
    /// Unaccepted closed form-descriptor variant refusal (`"unaccepted_form_variant"`).
    UnacceptedFormVariant,
    /// Acceptance at declared numeric and policy bounds (`"boundary_at_limit"`).
    BoundaryAtLimit,
    /// Refusal just outside declared numeric and policy bounds (`"boundary_outside_limit"`).
    BoundaryOutsideLimit,
    /// Malformed `SignedIntentProduct` encoding under an accepted form descriptor (`"malformed_signed_intent"`).
    MalformedSignedIntent,
    /// Malformed `TlsProfileDescriptor` encoding under an accepted form descriptor (`"malformed_tls_profile"`).
    MalformedTlsProfile,
    /// Malformed `SponsorshipEnvelope` encoding under an accepted form descriptor (`"malformed_sponsorship_envelope"`).
    MalformedSponsorshipEnvelope,
    /// Malformed `QuotaAllowance` encoding under an accepted form descriptor (`"malformed_quota_allowance"`).
    MalformedQuotaAllowance,
    /// `RO-02` nonzero paid intent refusal on a sponsored route (`"nonzero_paid_sponsorship_refusal"`).
    NonzeroPaidSponsorshipRefusal,
    /// `X33` non-`IntentCounter` replay-policy refusal (`"replay_policy_refusal"`).
    ReplayPolicyRefusal,
}

/// Two-arm boundary text admission return alias for [`SubmissionContractCheckKind::try_from_name`].
pub type SubmissionContractCheckKindAdmissionReturn =
    Result<SubmissionContractCheckKind, SubmissionContractError>;

/// Secret-free, uniquely owned contract-runner error classifying configuration, admission, invocation, receipt-conformance, and recovery violations (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionContractError {
    /// Unrecognized boundary text passed to [`SubmissionContractCheckKind::try_from_name`].
    UnknownCheckKindName {
        /// Unrecognized check-kind name string.
        unrecognized_name: String,
    },
    /// Runner `proptest_cases` lay outside `MIN_CONTRACT_RUNNER_CASES..=MAX_CONTRACT_RUNNER_CASES`.
    InvalidCaseCount {
        /// Caller-supplied case count.
        actual_cases: u32,
        /// Inclusive minimum allowed case count.
        min_cases: u32,
        /// Inclusive maximum allowed case count.
        max_cases: u32,
    },
    /// `call_deps.members` lacked an entry for `declaration.identifier()`.
    MissingBoundMember {
        /// Missing submission member identifier.
        identifier: SubmissionIdentifier,
    },
    /// `target_chain_ids` lacked an entry for a namespace declared in `declaration.accepted_chain_namespaces()`.
    MissingTargetChainId {
        /// Missing `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
    },
    /// A `target_chain_ids` map entry carried a `Caip2ChainId` whose namespace disagreed with its map key.
    TargetChainNamespaceMismatch {
        /// Expected namespace from the map key.
        expected_namespace: Caip2ChainNamespace,
        /// Actual namespace carried by the `Caip2ChainId`.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Member declaration yielded zero admitted plan combinations to verify.
    NoAdmittedCombinationFound {
        /// Declaration member identifier yielding zero combinations.
        identifier: SubmissionIdentifier,
    },
    /// Upstream `SubmissionPlanParameters::try_new` or `SubmissionDeduplicationKey::from_signed_intent_view` returned a [`SubmissionDeclarationError`].
    Declaration(SubmissionDeclarationError),
    /// `admit_submission_composition` refused an expected-valid combination or regression case.
    AcceptanceRefusedValidCase {
        /// Underlying pre-run composition refusal.
        refusal: SubmissionCompositionRefusal,
    },
    /// `admit_submission_composition` or `SubmissionPlanParameters::try_new` admitted an unaccepted variant or outside-bound case.
    AcceptanceAdmittedInvalidCase {
        /// Failing contract check kind.
        check: SubmissionContractCheckKind,
    },
    /// `call_submission` failed on a valid admitted invocation.
    ValidInvocationFailed {
        /// Failing contract check kind.
        check: SubmissionContractCheckKind,
        /// Observed concrete-independent failure disposition.
        disposition: SubmissionDisposition,
        /// Observed actionable `XA-04` recovery classification.
        recovery_action: SubmissionRecoveryAction,
    },
    /// Emitted [`crate::declaration::SubmissionReceipt`] failed `decode_receipt` conformance against `expected_form`.
    ReceiptConformanceFailed {
        /// Expected receipt form descriptor computed by `admit_submission_composition`.
        expected_form: SubmissionReceiptFormDescriptor,
        /// Underlying receipt-decoder error.
        error: SubmissionDeclarationError,
    },
    /// Decoded receipt or `QueryReceipt` status violated an inherited property invariant.
    OutputPropertyMismatch {
        /// Failing contract check kind.
        check: SubmissionContractCheckKind,
    },
    /// A non-`QueryReceipt` operation emitted `Pending`, `Absent`, or `ObservedRefusal` instead of `Receipt`.
    UnexpectedNonReceiptOutput {
        /// Non-`QueryReceipt` operation that emitted a non-receipt output.
        operation_kind: SubmissionOperationKind,
    },
    /// An invalid or malformed input was unexpectedly accepted (`Ok(_)`) by `call_submission`.
    InvalidInputUnexpectedlyAccepted {
        /// Failing contract check kind.
        check: SubmissionContractCheckKind,
    },
    /// A malformed input failed with a disposition other than `SubmissionDisposition::ValueRefusal`.
    MalformedInputWrongDisposition {
        /// Failing contract check kind.
        check: SubmissionContractCheckKind,
        /// Actual failure disposition returned by `call_submission`.
        actual_disposition: SubmissionDisposition,
    },
    /// A `Fresh` malformed-input refusal omitted, misaligned, or corrupted the move-only [`protocol_products::intent_and_voucher_forms::SignedIntentProduct`] returned by move.
    SingleUseRecoveryMissingOrCorrupted {
        /// Failing contract check kind.
        check: SubmissionContractCheckKind,
    },
}

/// Borrowed collaborator dependencies for [`super::run_submission_producer_contract`].
#[derive(Clone)]
pub struct SubmissionProducerContractDeps<'a> {
    /// Validated capability declaration of the submission adapter under test.
    pub declaration: &'a SubmissionMemberDeclaration,
    /// Borrowed family-call dependency map binding the adapter under test.
    pub call_deps: &'a SubmissionCallDeps<'a>,
}

/// Seed and sample-count parameters for [`super::run_submission_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmissionProducerContractParams {
    /// Number of deterministic seeded `proptest` samples per admitted combination (`1..=64`).
    pub proptest_cases: u32,
    /// Deterministic base seed driving multi-sample generation.
    pub seed: u64,
}

/// Persisted producer-contract regression case replayed ahead of fresh seeded runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionProducerRegressionCase {
    /// Target producer contract check kind.
    pub check: SubmissionContractCheckKind,
    /// Pre-validated submission plan parameters for this regression case.
    pub plan_params: SubmissionPlanParameters,
    /// Declared signed-intent action kind aligned with `plan_params`.
    pub intent_action: IntentActionKind,
    /// Deterministic sample seed re-materializing move-only slot products.
    pub sample_seed: u64,
}

/// Payload supplying target chain IDs and persisted regressions to [`super::run_submission_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionProducerContractPayload {
    /// Concrete `CAIP-2` chain IDs keyed by `Caip2ChainNamespace` covering every declared namespace.
    pub target_chain_ids: BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    /// Persisted regression cases replayed ahead of seeded `proptest` runs.
    pub regression_cases: Vec<SubmissionProducerRegressionCase>,
}

/// Tally returned upon passing [`super::run_submission_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmissionProducerContractSuccessReturn {
    /// Total admitted combinations verified.
    pub combinations_verified: usize,
    /// Total generated multi-sample invocations verified.
    pub samples_verified: usize,
    /// Total persisted regression cases replayed and verified.
    pub regressions_replayed: usize,
}

/// Direct two-arm return alias for [`super::run_submission_producer_contract`].
pub type SubmissionProducerContractReturn =
    Result<SubmissionProducerContractSuccessReturn, SubmissionContractError>;

/// Heap-allocated `Send` future returned by [`super::run_submission_producer_contract`].
pub type SubmissionProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = SubmissionProducerContractReturn> + Send + 'a>>;

/// Function-pointer alias matching [`super::run_submission_producer_contract`].
pub type SubmissionProducerContractFn = for<'a, 'b> fn(
    &'b SubmissionProducerContractDeps<'a>,
    SubmissionProducerContractParams,
    SubmissionProducerContractPayload,
) -> SubmissionProducerContractFuture<'a>;

/// Borrowed collaborator dependencies for [`super::run_submission_consumer_contract`].
#[derive(Clone)]
pub struct SubmissionConsumerContractDeps<'a> {
    /// Validated capability declaration of the submission adapter under test.
    pub declaration: &'a SubmissionMemberDeclaration,
    /// Borrowed family-call dependency map binding the adapter under test.
    pub call_deps: &'a SubmissionCallDeps<'a>,
}

/// Seed and sample-count parameters for [`super::run_submission_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmissionConsumerContractParams {
    /// Number of deterministic seeded `proptest` samples per combination and malformed slot (`1..=64`).
    pub proptest_cases: u32,
    /// Deterministic base seed driving multi-sample generation.
    pub seed: u64,
}

/// Persisted consumer-contract regression case replayed ahead of fresh seeded runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionConsumerRegressionCase {
    /// Target consumer contract check kind.
    pub check: SubmissionContractCheckKind,
    /// Pre-validated submission plan parameters for this regression case.
    pub plan_params: SubmissionPlanParameters,
    /// Declared signed-intent action kind for this regression case.
    pub intent_action: IntentActionKind,
    /// Optional persisted shrunken malformed raw bytes replayed verbatim ahead of seeded generation.
    pub malformed_raw_bytes: Option<Vec<u8>>,
    /// Deterministic sample seed re-materializing move-only slot products.
    pub sample_seed: u64,
}

/// Payload supplying target chain IDs and persisted regressions to [`super::run_submission_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionConsumerContractPayload {
    /// Concrete `CAIP-2` chain IDs keyed by `Caip2ChainNamespace` covering every declared namespace.
    pub target_chain_ids: BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    /// Persisted regression cases replayed ahead of seeded `proptest` runs.
    pub regression_cases: Vec<SubmissionConsumerRegressionCase>,
}

/// Tally returned upon passing [`super::run_submission_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmissionConsumerContractSuccessReturn {
    /// Total accepted related multi-input combinations verified.
    pub accepted_combinations_verified: usize,
    /// Total unaccepted closed form-descriptor refusal cases verified.
    pub rejected_variant_cases_verified: usize,
    /// Total at-bound and just-outside-bound checks verified.
    pub boundary_cases_verified: usize,
    /// Total malformed-encoding refusal and recovery cases verified.
    pub malformed_cases_verified: usize,
    /// Total persisted regression cases replayed and verified.
    pub regressions_replayed: usize,
}

/// Direct two-arm return alias for [`super::run_submission_consumer_contract`].
pub type SubmissionConsumerContractReturn =
    Result<SubmissionConsumerContractSuccessReturn, SubmissionContractError>;

/// Heap-allocated `Send` future returned by [`super::run_submission_consumer_contract`].
pub type SubmissionConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = SubmissionConsumerContractReturn> + Send + 'a>>;

/// Function-pointer alias matching [`super::run_submission_consumer_contract`].
pub type SubmissionConsumerContractFn = for<'a, 'b> fn(
    &'b SubmissionConsumerContractDeps<'a>,
    SubmissionConsumerContractParams,
    SubmissionConsumerContractPayload,
) -> SubmissionConsumerContractFuture<'a>;
