//! `test-support` closed contract-check identifier, member factory, contract runner parameters/payloads, success return, and violation types for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::declaration::{RedirectIdentifier, RedirectMemberDeclaration};

use super::interface::RedirectPortHandle;

/// Closed contract-check identifier classifying every producer and consumer contract obligation for [`super`] (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07@v3, IC-06@v3, BRANCH-CONTRACT-CHECK-ORDER-AND-DIAGNOSTICS
/// // Contract: RedirectContractCheck::ALL orders all 11 checks in ascending Ord and nonzero u8 tag order with distinct snake-case names, and RedirectContractViolation formats Display with None Error::source.
/// // Arrange: RedirectContractCheck::ALL and a RedirectContractViolation for RedirectIdentifier::Npm.
/// // Act: inspect ALL ordering, names, tags, and format the violation via Display and query Error::source.
/// // Assert: ALL matches BTreeSet iteration order with tags 1_u8..=11_u8, Display names the check and member, and Error::source returns None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use redirect_port::call::{RedirectContractCheck, RedirectContractViolation};
/// use redirect_port::declaration::RedirectIdentifier;
///
/// // Arrange
/// let all = RedirectContractCheck::ALL;
/// let violation = RedirectContractViolation {
///     check: RedirectContractCheck::ForwardApplyEmission,
///     member: RedirectIdentifier::Npm,
///     detail: "output receipt failed verification".to_owned(),
/// };
///
/// // Act
/// let ordered: Vec<RedirectContractCheck> = all.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let rendered = violation.to_string();
/// let source_is_none = violation.source().is_none();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &all);
/// assert_eq!(all[0].tag(), 1_u8);
/// assert_eq!(all[10].tag(), 11_u8);
/// assert!(rendered.contains("forward_apply_emission"));
/// assert!(rendered.contains("npm"));
/// assert!(source_is_none);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectContractCheck {
    /// Verifies `accept_redirect` computes expected output slot forms for every declared-accepted form combination (`"accepted_form_computation"`, tag `1`).
    AcceptedFormComputation,
    /// Verifies forward `BackupAndApply` succeeds through `call_redirect` and passes output receipt verification (`"forward_apply_emission"`, tag `2`).
    ForwardApplyEmission,
    /// Verifies `ProvisionalApplied` -> `CompensateRestore` succeeds under both `SagaGoverned` and `PresenceConfirmed` consent (`"provisional_compensate_emission"`, tag `3`).
    ProvisionalCompensateEmission,
    /// Verifies `ProvisionalApplied` -> `FinalizeRedirect` -> `CompensateRestore` succeeds and passes receipt verification (`"finalizer_and_revert_emission"`, tag `4`).
    FinalizerAndRevertEmission,
    /// Verifies `ResumeByKey` settled replay succeeds through `call_redirect` and passes receipt verification (`"resume_by_key_replay"`, tag `5`).
    ResumeByKeyReplay,
    /// Verifies unaccepted closed form-descriptor variants refuse with `ValueRefusal` (`ReceiptFormRefusal`) (`"unaccepted_descriptor_refusal"`, tag `6`).
    UnacceptedDescriptorRefusal,
    /// Verifies exact declared presence-nonce and loopback-port bounds succeed through `call_redirect` (`"presence_nonce_exact_bounds"`, tag `7`).
    PresenceNonceExactBounds,
    /// Verifies out-of-bounds presence-nonce lengths (`min - 1`, `max + 1`) refuse with `ValueRefusal` (`ReceiptFormRefusal`) (`"presence_nonce_out_of_bounds_refusal"`, tag `8`).
    PresenceNonceOutOfBoundsRefusal,
    /// Verifies disallowed execution scopes, consent-operation pairings, and prior-snapshot mismatches refuse with `ValueRefusal` (`"cross_slot_and_scope_refusal"`, tag `9`).
    CrossSlotAndScopeRefusal,
    /// Verifies shrinking malformed `PrincipalId` and `MerkleRootProduct` encodings refuse with `ValueRefusal` (`"malformed_product_value_refusal"`, tag `10`).
    MalformedProductValueRefusal,
    /// Verifies every pre-effect refusal returns any `Fresh` `PresenceConfirmed` `SingleUseWrapper` intact by move (`"single_use_pre_effect_recovery"`, tag `11`).
    SingleUsePreEffectRecovery,
}

/// Thread-safe factory constructing a fresh isolated [`RedirectPortHandle`] per independent contract scenario (`SI-07`, `IC-06`).
pub type RedirectMemberFactory = Arc<dyn Fn() -> RedirectPortHandle + Send + Sync>;

/// Dependency bundle for [`super::run_redirect_producer_contract`] and [`super::run_redirect_consumer_contract`].
#[derive(Clone)]
pub struct RedirectContractRunnerDeps {
    /// Factory creating a fresh isolated [`crate::port::IRedirectPort`] instance per lifecycle or refusal scenario.
    pub build_member: RedirectMemberFactory,
}

/// Borrowed declaration, deterministic PRNG seed, and sample count configuring a contract runner (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectContractRunnerParams<'a> {
    /// Borrowed `compensable` member declaration defining accepted scopes, bindings, policies, principals, schemes, codecs, and nonce bounds.
    pub declaration: &'a RedirectMemberDeclaration,
    /// Deterministic `32`-byte PRNG seed driving `proptest` sample generation.
    pub seed: [u8; 32],
    /// Number of seeded `proptest` samples generated per category or form batch.
    pub sample_count: u32,
}

/// Persisted deterministic regression case replayed ahead of boundary and seeded `proptest` sample batches (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectContractRegressionCase {
    /// Closed [`RedirectContractCheck`] targeted by this regression case.
    pub check: RedirectContractCheck,
    /// Secret-free diagnostic label identifying the replayed regression case.
    pub case_label: String,
    /// Deterministic `32`-byte PRNG seed reproducing this regression case.
    pub seed: [u8; 32],
}

/// Contract-runner payload carrying persisted regression cases replayed before boundary and seeded probes (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectContractRunnerPayload {
    /// Ordered list of persisted regression cases replayed ahead of generated batches.
    pub regression_cases: Vec<RedirectContractRegressionCase>,
}

/// Success summary returned when a producer or consumer contract runner passes every check (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectContractSuccessReturn {
    /// Total number of `call_redirect` contract checks verified via checked addition.
    pub cases_verified: usize,
}

/// Secret-free uniquely owned contract violation naming the failing [`RedirectContractCheck`], [`RedirectIdentifier`], and diagnostic detail (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectContractViolation {
    /// Closed contract check that failed.
    pub check: RedirectContractCheck,
    /// Target package-manager redirect member identifier under test.
    pub member: RedirectIdentifier,
    /// Secret-free human-readable description of the contract violation.
    pub detail: String,
}

/// Direct two-arm contract runner outcome returning [`RedirectContractSuccessReturn`] or [`RedirectContractViolation`].
pub type RedirectContractRunnerReturn =
    Result<RedirectContractSuccessReturn, RedirectContractViolation>;

/// Heap-allocated sendable future returned by [`super::run_redirect_producer_contract`] and [`super::run_redirect_consumer_contract`].
pub type RedirectContractRunnerFuture<'a> =
    Pin<Box<dyn Future<Output = RedirectContractRunnerReturn> + Send + 'a>>;
