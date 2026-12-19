//! Closed-set contract-runner identifiers, cohesive `dyn`-compatible [`ISeedHostContractHarness`], structural Merkle object fixture records, persisted regression-replay recipes, [`SeedHostContractError`], and four-slot producer/consumer contract-runner bundles for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
#[cfg(test)]
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
#[cfg(test)]
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind,
    MerkleCustodyChallengeProduct, MerkleOutboardProduct, MerkleRoot, MerkleRootProduct,
    MerkleVerifiedSliceProduct,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::SeedHostCompositionRefusal;
use crate::declaration::{
    SeedHostDeclaration, SeedHostDeclarationError, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInputSlot, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOutput, SeedHostSingleUseTicket,
};
#[cfg(test)]
use crate::error::SeedHostError;
use crate::error::{
    SeedHostBoundaryError, SeedHostDisposition, SeedHostErrorCauseKind, SeedHostRefusalDetail,
};

use super::interface::SeedHostMemberHandle;

/// Closed identifier classifying every closed-set contract-runner identifier domain in [`super`].
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, BRANCH-CONTRACT-IDENTIFIER-METADATA-ADMISSION-AND-ORDER@v2
/// // Contract: SeedHostContractDomain, SeedHostContractEntryMode, and SeedHostContractCheckKind expose canonical spellings, nonzero ascending wire codes, and fail-closed boundary admissions.
/// // Arrange: SeedHostContractDomain::EntryMode, SeedHostContractEntryMode::DirectPort, and SeedHostContractCheckKind::MalformedEncodingValueRefusal.
/// // Act: query name, wire_code, try_from_name, and try_from_wire_code, plus unknown wire code 0_u8.
/// // Assert: known names and wire codes round-trip to their exact variants and wire code 0_u8 fails closed with UnknownWireCode.
/// use seed_host_port::call::{
///     SeedHostContractCheckKind, SeedHostContractDomain, SeedHostContractEntryMode,
///     SeedHostContractError,
/// };
///
/// // Arrange
/// let domain = SeedHostContractDomain::EntryMode;
/// let mode = SeedHostContractEntryMode::DirectPort;
/// let check = SeedHostContractCheckKind::MalformedEncodingValueRefusal;
///
/// // Act
/// let admitted_domain = SeedHostContractDomain::try_from_name("entry_mode")?;
/// let admitted_mode = SeedHostContractEntryMode::try_from_wire_code(2_u8)?;
/// let admitted_check =
///     SeedHostContractCheckKind::try_from_name("malformed_encoding_value_refusal")?;
/// let zero_refusal = SeedHostContractEntryMode::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!((domain.name(), domain.wire_code()), ("entry_mode", 2_u8));
/// assert_eq!((mode.name(), mode.wire_code()), ("direct_port", 2_u8));
/// assert_eq!((check.name(), check.wire_code()), ("malformed_encoding_value_refusal", 7_u8));
/// assert_eq!(admitted_domain, domain);
/// assert_eq!(admitted_mode, mode);
/// assert_eq!(admitted_check, check);
/// assert_eq!(
///     zero_refusal,
///     Err(SeedHostContractError::UnknownWireCode {
///         domain: SeedHostContractDomain::EntryMode,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), SeedHostContractError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostContractDomain {
    /// Closed [`SeedHostContractDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`SeedHostContractEntryMode`] domain (`"entry_mode"`, wire code `2_u8`).
    EntryMode,
    /// Closed [`SeedHostContractCheckKind`] domain (`"check_kind"`, wire code `3_u8`).
    CheckKind,
}

/// Two-arm boundary admission return alias for [`SeedHostContractDomain`].
pub type SeedHostContractDomainAdmissionReturn =
    Result<SeedHostContractDomain, SeedHostContractError>;

/// Closed entry-mode selector choosing dispatch through [`super::call_seed_host`] versus direct [`crate::port::ISeedHostPort::invoke`] calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostContractEntryMode {
    /// Dispatch through the family-call entrypoint [`super::call_seed_host`] (`"family_call"`, wire code `1_u8`).
    FamilyCall,
    /// Dispatch directly through [`crate::port::ISeedHostPort::invoke`] (`"direct_port"`, wire code `2_u8`).
    DirectPort,
}

/// Two-arm boundary admission return alias for [`SeedHostContractEntryMode`].
pub type SeedHostContractEntryModeAdmissionReturn =
    Result<SeedHostContractEntryMode, SeedHostContractError>;

/// Closed contract-verification check classification across producer and consumer contract runners (`SW-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostContractCheckKind {
    /// Accepted fresh invocation output passes receipt-decoder conformance against `accept_seed_host` (`"accepted_fresh_output_conformance"`, wire code `1_u8`).
    AcceptedFreshOutputConformance,
    /// Idempotent `Fresh` and `ResumeByKey` replays return settled outputs conforming to `accept_seed_host` (`"idempotent_replay_and_resume"`, wire code `2_u8`).
    IdempotentReplayAndResume,
    /// Multi-step stateful custody lifecycle chain conforms across provisional, finalized, compensated, challenged, archive, and evicted transitions (`"stateful_custody_lifecycle"`, wire code `3_u8`).
    StatefulCustodyLifecycle,
    /// Family-call `UnselectedIdentifier` refusal preserves any unconsumed single-use ticket intact by move (`"unselected_member_ticket_recovery"`, wire code `4_u8`).
    UnselectedMemberTicketRecovery,
    /// Unaccepted closed form-descriptor variants and out-of-scope authority parameters fail closed with `ValueRefusal` (`"unaccepted_descriptor_or_scope_refused"`, wire code `5_u8`).
    UnacceptedDescriptorOrScopeRefused,
    /// Acceptance holds at exact declared quota, locator, verified-slice, and challenge-leaf bounds while refusal holds just outside each bound (`"declared_bound_edge_enforcement"`, wire code `6_u8`).
    DeclaredBoundEdgeEnforcement,
    /// Shrinking malformed product encodings fail closed with `ValueRefusal` while returning unconsumed single-use tickets intact by move (`"malformed_encoding_value_refusal"`, wire code `7_u8`).
    MalformedEncodingValueRefusal,
}

/// Two-arm boundary admission return alias for [`SeedHostContractCheckKind`].
pub type SeedHostContractCheckKindAdmissionReturn =
    Result<SeedHostContractCheckKind, SeedHostContractError>;

/// Fieldless parameter bundle for [`ISeedHostContractHarness::read_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadHarnessDeclarationParams;

/// Fieldless payload bundle for [`ISeedHostContractHarness::read_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadHarnessDeclarationPayload;

/// Parameter bundle carrying the active [`SeedHostDeclaration`] into [`ISeedHostContractHarness::spawn_member`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpawnHarnessMemberParams {
    /// Active member declaration configuring the spawned isolated [`crate::port::ISeedHostPort`] handle.
    pub declaration: SeedHostDeclaration,
}

/// Fieldless payload bundle for [`ISeedHostContractHarness::spawn_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpawnHarnessMemberPayload;

/// Direct two-arm return alias for [`ISeedHostContractHarness::spawn_member`].
pub type SpawnHarnessMemberReturn = Result<SeedHostMemberHandle, SeedHostContractError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`ISeedHostContractHarness::spawn_member`].
pub type SpawnHarnessMemberFuture<'a> =
    Pin<Box<dyn Future<Output = SpawnHarnessMemberReturn> + Send + 'a>>;

/// Fixed parameter bundle selecting object role, commitment scheme, wire codec, and challenged leaf index for [`ISeedHostContractHarness::materialize_merkle_fixture`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MaterializeMerkleFixtureParams {
    /// Target ciphertext or header-sidecar object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Verified-streaming Merkle commitment scheme (`CtMerkle512_4kV1` or `Blake3Bao1k`).
    pub scheme_id: CommitmentSchemeId,
    /// Canonical wire framing codec expected on Merkle products (`FieldFrame` or `EvmAbi`).
    pub merkle_codec_kind: MerkleCodecKind,
    /// Zero-based leaf index targeted by the paired custody-challenge request.
    pub challenged_leaf_index: u64,
}

/// Payload bundle carrying raw object bytes and non-zero `32`-byte challenge nonce into [`ISeedHostContractHarness::materialize_merkle_fixture`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterializeMerkleFixturePayload {
    /// Raw ciphertext or header-sidecar object payload bytes to commit.
    pub object_bytes: Vec<u8>,
    /// Non-zero `32`-byte replay-prevention nonce for the custody-challenge request.
    pub challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES],
}

/// Coherent verified-streaming Merkle object wrappers materialized by [`ISeedHostContractHarness::materialize_merkle_fixture`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostMerkleObjectFixture {
    /// Committed `64`-byte non-zero [`MerkleRoot`] value object.
    pub root: MerkleRoot,
    /// Encoded [`MerkleRootProduct`] matching `object_role`, `scheme_id`, and `merkle_codec_kind`.
    pub target_root: MerkleRootProduct,
    /// Encoded full pre-order Bao [`MerkleOutboardProduct`] over `object_bytes`.
    pub outboard: MerkleOutboardProduct,
    /// Encoded verified-streaming [`MerkleVerifiedSliceProduct`] chunks covering `object_bytes`.
    pub verified_slices: Vec<MerkleVerifiedSliceProduct>,
    /// Encoded `Request`-phase [`MerkleCustodyChallengeProduct`] targeting `challenged_leaf_index`.
    pub challenge_request: MerkleCustodyChallengeProduct,
}

/// Direct two-arm return alias for [`ISeedHostContractHarness::materialize_merkle_fixture`].
pub type MaterializeMerkleFixtureReturn =
    Result<SeedHostMerkleObjectFixture, SeedHostContractError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`ISeedHostContractHarness::materialize_merkle_fixture`].
pub type MaterializeMerkleFixtureFuture<'a> =
    Pin<Box<dyn Future<Output = MaterializeMerkleFixtureReturn> + Send + 'a>>;

/// Cohesive, dynamically dispatchable (`dyn ISeedHostContractHarness`) adapter and substitute contract test harness (`SW-03`).
pub trait ISeedHostContractHarness: Send + Sync {
    /// Reads the member's static or service-read [`SeedHostDeclaration`] governing contract test generation.
    fn read_declaration(
        &self,
        params: ReadHarnessDeclarationParams,
        payload: ReadHarnessDeclarationPayload,
    ) -> SeedHostDeclaration;

    /// Spawns a fresh isolated [`SeedHostMemberHandle`] configured for `params.declaration`.
    fn spawn_member<'a>(
        &'a self,
        params: SpawnHarnessMemberParams,
        payload: SpawnHarnessMemberPayload,
    ) -> SpawnHarnessMemberFuture<'a>;

    /// Materializes coherent Merkle root, outboard, verified-slice, and custody-challenge request products over `payload.object_bytes`.
    fn materialize_merkle_fixture<'a>(
        &'a self,
        params: MaterializeMerkleFixtureParams,
        payload: MaterializeMerkleFixturePayload,
    ) -> MaterializeMerkleFixtureFuture<'a>;
}

/// Dynamically dispatched thread-safe contract harness handle consumed by producer and consumer contract runners.
pub type SeedHostContractHarnessHandle = Arc<dyn ISeedHostContractHarness>;

/// Replayable `Clone` case recipe reconstructing fresh move-only `!Clone` `SeedHostInput` and `SeedHostSingleUseTicket` instances on every replay pass (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostContractRegressionCase {
    /// Contract check classification exercised by this persisted regression case.
    pub check_kind: SeedHostContractCheckKind,
    /// Stage operation kind reconstructed for replay.
    pub operation: SeedHostOperationKind,
    /// Optional target object role (`Ciphertext` or `Sidecar`).
    pub object_role: Option<SeedHostObjectRole>,
    /// Verified-streaming Merkle commitment scheme.
    pub commitment_scheme_id: CommitmentSchemeId,
    /// Canonical wire framing codec for Merkle products.
    pub merkle_codec_kind: MerkleCodecKind,
    /// Canonical wire framing codec for swarm-locator products.
    pub swarm_codec_kind: SwarmCodecKind,
    /// Emitted swarm-locator addressing family.
    pub emitted_locator_kind: SwarmLocatorKind,
    /// Optional holding retention class (`Obligated` or `Voluntary`).
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional stage custody finality mode (`Compensable` or `Resumable`).
    pub requested_finality: Option<SeedHostFinalityMode>,
    /// Raw object payload bytes passed to [`ISeedHostContractHarness::materialize_merkle_fixture`].
    pub object_bytes: Vec<u8>,
    /// Optional `32`-byte seed reconstructing a fresh move-only [`crate::declaration::SeedHostSingleUseTicket`].
    pub single_use_ticket_seed: Option<[u8; 32]>,
    /// Optional stage input slot targeted by malformed-encoding or unaccepted-descriptor corruption.
    pub malformed_slot: Option<SeedHostInputSlot>,
    /// Deterministic `32`-byte seed driving `proptest` sample reconstruction for this case.
    pub case_seed: [u8; 32],
}

/// Secret-free uniquely owned thread-safe error for `seed-host-port/call` contract identifiers, harnesses, and producer/consumer contract runners (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostContractError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed contract-identifier domain that rejected `unrecognized_name`.
        domain: SeedHostContractDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no variant in `domain`.
    UnknownWireCode {
        /// Closed contract-identifier domain that rejected `wire_code`.
        domain: SeedHostContractDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Contract runner received an empty `entry_modes` set.
    EmptyEntryModes,
    /// Contract runner received `proptest_cases == 0`.
    ZeroProptestCases,
    /// Upstream [`SeedHostDeclarationError`] surfaced unchanged.
    Declaration(SeedHostDeclarationError),
    /// Upstream [`SeedHostCompositionRefusal`] surfaced unchanged.
    Composition(SeedHostCompositionRefusal),
    /// Upstream [`SeedHostBoundaryError`] surfaced unchanged.
    Boundary(SeedHostBoundaryError),
    /// Contract harness setup or Merkle fixture materialization failed.
    HarnessSetup {
        /// Secret-free diagnostic detail reported by the contract harness.
        detail: String,
    },
    /// Member refused an accepted invocation that [`crate::acceptance::accept_seed_host`] and declared bounds admitted.
    UnexpectedCallRefusal {
        /// Active entry mode (`FamilyCall` or `DirectPort`).
        entry_mode: SeedHostContractEntryMode,
        /// Active contract check classification.
        check_kind: SeedHostContractCheckKind,
        /// Stage operation under test.
        operation: SeedHostOperationKind,
        /// Failure disposition returned by the member.
        disposition: SeedHostDisposition,
        /// Failure cause kind returned by the member.
        cause_kind: SeedHostErrorCauseKind,
        /// Secret-free diagnostic summary of the unexpected refusal.
        detail: String,
    },
    /// Member accepted an unaccepted descriptor, out-of-scope parameter, out-of-bounds input, or malformed product encoding.
    ExpectedValueRefusalMissing {
        /// Active entry mode (`FamilyCall` or `DirectPort`).
        entry_mode: SeedHostContractEntryMode,
        /// Active contract check classification.
        check_kind: SeedHostContractCheckKind,
        /// Stage operation under test.
        operation: SeedHostOperationKind,
        /// Secret-free description of the unrefused violation.
        detail: String,
    },
    /// Member failed with a disposition other than the required [`SeedHostDisposition`].
    UnexpectedErrorDisposition {
        /// Active entry mode (`FamilyCall` or `DirectPort`).
        entry_mode: SeedHostContractEntryMode,
        /// Active contract check classification.
        check_kind: SeedHostContractCheckKind,
        /// Stage operation under test.
        operation: SeedHostOperationKind,
        /// Required failure disposition.
        expected_disposition: SeedHostDisposition,
        /// Actual failure disposition returned.
        actual_disposition: SeedHostDisposition,
    },
    /// Refusal carried a family-level [`SeedHostRefusalDetail`] disagreeing with the contract requirement.
    UnexpectedRefusalDetail {
        /// Active entry mode (`FamilyCall` or `DirectPort`).
        entry_mode: SeedHostContractEntryMode,
        /// Active contract check classification.
        check_kind: SeedHostContractCheckKind,
        /// Stage operation under test.
        operation: SeedHostOperationKind,
        /// Actual family-level refusal detail observed on the error.
        actual_refusal_detail: Option<Box<SeedHostRefusalDetail>>,
        /// Secret-free summary of the expected refusal detail.
        detail: String,
    },
    /// Pre-effect `ValueRefusal` dropped or altered an unconsumed [`crate::declaration::SeedHostSingleUseTicket`].
    SingleUseTicketNotRecovered {
        /// Active entry mode (`FamilyCall` or `DirectPort`).
        entry_mode: SeedHostContractEntryMode,
        /// Active contract check classification.
        check_kind: SeedHostContractCheckKind,
        /// Stage operation under test.
        operation: SeedHostOperationKind,
        /// Expected closed single-use form descriptor of the handed ticket.
        expected_ticket_form: SingleUseFormDescriptor,
        /// Recovered single-use form descriptor (`None` if dropped, or `Some` if bytes/descriptor differed).
        recovered_ticket_form: Option<SingleUseFormDescriptor>,
    },
    /// Emitted [`crate::declaration::SeedHostOutput`] failed receipt-decoder or `SeedHostOutputForm` conformance.
    OutputConformanceMismatch {
        /// Active entry mode (`FamilyCall` or `DirectPort`).
        entry_mode: SeedHostContractEntryMode,
        /// Active contract check classification.
        check_kind: SeedHostContractCheckKind,
        /// Stage operation under test.
        operation: SeedHostOperationKind,
        /// Secret-free description of the output conformance mismatch.
        detail: String,
    },
}

/// Dependency bundle holding the injected [`SeedHostContractHarnessHandle`] for producer and consumer contract runners.
#[derive(Clone)]
pub struct SeedHostContractRunnerDeps {
    /// Dynamically dispatched contract harness handle.
    pub harness: SeedHostContractHarnessHandle,
}

/// Fixed runner configuration selecting entry modes, seeded `proptest` case count, and deterministic `32`-byte ChaCha seed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostContractRunnerParams {
    /// Non-empty ordered set of [`SeedHostContractEntryMode`] dispatch paths to verify.
    pub entry_modes: BTreeSet<SeedHostContractEntryMode>,
    /// Strictly positive number of seeded `proptest` cases generated per check suite.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte seed driving `proptest` value generation.
    pub deterministic_seed: [u8; 32],
}

/// Persisted regression-replay payload consumed by [`super::run_seed_host_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostProducerContractPayload {
    /// Persisted regression cases replayed ahead of seeded `proptest` generation.
    pub regression_cases: Vec<SeedHostContractRegressionCase>,
}

/// Persisted regression-replay payload consumed by [`super::run_seed_host_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostConsumerContractPayload {
    /// Persisted regression cases replayed ahead of seeded `proptest` generation.
    pub regression_cases: Vec<SeedHostContractRegressionCase>,
}

/// Summary of verified producer-contract cases returned by [`super::run_seed_host_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostProducerContractSuccessReturn {
    /// Verified selectable seed-host member identifier (`Owned` or `Rqbit`).
    pub member_id: SeedHostIdentifier,
    /// Total replayed, seeded, and lifecycle producer-contract checks verified across all selected entry modes.
    pub cases_verified: u64,
}

/// Direct two-arm return alias for [`super::run_seed_host_producer_contract`].
pub type SeedHostProducerContractReturn =
    Result<SeedHostProducerContractSuccessReturn, SeedHostContractError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`super::run_seed_host_producer_contract`].
pub type SeedHostProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = SeedHostProducerContractReturn> + Send + 'a>>;

/// Four-slot function-pointer signature implemented by [`super::run_seed_host_producer_contract`].
pub type RunSeedHostProducerContractFn = for<'a> fn(
    &'a SeedHostContractRunnerDeps,
    SeedHostContractRunnerParams,
    SeedHostProducerContractPayload,
) -> SeedHostProducerContractFuture<'a>;

/// Summary of verified consumer-contract cases returned by [`super::run_seed_host_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostConsumerContractSuccessReturn {
    /// Verified selectable seed-host member identifier (`Owned` or `Rqbit`).
    pub member_id: SeedHostIdentifier,
    /// Total replayed, valid, unaccepted-descriptor, bound-edge, and malformed-encoding consumer-contract checks verified.
    pub cases_verified: u64,
}

/// Direct two-arm return alias for [`super::run_seed_host_consumer_contract`].
pub type SeedHostConsumerContractReturn =
    Result<SeedHostConsumerContractSuccessReturn, SeedHostContractError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`super::run_seed_host_consumer_contract`].
pub type SeedHostConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = SeedHostConsumerContractReturn> + Send + 'a>>;

/// Four-slot function-pointer signature implemented by [`super::run_seed_host_consumer_contract`].
pub type RunSeedHostConsumerContractFn = for<'a> fn(
    &'a SeedHostContractRunnerDeps,
    SeedHostContractRunnerParams,
    SeedHostConsumerContractPayload,
) -> SeedHostConsumerContractFuture<'a>;

/// Settled stage key paired with conforming [`SeedHostOutput`] from an accepted fresh contract-runner invocation.
pub(super) struct AcceptedFreshStageOutcome {
    /// Deterministic stage idempotency key executed by the contract-runner step.
    pub(super) stage_key: StageIdempotencyKey,
    /// Conformance-verified [`SeedHostOutput`] returned by the member.
    pub(super) output: SeedHostOutput,
}

/// Two-arm return alias for accepted fresh contract-runner stage invocations.
pub(super) type AcceptedFreshStageReturn = Result<AcceptedFreshStageOutcome, SeedHostContractError>;

/// Twin move-only single-use stage tickets reconstructed from one deterministic seed for submission and recovery comparison.
pub(super) struct ReconstructedTicketPair {
    /// Optional ticket moved into the request under test.
    pub(super) submitted: Option<SeedHostSingleUseTicket>,
    /// Optional twin ticket retained for constant-time move-recovery equality comparison.
    pub(super) expected: Option<SeedHostSingleUseTicket>,
}

/// Two-arm return alias for deterministic twin single-use stage ticket reconstruction.
pub(super) type ReconstructedTicketPairReturn =
    Result<ReconstructedTicketPair, SeedHostContractError>;

/// Ordered composite holding key pairing [`SeedHostObjectRole`] with `64`-byte [`MerkleRoot`] in the reference contract test double.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct StoredHoldingKey {
    /// Ciphertext or header-sidecar role owning the stored holding.
    pub(super) object_role: SeedHostObjectRole,
    /// Authenticated `64`-byte Merkle root identifying the stored holding.
    pub(super) root: MerkleRoot,
}

/// Optional committed ticket receipt and emitted deployment allocation produced when a reference harness mutation commits custody.
#[cfg(test)]
pub(super) struct OptionalTicketCommitOutcome {
    /// Optional single-use commit receipt emitted on custody consumption.
    pub(super) commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional deployment identifier emitted when committing a deployment-allocation ticket.
    pub(super) emitted_deployment_id: Option<DeploymentId>,
}

/// Two-arm return alias for optional single-use ticket custody commitment in the reference contract test double.
#[cfg(test)]
pub(super) type OptionalTicketCommitReturn = Result<OptionalTicketCommitOutcome, SeedHostError>;
