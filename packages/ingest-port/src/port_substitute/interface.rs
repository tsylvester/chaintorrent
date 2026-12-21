//! Public closed service-state, tarball-behavior, fault-scenario, and contract-check enums, stateful [`InMemoryIngestPortSubstitute`] types, and four-slot port-contract runner signature types for [`super`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::acceptance::IngestCompositionRefusal;
use crate::call::{
    IngestConsumerContractError, IngestConsumerRegressionCase, IngestContractSeedCorpus,
    IngestProducerContractError,
};
use crate::declaration::{
    AttestationVerificationQueryView, EscrowProvenanceInputView, IngestDeclarationError,
    IngestMemberDeclaration, IngestOperationKind, IngestOutputSlot, IngestTransientFailureKind,
    TarballFetchRequestView, VerifiedUpstreamTarballView,
};
use crate::error::{
    IngestDisposition, IngestError, IngestFailedCapability, IngestRecoveryAction,
    PreEffectIngestDisposition,
};
use crate::port::IIngestPort;

/// Closed service-state mode governing [`InMemoryIngestPortSubstitute`] outer-edge refusals and operational execution (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestSubstituteServiceState {
    /// Normal in-memory upstream service draining queued transient failures within `max_attempts` before decoding validated inputs.
    Operational,
    /// Outer-edge upstream transport outage failing every attempt up to `max_attempts` with `TransientUpstreamExhausted` (`FF-01`).
    PersistentOutage {
        /// Transient upstream failure kind reported on outage exhaustion.
        failure_kind: IngestTransientFailureKind,
    },
    /// Outer-edge upstream mirror `404` absence refusing ahead of payload decode with `UpstreamPackageNotFound` (`FF-01`).
    MirrorPackageAbsent,
    /// Outer-edge upstream mirror serving non-immutable response headers, refusing ahead of payload decode with `MutableUpstreamResponse` (`FF-01`).
    MutableMirrorHeaders,
    /// Outer-edge TLS 1.3 handshake/profile downgrade refusing ahead of payload decode with `DisallowedTlsProfile` (`FF-01`).
    TlsProfileDowngrade {
        /// Non-WebPKI TLS profile form descriptor presented by the downgraded peer.
        presented_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Outer-edge adapter fault wrapping a uniquely owned [`crate::error::SyntheticIngestMemberError`] behind opaque `MemberSource`.
    OpaqueTransportFault {
        /// Deterministic numeric detail code carried by the synthetic member error.
        detail_code: u16,
        /// Narrowed pre-effect disposition projected on the constructed [`IngestError`].
        disposition: PreEffectIngestDisposition,
        /// Closed failed capability identifier projected on the constructed [`IngestError`].
        failed_capability: IngestFailedCapability,
        /// Closed fail-closed recovery action projected on the constructed [`IngestError`].
        recovery_action: IngestRecoveryAction,
    },
}

/// Closed per-fixture tarball serving behavior configured on each hosted tarball entry in [`InMemoryIngestPortSubstitute`] (`FF-01`, `PC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestSubstituteTarballBehavior {
    /// Serves the hosted [`VerifiedUpstreamTarballView`] bytes as-is under ceiling, lockfile integrity, and dead-root checks (`FF-01`, `PC-02`).
    ServeImmutable,
    /// Simulates mutable upstream tarball response posture on that hosted alias (`MutableUpstreamResponse`, `FF-01`).
    MutableHeaders,
    /// Simulates an empty `0`-byte upstream HTTP tarball body (`TarballByteBoundViolation`, `FF-01`).
    ZeroByteBody,
    /// Simulates a truncated or over-read upstream HTTP transfer (`TarballByteBoundViolation`, `FF-01`).
    TruncatedStream {
        /// Number of body bytes delivered before stream termination.
        delivered_bytes: u32,
        /// HTTP `Content-Length` header value declared by upstream.
        declared_content_length: u64,
    },
    /// Simulates an upstream HTTP `Content-Length` or body exceeding `UpstreamTarballSizeCeiling` (`TarballByteBoundViolation`, `FF-01`).
    OversizedPayload {
        /// Oversized upstream payload byte length exceeding the declared ceiling.
        declared_bytes: u64,
    },
    /// Simulates corrupted upstream tarball bytes whose computed `CT-MERKLE-512-4K-V1` root mismatches expected commitment (`TarballCommitmentMismatch`, `FF-01`, `PC-02`).
    CorruptedCommitment {
        /// Computed corrupted `CT-MERKLE-512-4K-V1` root.
        corrupted_root: CtMerkle512Root,
        /// Optional expected `CT-MERKLE-512-4K-V1` root.
        expected_root: Option<CtMerkle512Root>,
    },
}

/// Closed upstream fault-scenario identifier indexing `fault_members` in [`IngestPortContractDeps`] (`FF-01`, `PC-02`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, BRANCH-CLOSED-SET-ORDER, BRANCH-SCENARIO-AND-CHECK-SPELLING-AND-DEPS-DEBUG
/// // Contract: IngestUpstreamFaultScenario::ALL is strictly ascending in Ord and each variant returns its distinct canonical snake-case name.
/// // Arrange: IngestUpstreamFaultScenario::ALL.
/// // Act: check adjacent Ord pairs, sort via BTreeSet, and map .name().
/// // Assert: BTreeSet order matches ALL identically and all 7 canonical names match.
/// use std::collections::BTreeSet;
/// use ingest_port::port_substitute::IngestUpstreamFaultScenario;
///
/// // Arrange
/// let all = IngestUpstreamFaultScenario::ALL;
///
/// // Act
/// let sorted: Vec<_> = all.into_iter().rev().collect::<BTreeSet<_>>().into_iter().collect();
/// let names = all.map(IngestUpstreamFaultScenario::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(sorted, all);
/// assert_eq!(
///     names,
///     [
///         "transient_recovery_within_budget",
///         "persistent_outage_exhausted",
///         "mutable_upstream_headers",
///         "truncated_tarball_stream",
///         "oversized_tarball_payload",
///         "corrupted_tarball_commitment",
///         "opaque_transport_member_fault",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestUpstreamFaultScenario {
    /// Transient failures within `call_budget.max_attempts` that recover before budget exhaustion (`"transient_recovery_within_budget"`).
    TransientRecoveryWithinBudget,
    /// Persistent upstream outage exhausting `call_budget.max_attempts` (`"persistent_outage_exhausted"`).
    PersistentOutageExhausted,
    /// Upstream server returning mutable tarball response headers (`"mutable_upstream_headers"`).
    MutableUpstreamHeaders,
    /// Truncated upstream tarball transfer mismatching `Content-Length` (`"truncated_tarball_stream"`).
    TruncatedTarballStream,
    /// Oversized upstream tarball payload exceeding declared ceiling (`"oversized_tarball_payload"`).
    OversizedTarballPayload,
    /// Corrupted upstream tarball bytes mismatching `CT-MERKLE-512-4K-V1` root (`"corrupted_tarball_commitment"`).
    CorruptedTarballCommitment,
    /// Opaque upstream transport member error preserving `MemberSource` (`"opaque_transport_member_fault"`).
    OpaqueTransportMemberFault,
}

/// Closed port-contract verification check identifier recorded by [`super::run_ingest_port_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, LC08, S30, BRANCH-CLOSED-SET-ORDER, BRANCH-SCENARIO-AND-CHECK-SPELLING-AND-DEPS-DEBUG
/// // Contract: IngestPortContractCheck::ALL is strictly ascending in Ord and each variant returns its distinct canonical snake-case name.
/// // Arrange: IngestPortContractCheck::ALL.
/// // Act: check adjacent Ord pairs, sort via BTreeSet, and map .name().
/// // Assert: BTreeSet order matches ALL identically and all 12 canonical names match.
/// use std::collections::BTreeSet;
/// use ingest_port::port_substitute::IngestPortContractCheck;
///
/// // Arrange
/// let all = IngestPortContractCheck::ALL;
///
/// // Act
/// let sorted: Vec<_> = all.into_iter().rev().collect::<BTreeSet<_>>().into_iter().collect();
/// let names = all.map(IngestPortContractCheck::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(sorted, all);
/// assert_eq!(
///     names,
///     [
///         "producer_and_consumer_contracts",
///         "family_call_entrypoint_dispatch",
///         "verified_immutable_tarball_fetch",
///         "upstream_absence_not_found",
///         "transient_retry_and_outage_exhaustion",
///         "tarball_mutability_and_byte_bounds",
///         "corrupted_tarball_root_refusal",
///         "verified_p256_and_p384_attestations",
///         "attestation_policy_and_key_window",
///         "forged_or_mismatched_preimage_signature",
///         "escrow_coexistence_and_dead_root_isolation",
///         "opaque_member_source_preservation",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestPortContractCheck {
    /// Delegated `run_ingest_producer_contract` and `run_ingest_consumer_contract` verification (`"producer_and_consumer_contracts"`).
    ProducerAndConsumerContracts,
    /// Family `call_ingest` registered dispatch and `UnselectedIdentifier` refusal (`"family_call_entrypoint_dispatch"`).
    FamilyCallEntrypointDispatch,
    /// Immutable verified tarball fetch and lockfile digest mismatch refusal (`"verified_immutable_tarball_fetch"`).
    VerifiedImmutableTarballFetch,
    /// Non-retryable upstream `404` package absence refusal (`"upstream_absence_not_found"`).
    UpstreamAbsenceNotFound,
    /// Bounded transient retry recovery and persistent outage exhaustion (`"transient_retry_and_outage_exhaustion"`).
    TransientRetryAndOutageExhaustion,
    /// Mutable response headers, truncated stream, and oversized payload refusals (`"tarball_mutability_and_byte_bounds"`).
    TarballMutabilityAndByteBounds,
    /// Corrupted tarball `CT-MERKLE-512-4K-V1` commitment refusal (`"corrupted_tarball_root_refusal"`).
    CorruptedTarballRootRefusal,
    /// Verified `ECDSA P-256` / `P-384` release attestations and `RecordedAbsence` (`"verified_p256_and_p384_attestations"`).
    VerifiedP256AndP384Attestations,
    /// Disallowed attestation scheme policy and untrusted/revoked/inactive `SourceKey` refusal (`"attestation_policy_and_key_window"`).
    AttestationPolicyAndKeyWindow,
    /// Forged signature and mismatched `name@version:integrity` preimage refusal (`"forged_or_mismatched_preimage_signature"`).
    ForgedOrMismatchedPreimageSignature,
    /// `PC-02` coexisting escrow deployments, dead-root recovery, and dead-root conflict refusal (`"escrow_coexistence_and_dead_root_isolation"`).
    EscrowCoexistenceAndDeadRootIsolation,
    /// Opaque `MemberSource` preservation on adapter transport faults (`"opaque_member_source_preservation"`).
    OpaqueMemberSourcePreservation,
}

/// Hosted tarball fixture pairing validated tarball bytes/metadata with its serving [`IngestSubstituteTarballBehavior`] (`FF-01`, `PC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestSubstituteTarballFixture {
    /// Validated upstream tarball view matched by `(alias_key, canonical_tarball_url)`.
    pub tarball: VerifiedUpstreamTarballView,
    /// Serving or fault behavior applied when this hosted tarball is fetched.
    pub behavior: IngestSubstituteTarballBehavior,
}

/// Constructor parameters for [`InMemoryIngestPortSubstitute::try_new`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InMemoryIngestPortSubstituteConstructorParams {
    /// Validated member declaration governing accepted policies, ceilings, deadlines, retries, and slots.
    pub declaration: IngestMemberDeclaration,
    /// Explicit initial outer-edge or operational service state.
    pub initial_service_state: IngestSubstituteServiceState,
    /// Ordered FIFO queue of transient upstream failures drained one per attempt under `Operational`.
    pub transient_failure_sequence: Vec<IngestTransientFailureKind>,
    /// Ordered duplicate-free catalog of hosted tarball fixtures matched by `(alias_key, canonical_tarball_url)`.
    pub hosted_tarballs: Vec<IngestSubstituteTarballFixture>,
    /// Non-zero `64`-byte `SourceKey` identifiers treated as revoked by the substitute.
    pub revoked_source_key_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Non-zero `64`-byte `SourceKey` identifiers treated as forged-signature keys by the substitute.
    pub forged_signature_key_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Initial set of poisoned dead `CT-MERKLE-512-4K-V1` asset roots isolated by the substitute.
    pub initial_dead_roots: BTreeSet<CtMerkle512Root>,
}

/// Synchronous point-in-time state snapshot returned by [`InMemoryIngestPortSubstitute::snapshot`] and [`InMemoryIngestPortSubstitute::apply_mutation`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestSubstituteSnapshot {
    /// Active service state of the substitute.
    pub service_state: IngestSubstituteServiceState,
    /// Remaining queued FIFO transient failures awaiting drain.
    pub remaining_transient_failures: Vec<IngestTransientFailureKind>,
    /// Count of currently hosted tarball fixtures.
    pub hosted_tarball_count: usize,
    /// Active set of revoked `SourceKey` identifiers.
    pub revoked_source_key_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Active set of forged-signature `SourceKey` identifiers.
    pub forged_signature_key_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Cumulative set of recorded dead `CT-MERKLE-512-4K-V1` asset roots.
    pub recorded_dead_roots: BTreeSet<CtMerkle512Root>,
    /// Bound `PC-02` First Finder escrow deployments mapping `DeploymentId` bytes to live `asset_root`.
    pub bound_escrow_deployments: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], CtMerkle512Root>,
    /// Cumulative count of `IIngestPort::invoke` calls handled by this substitute.
    pub total_invocations: u64,
    /// Cumulative count of simulated upstream attempts performed after pre-decode admission.
    pub total_upstream_attempts: u64,
    /// Most recent narrowed execution idempotency key admitted past pre-decode checks.
    pub last_admitted_execution_key: Option<ExecutionStageIdempotencyKey>,
}

/// Fieldless parameters struct for [`InMemoryIngestPortSubstitute::apply_mutation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyIngestSubstituteMutationParams {}

/// Closed mutation payload applied synchronously via [`InMemoryIngestPortSubstitute::apply_mutation`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestSubstituteMutation {
    /// Transitions the substitute's outer-edge or operational [`IngestSubstituteServiceState`].
    SetServiceState {
        /// New service state.
        service_state: IngestSubstituteServiceState,
    },
    /// Appends transient upstream failures to the tail of the FIFO failure queue.
    EnqueueTransientFailures {
        /// Ordered transient failure kinds appended in FIFO order.
        failures: Vec<IngestTransientFailureKind>,
    },
    /// Empties all remaining queued transient upstream failures.
    ClearTransientFailures,
    /// Inserts a new hosted tarball fixture or replaces an existing entry matching `fixture.tarball.alias_key`.
    UpsertHostedTarball {
        /// Validated hosted tarball fixture to upsert.
        fixture: Box<IngestSubstituteTarballFixture>,
    },
    /// Removes every hosted tarball fixture whose `tarball.asset_root == asset_root`.
    RemoveHostedTarballByRoot {
        /// Target Option C1 `CT-MERKLE-512-4K-V1` asset root to remove.
        asset_root: CtMerkle512Root,
    },
    /// Adds a non-zero `64`-byte `SourceKey` identifier to the revoked key set.
    RevokeSourceKey {
        /// Non-zero `64`-byte `SourceKey` identifier to revoke.
        source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Adds a non-zero `64`-byte `SourceKey` identifier to the forged-signature key set.
    MarkForgedSignatureKey {
        /// Non-zero `64`-byte `SourceKey` identifier to mark as forged.
        source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Adds a poisoned `CT-MERKLE-512-4K-V1` asset root to `recorded_dead_roots`.
    RecordDeadRoot {
        /// Option C1 plaintext asset root to record as dead.
        dead_root: CtMerkle512Root,
    },
}

/// Secret-free, uniquely owned, thread-safe validation error returned by [`InMemoryIngestPortSubstitute::try_new`] and [`InMemoryIngestPortSubstitute::apply_mutation`] (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, BRANCH-SUBSTITUTE-ERROR-DISPLAY-AND-SOURCE
/// // Contract: IngestSubstituteError renders secret-free diagnostics via Display and exposes inner Error::source only on wrapping variants.
/// // Arrange: AllZeroSourceKeyIdentifier and DuplicateHostedTarballAlias errors.
/// // Act: format via Display and inspect std::error::Error::source().
/// // Assert: Display text is non-empty and Error::source() is None for non-wrapping variants.
/// use std::error::Error;
/// use ingest_port::port_substitute::IngestSubstituteError;
///
/// // Arrange
/// let zero_key = IngestSubstituteError::AllZeroSourceKeyIdentifier;
/// let dup = IngestSubstituteError::DuplicateHostedTarballAlias { duplicate_index: 1 };
///
/// // Act
/// let zero_text = zero_key.to_string();
/// let dup_text = dup.to_string();
///
/// // Assert
/// assert!(!zero_text.is_empty());
/// assert!(dup_text.contains('1'));
/// assert!(zero_key.source().is_none());
/// assert!(dup.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestSubstituteError {
    /// Member declaration failed [`crate::acceptance::admit_ingest_composition`].
    InvalidDeclaration(IngestCompositionRefusal),
    /// Two hosted tarball fixtures carried the same `tarball.alias_key`.
    DuplicateHostedTarballAlias {
        /// Zero-based index of the duplicate hosted tarball fixture.
        duplicate_index: usize,
    },
    /// Hosted tarball fixture's `alias_key.namespace()` disagreed with `declaration.namespace()`.
    HostedTarballNamespaceMismatch {
        /// Zero-based index of the mismatched hosted tarball fixture.
        fixture_index: usize,
    },
    /// Hosted tarball fixture failed [`crate::declaration::UpstreamTarballProduct::try_new`] or budget validation.
    DeclarationEncoding(IngestDeclarationError),
    /// A revoked or forged `SourceKey` identifier was `[0_u8; BYTES64_IDENTIFIER_BYTES]`.
    AllZeroSourceKeyIdentifier,
}

/// Direct two-arm return alias for [`InMemoryIngestPortSubstitute::try_new`].
pub type InMemoryIngestPortSubstituteReturn =
    Result<InMemoryIngestPortSubstitute, IngestSubstituteError>;

/// Direct two-arm return alias for [`InMemoryIngestPortSubstitute::apply_mutation`].
pub type IngestSubstituteMutationReturn = Result<IngestSubstituteSnapshot, IngestSubstituteError>;

pub(super) struct IngestSubstituteMutableState {
    pub(super) service_state: IngestSubstituteServiceState,
    pub(super) transient_failure_sequence: VecDeque<IngestTransientFailureKind>,
    pub(super) hosted_tarballs: Vec<IngestSubstituteTarballFixture>,
    pub(super) revoked_source_key_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) forged_signature_key_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) recorded_dead_roots: BTreeSet<CtMerkle512Root>,
    pub(super) bound_escrow_deployments: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], CtMerkle512Root>,
    pub(super) total_invocations: u64,
    pub(super) total_upstream_attempts: u64,
    pub(super) last_admitted_execution_key: Option<ExecutionStageIdempotencyKey>,
}

/// Stateful in-memory [`IIngestPort`] substitute simulating upstream outages, corrupted tarballs, `ECDSA P-256` / `P-384` release attestations, and `PC-02` escrow provenance (`Send + Sync + 'static`, `FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, LC08, S30, BRANCH-SUBSTITUTE-TRY-NEW-VALID-AND-SNAPSHOT, BRANCH-SUBSTITUTE-MUTATION-APPLIED
/// // Contract: InMemoryIngestPortSubstitute constructs from valid constructor params, exposes its declaration and snapshot, and applies synchronous state mutations.
/// // Arrange: default InMemoryIngestPortSubstituteConstructorParams via build_in_memory_ingest_port_substitute_constructor_params.
/// // Act: construct via try_new, inspect declaration() and snapshot(), and apply SetServiceState mutation.
/// // Assert: initial snapshot is Operational with 0 invocations and hosted tarballs present, and mutated snapshot reflects MirrorPackageAbsent.
/// use ingest_port::declaration::IngestIdentifier;
/// use ingest_port::port_substitute::{
///     ApplyIngestSubstituteMutationParams, InMemoryIngestPortSubstitute,
///     InMemoryIngestPortSubstituteConstructorParamsOverrides, IngestSubstituteError,
///     IngestSubstituteMutation, IngestSubstituteServiceState,
///     build_in_memory_ingest_port_substitute_constructor_params,
/// };
///
/// // Arrange
/// let params = build_in_memory_ingest_port_substitute_constructor_params(
///     InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
/// );
///
/// // Act
/// let substitute = InMemoryIngestPortSubstitute::try_new(params)?;
/// let initial = substitute.snapshot();
/// let mutated = substitute.apply_mutation(
///     ApplyIngestSubstituteMutationParams {},
///     IngestSubstituteMutation::SetServiceState {
///         service_state: IngestSubstituteServiceState::MirrorPackageAbsent,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(substitute.declaration().identifier(), IngestIdentifier::Npm);
/// assert_eq!(initial.service_state, IngestSubstituteServiceState::Operational);
/// assert_eq!(initial.total_invocations, 0);
/// assert!(initial.hosted_tarball_count >= 1);
/// assert_eq!(mutated.service_state, IngestSubstituteServiceState::MirrorPackageAbsent);
/// # Ok::<(), IngestSubstituteError>(())
/// ```
pub struct InMemoryIngestPortSubstitute {
    pub(super) declaration: IngestMemberDeclaration,
    pub(super) state: Mutex<IngestSubstituteMutableState>,
}

/// Collaborator container handing operational and per-fault-scenario [`IIngestPort`] handles to [`super::run_ingest_port_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone)]
pub struct IngestPortContractDeps {
    /// Operational [`IIngestPort`] member verified against producer, consumer, happy-path, and refusal scenarios.
    pub operational_member: Arc<dyn IIngestPort>,
    /// Per-fault-scenario [`IIngestPort`] handles covering every [`IngestUpstreamFaultScenario::ALL`] variant.
    pub fault_members: BTreeMap<IngestUpstreamFaultScenario, Arc<dyn IIngestPort>>,
}

/// Parameters governing [`super::run_ingest_port_contract`] execution (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestPortContractParams {
    /// Validated member declaration whose admitted policies and bounds are verified.
    pub declaration: IngestMemberDeclaration,
    /// Number of seeded interior samples generated per `(operation_kind, scheme_policy)` pair in producer contract checks.
    pub cases_per_form: u32,
    /// Number of shrinking malformed samples generated per `(operation_kind, scheme_policy)` pair in consumer contract checks.
    pub malformed_cases_per_form: u32,
    /// Deterministic `32`-byte ChaCha `proptest` seed for reproducible contract runs.
    pub proptest_seed: [u8; 32],
}

/// Verification corpus and scenario fixture views consumed by [`super::run_ingest_port_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestPortContractPayload {
    /// Validated seed corpus covering every `(IngestOperationKind::ALL, declaration.admitted_scheme_policies())` pair.
    pub corpus: IngestContractSeedCorpus,
    /// Persisted consumer regression cases replayed ahead of seeded malformed samples.
    pub persisted_regressions: Vec<IngestConsumerRegressionCase>,
    /// Unhosted `package@version` request expected to fail with `ValueRefusal` (`404` absence).
    pub unhosted_tarball_request: TarballFetchRequestView,
    /// Hosted tarball request carrying a mismatched lockfile `sha512` digest expected to fail with `ValueRefusal`.
    pub mismatched_integrity_request: TarballFetchRequestView,
    /// Attestation query carrying `CandidateUpstreamAttestation::Absent` expected to produce `RecordedAbsence`.
    pub recorded_absence_query: AttestationVerificationQueryView,
    /// Attestation query carrying a scheme disallowed under `EcdsaP256Only` expected to fail with `ValueRefusal`.
    pub disallowed_scheme_query: AttestationVerificationQueryView,
    /// Attestation query referencing an untrusted, inactive, or revoked `SourceKey` expected to fail with `ValueRefusal`.
    pub untrusted_or_revoked_key_query: AttestationVerificationQueryView,
    /// Attestation query carrying a forged signature or mismatched preimage expected to fail with `ValueRefusal`.
    pub forged_or_mismatched_signature_query: AttestationVerificationQueryView,
    /// `PC-02` escrow provenance input registering a coexisting `DeploymentId` for a live `asset_root`.
    pub coexisting_escrow_input: EscrowProvenanceInputView,
    /// `PC-02` escrow provenance input registering a fresh `asset_root` while recording superseded dead roots.
    pub dead_root_recovery_escrow_input: EscrowProvenanceInputView,
    /// `PC-02` escrow provenance input targeting a recorded dead `asset_root`, expected to fail with `ValueRefusal`.
    pub dead_root_conflict_escrow_input: EscrowProvenanceInputView,
}

/// Summary returned on success by [`super::run_ingest_port_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestPortContractSuccess {
    /// Total producer contract cases verified across declared bounds and seeded interior samples.
    pub producer_cases_verified: usize,
    /// Total consumer contract accepted cases verified.
    pub consumer_accepted_cases_verified: usize,
    /// Total consumer contract refusal cases verified.
    pub consumer_refusal_cases_verified: usize,
    /// Total port-specific scenario cases verified across `call_ingest`, tarball, attestation, escrow, and fault scenarios.
    pub scenario_cases_verified: usize,
    /// Complete set of verified [`IngestPortContractCheck`] obligations.
    pub verified_checks: BTreeSet<IngestPortContractCheck>,
}

/// Uniquely owned thread-safe error returned when [`super::run_ingest_port_contract`] detects a missing fault handle, corpus defect, delegated contract failure, or port-scenario violation (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Debug, PartialEq, Eq)]
pub enum IngestPortContractError {
    /// `deps.fault_members` omitted a required [`IngestUpstreamFaultScenario::ALL`] variant.
    MissingFaultScenarioMember {
        /// Missing upstream fault scenario.
        scenario: IngestUpstreamFaultScenario,
    },
    /// `payload.corpus` omitted required coverage for `missing_operation` under `params.declaration`.
    EmptyVerificationCorpus {
        /// Omitted ingest operation kind.
        missing_operation: IngestOperationKind,
    },
    /// Encoding a verification fixture via product `try_new` failed.
    CorpusProductConstruction(IngestDeclarationError),
    /// Delegated [`crate::call::run_ingest_producer_contract`] returned an error.
    ProducerContract(IngestProducerContractError),
    /// Delegated [`crate::call::run_ingest_consumer_contract`] returned an error.
    ConsumerContract(IngestConsumerContractError),
    /// An expected-success scenario invocation returned `Err(IngestError)`.
    UnexpectedInvocationFailure {
        /// Active port-contract check that failed.
        check: IngestPortContractCheck,
        /// Active ingest operation kind.
        operation_kind: IngestOperationKind,
        /// Underlying member [`IngestError`] preserved unchanged.
        error: Box<IngestError>,
    },
    /// An expected-refusal scenario invocation erroneously returned `Ok(IngestOutput)`.
    ExpectedRefusalAdmitted {
        /// Active port-contract check that failed.
        check: IngestPortContractCheck,
        /// Active ingest operation kind.
        operation_kind: IngestOperationKind,
        /// Output slot erroneously emitted by the member.
        output_slot: IngestOutputSlot,
    },
    /// An expected-refusal scenario returned an [`IngestError`] whose disposition or opaque `MemberSource` disagreed with the required classification.
    WrongFailureClassification {
        /// Active port-contract check that failed.
        check: IngestPortContractCheck,
        /// Required concrete-independent failure disposition.
        expected_disposition: IngestDisposition,
        /// Observed failure disposition returned by the member.
        actual_disposition: IngestDisposition,
        /// Underlying member [`IngestError`] preserved unchanged.
        error: Box<IngestError>,
    },
    /// An emitted [`crate::port::IngestOutput`] violated form verification, `decode_receipt`, or `FF-01`/`PC-02`/`LC08`/`S30` provenance invariants.
    OutputConformanceViolation {
        /// Active port-contract check that failed.
        check: IngestPortContractCheck,
        /// Active ingest operation kind.
        operation_kind: IngestOperationKind,
    },
}

/// Direct two-arm return alias for [`super::run_ingest_port_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
pub type IngestPortContractReturn = Result<IngestPortContractSuccess, IngestPortContractError>;

/// Heap-allocated, lifetime-bound, `Send` boxed future returned by [`super::run_ingest_port_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
pub type IngestPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = IngestPortContractReturn> + Send + 'a>>;

/// Four-slot port-contract runner function-pointer type implemented by [`super::run_ingest_port_contract`] (`FF-01`, `PC-02`, `LC08`, `S30`).
pub type RunIngestPortContractFn = for<'a> fn(
    &'a IngestPortContractDeps,
    IngestPortContractParams,
    IngestPortContractPayload,
) -> IngestPortContractFuture<'a>;
