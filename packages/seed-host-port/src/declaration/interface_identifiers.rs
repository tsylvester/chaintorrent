//! Width, collection-bound, and `KMAC256` customization constants plus closed-set identifier enums and admission return aliases for [`super`].

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::SeedHostDeclarationError;

/// Strictly positive byte ceiling required whenever [`SeedHostQuotaMode::BoundedBytes`] is selected (`1`).
pub const MIN_BOUNDED_QUOTA_BYTES: u64 = 1;

/// Maximum `SwarmLocatorProduct` entries attached to a single `bytes64`-root-keyed holding (`16`).
pub const MAX_OBJECT_SWARM_LOCATORS: usize = 16;

/// Maximum `MerkleVerifiedSliceProduct` chunks carried in a single [`SeedHostOperationKind::PinCustody`] call (`256`).
pub const MAX_PIN_VERIFIED_SLICES: usize = 256;

/// Maximum `MerkleRootProduct` entries reported in a single voluntary eviction receipt (`4_096`).
pub const MAX_EVICTED_ROOTS_PER_CALL: usize = 4_096;

/// Maximum [`super::SeedHostHoldingRecord`] entries carried in a single [`super::SeedHostOutput`] archive snapshot (`65_536`).
pub const MAX_ARCHIVE_HOLDING_RECORDS: usize = 65_536;

/// Canonical byte width of a `512`-bit pre-effect external deduplication identity (`64`, matching [`BYTES64_IDENTIFIER_BYTES`]).
pub const SEED_HOST_DEDUPLICATION_ID_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Non-empty `NIST SP 800-185` `KMAC256` customization tag isolating public single-use ticket digests (`b"chaintorrent.seed-host-port.ticket.v1"`).
pub const SEED_HOST_TICKET_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.seed-host-port.ticket.v1";

/// Non-empty `NIST SP 800-185` `KMAC256` customization tag reducing streaming Merkle outboard, proof, and slice byte chunks (`b"chaintorrent.seed-host-port.chunk.v1"`).
pub const SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.seed-host-port.chunk.v1";

/// Non-empty `NIST SP 800-185` `KMAC256` customization tag isolating composite [`super::SeedHostInput`] fingerprints (`b"chaintorrent.seed-host-port.input.v1"`).
pub const SEED_HOST_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.seed-host-port.input.v1";

/// Non-empty `NIST SP 800-185` `KMAC256` child-key derivation customization label isolating `64`-byte external deduplication identities (`b"chaintorrent.seed-host-port.dedup.v1"`).
pub const SEED_HOST_DEDUP_CUSTOMIZATION: &[u8] = b"chaintorrent.seed-host-port.dedup.v1";

/// Closed identifier classifying every closed-set identifier domain in [`super`] so boundary refusals carry no domain text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostDomain {
    /// Closed [`SeedHostDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`SeedHostIdentifier`] domain (`"member"`, wire code `2_u8`).
    Member,
    /// Closed [`SeedHostHoldingKind`] domain (`"holding_kind"`, wire code `3_u8`).
    HoldingKind,
    /// Closed [`VoluntaryHoldingPolicy`] domain (`"voluntary_policy"`, wire code `4_u8`).
    VoluntaryPolicy,
    /// Closed [`ObjectSeedingDirective`] domain (`"seeding_directive"`, wire code `5_u8`).
    SeedingDirective,
    /// Closed [`SeedHostQuotaMode`] domain (`"quota_mode"`, wire code `6_u8`).
    QuotaMode,
    /// Closed [`SeedHostEvictionPolicy`] domain (`"eviction_policy"`, wire code `7_u8`).
    EvictionPolicy,
    /// Closed [`SeedHostObjectRole`] domain (`"object_role"`, wire code `8_u8`).
    ObjectRole,
    /// Closed [`SeedHostCustodyState`] domain (`"custody_state"`, wire code `9_u8`).
    CustodyState,
    /// Closed [`SeedHostCustodyAuditStatus`] domain (`"custody_audit_status"`, wire code `10_u8`).
    CustodyAuditStatus,
    /// Closed [`SeedHostOperationKind`] domain (`"operation_kind"`, wire code `11_u8`).
    OperationKind,
    /// Closed [`SeedHostFinalityMode`] domain (`"finality_mode"`, wire code `12_u8`).
    FinalityMode,
    /// Closed [`SeedHostCrashRepetitionBehavior`] domain (`"crash_repetition"`, wire code `13_u8`).
    CrashRepetition,
    /// Closed [`SeedHostInnerFamilyKind`] domain (`"inner_family"`, wire code `14_u8`).
    InnerFamily,
    /// Closed [`SeedHostInputSlot`] domain (`"input_slot"`, wire code `15_u8`).
    InputSlot,
    /// Closed [`SeedHostOutputSlot`] domain (`"output_slot"`, wire code `16_u8`).
    OutputSlot,
}

/// Two-arm boundary admission return alias for [`SeedHostDomain`].
pub type SeedHostDomainAdmissionReturn = Result<SeedHostDomain, SeedHostDeclarationError>;

/// Closed selectable member identifier for `seed-host-port` (`SW-03`, `SW-04`), carrying zero `Mock` variant.
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, SW-04@v2, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-MEMBER-DELEGATION-CLASSIFICATION
/// // Contract: SeedHostIdentifier maps Owned and Rqbit to canonical spellings, nonzero wire codes, round-trip admissions, and delegation flags.
/// // Arrange: SeedHostIdentifier::Owned and SeedHostIdentifier::Rqbit.
/// // Act: inspect name, wire_code, is_delegated, try_from_name, and try_from_wire_code.
/// // Assert: Owned is ("owned", 1, false), Rqbit is ("rqbit", 2, true), and boundary text and wire codes round-trip.
/// use seed_host_port::declaration::{SeedHostDeclarationError, SeedHostIdentifier};
///
/// // Arrange
/// let owned = SeedHostIdentifier::Owned;
/// let rqbit = SeedHostIdentifier::Rqbit;
///
/// // Act
/// let admitted_owned = SeedHostIdentifier::try_from_name("owned")?;
/// let admitted_rqbit = SeedHostIdentifier::try_from_wire_code(2_u8)?;
///
/// // Assert
/// assert_eq!((owned.name(), owned.wire_code(), owned.is_delegated()), ("owned", 1_u8, false));
/// assert_eq!((rqbit.name(), rqbit.wire_code(), rqbit.is_delegated()), ("rqbit", 2_u8, true));
/// assert_eq!(admitted_owned, owned);
/// assert_eq!(admitted_rqbit, rqbit);
/// # Ok::<(), SeedHostDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostIdentifier {
    /// Local daemon-owned ciphertext and header-sidecar custody (`"owned"`, wire code `1_u8`).
    Owned,
    /// Delegated external `rqbit` BitTorrent daemon custody (`"rqbit"`, wire code `2_u8`).
    Rqbit,
}

/// Two-arm boundary admission return alias for [`SeedHostIdentifier`].
pub type SeedHostIdentifierAdmissionReturn = Result<SeedHostIdentifier, SeedHostDeclarationError>;

/// Closed holding-retention reason classifying obligated deployment holdings versus evictable voluntary holdings (`SW-05`).
///
/// # Examples
///
/// ```
/// // Covers: SW-05, BRANCH-HOLDING-KIND-EVICTION-AND-RETENTION
/// // Contract: SeedHostHoldingKind forbids eviction on Obligated, admits eviction on Voluntary, and prevents voluntary prefetch from downgrading Obligated retention.
/// // Arrange: SeedHostHoldingKind::Obligated and SeedHostHoldingKind::Voluntary.
/// // Act: evaluate admits_eviction and merge_retention across both combinations.
/// // Assert: Obligated is non-evictable, Voluntary is evictable, and merging Voluntary with Obligated in either order stays Obligated.
/// use seed_host_port::declaration::SeedHostHoldingKind;
///
/// // Arrange
/// let obligated = SeedHostHoldingKind::Obligated;
/// let voluntary = SeedHostHoldingKind::Voluntary;
///
/// // Act
/// let merged = obligated.merge_retention(voluntary);
/// let reverse_merged = voluntary.merge_retention(obligated);
///
/// // Assert
/// assert!(!obligated.admits_eviction());
/// assert!(voluntary.admits_eviction());
/// assert_eq!(merged, SeedHostHoldingKind::Obligated);
/// assert_eq!(reverse_merged, SeedHostHoldingKind::Obligated);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostHoldingKind {
    /// Non-evictable obligated deployment holding (`"obligated"`, wire code `1_u8`).
    Obligated,
    /// Evictable voluntary retention holding (`"voluntary"`, wire code `2_u8`).
    Voluntary,
}

/// Two-arm boundary admission return alias for [`SeedHostHoldingKind`].
pub type SeedHostHoldingKindAdmissionReturn = Result<SeedHostHoldingKind, SeedHostDeclarationError>;

/// Closed voluntary post-use retention policy governing non-obligated fetched holdings (`SW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VoluntaryHoldingPolicy {
    /// Retain voluntary holdings belonging to the holder's own closure (`"keep_own_closure"`, wire code `1_u8`).
    OwnClosure,
    /// Retain every fetched object voluntarily up to quota (`"keep_everything_fetched"`, wire code `2_u8`).
    EverythingFetched,
    /// Retain zero voluntary holdings beyond active obligations (`"keep_nothing_beyond_obligation"`, wire code `3_u8`).
    NothingBeyondObligation,
}

/// Two-arm boundary admission return alias for [`VoluntaryHoldingPolicy`].
pub type VoluntaryHoldingPolicyAdmissionReturn =
    Result<VoluntaryHoldingPolicy, SeedHostDeclarationError>;

/// Closed per-object swarm seeding directive (`SW-05`, `PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectSeedingDirective {
    /// Actively serve verified pieces to swarm peers (`"seed"`, wire code `1_u8`).
    Seed,
    /// Hold verified ciphertext locally without serving swarm peers (`"do_not_seed"`, wire code `2_u8`).
    DoNotSeed,
}

/// Two-arm boundary admission return alias for [`ObjectSeedingDirective`].
pub type ObjectSeedingDirectiveAdmissionReturn =
    Result<ObjectSeedingDirective, SeedHostDeclarationError>;

/// Closed byte-capacity ceiling mode for [`super::SeedHostCapacityQuota`] (`SW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostQuotaMode {
    /// No fixed byte ceiling enforced by `seed-host-port` (`"unbounded"`, wire code `1_u8`).
    Unbounded,
    /// Explicit positive byte ceiling (`>= MIN_BOUNDED_QUOTA_BYTES`, `"bounded_bytes"`, wire code `2_u8`).
    BoundedBytes,
}

/// Two-arm boundary admission return alias for [`SeedHostQuotaMode`].
pub type SeedHostQuotaModeAdmissionReturn = Result<SeedHostQuotaMode, SeedHostDeclarationError>;

/// Closed over-quota handling policy when bounded capacity is reached (`SW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostEvictionPolicy {
    /// Reclaim space from least-recently-used `Voluntary` holdings (`"evict_voluntary_lru"`, wire code `1_u8`).
    EvictVoluntaryLru,
    /// Refuse new admissions exceeding bounded quota without implicit eviction (`"refuse_over_quota"`, wire code `2_u8`).
    RefuseOverQuota,
}

/// Two-arm boundary admission return alias for [`SeedHostEvictionPolicy`].
pub type SeedHostEvictionPolicyAdmissionReturn =
    Result<SeedHostEvictionPolicy, SeedHostDeclarationError>;

/// Closed ciphertext-store object role excluding plaintext and claim-set artifacts (`SW-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostObjectRole {
    /// Encrypted payload ciphertext object (`"ciphertext"`, wire code `1_u8`).
    Ciphertext,
    /// Authenticated per-live-set header sidecar object (`"sidecar"`, wire code `2_u8`).
    Sidecar,
}

/// Two-arm boundary admission return alias for [`SeedHostObjectRole`].
pub type SeedHostObjectRoleAdmissionReturn = Result<SeedHostObjectRole, SeedHostDeclarationError>;

/// Two-arm conversion return alias for [`SeedHostObjectRole::try_from_merkle_object_role`].
pub type SeedHostObjectRoleFromMerkleReturn = Result<SeedHostObjectRole, SeedHostDeclarationError>;

/// Closed lifecycle custody and archive-visibility state of a seed-host holding (`SW-03`, `SW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostCustodyState {
    /// Unfinalized provisional saga holding hidden from visible archive snapshots (`"provisional"`, wire code `1_u8`).
    Provisional,
    /// Incomplete or unauthenticated resuming transfer hidden from visible archive snapshots (`"resuming_transfer"`, wire code `2_u8`).
    ResumingTransfer,
    /// Verified and actively seeding holding visible in archive snapshots (`"verified_seeding"`, wire code `3_u8`).
    VerifiedSeeding,
    /// Verified holding with seeding paused (`DoNotSeed`), visible in archive snapshots (`"verified_paused"`, wire code `4_u8`).
    VerifiedPaused,
}

/// Two-arm boundary admission return alias for [`SeedHostCustodyState`].
pub type SeedHostCustodyStateAdmissionReturn =
    Result<SeedHostCustodyState, SeedHostDeclarationError>;

/// Closed Merkle custody-verification provenance recorded on verified holdings (`SW-03`, `SW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostCustodyAuditStatus {
    /// Verified locally against full pre-order Bao outboard or verified slices (`"local_outboard_verified"`, wire code `1_u8`).
    LocalOutboard,
    /// Verified across delegated external custody via random streaming Merkle challenge (`"delegated_challenge_verified"`, wire code `2_u8`).
    DelegatedChallenge,
}

/// Two-arm boundary admission return alias for [`SeedHostCustodyAuditStatus`].
pub type SeedHostCustodyAuditStatusAdmissionReturn =
    Result<SeedHostCustodyAuditStatus, SeedHostDeclarationError>;

/// Closed stage operation selector across custody lifecycle, policy/eviction, challenge, and archive inspection (`SW-03`, `SW-04`, `SW-05`, `SW-07`, `PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostOperationKind {
    /// Pin ciphertext or header-sidecar custody (`"pin_custody"`, wire code `1_u8`).
    PinCustody,
    /// Finalize provisional compensable custody after saga refusal window closes (`"finalize_custody"`, wire code `2_u8`).
    FinalizeCustody,
    /// Compensate and reclaim provisional custody on saga rollback (`"compensate_custody"`, wire code `3_u8`).
    CompensateCustody,
    /// Update holding retention class, seeding directive, or attached locators (`"update_holding_policy"`, wire code `4_u8`).
    UpdateHoldingPolicy,
    /// Reclaim voluntary holdings explicitly or by LRU quota (`"evict_voluntary"`, wire code `5_u8`).
    EvictVoluntary,
    /// Issue a random verified-streaming Merkle custody challenge (`"challenge_custody"`, wire code `6_u8`).
    ChallengeCustody,
    /// Inspect visible verified holdings and capacity accounting (`"inspect_archive"`, wire code `7_u8`).
    InspectArchive,
}

/// Two-arm boundary admission return alias for [`SeedHostOperationKind`].
pub type SeedHostOperationKindAdmissionReturn =
    Result<SeedHostOperationKind, SeedHostDeclarationError>;

/// Closed irreversible-effect finality mode omitting `terminal` because seed-host mutations are compensable or resumable (`SW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostFinalityMode {
    /// Provisional custody mutation paired with `FinalizeCustody` / `CompensateCustody` (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Idempotently resumable mutation or saga settlement step under a stage key (`"resumable"`, wire code `2_u8`).
    Resumable,
}

/// Two-arm boundary admission return alias for [`SeedHostFinalityMode`].
pub type SeedHostFinalityModeAdmissionReturn =
    Result<SeedHostFinalityMode, SeedHostDeclarationError>;

/// Closed external service or daemon crash-repetition behavior under idempotent replay (`SW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostCrashRepetitionBehavior {
    /// Service deduplicates repeated calls carrying the same `bytes64` deduplication identity (`"deduplicated_by_identity"`, wire code `1_u8`).
    DeduplicatedByIdentity,
    /// Operation may repeat idempotently after a mid-flight crash (`"may_repeat_after_crash"`, wire code `2_u8`).
    MayRepeatAfterCrash,
}

/// Two-arm boundary admission return alias for [`SeedHostCrashRepetitionBehavior`].
pub type SeedHostCrashRepetitionBehaviorAdmissionReturn =
    Result<SeedHostCrashRepetitionBehavior, SeedHostDeclarationError>;

/// Closed inner family role identifier declared by an adapter or concrete without coupling `seed-host-port` to peer port packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostInnerFamilyKind {
    /// Local filesystem persistence family (`"filesystem"`, wire code `1_u8`).
    Filesystem,
    /// Local key-value or relational metadata storage family (`"storage"`, wire code `2_u8`).
    Storage,
    /// Process-boundary HTTP, RPC, or IPC transport family (`"transport"`, wire code `3_u8`).
    Transport,
    /// Verified-streaming Merkle hashing family (`"hashing"`, wire code `4_u8`).
    Hashing,
    /// Cryptographic random challenge-nonce entropy family (`"entropy"`, wire code `5_u8`).
    Entropy,
    /// Lease-fenced durable idempotency store family (`"idempotency_store"`, wire code `6_u8`).
    IdempotencyStore,
}

/// Two-arm boundary admission return alias for [`SeedHostInnerFamilyKind`].
pub type SeedHostInnerFamilyKindAdmissionReturn =
    Result<SeedHostInnerFamilyKind, SeedHostDeclarationError>;

/// Closed named input product slot identifier for [`super::SeedHostInputForm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostInputSlot {
    /// Target `bytes64` Merkle root slot (`"target_root"`, wire code `1_u8`).
    TargetRoot,
    /// Multi-use `DeploymentId` slot (`"deployment_id"`, wire code `2_u8`).
    DeploymentId,
    /// Per-live-set `ParameterSetDigest` slot (`"parameter_set_digest"`, wire code `3_u8`).
    ParameterSetDigest,
    /// Ciphertext `PieceGeometryProduct` slot (`"piece_geometry"`, wire code `4_u8`).
    PieceGeometry,
    /// Pre-order Bao `MerkleOutboardProduct` slot (`"outboard"`, wire code `5_u8`).
    Outboard,
    /// Verified-streaming `MerkleVerifiedSliceProduct` slot (`"verified_slice"`, wire code `6_u8`).
    VerifiedSlice,
    /// Multi-homed `SwarmLocatorProduct` slot (`"locator"`, wire code `7_u8`).
    Locator,
    /// Custody-challenge `Request` `MerkleCustodyChallengeProduct` slot (`"challenge_request"`, wire code `8_u8`).
    ChallengeRequest,
    /// Move-only public [`super::SeedHostSingleUseTicket`] slot (`"single_use_ticket"`, wire code `9_u8`).
    SingleUseTicket,
}

/// Two-arm boundary admission return alias for [`SeedHostInputSlot`].
pub type SeedHostInputSlotAdmissionReturn = Result<SeedHostInputSlot, SeedHostDeclarationError>;

/// Closed named output product slot identifier for [`super::SeedHostOutputForm`] and [`super::SeedHostSlotInheritance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostOutputSlot {
    /// Emitted holding or evicted `MerkleRootProduct` slot (`"emitted_root"`, wire code `1_u8`).
    Root,
    /// Emitted or bound `DeploymentId` slot (`"emitted_deployment_id"`, wire code `2_u8`).
    DeploymentId,
    /// Emitted `SwarmLocatorProduct` slot (`"emitted_locator"`, wire code `3_u8`).
    Locator,
    /// Emitted custody-challenge `AuditPacket` `MerkleCustodyChallengeProduct` slot (`"emitted_audit_packet"`, wire code `4_u8`).
    AuditPacket,
}

/// Two-arm boundary admission return alias for [`SeedHostOutputSlot`].
pub type SeedHostOutputSlotAdmissionReturn = Result<SeedHostOutputSlot, SeedHostDeclarationError>;
