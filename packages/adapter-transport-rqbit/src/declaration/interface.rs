//! Public constants, closed identifiers, inner `hashing-port` verification selection,
//! adapter member declaration, four-slot declaration-producer signature types, and
//! secret-free declaration-refusal error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};
use transport_port::declaration::{
    TransportCapabilityField, TransportCrashRepetitionPolicy, TransportDeclaration,
    TransportFinalityProfile, TransportHolderScope, TransportIdentifier, TransportObjectKind,
    TransportOperationKind, TransportPeerDialPolicy, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportSlotRelation,
};

use crate::settings::RqbitTransportSettings;

/// Static transport member identifier for `adapter-transport-rqbit` (`TransportIdentifier::Rqbit`).
pub const RQBIT_TRANSPORT_IDENTIFIER: TransportIdentifier = TransportIdentifier::Rqbit;

/// Static piece-verification authority declaring BitTorrent v1 SHA-1 piece hashes as wire framing
/// only while authenticating every piece against its `bytes64` `MerkleRoot` (`SW-01@v3`, `EC-02@v3`).
pub const RQBIT_TRANSPORT_VERIFICATION_AUTHORITY: TransportPieceVerificationAuthority =
    TransportPieceVerificationAuthority::StreamingMerkleRootOnly;

/// Static stage finality profile holding zero durable single-use input custody (`NonIrreversible`).
pub const RQBIT_TRANSPORT_FINALITY_PROFILE: TransportFinalityProfile =
    TransportFinalityProfile::NonIrreversible;

/// Static crash-repetition policy resuming interrupted transfers across bounded missing-piece windows
/// (`SW-06@v2`).
pub const RQBIT_TRANSPORT_CRASH_REPETITION_POLICY: TransportCrashRepetitionPolicy =
    TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow;

/// Static post-admission refusal capability (`CanRaiseValueOrPreEffectFailure`).
pub const RQBIT_TRANSPORT_POST_ADMISSION_REFUSAL: TransportPostAdmissionRefusalCapability =
    TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure;

/// Exact cardinality of cohesive supported [`TransportOperationKind`] variants (`3`).
pub const RQBIT_SUPPORTED_OPERATIONS_COUNT: usize = TransportOperationKind::ALL.len();

/// Exact cardinality of accepted [`TransportObjectKind`] variants (`3`).
pub const RQBIT_ACCEPTED_OBJECT_KINDS_COUNT: usize = TransportObjectKind::ALL.len();

/// Exact cardinality of accepted [`CommitmentSchemeId`] variants (`2`).
pub const RQBIT_ACCEPTED_COMMITMENT_SCHEMES_COUNT: usize = CommitmentSchemeId::ALL.len();

/// Exact cardinality of accepted [`SwarmLocatorKind`] variants (`1`: strictly `BitTorrentV1`,
/// reserving `MerkleStreamNative` for V2; `SW-01@v3`).
pub const RQBIT_ACCEPTED_LOCATOR_KINDS_COUNT: usize = 1;

/// Exact cardinality of accepted [`MerkleCodecKind`] variants (`2`).
pub const RQBIT_ACCEPTED_MERKLE_CODECS_COUNT: usize = MerkleCodecKind::ALL.len();

/// Exact cardinality of accepted [`SwarmCodecKind`] variants (`2`).
pub const RQBIT_ACCEPTED_SWARM_CODECS_COUNT: usize = SwarmCodecKind::ALL.len();

/// Exact cardinality of accepted [`PieceGeometryForm`] variants (`8`).
pub const RQBIT_ACCEPTED_GEOMETRY_FORMS_COUNT: usize = PieceGeometryForm::ALL.len();

/// Exact cardinality of accepted bogon-filtered [`TransportPeerDialPolicy`] variants (`2`).
pub const RQBIT_ACCEPTED_PEER_DIAL_POLICIES_COUNT: usize = TransportPeerDialPolicy::ALL.len();

/// Exact cardinality of mandatory [`TransportSlotRelation`] invariants (`5`).
pub const RQBIT_REQUIRED_SLOT_RELATIONS_COUNT: usize = TransportSlotRelation::ALL.len();

/// Exact cardinality of fixed inner `hashing-port` [`HashingIdentifier`] members (`2`).
pub const RQBIT_INNER_HASHING_MEMBERS_COUNT: usize = HashingIdentifier::ALL.len();

/// Exact cardinality of [`MerkleObjectRole`] variants verified by inner `hashing-port` calls (`2`:
/// `Ciphertext` and `Sidecar`).
pub const RQBIT_INNER_HASHING_OBJECT_ROLES_COUNT: usize = 2;

const _: () = assert!(RQBIT_SUPPORTED_OPERATIONS_COUNT == 3);
const _: () = assert!(RQBIT_ACCEPTED_OBJECT_KINDS_COUNT == 3);
const _: () = assert!(RQBIT_ACCEPTED_COMMITMENT_SCHEMES_COUNT == 2);
const _: () = assert!(RQBIT_ACCEPTED_LOCATOR_KINDS_COUNT == 1);
const _: () = assert!(RQBIT_ACCEPTED_MERKLE_CODECS_COUNT == 2);
const _: () = assert!(RQBIT_ACCEPTED_SWARM_CODECS_COUNT == 2);
const _: () = assert!(RQBIT_ACCEPTED_GEOMETRY_FORMS_COUNT == 8);
const _: () = assert!(RQBIT_ACCEPTED_PEER_DIAL_POLICIES_COUNT == 2);
const _: () = assert!(RQBIT_REQUIRED_SLOT_RELATIONS_COUNT == 5);
const _: () = assert!(RQBIT_INNER_HASHING_MEMBERS_COUNT == 2);
const _: () = assert!(RQBIT_INNER_HASHING_OBJECT_ROLES_COUNT == 2);

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-spelling and
/// unknown-wire-code refusals without raw domain-name strings.
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, BRANCH-DECL-IDENTIFIER-SPELLING, BRANCH-DECL-IDENTIFIER-WIRE-CODE, BRANCH-DECL-IDENTIFIER-ADMIT-NAME, BRANCH-DECL-IDENTIFIER-ADMIT-WIRE-CODE, BRANCH-DECL-CLOSED-SET-ORDER
/// // Contract: RqbitTransportDeclarationDomain projects distinct canonical spellings and nonzero wire codes in strictly ascending ALL order that round-trip boundary admission.
/// // Arrange: RqbitTransportDeclarationDomain::ALL variants.
/// // Act: project name and wire_code and admit back through try_from_name and try_from_wire_code.
/// // Assert: every variant round-trips cleanly and wire codes ascend strictly from 1..=4.
/// use adapter_transport_rqbit::declaration::{
///     RqbitTransportDeclarationDomain, RqbitTransportDeclarationError,
/// };
///
/// // Arrange
/// let all = RqbitTransportDeclarationDomain::ALL;
///
/// // Act
/// let admitted_first = RqbitTransportDeclarationDomain::try_from_name(all[0].name())?;
/// let admitted_last = RqbitTransportDeclarationDomain::try_from_wire_code(all[3].wire_code())?;
///
/// // Assert
/// assert_eq!(all.len(), 4);
/// assert_eq!(admitted_first, RqbitTransportDeclarationDomain::Domain);
/// assert_eq!(admitted_last, RqbitTransportDeclarationDomain::BoundField);
/// assert!(all[0] < all[3]);
/// assert_eq!(all[0].wire_code(), 1_u8);
/// assert_eq!(all[3].wire_code(), 4_u8);
/// # Ok::<(), RqbitTransportDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitTransportDeclarationDomain {
    /// Closed [`RqbitTransportDeclarationDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`RqbitTransportDeclarationScopeKind`] domain (`"scope_kind"`, wire code `2`).
    ScopeKind,
    /// Closed [`RqbitTransportInnerFamilyKind`] domain (`"inner_family"`, wire code `3`).
    InnerFamily,
    /// Closed [`RqbitDeclarationBoundField`] domain (`"bound_field"`, wire code `4`).
    BoundField,
}

/// Two-arm boundary admission return type for [`RqbitTransportDeclarationDomain`].
pub type RqbitTransportDeclarationDomainAdmissionReturn =
    Result<RqbitTransportDeclarationDomain, RqbitTransportDeclarationError>;

/// Closed identifier distinguishing unnarrowed static catalog capability ceilings from
/// holder-narrowed least-authority adapter declarations.
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, BRANCH-DECL-IDENTIFIER-REFUSE-NAME, BRANCH-DECL-IDENTIFIER-REFUSE-WIRE-CODE
/// // Contract: RqbitTransportDeclarationScopeKind refuses unrecognized spellings and zero/out-of-range wire codes fail-closed.
/// // Arrange: unrecognized spelling "unrestricted" and reserved wire code 0.
/// // Act: call RqbitTransportDeclarationScopeKind::try_from_name and try_from_wire_code.
/// // Assert: returns UnknownIdentifierName and UnknownWireCode under RqbitTransportDeclarationDomain::ScopeKind.
/// use adapter_transport_rqbit::declaration::{
///     RqbitTransportDeclarationDomain, RqbitTransportDeclarationError,
///     RqbitTransportDeclarationScopeKind,
/// };
///
/// // Arrange
/// let bad_name = "unrestricted";
/// let bad_code = 0_u8;
///
/// // Act
/// let name_result = RqbitTransportDeclarationScopeKind::try_from_name(bad_name);
/// let code_result = RqbitTransportDeclarationScopeKind::try_from_wire_code(bad_code);
///
/// // Assert
/// assert_eq!(
///     name_result,
///     Err(RqbitTransportDeclarationError::UnknownIdentifierName {
///         domain: RqbitTransportDeclarationDomain::ScopeKind,
///         unrecognized_name: String::from("unrestricted"),
///     })
/// );
/// assert_eq!(
///     code_result,
///     Err(RqbitTransportDeclarationError::UnknownWireCode {
///         domain: RqbitTransportDeclarationDomain::ScopeKind,
///         wire_code: 0_u8,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitTransportDeclarationScopeKind {
    /// Unnarrowed static catalog capability ceiling (`"static_full_capability"`, wire code `1`).
    StaticFullCapability,
    /// Holder-narrowed least-authority adapter declaration (`"holder_scoped"`, wire code `2`).
    HolderScoped,
}

/// Two-arm boundary admission return type for [`RqbitTransportDeclarationScopeKind`].
pub type RqbitTransportDeclarationScopeKindAdmissionReturn =
    Result<RqbitTransportDeclarationScopeKind, RqbitTransportDeclarationError>;

/// Closed identifier naming the adapter's fixed inner verification family for pre-fold
/// declaration-graph cycle checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitTransportInnerFamilyKind {
    /// Fixed inner `hashing-port` verification family (`"hashing_port"`, wire code `1`).
    Hashing,
}

/// Two-arm boundary admission return type for [`RqbitTransportInnerFamilyKind`].
pub type RqbitTransportInnerFamilyKindAdmissionReturn =
    Result<RqbitTransportInnerFamilyKind, RqbitTransportDeclarationError>;

/// Closed identifier typing operational bound and widening refusals without raw field-name strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitDeclarationBoundField {
    /// Per-object peer connection limit (`"per_object_peer_limit"`, wire code `1`).
    PerObjectPeerLimit,
    /// Total peer connection limit (`"total_peer_limit"`, wire code `2`).
    TotalPeerLimit,
    /// Process-boundary call deadline (`"call_deadline"`, wire code `3`).
    CallDeadline,
    /// Exponential-backoff retry ceiling (`"retry_backoff_ceiling"`, wire code `4`).
    RetryBackoffCeiling,
    /// Bounded retry attempt count (`"retry_attempts"`, wire code `5`).
    RetryAttempts,
    /// Cross-field ordering `max_total_peer_connections >= max_peer_connections_per_object`
    /// (`"peer_limit_ordering"`, wire code `6`).
    PeerLimitOrdering,
    /// Cross-field ordering `retry_backoff_ceiling_millis <= call_deadline_millis`
    /// (`"backoff_deadline_ordering"`, wire code `7`).
    BackoffDeadlineOrdering,
}

/// Two-arm boundary admission return type for [`RqbitDeclarationBoundField`].
pub type RqbitDeclarationBoundFieldAdmissionReturn =
    Result<RqbitDeclarationBoundField, RqbitTransportDeclarationError>;

/// Fixed inner `hashing-port` verification selection value object declaring the exact inner
/// verification operations, members, commitment schemes, object roles, codecs, and slice ceiling
/// required by `adapter-transport-rqbit`.
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, EC-02@v3, BRANCH-INNER-HASHING-FIXED-V1
/// // Contract: RqbitInnerHashingSelection::fixed_v1 binds Hashing, VerifySliceProof, both CtMerkle/Blake3Bao members and schemes, Ciphertext/Sidecar roles, FieldFrame/EvmAbi codecs, and MAX_VERIFIED_SLICE_BYTES.
/// // Arrange: invoke RqbitInnerHashingSelection::fixed_v1.
/// // Act: inspect all read-only accessors on the returned selection.
/// // Assert: every accessor matches the fixed v1 inner hashing contract.
/// use adapter_transport_rqbit::declaration::{
///     RQBIT_INNER_HASHING_MEMBERS_COUNT, RQBIT_INNER_HASHING_OBJECT_ROLES_COUNT,
///     RqbitInnerHashingSelection, RqbitTransportInnerFamilyKind,
/// };
/// use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleObjectRole,
/// };
///
/// // Arrange
/// let selection = RqbitInnerHashingSelection::fixed_v1();
///
/// // Act
/// let family = selection.inner_family();
/// let ops = selection.required_operations();
/// let members = selection.supported_hashing_members();
/// let schemes = selection.accepted_commitment_schemes();
/// let roles = selection.accepted_object_roles();
/// let codecs = selection.accepted_merkle_codecs();
/// let min_slice = selection.min_verified_slice_bytes();
///
/// // Assert
/// assert_eq!(family, RqbitTransportInnerFamilyKind::Hashing);
/// assert_eq!(ops.len(), 1);
/// assert!(ops.contains(&HashingOperationKind::VerifySliceProof));
/// assert_eq!(members.len(), RQBIT_INNER_HASHING_MEMBERS_COUNT);
/// assert!(members.contains(&HashingIdentifier::CtMerkle));
/// assert!(members.contains(&HashingIdentifier::Blake3Bao));
/// assert!(schemes.contains(&CommitmentSchemeId::CtMerkle512_4kV1));
/// assert!(schemes.contains(&CommitmentSchemeId::Blake3Bao1k));
/// assert_eq!(roles.len(), RQBIT_INNER_HASHING_OBJECT_ROLES_COUNT);
/// assert!(roles.contains(&MerkleObjectRole::Ciphertext));
/// assert!(roles.contains(&MerkleObjectRole::Sidecar));
/// assert!(codecs.contains(&MerkleCodecKind::FieldFrame));
/// assert!(codecs.contains(&MerkleCodecKind::EvmAbi));
/// assert_eq!(min_slice, MAX_VERIFIED_SLICE_BYTES);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RqbitInnerHashingSelection {
    pub(super) inner_family: RqbitTransportInnerFamilyKind,
    pub(super) required_operations: BTreeSet<HashingOperationKind>,
    pub(super) supported_hashing_members: BTreeSet<HashingIdentifier>,
    pub(super) accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    pub(super) accepted_object_roles: BTreeSet<MerkleObjectRole>,
    pub(super) accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    pub(super) min_verified_slice_bytes: usize,
}

/// Two-arm compatibility outcome returned by [`RqbitInnerHashingSelection::accepts_hashing_member`].
pub type RqbitInnerHashingCompatibilityReturn = Result<(), RqbitTransportDeclarationError>;

/// Constructor parameters for [`RqbitTransportDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RqbitTransportDeclarationConstructorParams {
    /// Static full-capability vs. holder-scoped declaration classification.
    pub scope_kind: RqbitTransportDeclarationScopeKind,
    /// Full static `TransportDeclaration` for `TransportIdentifier::Rqbit`.
    pub member_declaration: TransportDeclaration,
    /// Holder-scoped least-authority capability envelope restricted to `SwarmLocatorKind::BitTorrentV1`.
    pub holder_scope: TransportHolderScope,
    /// Maximum peer connections per swarm object.
    pub max_peer_connections_per_object: u16,
    /// Maximum total peer connections across the transport adapter.
    pub max_total_peer_connections: u16,
    /// Process-boundary call deadline in milliseconds.
    pub call_deadline_millis: u64,
    /// Exponential-backoff retry ceiling in milliseconds.
    pub retry_backoff_ceiling_millis: u64,
    /// Maximum bounded retry attempts.
    pub max_retry_attempts: u8,
}

/// Two-arm outcome returned by [`RqbitTransportDeclaration::try_new`] and
/// [`RqbitTransportDeclaration::narrow_for_holder_settings`].
pub type RqbitTransportDeclarationReturn =
    Result<RqbitTransportDeclaration, RqbitTransportDeclarationError>;

/// Two-arm outcome returned by [`RqbitTransportDeclaration::admits_stage_plan_params`].
pub type RqbitTransportPlanAdmissionReturn = Result<(), RqbitTransportDeclarationError>;

/// Immutable adapter member declaration and monotonic authority-narrowing value object for
/// `adapter-transport-rqbit`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RqbitTransportDeclaration {
    pub(super) scope_kind: RqbitTransportDeclarationScopeKind,
    pub(super) member_declaration: TransportDeclaration,
    pub(super) holder_scope: TransportHolderScope,
    pub(super) inner_hashing_selection: RqbitInnerHashingSelection,
    pub(super) max_peer_connections_per_object: u16,
    pub(super) max_total_peer_connections: u16,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Fieldless collaborator slot for [`super::declare_rqbit_transport`] because pure pre-fold
/// declaration production invokes zero injected ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareRqbitTransportDeps {}

/// Fieldless caller-parameter slot for [`super::declare_rqbit_transport`] because scope and
/// optional admitted holder settings travel inside [`DeclareRqbitTransportPayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareRqbitTransportParams {}

/// Closed payload sum selecting unnarrowed static full capability vs. holder-scoped settings for
/// [`super::declare_rqbit_transport`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclareRqbitTransportPayload {
    /// Emit the unnarrowed static catalog capability ceiling declaration.
    StaticFullCapability,
    /// Emit a holder-scoped declaration narrowed to admitted [`RqbitTransportSettings`].
    HolderScoped(RqbitTransportSettings),
}

/// Infallible total return alias for [`super::declare_rqbit_transport`].
pub type DeclareRqbitTransportReturn = RqbitTransportDeclaration;

/// Standalone four-slot function signature implemented by [`super::declare_rqbit_transport`].
pub type DeclareRqbitTransportFn = fn(
    &DeclareRqbitTransportDeps,
    DeclareRqbitTransportParams,
    DeclareRqbitTransportPayload,
) -> DeclareRqbitTransportReturn;

/// Distinct pre-fold declaration refusal error surface for [`super`] (uniquely owned,
/// thread-safe, secret-free, zero `librqbit` vendor types).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RqbitTransportDeclarationError {
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Identifier domain rejecting `unrecognized_name`.
        domain: RqbitTransportDeclarationDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Identifier domain rejecting `wire_code`.
        domain: RqbitTransportDeclarationDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Declaration or holder scope included a [`SwarmLocatorKind`] unsupported by V1 `rqbit`.
    UnsupportedLocatorKind {
        /// Unsupported swarm locator kind (e.g. `SwarmLocatorKind::MerkleStreamNative`).
        locator_kind: SwarmLocatorKind,
    },
    /// Static `member_declaration` omitted one or more required variants of `capability_field`.
    IncompleteCapabilitySet {
        /// Closed identifier naming the incomplete capability set.
        capability_field: TransportCapabilityField,
    },
    /// `StaticFullCapability` was paired with a narrowed holder scope or narrowed operational bound.
    ScopeSettingsMismatch {
        /// Scope classification that disagreed with supplied capability or operational bounds.
        scope_kind: RqbitTransportDeclarationScopeKind,
    },
    /// An operational bound or cross-field ordering violated declared [`crate::settings`] limits.
    BoundViolation {
        /// Closed identifier naming the violated operational bound or ordering.
        field: RqbitDeclarationBoundField,
        /// Rejected actual value.
        actual: u64,
        /// Relevant minimum, maximum, or companion bound violated.
        limit: u64,
    },
    /// Narrowing attempted to widen `holder_scope` relative to the parent declaration.
    HolderScopeWidening,
    /// Narrowing attempted to widen an operational bound above the parent declaration's ceiling.
    OperationalLimitWidening {
        /// Closed identifier naming the widened operational bound.
        field: RqbitDeclarationBoundField,
        /// Parent declaration's existing upper bound.
        parent_limit: u64,
        /// Requested narrower-settings bound exceeding `parent_limit`.
        requested_limit: u64,
    },
    /// Stage plan requested an irreversible saga execution scope disallowed under `NonIrreversible`.
    ExecutionScopeDisallowed {
        /// Rejected [`IdempotencyScopeKind`].
        execution_scope: IdempotencyScopeKind,
    },
    /// Stage plan requested a [`SwarmLocatorKind`] unsupported by V1 `rqbit`.
    PlanLocatorUnsupported {
        /// Rejected swarm locator kind.
        locator_kind: SwarmLocatorKind,
    },
    /// Stage plan exceeded this declaration's holder-scoped capability envelope.
    PlanScopeRefused {
        /// Requested [`TransportOperationKind`].
        operation_kind: TransportOperationKind,
        /// Requested [`TransportObjectKind`].
        object_kind: TransportObjectKind,
        /// Requested [`SwarmLocatorKind`].
        locator_kind: SwarmLocatorKind,
        /// Requested optional [`CandidatePeerPolicy`].
        peer_dial_policy: Option<CandidatePeerPolicy>,
    },
    /// Inner `hashing-port` member mismatched `(HashingIdentifier, CommitmentSchemeId)` pairing.
    HashingSchemeMismatch {
        /// Wired [`HashingIdentifier`].
        identifier: HashingIdentifier,
        /// Mismatched [`CommitmentSchemeId`].
        commitment_scheme_id: CommitmentSchemeId,
    },
    /// Inner `hashing-port` member omitted a required [`MerkleObjectRole`].
    HashingRoleMissing {
        /// Missing required object role (`Ciphertext` or `Sidecar`).
        missing_role: MerkleObjectRole,
    },
    /// Inner `hashing-port` member omitted a required [`MerkleCodecKind`].
    HashingCodecMissing {
        /// Missing required Merkle codec (`FieldFrame` or `EvmAbi`).
        missing_codec: MerkleCodecKind,
    },
    /// Inner `hashing-port` member's `max_verified_slice_bytes` fell below `required_min_bytes`.
    HashingSliceCeilingTooSmall {
        /// Required minimum slice ceiling (`MAX_VERIFIED_SLICE_BYTES`).
        required_min_bytes: usize,
        /// Actual slice ceiling declared by the inner hashing member.
        actual_max_bytes: usize,
    },
}
